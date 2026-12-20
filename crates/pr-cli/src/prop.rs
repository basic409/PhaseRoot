// SPDX-License-Identifier: GPL-2.0-only
//! **In-place** correction of boot properties: updates only `prop_info`, leaving the trie and area serial untouched.
//!
//! Why we do not reuse existing approaches: typical implementations rewrite the entire property area
//! (resetprop-style), which advances the sequence bits of `prop_info.serial` and refreshes area metadata—
//! third-party scanners immediately flag a non-zero sequence on `ro.*` as tampering that bypassed
//! property_service. Here we do the opposite:
//!
//! 1. Locate `prop_info` solely by name (fixed layout: `serial(4) + value(92) + name[NUL]`), with no trie traversal;
//! 2. Keep the `ro.*` sequence bits at 0 (Bionic convention: written once, stable value is always 0) and clear the dirty bit;
//! 3. Write the value length back into the high byte, inline short values, and reject overly long values (never touch the long area);
//! 4. Leave the `prop_area` header and area serial untouched so structural scans see no area modification.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Inline value buffer size in `prop_info` (Bionic: `PROP_VALUE_MAX` = 92).
const INLINE_VALUE_MAX: usize = 92;
/// Fixed header length of `prop_info`: serial(4) + value(92).
const PROP_INFO_HEAD: usize = 4 + INLINE_VALUE_MAX;

/// Updates the `prop_info` matching `name` in `bytes` to `value`, returning the modified byte ranges.
///
/// Handles inline short values only; returns an error if not found or if the value exceeds the limit,
/// so the caller must report failures explicitly rather than silently skipping them.
pub fn patch_area_bytes(
    bytes: &mut [u8],
    name: &str,
    value: &str,
) -> Result<Vec<(usize, usize)>, String> {
    if value.len() > INLINE_VALUE_MAX {
        return Err(format!(
            "value too long: {} > {INLINE_VALUE_MAX}",
            value.len()
        ));
    }
    if value.as_bytes().contains(&0) {
        return Err("value contains NUL".into());
    }
    let mut needle = name.as_bytes().to_vec();
    needle.push(0);
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = find(&bytes[from..], &needle) {
        let name_at = from + rel;
        if name_at < PROP_INFO_HEAD {
            from = name_at + 1;
            continue;
        }
        let serial_at = name_at - PROP_INFO_HEAD;
        let old_serial = u32::from_le_bytes([
            bytes[serial_at],
            bytes[serial_at + 1],
            bytes[serial_at + 2],
            bytes[serial_at + 3],
        ]);
        // Sanity check: the high byte must equal the old value length (0 for empty) and sequence bits must be 0;
        // otherwise this is not the entry we are looking for.
        let old_len = (old_serial >> 24) as usize;
        let old_seq = old_serial & 0x00FF_FFFE;
        if old_len > INLINE_VALUE_MAX || old_seq != 0 {
            from = name_at + 1;
            continue;
        }
        // Write value: zero out the inline buffer first, then copy the new value.
        let value_at = serial_at + 4;
        for b in &mut bytes[value_at..value_at + INLINE_VALUE_MAX] {
            *b = 0;
        }
        bytes[value_at..value_at + value.len()].copy_from_slice(value.as_bytes());
        // Write serial last: length << 24, sequence 0, dirty 0 (INV-1).
        let new_serial = ((value.len() as u32) << 24) & 0xFF00_0000;
        bytes[serial_at..serial_at + 4].copy_from_slice(&new_serial.to_le_bytes());
        // Return the modified byte range (serial + inline value buffer) for precise write-back by the caller.
        ranges.push((serial_at, serial_at + PROP_INFO_HEAD));
        from = name_at + 1;
    }
    if ranges.is_empty() {
        return Err(format!("property not found in area: {name}"));
    }
    Ok(ranges)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

pub const BOOTLOADER_HARDEN_PROPS: [(&str, &str); 6] = [
    ("ro.boot.verifiedbootstate", "green"),
    ("ro.boot.flash.locked", "1"),
    ("ro.boot.vbmeta.device_state", "locked"),
    ("ro.boot.veritymode", "enforcing"),
    ("ro.boot.warranty_bit", "0"),
    ("ro.warranty_bit", "0"),
];

#[cfg(unix)]
fn capture_fd_times(fd: i32) -> Option<[libc::timespec; 2]> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return None;
    }
    Some([
        libc::timespec {
            tv_sec: st.st_atime,
            tv_nsec: st.st_atime_nsec,
        },
        libc::timespec {
            tv_sec: st.st_mtime,
            tv_nsec: st.st_mtime_nsec,
        },
    ])
}

#[cfg(unix)]
fn restore_fd_times(fd: i32, times: Option<[libc::timespec; 2]>) {
    if let Some(t) = times {
        unsafe {
            libc::futimens(fd, t.as_ptr());
        }
    }
}

/// Modifies a single property by scanning all area files under `/dev/__properties__` and writing back matches.
pub fn set_prop(area_dir: &Path, name: &str, value: &str) -> Result<usize, String> {
    use std::os::unix::io::AsRawFd;
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(area_dir)
        .map_err(|e| format!("read_dir {}: {e}", area_dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.contains("object_r"))
                .unwrap_or(false)
        })
        .collect();
    files.sort();
    let mut changed = 0usize;
    for path in files {
        let mut f = match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(f) => f,
            Err(_) => continue,
        };
        // Capture atime/mtime *before* reading the area file so `atime` is restored to its pre-read
        // state on filesystems without `noatime`.
        #[cfg(unix)]
        let times = capture_fd_times(f.as_raw_fd());
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_err() {
            #[cfg(unix)]
            restore_fd_times(f.as_raw_fd(), times);
            continue;
        }
        if let Ok(ranges) = patch_area_bytes(&mut buf, name, value) {
            let mut wrote = false;
            for (start, end) in ranges {
                if f.seek(SeekFrom::Start(start as u64)).is_ok()
                    && f.write_all(&buf[start..end]).is_ok()
                {
                    wrote = true;
                }
            }
            #[cfg(unix)]
            restore_fd_times(f.as_raw_fd(), times);
            if wrote {
                changed += 1;
            }
        } else {
            #[cfg(unix)]
            restore_fd_times(f.as_raw_fd(), times);
        }
    }
    Ok(changed)
}

/// Clears a single property's inline value and length in place (resetprop --delete equivalent).
pub fn unset_prop(area_dir: &Path, name: &str) -> Result<usize, String> {
    set_prop(area_dir, name, "")
}

/// Reads a single inline property value directly from `/dev/__properties__`.
pub fn read_prop_from_area(area_dir: &Path, name: &str) -> Option<String> {
    let entries = std::fs::read_dir(area_dir).ok()?;
    let mut needle = name.as_bytes().to_vec();
    needle.push(0);
    for entry in entries.flatten() {
        let path = entry.path();
        if !path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains("object_r"))
        {
            continue;
        }
        let Ok(buf) = std::fs::read(&path) else {
            continue;
        };
        let mut from = 0usize;
        while let Some(rel) = find(&buf[from..], &needle) {
            let name_at = from + rel;
            if name_at < PROP_INFO_HEAD {
                from = name_at + 1;
                continue;
            }
            let serial_at = name_at - PROP_INFO_HEAD;
            let serial = u32::from_le_bytes([
                buf[serial_at],
                buf[serial_at + 1],
                buf[serial_at + 2],
                buf[serial_at + 3],
            ]);
            let len = (serial >> 24) as usize;
            let seq = serial & 0x00FF_FFFE;
            if len <= INLINE_VALUE_MAX && seq == 0 {
                let val_bytes = &buf[serial_at + 4..serial_at + 4 + len];
                return Some(String::from_utf8_lossy(val_bytes).into_owned());
            }
            from = name_at + 1;
        }
    }
    None
}

/// Verified read-back status of all bootloader hardening properties.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootloaderStatus {
    pub hardened: bool,
    pub flash_locked: String,
    pub verifiedbootstate: String,
    pub vbmeta_state: String,
    pub veritymode: String,
}

/// Evaluates whether bootloader hardening is genuinely active by reading back all
/// `BOOTLOADER_HARDEN_PROPS` from `area_dir`.
///
/// The 3 core properties (`flash.locked`, `verifiedbootstate`, `vbmeta.device_state`) must exist
/// and match their target values; every remaining property (`veritymode`, `ro.boot.warranty_bit`,
/// `ro.warranty_bit`) that exists in the area must also match its target value.
pub fn evaluate_bootloader_status(area_dir: &Path) -> BootloaderStatus {
    let flash_locked = read_prop_from_area(area_dir, "ro.boot.flash.locked").unwrap_or_default();
    let verifiedbootstate =
        read_prop_from_area(area_dir, "ro.boot.verifiedbootstate").unwrap_or_default();
    let vbmeta_state =
        read_prop_from_area(area_dir, "ro.boot.vbmeta.device_state").unwrap_or_default();
    let veritymode = read_prop_from_area(area_dir, "ro.boot.veritymode").unwrap_or_default();

    let mut hardened =
        flash_locked == "1" && verifiedbootstate == "green" && vbmeta_state == "locked";
    if hardened {
        for (name, expected) in BOOTLOADER_HARDEN_PROPS {
            if let Some(actual) = read_prop_from_area(area_dir, name) {
                if actual != expected {
                    hardened = false;
                    break;
                }
            }
        }
    }

    BootloaderStatus {
        hardened,
        flash_locked,
        verifiedbootstate,
        vbmeta_state,
        veritymode,
    }
}

/// Hardens unlocked bootloader properties in-place and optionally persists them to `boot-props.conf`.
pub fn harden_bootloader(
    area_dir: &Path,
    conf_path: Option<&Path>,
) -> Result<(usize, usize), String> {
    let mut applied = 0usize;
    let mut skipped = 0usize;
    let mut lines = String::from("# PhaseRoot zero-trace bootloader property hardening\n");
    for (name, value) in BOOTLOADER_HARDEN_PROPS {
        match set_prop(area_dir, name, value) {
            Ok(n) if n > 0 => {
                applied += 1;
                lines.push_str(&format!("{name}={value}\n"));
            }
            Ok(_) => {
                skipped += 1;
            }
            Err(e) => return Err(format!("{name}: {e}")),
        }
    }
    if let Some(path) = conf_path {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        crate::safe_fs::write_private_atomic(path, lines.as_bytes())?;
    }
    Ok((applied, skipped))
}

/// Applies a `name=value` configuration file and returns the number of entries applied.
pub fn apply_conf(area_dir: &Path, conf: &Path) -> Result<usize, String> {
    // The file is optional: a device that needs no property corrections is not a failed boot stage.
    // Reporting it as a failure made every healthy boot log end in "props: failed", which is the kind
    // of permanent noise that hides a real failure later.
    let raw = match std::fs::read_to_string(conf) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("read {}: {e}", conf.display())),
    };
    let mut applied = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for (i, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            errors.push(format!("line {}: missing '='", i + 1));
            continue;
        };
        match set_prop(area_dir, name.trim(), value.trim()) {
            Ok(n) if n > 0 => applied += 1,
            Ok(_) => errors.push(format!("{name}: not found in the property area")),
            Err(e) => errors.push(format!("{name}: {e}")),
        }
    }
    if !errors.is_empty() {
        return Err(format!("applied {applied}, errors: {}", errors.join("; ")));
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::patch_area_bytes;

    /// Builds a `ro.*` property entry fixture: serial = len<<24 (sequence bits 0), inline value, followed by name.
    fn fixture(name: &str, value: &str) -> Vec<u8> {
        let mut b = vec![0u8; 96 + name.len() + 1];
        b[0..4].copy_from_slice(&(((value.len() as u32) << 24).to_le_bytes()));
        b[4..4 + value.len()].copy_from_slice(value.as_bytes());
        b[96..96 + name.len()].copy_from_slice(name.as_bytes());
        b
    }

    #[test]
    fn rewrites_value_without_touching_sequence_bits() {
        let mut area = fixture("ro.boot.flash.locked", "0");
        assert_eq!(
            patch_area_bytes(&mut area, "ro.boot.flash.locked", "1")
                .unwrap()
                .len(),
            1
        );
        let serial = u32::from_le_bytes([area[0], area[1], area[2], area[3]]);
        assert_eq!(
            serial & 0x00FF_FFFE,
            0,
            "the sequence bits must stay 0 (INV-1)"
        );
        assert_eq!(serial >> 24, 1);
        assert_eq!(&area[4..5], b"1");
    }

    #[test]
    fn rejects_long_value_and_missing_prop() {
        let mut area = fixture("ro.boot.verifiedbootstate", "orange");
        assert!(patch_area_bytes(&mut area, "ro.boot.verifiedbootstate", &"x".repeat(93)).is_err());
        assert!(patch_area_bytes(&mut area, "ro.boot.nope", "1").is_err());
    }

    #[test]
    fn patching_one_entry_leaves_the_neighbour_intact() {
        let mut area = fixture("ro.a", "1");
        let second_at = area.len();
        area.extend_from_slice(&fixture("ro.b", "2"));
        let ranges = patch_area_bytes(&mut area, "ro.b", "9").expect("patched");
        assert_eq!(ranges.len(), 1);
        assert_eq!(&area[4..5], b"1", "first entry must not change");
        assert_eq!(&area[second_at + 4..second_at + 5], b"9");
    }

    #[test]
    fn a_name_inside_a_value_is_not_mistaken_for_the_property() {
        // The value buffer is zero-filled, so a value that ends with the searched name would look
        // like "name\0". The offset sanity check must reject it instead of zeroing a real value.
        let mut area = fixture("ro.c", "xxro.b");
        let before = area.clone();
        let res = patch_area_bytes(&mut area, "ro.b", "9");
        assert!(res.is_err(), "{res:?}");
        assert_eq!(area, before, "no byte may change");
    }

    #[test]
    fn repeated_patch_is_idempotent() {
        let mut area = fixture("ro.boot.vbmeta.device_state", "unlocked");
        patch_area_bytes(&mut area, "ro.boot.vbmeta.device_state", "locked").unwrap();
        let once = area.clone();
        patch_area_bytes(&mut area, "ro.boot.vbmeta.device_state", "locked").unwrap();
        assert_eq!(area, once);
    }

    #[test]
    fn unset_zeroes_value_and_preserves_zero_sequence() {
        let mut area = fixture("ro.boot.flash.locked", "1");
        patch_area_bytes(&mut area, "ro.boot.flash.locked", "").unwrap();
        let serial = u32::from_le_bytes([area[0], area[1], area[2], area[3]]);
        assert_eq!(serial, 0);
        assert!(area[4..96].iter().all(|&b| b == 0));
    }

    #[test]
    fn evaluate_bootloader_status_checks_verity_and_warranty_when_present() {
        let dir = std::env::temp_dir().join(format!("pr-prop-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut area = Vec::new();
        area.extend_from_slice(&fixture("ro.boot.flash.locked", "1"));
        area.extend_from_slice(&fixture("ro.boot.verifiedbootstate", "green"));
        area.extend_from_slice(&fixture("ro.boot.vbmeta.device_state", "locked"));
        area.extend_from_slice(&fixture("ro.boot.veritymode", "logging"));
        let area_file = dir.join("u:object_r:bootloader_boot_reason_prop:s0");
        std::fs::write(&area_file, &area).unwrap();

        // Core 3 match, but veritymode is still "logging" -> must NOT report hardened.
        let st = super::evaluate_bootloader_status(&dir);
        assert!(!st.hardened);
        assert_eq!(st.veritymode, "logging");

        // After fixing veritymode to "enforcing", missing OEM warranty props are tolerated.
        assert_eq!(
            super::set_prop(&dir, "ro.boot.veritymode", "enforcing").unwrap(),
            1
        );
        let st2 = super::evaluate_bootloader_status(&dir);
        assert!(st2.hardened);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn set_prop_preserves_pre_read_atime_and_mtime() {
        use std::os::unix::io::AsRawFd;
        let dir = std::env::temp_dir().join(format!("pr-prop-atime-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let area_file = dir.join("u:object_r:test_prop:s0");
        std::fs::write(&area_file, fixture("ro.boot.flash.locked", "0")).unwrap();

        let fixed = [
            libc::timespec {
                tv_sec: 1_700_000_000,
                tv_nsec: 0,
            },
            libc::timespec {
                tv_sec: 1_700_000_100,
                tv_nsec: 0,
            },
        ];
        {
            let f = std::fs::File::open(&area_file).unwrap();
            assert_eq!(unsafe { libc::futimens(f.as_raw_fd(), fixed.as_ptr()) }, 0);
        }
        assert_eq!(
            super::set_prop(&dir, "ro.boot.flash.locked", "1").unwrap(),
            1
        );
        let f = std::fs::File::open(&area_file).unwrap();
        let after = super::capture_fd_times(f.as_raw_fd()).unwrap();
        assert_eq!(after[0].tv_sec, 1_700_000_000);
        assert_eq!(after[1].tv_sec, 1_700_000_100);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
