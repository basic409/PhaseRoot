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

#[cfg(not(unix))]
use std::fs::File;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Inline value buffer size in `prop_info` (Bionic: `PROP_VALUE_MAX` = 92).
const INLINE_VALUE_MAX: usize = 92;
/// Fixed header length of `prop_info`: serial(4) + value(92).
const PROP_INFO_HEAD: usize = 4 + INLINE_VALUE_MAX;
/// Bionic `prop_area` header length (128 bytes: `bytes_used_`, `serial_`, `magic_`, `version_`, `reserved_[28]`).
const PROP_AREA_HEADER_LEN: usize = 128;
/// Bionic `prop_area` magic (`"PROP"` little-endian).
const PROP_AREA_MAGIC: u32 = 0x504F_5250;
/// Extra slack read past `bytes_used_` to cover inline padding around the final `prop_info`.
const PROP_AREA_ACTIVE_SLACK: usize = 256;

/// Validates a `prop_info` header at `serial_at` and returns its inline value length.
///
/// Accepts non-zero sequence bits up to a sanity bound so properties that were rewritten by
/// another tool (e.g. resetprop/KernelSU before migration) can still be read and corrected;
/// dirty bit 1 or an inconsistent inline NUL layout is rejected as a false match.
fn valid_prop_info_header(bytes: &[u8], serial_at: usize) -> Option<usize> {
    if serial_at.checked_add(PROP_INFO_HEAD)? > bytes.len() {
        return None;
    }
    let serial = u32::from_le_bytes([
        bytes[serial_at],
        bytes[serial_at + 1],
        bytes[serial_at + 2],
        bytes[serial_at + 3],
    ]);
    let len = (serial >> 24) as usize;
    let dirty = serial & 1;
    let seq = serial & 0x00FF_FFFE;
    if len > INLINE_VALUE_MAX || dirty != 0 || seq > 0x1_0000 {
        return None;
    }
    let value_at = serial_at + 4;
    let val = &bytes[value_at..value_at + INLINE_VALUE_MAX];
    if val[..len].contains(&0) {
        return None;
    }
    if len < INLINE_VALUE_MAX && val[len] != 0 {
        return None;
    }
    Some(len)
}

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
        // Sanity check: high byte must equal the old value length, dirty bit must be 0, and the
        // inline buffer must match the declared length; otherwise this is not the entry we want.
        if valid_prop_info_header(bytes, serial_at).is_none() {
            from = name_at + 1;
            continue;
        }
        // Write value: zero out the inline buffer first, then copy the new value.
        let value_at = serial_at + 4;
        for b in &mut bytes[value_at..value_at + INLINE_VALUE_MAX] {
            *b = 0;
        }
        bytes[value_at..value_at + value.len()].copy_from_slice(value.as_bytes());
        // Write serial last:
        // - `ro.*` properties keep sequence bits at 0 (matching stock Android Bionic `ro.*` convention
        //   so property scanners do not flag a modified `ro.*` entry).
        // - Mutable properties (e.g. `sys.*`) advance the Bionic seqlock sequence by 2 so concurrent
        //   readers never observe a stale or torn value on same-length updates.
        let old_serial = u32::from_le_bytes([
            bytes[serial_at],
            bytes[serial_at + 1],
            bytes[serial_at + 2],
            bytes[serial_at + 3],
        ]);
        let seq_bits = if name.starts_with("ro.") {
            0u32
        } else {
            (old_serial & 0x00FF_FFFE).wrapping_add(2) & 0x00FF_FFFE
        };
        let new_serial = ((value.len() as u32) << 24) & 0xFF00_0000 | seq_bits;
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
    let nlen = needle.len();
    if nlen == 0 || hay.len() < nlen {
        return None;
    }
    let first = needle[0];
    let last = needle[nlen - 1];
    let limit = hay.len() - nlen;
    let mut i = 0usize;
    while i <= limit {
        let rel = hay[i..=limit].iter().position(|&b| b == first)?;
        let pos = i + rel;
        if hay[pos + nlen - 1] == last && &hay[pos..pos + nlen] == needle {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

pub const BOOTLOADER_HARDEN_PROPS: [(&str, &str); 15] = [
    ("ro.boot.verifiedbootstate", "green"),
    ("ro.boot.flash.locked", "1"),
    ("ro.boot.vbmeta.device_state", "locked"),
    ("ro.boot.veritymode", "enforcing"),
    ("ro.boot.warranty_bit", "0"),
    ("ro.warranty_bit", "0"),
    ("ro.secureboot.lockstate", "locked"),
    ("vendor.boot.verifiedbootstate", "green"),
    ("vendor.boot.vbmeta.device_state", "locked"),
    ("ro.secureboot.devicelock", "1"),
    ("ro.is_ever_orange", "0"),
    ("sys.oem_unlock_allowed", "0"),
    ("ro.boot.secureboot", "1"),
    ("ro.vendor.boot.warranty_bit", "0"),
    ("ro.boot.realmebootstate", "green"),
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

#[cfg(unix)]
fn open_noatime(path: &Path, write: bool) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    match OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(libc::O_NOATIME)
        .open(path)
    {
        Ok(f) => Ok(f),
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => {
            OpenOptions::new().read(true).write(write).open(path)
        }
        Err(e) => Err(e),
    }
}

/// Writes patched `prop_info` slices directly into the page cache via `MAP_SHARED`.
/// Unlike `write(2)` + `futimens(2)`, this avoids bumping `st_ctime` on Android tmpfs property areas.
#[cfg(unix)]
fn mmap_write_ranges(path: &Path, buf: &[u8], ranges: &[(usize, usize)]) -> std::io::Result<bool> {
    use std::os::unix::io::AsRawFd;
    if ranges.is_empty() {
        return Ok(false);
    }
    let f = open_noatime(path, true)?;
    let len = f.metadata()?.len() as usize;
    if len == 0 || ranges.iter().any(|&(_, end)| end > len || end > buf.len()) {
        return Ok(false);
    }
    let before_times = capture_fd_times(f.as_raw_fd());
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            f.as_raw_fd(),
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Ok(false);
    }
    unsafe {
        let base = ptr as *mut u8;
        for &(start, end) in ranges {
            if end <= start + 4 || end - start > PROP_INFO_HEAD {
                continue;
            }
            // Write inline value bytes first, then publish the serial header last.
            std::ptr::copy_nonoverlapping(
                buf[start + 4..end].as_ptr(),
                base.add(start + 4),
                end - (start + 4),
            );
            std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
            if (base.add(start) as usize).is_multiple_of(4) {
                let serial = u32::from_le_bytes([
                    buf[start],
                    buf[start + 1],
                    buf[start + 2],
                    buf[start + 3],
                ]);
                (base.add(start) as *mut u32).write_volatile(serial);
            } else {
                std::ptr::copy_nonoverlapping(buf[start..start + 4].as_ptr(), base.add(start), 4);
            }
        }
        libc::munmap(ptr, len);
    }
    // On tmpfs (Android /dev/__properties__), MAP_SHARED does not update mtime/ctime, so
    // we never call futimens (which itself would bump ctime). On ext4 (e.g. CI hosts),
    // page_mkwrite updates mtime; restore mtime only when it actually changed.
    if let (Some(before), Some(after)) = (before_times, capture_fd_times(f.as_raw_fd())) {
        if before[1].tv_sec != after[1].tv_sec || before[1].tv_nsec != after[1].tv_nsec {
            restore_fd_times(f.as_raw_fd(), Some(before));
        }
    }
    Ok(true)
}

fn list_area_files(area_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(area_dir)
        .map_err(|e| format!("read_dir {}: {e}", area_dir.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.contains("object_r"))
                && e.file_type().is_ok_and(|ft| !ft.is_dir())
        })
        .map(|e| e.path())
        .collect();
    files.sort();
    Ok(files)
}

fn read_area_active_bytes(path: &Path) -> std::io::Result<Vec<u8>> {
    #[cfg(unix)]
    let mut rf = open_noatime(path, false)?;
    #[cfg(not(unix))]
    let mut rf = File::open(path)?;

    let mut hdr = [0u8; PROP_AREA_HEADER_LEN];
    let mut read_hdr = 0usize;
    while read_hdr < PROP_AREA_HEADER_LEN {
        let n = rf.read(&mut hdr[read_hdr..])?;
        if n == 0 {
            break;
        }
        read_hdr += n;
    }
    if read_hdr == PROP_AREA_HEADER_LEN
        && u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) == PROP_AREA_MAGIC
    {
        let bytes_used = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        if bytes_used == 0 {
            return Ok(hdr.to_vec());
        }
        let want = bytes_used.saturating_add(PROP_AREA_ACTIVE_SLACK);
        let mut buf = Vec::with_capacity(PROP_AREA_HEADER_LEN.saturating_add(want));
        buf.extend_from_slice(&hdr);
        rf.take(want as u64).read_to_end(&mut buf)?;
        Ok(buf)
    } else {
        let mut buf = Vec::with_capacity(read_hdr.saturating_add(4096));
        buf.extend_from_slice(&hdr[..read_hdr]);
        rf.read_to_end(&mut buf)?;
        Ok(buf)
    }
}

fn write_patched_ranges(path: &Path, buf: &[u8], ranges: &[(usize, usize)]) -> bool {
    #[cfg(unix)]
    {
        match mmap_write_ranges(path, buf, ranges) {
            Ok(true) => true,
            _ => {
                use std::os::unix::io::AsRawFd;
                let Ok(mut f) = OpenOptions::new().read(true).write(true).open(path) else {
                    return false;
                };
                let times = capture_fd_times(f.as_raw_fd());
                let mut ok = false;
                for &(start, end) in ranges {
                    if f.seek(SeekFrom::Start(start as u64)).is_ok()
                        && f.write_all(&buf[start..end]).is_ok()
                    {
                        ok = true;
                    }
                }
                restore_fd_times(f.as_raw_fd(), times);
                ok
            }
        }
    }
    #[cfg(not(unix))]
    {
        let mut ok = false;
        if let Ok(mut f) = OpenOptions::new().read(true).write(true).open(path) {
            for &(start, end) in ranges {
                if f.seek(SeekFrom::Start(start as u64)).is_ok()
                    && f.write_all(&buf[start..end]).is_ok()
                {
                    ok = true;
                }
            }
        }
        ok
    }
}

/// Updates multiple properties in a **single pass** over `/dev/__properties__`, reading only the
/// active `bytes_used_` prefix of each Bionic `prop_area` file and preserving all zero-trace invariants.
pub fn set_props_batch(area_dir: &Path, props: &[(&str, &str)]) -> Result<Vec<usize>, String> {
    let mut hits = vec![0usize; props.len()];
    if props.is_empty() {
        return Ok(hits);
    }
    for &(_, value) in props {
        if value.len() > INLINE_VALUE_MAX {
            return Err(format!(
                "value too long: {} > {INLINE_VALUE_MAX}",
                value.len()
            ));
        }
        if value.as_bytes().contains(&0) {
            return Err("value contains NUL".into());
        }
    }
    let files = list_area_files(area_dir)?;
    let mut opened_ok = 0usize;
    let mut first_open_err: Option<String> = None;
    for path in files {
        let mut buf = match read_area_active_bytes(&path) {
            Ok(b) => {
                opened_ok += 1;
                b
            }
            Err(e) => {
                if first_open_err.is_none() {
                    first_open_err = Some(format!("open {}: {e}", path.display()));
                }
                continue;
            }
        };
        if buf.len() < PROP_INFO_HEAD {
            continue;
        }
        if buf.len() == PROP_AREA_HEADER_LEN
            && u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) == PROP_AREA_MAGIC
            && u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) == 0
        {
            continue;
        }
        let mut file_ranges: Vec<(usize, usize)> = Vec::new();
        let mut matched_indices: Vec<usize> = Vec::new();
        for (idx, &(name, value)) in props.iter().enumerate() {
            if let Ok(r) = patch_area_bytes(&mut buf, name, value) {
                file_ranges.extend(r);
                matched_indices.push(idx);
            }
        }
        if !file_ranges.is_empty() && write_patched_ranges(&path, &buf, &file_ranges) {
            for idx in matched_indices {
                hits[idx] += 1;
            }
        }
    }
    if opened_ok == 0 && hits.iter().all(|&h| h == 0) {
        return Err(first_open_err.unwrap_or_else(|| {
            format!("no property area files writable in {}", area_dir.display())
        }));
    }
    Ok(hits)
}

/// Modifies a single property by scanning `/dev/__properties__` in one pass and writing back matches.
pub fn set_prop(area_dir: &Path, name: &str, value: &str) -> Result<usize, String> {
    let hits = set_props_batch(area_dir, &[(name, value)])?;
    Ok(hits.first().copied().unwrap_or(0))
}

/// Clears a single property's inline value and length in place (resetprop --delete equivalent).
pub fn unset_prop(area_dir: &Path, name: &str) -> Result<usize, String> {
    set_prop(area_dir, name, "")
}

/// Reads multiple inline property values in a **single pass** over `/dev/__properties__`.
pub fn read_props_batch(area_dir: &Path, names: &[&str]) -> Vec<Option<String>> {
    let mut results = vec![None; names.len()];
    if names.is_empty() {
        return results;
    }
    let Ok(files) = list_area_files(area_dir) else {
        return results;
    };
    let needles: Vec<Vec<u8>> = names
        .iter()
        .map(|n| {
            let mut v = Vec::with_capacity(n.len() + 1);
            v.extend_from_slice(n.as_bytes());
            v.push(0);
            v
        })
        .collect();
    let mut remaining = names.len();
    for path in files {
        if remaining == 0 {
            break;
        }
        let Ok(buf) = read_area_active_bytes(&path) else {
            continue;
        };
        if buf.len() < PROP_INFO_HEAD {
            continue;
        }
        if buf.len() == PROP_AREA_HEADER_LEN
            && u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) == PROP_AREA_MAGIC
            && u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) == 0
        {
            continue;
        }
        for (idx, needle) in needles.iter().enumerate() {
            if results[idx].is_some() {
                continue;
            }
            let mut from = 0usize;
            while let Some(rel) = find(&buf[from..], needle) {
                let name_at = from + rel;
                if name_at < PROP_INFO_HEAD {
                    from = name_at + 1;
                    continue;
                }
                let serial_at = name_at - PROP_INFO_HEAD;
                if let Some(len) = valid_prop_info_header(&buf, serial_at) {
                    let val_bytes = &buf[serial_at + 4..serial_at + 4 + len];
                    results[idx] = Some(String::from_utf8_lossy(val_bytes).into_owned());
                    remaining -= 1;
                    break;
                }
                from = name_at + 1;
            }
        }
    }
    results
}

/// Reads a single inline property value directly from `/dev/__properties__`.
#[allow(dead_code)]
pub fn read_prop_from_area(area_dir: &Path, name: &str) -> Option<String> {
    read_props_batch(area_dir, &[name])
        .into_iter()
        .next()
        .flatten()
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
/// `BOOTLOADER_HARDEN_PROPS` from `area_dir` in a single pass.
///
/// At least one of the 3 core properties (`flash.locked`, `verifiedbootstate`, `vbmeta.device_state`)
/// must exist and every property present in the area must match its target value.
pub fn evaluate_bootloader_status(area_dir: &Path) -> BootloaderStatus {
    let prop_names: Vec<&str> = BOOTLOADER_HARDEN_PROPS.iter().map(|&(n, _)| n).collect();
    let vals = read_props_batch(area_dir, &prop_names);
    let get_val = |target: &str| -> String {
        BOOTLOADER_HARDEN_PROPS
            .iter()
            .position(|&(n, _)| n == target)
            .and_then(|i| vals[i].clone())
            .unwrap_or_default()
    };
    let flash_locked = get_val("ro.boot.flash.locked");
    let verifiedbootstate = get_val("ro.boot.verifiedbootstate");
    let vbmeta_state = get_val("ro.boot.vbmeta.device_state");
    let veritymode = get_val("ro.boot.veritymode");

    let core_present =
        !flash_locked.is_empty() || !verifiedbootstate.is_empty() || !vbmeta_state.is_empty();
    let mut hardened = core_present;
    if hardened {
        for (i, &(_, expected)) in BOOTLOADER_HARDEN_PROPS.iter().enumerate() {
            if let Some(actual) = vals[i].as_deref() {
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

/// Hardens unlocked bootloader properties in-place (single pass) and optionally persists them to `boot-props.conf`.
pub fn harden_bootloader(
    area_dir: &Path,
    conf_path: Option<&Path>,
) -> Result<(usize, usize), String> {
    let hits = set_props_batch(area_dir, &BOOTLOADER_HARDEN_PROPS)?;
    let mut applied = 0usize;
    let mut skipped = 0usize;
    let mut lines = String::from("# PhaseRoot zero-trace bootloader property hardening\n");
    for (idx, &(name, value)) in BOOTLOADER_HARDEN_PROPS.iter().enumerate() {
        if hits[idx] > 0 {
            applied += 1;
            lines.push_str(&format!("{name}={value}\n"));
        } else {
            skipped += 1;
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

/// Applies a `name=value` configuration file in a single pass and returns the number of entries applied.
pub fn apply_conf(area_dir: &Path, conf: &Path) -> Result<usize, String> {
    let raw = match std::fs::read_to_string(conf) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("read {}: {e}", conf.display())),
    };
    let mut pairs: Vec<(&str, &str)> = Vec::new();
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
        pairs.push((name.trim(), value.trim()));
    }
    let hits = if pairs.is_empty() {
        Vec::new()
    } else {
        set_props_batch(area_dir, &pairs)?
    };
    let mut applied = 0usize;
    for (idx, &(name, _)) in pairs.iter().enumerate() {
        if hits[idx] > 0 {
            applied += 1;
        } else {
            eprintln!("prop: {name}: not found in the property area, skipping");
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

    #[cfg(unix)]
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
    fn accepts_and_resets_nonzero_sequence_bits() {
        let mut area = fixture("ro.boot.flash.locked", "0");
        // Simulate a property previously rewritten by another tool: length 1, sequence 1, dirty 0.
        let serial = (1u32 << 24) | 2;
        area[0..4].copy_from_slice(&serial.to_le_bytes());
        let dir = std::env::temp_dir().join(format!("pr-prop-seq-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("u:object_r:test_prop:s0"), &area).unwrap();
        assert_eq!(
            super::read_prop_from_area(&dir, "ro.boot.flash.locked").as_deref(),
            Some("0")
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            patch_area_bytes(&mut area, "ro.boot.flash.locked", "1")
                .unwrap()
                .len(),
            1
        );
        let new_serial = u32::from_le_bytes([area[0], area[1], area[2], area[3]]);
        assert_eq!(new_serial & 0x00FF_FFFE, 0);
        assert_eq!(new_serial >> 24, 1);
        assert_eq!(&area[4..5], b"1");
    }

    #[test]
    fn mutable_prop_advances_seqlock_sequence_while_ro_stays_zero() {
        let mut area = fixture("sys.oem_unlock_allowed", "1");
        let old_serial = u32::from_le_bytes([area[0], area[1], area[2], area[3]]);
        let old_seq = old_serial & 0x00FF_FFFE;
        patch_area_bytes(&mut area, "sys.oem_unlock_allowed", "0").unwrap();
        let new_serial = u32::from_le_bytes([area[0], area[1], area[2], area[3]]);
        assert_eq!(new_serial >> 24, 1);
        assert_eq!(new_serial & 0x00FF_FFFE, (old_seq + 2) & 0x00FF_FFFE);
        assert_eq!(new_serial & 1, 0);
        assert_eq!(&area[4..5], b"0");
    }

    #[cfg(unix)]
    #[test]
    fn secureboot_lockstate_blocks_hardening_until_locked() {
        let dir = std::env::temp_dir().join(format!("pr-prop-secureboot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut area = Vec::new();
        area.extend_from_slice(&fixture("ro.boot.flash.locked", "1"));
        area.extend_from_slice(&fixture("ro.boot.verifiedbootstate", "green"));
        area.extend_from_slice(&fixture("ro.boot.vbmeta.device_state", "locked"));
        area.extend_from_slice(&fixture("ro.secureboot.lockstate", "unlocked"));
        let area_file = dir.join("u:object_r:test_prop:s0");
        std::fs::write(&area_file, &area).unwrap();

        assert!(!super::evaluate_bootloader_status(&dir).hardened);
        assert_eq!(
            super::set_prop(&dir, "ro.secureboot.lockstate", "locked").unwrap(),
            1
        );
        assert!(super::evaluate_bootloader_status(&dir).hardened);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn missing_vbmeta_device_state_is_tolerated_when_other_core_props_match() {
        let dir = std::env::temp_dir().join(format!("pr-prop-vbmeta-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut area = Vec::new();
        area.extend_from_slice(&fixture("ro.boot.flash.locked", "1"));
        area.extend_from_slice(&fixture("ro.boot.verifiedbootstate", "green"));
        let area_file = dir.join("u:object_r:test_prop:s0");
        std::fs::write(&area_file, &area).unwrap();

        let st = super::evaluate_bootloader_status(&dir);
        assert!(st.hardened);
        assert_eq!(st.vbmeta_state, "");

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

    #[test]
    fn expanded_bootloader_props_cover_vendor_and_oem_unlock_indicators() {
        let names: Vec<&str> = super::BOOTLOADER_HARDEN_PROPS
            .iter()
            .map(|(k, _)| *k)
            .collect();
        for expected in [
            "vendor.boot.verifiedbootstate",
            "vendor.boot.vbmeta.device_state",
            "ro.secureboot.devicelock",
            "ro.is_ever_orange",
            "sys.oem_unlock_allowed",
            "ro.boot.secureboot",
            "ro.vendor.boot.warranty_bit",
            "ro.boot.realmebootstate",
        ] {
            assert!(names.contains(&expected), "missing {expected}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn apply_conf_skips_absent_property_without_failing() {
        let dir = std::env::temp_dir().join(format!("pr-prop-conf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("u:object_r:test_prop:s0"),
            fixture("ro.boot.flash.locked", "0"),
        )
        .unwrap();
        let conf = dir.join("boot-props.conf");
        std::fs::write(
            &conf,
            "ro.boot.flash.locked=1\nro.boot.not_present_on_this_device=green\n",
        )
        .unwrap();
        let applied = super::apply_conf(&dir, &conf).unwrap();
        assert_eq!(applied, 1);
        assert_eq!(
            super::read_prop_from_area(&dir, "ro.boot.flash.locked").as_deref(),
            Some("1")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn set_prop_mmap_preserves_mtime_and_ctime() {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;
        let dir = std::env::temp_dir().join(format!("pr-prop-mmap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let area_file = dir.join("u:object_r:test_prop:s0");
        std::fs::write(&area_file, fixture("ro.boot.flash.locked", "0")).unwrap();

        let before = std::fs::metadata(&area_file).unwrap();
        assert_eq!(
            super::set_prop(&dir, "ro.boot.flash.locked", "1").unwrap(),
            1
        );
        let after = std::fs::metadata(&area_file).unwrap();
        assert_eq!(after.mtime(), before.mtime());
        assert_eq!(after.mtime_nsec(), before.mtime_nsec());
        let f = std::fs::File::open(&area_file).unwrap();
        let mut statfs: libc::statfs = unsafe { std::mem::zeroed() };
        let is_tmpfs = unsafe { libc::fstatfs(f.as_raw_fd(), &mut statfs) } == 0
            && (statfs.f_type as u64) == (libc::TMPFS_MAGIC as u64);
        if is_tmpfs {
            assert_eq!(after.ctime(), before.ctime());
            assert_eq!(after.ctime_nsec(), before.ctime_nsec());
        }
        assert_eq!(
            super::read_prop_from_area(&dir, "ro.boot.flash.locked").as_deref(),
            Some("1")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prop_area_header_bounds_active_read_and_patches_in_place() {
        let dir = std::env::temp_dir().join(format!("pr-prop-bionic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let area_path = dir.join("u_object_r_bootloader_prop_s0");
        let mut area = vec![0u8; 128 * 1024];
        let e1 = fixture("ro.boot.verifiedbootstate", "orange");
        let e2 = fixture("ro.boot.flash.locked", "0");
        let bytes_used = (e1.len() + e2.len()) as u32;
        area[0..4].copy_from_slice(&bytes_used.to_le_bytes());
        area[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // area serial must remain untouched
        area[8..12].copy_from_slice(&super::PROP_AREA_MAGIC.to_le_bytes());
        let off1 = super::PROP_AREA_HEADER_LEN;
        area[off1..off1 + e1.len()].copy_from_slice(&e1);
        let off2 = off1 + e1.len();
        area[off2..off2 + e2.len()].copy_from_slice(&e2);
        std::fs::write(&area_path, &area).unwrap();

        // Also add an empty Bionic prop_area (`bytes_used = 0`).
        let mut empty_area = vec![0u8; 128 * 1024];
        empty_area[8..12].copy_from_slice(&super::PROP_AREA_MAGIC.to_le_bytes());
        std::fs::write(dir.join("u_object_r_empty_prop_s0"), &empty_area).unwrap();

        let (applied, _skipped) = super::harden_bootloader(&dir, None).unwrap();
        assert_eq!(applied, 2);

        let st = super::evaluate_bootloader_status(&dir);
        assert!(st.hardened);
        assert_eq!(st.verifiedbootstate, "green");
        assert_eq!(st.flash_locked, "1");

        let after = std::fs::read(&area_path).unwrap();
        assert_eq!(after.len(), 128 * 1024);
        assert_eq!(&after[0..12], &area[0..12]);
        let seq1 = u32::from_le_bytes([
            after[off1],
            after[off1 + 1],
            after[off1 + 2],
            after[off1 + 3],
        ]) & 0x00FF_FFFE;
        assert_eq!(seq1, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_harden_and_status_scale_across_hundreds_of_areas() {
        let dir = std::env::temp_dir().join(format!("pr-prop-scale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        for i in 0..300 {
            let mut area = vec![0u8; 128 * 1024];
            area[8..12].copy_from_slice(&super::PROP_AREA_MAGIC.to_le_bytes());
            if i == 250 {
                let e = fixture("ro.boot.verifiedbootstate", "orange");
                area[0..4].copy_from_slice(&(e.len() as u32).to_le_bytes());
                area[super::PROP_AREA_HEADER_LEN..super::PROP_AREA_HEADER_LEN + e.len()]
                    .copy_from_slice(&e);
            } else if i == 299 {
                let e = fixture("ro.boot.flash.locked", "0");
                area[0..4].copy_from_slice(&(e.len() as u32).to_le_bytes());
                area[super::PROP_AREA_HEADER_LEN..super::PROP_AREA_HEADER_LEN + e.len()]
                    .copy_from_slice(&e);
            }
            std::fs::write(dir.join(format!("u_object_r_area_{i:03}_prop_s0")), &area).unwrap();
        }

        let (applied, _skipped) = super::harden_bootloader(&dir, None).unwrap();
        assert_eq!(applied, 2);
        let st = super::evaluate_bootloader_status(&dir);
        assert!(st.hardened);
        assert_eq!(st.verifiedbootstate, "green");
        assert_eq!(st.flash_locked, "1");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
