// SPDX-License-Identifier: GPL-2.0-only
//! Direct on-device `boot` and `init_boot` partition inspection, dump, flash, restore, and reboot.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

use shared_abi::config::PatchConfig;

use crate::policy::{json_escape, now_unix};
use crate::sha256::Sha256State;

/// Default directory for stock `boot` / `init_boot` partition backups.
pub const BACKUP_DIR: &str = "/data/adb/phaseroot/boot_backups";

/// Block-device ioctl `BLKGETSIZE64` (`_IOR(0x12, 114, size_t)` = `0x80081272`).
#[cfg(unix)]
const BLKGETSIZE64: libc::Ioctl = 0x8008_1272u32 as libc::Ioctl;

/// Block-device ioctl `BLKFLSBUF` (`_IO(0x12, 97)` = `0x1261`).
#[cfg(unix)]
const BLKFLSBUF: libc::Ioctl = 0x1261;

fn valid_slot_suffix(s: &str) -> bool {
    s.is_empty() || s == "_a" || s == "_b"
}

/// Reads the active boot slot suffix (`"_a"`, `"_b"`, or `""` for non-A/B devices).
pub fn detect_active_slot() -> String {
    let mut slot = String::new();
    if let Ok(out) = std::process::Command::new("/system/bin/getprop")
        .arg("ro.boot.slot_suffix")
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if valid_slot_suffix(&s) {
                slot = s;
            }
        }
    }
    if slot.is_empty() {
        if let Ok(cmdline) = fs::read_to_string("/proc/cmdline") {
            for tok in cmdline.split_whitespace() {
                if let Some(rest) = tok.strip_prefix("androidboot.slot_suffix=") {
                    if valid_slot_suffix(rest) {
                        slot = rest.to_string();
                        break;
                    }
                }
            }
        }
    }
    if !slot.is_empty()
        && !resolve_partition("boot", &slot).exists()
        && resolve_partition("boot", "").exists()
    {
        return String::new();
    }
    slot
}

/// Resolves a partition block device path (`boot` / `init_boot`), falling back from
/// `/dev/block/by-name` to `/dev/block/bootdevice/by-name` and `/dev/block/platform/*/by-name`.
pub fn resolve_partition(base: &str, slot: &str) -> PathBuf {
    let target = format!("{base}{slot}");
    let primary = PathBuf::from(format!("/dev/block/by-name/{target}"));
    if primary.exists() {
        return primary;
    }
    let bootdevice = PathBuf::from(format!("/dev/block/bootdevice/by-name/{target}"));
    if bootdevice.exists() {
        return bootdevice;
    }
    if let Ok(entries) = fs::read_dir("/dev/block/platform") {
        let mut dirs: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
        dirs.sort();
        for dir in &dirs {
            let direct = dir.join("by-name").join(&target);
            if direct.exists() {
                return direct;
            }
        }
        for dir in &dirs {
            if let Ok(sub_entries) = fs::read_dir(dir) {
                let mut subdirs: Vec<PathBuf> = sub_entries
                    .filter_map(|e| e.ok().map(|x| x.path()))
                    .collect();
                subdirs.sort();
                for sub in &subdirs {
                    let nested = sub.join("by-name").join(&target);
                    if nested.exists() {
                        return nested;
                    }
                }
            }
        }
    }
    primary
}

/// Which partition family is being operated on (`boot` or `init_boot`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PartitionKind {
    Boot,
    InitBoot,
}

fn parse_partition_kind(arg: Option<&str>) -> Result<PartitionKind, String> {
    match arg.unwrap_or("boot") {
        "boot" => Ok(PartitionKind::Boot),
        "init_boot" => Ok(PartitionKind::InitBoot),
        other => Err(format!(
            "invalid --partition value: {other} (expected boot|init_boot)"
        )),
    }
}

impl PartitionKind {
    fn base(self) -> &'static str {
        match self {
            Self::Boot => "boot",
            Self::InitBoot => "init_boot",
        }
    }
}

/// Resolves a `--slot` argument (`active`, `inactive`, `_a`, `_b`, or empty) to `(slot_suffix, device_path)`.
fn resolve_target_slot(
    kind: PartitionKind,
    arg: Option<&str>,
) -> Result<(String, PathBuf), String> {
    let active = detect_active_slot();
    let slot = match arg.unwrap_or("active") {
        "active" => active,
        "inactive" => match active.as_str() {
            "_a" => "_b".to_string(),
            "_b" => "_a".to_string(),
            _ => return Err("device is not A/B; no inactive slot".to_string()),
        },
        s if valid_slot_suffix(s) => s.to_string(),
        other => {
            return Err(format!(
                "invalid --slot value: {other} (expected active|inactive|_a|_b)"
            ))
        }
    };
    let path = resolve_partition(kind.base(), &slot);
    Ok((slot, path))
}

fn validate_block_target(kind: PartitionKind, path: &Path) -> Result<(PathBuf, u64), String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid partition path: {}", path.display()))?;
    let allowed = match kind {
        PartitionKind::Boot => matches!(name, "boot" | "boot_a" | "boot_b"),
        PartitionKind::InitBoot => matches!(name, "init_boot" | "init_boot_a" | "init_boot_b"),
    };
    if !allowed {
        return Err(format!(
            "refusing to operate on unexpected partition: {name} (expected {})",
            kind.base()
        ));
    }
    let resolved =
        fs::canonicalize(path).map_err(|e| format!("resolve {}: {e}", path.display()))?;
    let resolved_str = resolved.to_string_lossy();
    if !resolved_str.starts_with("/dev/block/") && !resolved_str.starts_with("/dev/") {
        return Err(format!(
            "refusing to operate outside /dev/block: {} -> {resolved_str}",
            path.display()
        ));
    }
    let meta = fs::metadata(&resolved).map_err(|e| format!("stat {resolved_str}: {e}"))?;
    #[cfg(unix)]
    {
        if !meta.file_type().is_block_device() {
            return Err(format!("{resolved_str} is not a block device"));
        }
        let file = File::open(&resolved).map_err(|e| format!("open {resolved_str}: {e}"))?;
        let mut size: u64 = 0;
        let rc = unsafe {
            libc::ioctl(
                std::os::unix::io::AsRawFd::as_raw_fd(&file),
                BLKGETSIZE64,
                &mut size,
            )
        };
        if rc != 0 || size == 0 {
            return Err(format!("BLKGETSIZE64 failed on {resolved_str}"));
        }
        Ok((resolved, size))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        Err(format!(
            "block device inspection requires unix: {resolved_str}"
        ))
    }
}

fn parse_boot_header(raw: &[u8]) -> Result<(u32, usize, usize), String> {
    if raw.len() < 44 {
        return Err("boot image too short".to_string());
    }
    if &raw[0..8] != b"ANDROID!" {
        return Err("input is not an Android boot image (magic != ANDROID!)".to_string());
    }
    let kernel_size = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let ramdisk_size = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
    let version = u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]);
    if version != 3 && version != 4 {
        return Err(format!(
            "unsupported boot header version {version} (only v3/v4)"
        ));
    }
    let hdr_len = if version == 4 { 1584usize } else { 1580usize };
    if raw.len() < hdr_len {
        return Err("boot header truncated".to_string());
    }
    Ok((version, kernel_size, ramdisk_size))
}

fn parse_boot_header_version(data: &[u8]) -> Result<u32, String> {
    parse_boot_header(data).map(|(v, _, _)| v)
}

fn sha256_file_hex(path: &Path) -> Result<(u64, String), String> {
    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut st = Sha256State::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        st.update(&buf[..n]);
        total += n as u64;
    }
    let digest = st.finalize();
    let hex = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    Ok((total, hex))
}

fn detect_kernel_start(head: &[u8], hdr_len: usize) -> usize {
    if head.len() >= 4096 && head[hdr_len..4096].iter().all(|&b| b == 0) {
        if !matches!(
            patch_engine::image::Compression::detect(&head[hdr_len..]),
            patch_engine::image::Compression::Unknown
        ) {
            hdr_len
        } else {
            4096
        }
    } else {
        hdr_len
    }
}

/// Reads the boot header from `f` and searches its kernel payload (decompressing gzip / lz4-legacy /
/// lz4-frame payloads when needed, or streaming raw payloads with overlap) for a valid sealed `PatchConfig`.
fn find_patch_config_in_boot_reader(
    f: &mut File,
    max_len: u64,
) -> Result<Option<PatchConfig>, String> {
    f.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek boot header: {e}"))?;
    let head_len = (4096usize + 64).min(max_len as usize);
    let mut head = vec![0u8; head_len];
    f.read_exact(&mut head)
        .map_err(|e| format!("read boot header: {e}"))?;
    let (version, kernel_size, _ramdisk_size) = parse_boot_header(&head)?;
    if kernel_size == 0 {
        return Ok(None);
    }
    let hdr_len = if version == 4 { 1584usize } else { 1580usize };
    let kernel_start = detect_kernel_start(&head, hdr_len);
    let lead = head.get(kernel_start..).unwrap_or(&[]);
    let comp = patch_engine::image::Compression::detect(lead);
    match comp {
        patch_engine::image::Compression::Gzip
        | patch_engine::image::Compression::Lz4Legacy
        | patch_engine::image::Compression::Lz4Frame => {
            let end = (kernel_start as u64)
                .checked_add(kernel_size as u64)
                .ok_or_else(|| "compressed kernel payload overflow".to_string())?;
            if end > max_len {
                return Err("compressed kernel payload truncated".to_string());
            }
            if kernel_size > patch_engine::image::MAX_DECOMPRESSED {
                return Err("compressed kernel payload exceeds limit".to_string());
            }
            f.seek(SeekFrom::Start(kernel_start as u64))
                .map_err(|e| format!("seek compressed kernel: {e}"))?;
            let mut compressed = vec![0u8; kernel_size];
            f.read_exact(&mut compressed)
                .map_err(|e| format!("read compressed kernel payload: {e}"))?;
            let plain = patch_engine::image::decompress(&compressed).map_err(|e| {
                format!("failed to decompress {} kernel payload: {e}", comp.as_str())
            })?;
            Ok(patch_engine::find_patch_config(&plain).map(|(_, cfg)| cfg))
        }
        patch_engine::image::Compression::Zstd => {
            Err("unsupported kernel compression: zstd".to_string())
        }
        patch_engine::image::Compression::Raw | patch_engine::image::Compression::Unknown => {
            let scan_end = (kernel_start as u64)
                .saturating_add(kernel_size as u64)
                .min(max_len);
            if scan_end <= kernel_start as u64 {
                return Ok(None);
            }
            f.seek(SeekFrom::Start(kernel_start as u64))
                .map_err(|e| format!("seek kernel payload: {e}"))?;
            let chunk_cap = 1024usize * 1024;
            let cfg_size = shared_abi::SIZE;
            let mut carry: Vec<u8> = Vec::new();
            let mut remaining = scan_end - kernel_start as u64;
            while remaining > 0 {
                let want = remaining.min(chunk_cap as u64) as usize;
                let old_len = carry.len();
                carry.resize(old_len + want, 0u8);
                f.read_exact(&mut carry[old_len..])
                    .map_err(|e| format!("read kernel payload: {e}"))?;
                if let Some((_, cfg)) = patch_engine::find_patch_config(&carry) {
                    return Ok(Some(cfg));
                }
                if carry.len() > cfg_size {
                    let keep_from = carry.len() - cfg_size;
                    carry.drain(..keep_from);
                }
                remaining -= want as u64;
            }
            Ok(None)
        }
    }
}

/// Streaming inspection result for the `boot` block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BootInspect {
    is_patched: bool,
    entry_id: Option<u32>,
    kdf_profile: Option<u8>,
    stub_fp: Option<u64>,
    payload_version: Option<u16>,
    foreign_kernel: Option<&'static str>,
}

impl BootInspect {
    const UNPATCHED: Self = Self {
        is_patched: false,
        entry_id: None,
        kdf_profile: None,
        stub_fp: None,
        payload_version: None,
        foreign_kernel: None,
    };
}

/// Fast header-only check for an APatch / KernelPatch kernel payload inside a boot image reader.
fn detect_apatch_in_boot_reader(f: &mut File, max_len: u64) -> Option<&'static str> {
    f.seek(SeekFrom::Start(0)).ok()?;
    let head_len = (4096usize + 64).min(max_len as usize);
    let mut head = vec![0u8; head_len];
    f.read_exact(&mut head).ok()?;
    let (version, kernel_size, _ramdisk_size) = parse_boot_header(&head).ok()?;
    if kernel_size == 0 {
        return None;
    }
    let hdr_len = if version == 4 { 1584usize } else { 1580usize };
    let kernel_start = detect_kernel_start(&head, hdr_len);
    let lead = head.get(kernel_start..)?;
    let comp = patch_engine::image::Compression::detect(lead);
    match comp {
        patch_engine::image::Compression::Raw => {
            if lead.len() < 4 {
                return None;
            }
            let code0 = u32::from_le_bytes([lead[0], lead[1], lead[2], lead[3]]);
            if (code0 & 0xFC00_0000) != 0x1400_0000 {
                return None;
            }
            let raw_imm = (code0 & 0x03FF_FFFF) as i64;
            let signed = if (raw_imm & 0x0200_0000) != 0 {
                raw_imm - 0x0400_0000
            } else {
                raw_imm
            };
            let kp_off = signed.checked_mul(4)?;
            if kp_off < 0x1000 || kp_off as usize >= kernel_size {
                return None;
            }
            let kp_off = kp_off as usize;
            let magic_len = 0x200usize.min(kernel_size.saturating_sub(kp_off));
            if magic_len < 6 {
                return None;
            }
            let file_off = (kernel_start as u64).checked_add(kp_off as u64)?;
            if file_off.checked_add(magic_len as u64)? > max_len {
                return None;
            }
            f.seek(SeekFrom::Start(file_off)).ok()?;
            let mut magic_buf = vec![0u8; magic_len];
            f.read_exact(&mut magic_buf).ok()?;
            let has_kp = magic_buf.windows(6).any(|b| {
                b[0] == b'K'
                    && b[1] == b'P'
                    && b[2].is_ascii_digit()
                    && b[3].is_ascii_digit()
                    && b[4] == b'k'
                    && b[5] == 0
            });
            has_kp.then_some("apatch")
        }
        patch_engine::image::Compression::Gzip
        | patch_engine::image::Compression::Lz4Legacy
        | patch_engine::image::Compression::Lz4Frame => {
            if kernel_size > patch_engine::image::MAX_DECOMPRESSED {
                return None;
            }
            let end = (kernel_start as u64).checked_add(kernel_size as u64)?;
            if end > max_len {
                return None;
            }
            f.seek(SeekFrom::Start(kernel_start as u64)).ok()?;
            let mut compressed = vec![0u8; kernel_size];
            f.read_exact(&mut compressed).ok()?;
            let plain = patch_engine::image::decompress(&compressed).ok()?;
            patch_engine::detect_apatch_kernel(&plain).map(|_| "apatch")
        }
        _ => None,
    }
}

/// Inspection of the `boot` block device: validates the Android boot header and scans the
/// kernel payload (including compressed kernels) for a sealed `PatchConfig` whose `fast_fail_key != 0`.
fn inspect_boot_device(dev_path: &Path, part_size: u64) -> Result<BootInspect, String> {
    let mut f = File::open(dev_path).map_err(|e| format!("open {}: {e}", dev_path.display()))?;
    if let Some(cfg) = find_patch_config_in_boot_reader(&mut f, part_size)? {
        if cfg.fast_fail_key != 0 {
            let fp = cfg.stub_fingerprint();
            let pv = cfg.payload_version();
            return Ok(BootInspect {
                is_patched: true,
                entry_id: Some(cfg.entry_id as u32),
                kdf_profile: Some(cfg.kdf_profile()),
                stub_fp: (fp != 0).then_some(fp),
                payload_version: (pv != 0).then_some(pv),
                foreign_kernel: None,
            });
        }
    }
    let foreign_kernel = detect_apatch_in_boot_reader(&mut f, part_size);
    Ok(BootInspect {
        foreign_kernel,
        ..BootInspect::UNPATCHED
    })
}

fn backup_stock_paths(kind: PartitionKind, slot: &str) -> (PathBuf, PathBuf) {
    let dir = Path::new(BACKUP_DIR);
    let base = kind.base();
    let tag = if slot.is_empty() {
        base.to_string()
    } else {
        format!("{base}{slot}")
    };
    (
        dir.join(format!("stock_{tag}.img")),
        dir.join(format!("stock_{tag}.json")),
    )
}

fn pre_init_boot_backup_path(slot: &str) -> PathBuf {
    let tag = if slot.is_empty() { "init_boot" } else { slot };
    Path::new(BACKUP_DIR).join(format!("pre_restore_init_boot_{tag}.img"))
}

fn backup_stock_exists(kind: PartitionKind, slot: &str) -> (bool, String, String) {
    let (img, json) = backup_stock_paths(kind, slot);
    if !img.is_file() {
        return (false, String::new(), String::new());
    }
    let sha = fs::read_to_string(&json)
        .ok()
        .and_then(|s| crate::policy::extract_str(&s, "sha256"))
        .unwrap_or_default();
    (true, img.to_string_lossy().to_string(), sha)
}

fn save_backup_from_file(
    dest_img: &Path,
    dest_json: &Path,
    slot: &str,
    device: &Path,
    src: &Path,
) -> Result<(String, String), String> {
    if let Some(dir) = dest_img.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
    }
    let tmp_img = format!("{}.tmp.{}", dest_img.display(), std::process::id());
    fs::copy(src, &tmp_img)
        .map_err(|e| format!("copy backup {} -> {tmp_img}: {e}", src.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_img, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp_img, dest_img).map_err(|e| format!("rename backup: {e}"))?;
    let (bytes, sha256) = sha256_file_hex(dest_img)?;
    if let Some(dir) = dest_json.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let meta = format!(
        "{{\"slot\":\"{}\",\"device\":\"{}\",\"bytes\":{},\"sha256\":\"{}\",\"created_at\":{}}}\n",
        json_escape(slot),
        json_escape(&device.to_string_lossy()),
        bytes,
        sha256,
        now_unix()
    );
    let tmp_json = format!("{}.tmp.{}", dest_json.display(), std::process::id());
    fs::write(&tmp_json, meta.as_bytes()).map_err(|e| format!("write backup meta: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_json, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp_json, dest_json).map_err(|e| format!("rename backup meta: {e}"))?;
    Ok((dest_img.to_string_lossy().to_string(), sha256))
}

fn save_stock_backup(
    kind: PartitionKind,
    slot: &str,
    device: &Path,
    size: u64,
    src_path: Option<&Path>,
) -> Result<(String, String), String> {
    let (img_path, json_path) = backup_stock_paths(kind, slot);
    if let Some(src) = src_path {
        return save_backup_from_file(&img_path, &json_path, slot, device, src);
    }
    let dir = Path::new(BACKUP_DIR);
    fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    let tmp_img = format!("{}.tmp.{}", img_path.display(), std::process::id());
    let (bytes, sha256) = {
        let mut inf = File::open(device).map_err(|e| format!("open {device:?}: {e}"))?;
        let mut outf = File::create(&tmp_img).map_err(|e| format!("create {tmp_img}: {e}"))?;
        let mut buf = vec![0u8; 1024 * 1024];
        let mut st = Sha256State::new();
        let mut remaining = size;
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = inf
                .read(&mut buf[..want])
                .map_err(|e| format!("read device: {e}"))?;
            if n == 0 {
                return Err("short read while backing up stock partition".to_string());
            }
            outf.write_all(&buf[..n])
                .map_err(|e| format!("write backup: {e}"))?;
            st.update(&buf[..n]);
            remaining -= n as u64;
        }
        outf.sync_all().map_err(|e| format!("sync backup: {e}"))?;
        let digest = st.finalize();
        let hex = digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        (size, hex)
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_img, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp_img, &img_path).map_err(|e| format!("rename backup: {e}"))?;
    let meta = format!(
        "{{\"slot\":\"{}\",\"device\":\"{}\",\"bytes\":{},\"sha256\":\"{}\",\"created_at\":{}}}\n",
        json_escape(slot),
        json_escape(&device.to_string_lossy()),
        bytes,
        sha256,
        now_unix()
    );
    let tmp_json = format!("{}.tmp.{}", json_path.display(), std::process::id());
    fs::write(&tmp_json, meta.as_bytes()).map_err(|e| format!("write backup meta: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_json, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp_json, &json_path).map_err(|e| format!("rename backup meta: {e}"))?;
    Ok((img_path.to_string_lossy().to_string(), sha256))
}

/// `prctl boot slot-info [--with-sha256]`
pub fn cmd_slot_info(args: &[String]) -> Result<(), String> {
    let with_sha = crate::has_flag(args, "--with-sha256");
    let active = detect_active_slot();
    let (slot, path) = resolve_target_slot(PartitionKind::Boot, Some("active"))?;
    let (resolved, size) = validate_block_target(PartitionKind::Boot, &path)
        .map_err(|e| format!("cannot inspect active boot partition: {e}"))?;
    let inspected_result = inspect_boot_device(&resolved, size);
    let (
        is_patched,
        patched_state,
        inspect_error,
        entry_id,
        kdf,
        stub_fp,
        payload_version,
        foreign_kernel,
    ) = match inspected_result {
        Ok(inspected) => (
            if inspected.is_patched {
                "true"
            } else {
                "false"
            },
            if inspected.is_patched {
                "patched"
            } else {
                "unpatched"
            },
            String::new(),
            inspected.entry_id,
            inspected.kdf_profile,
            inspected
                .stub_fp
                .map_or_else(String::new, |fp| format!("{fp:016x}")),
            inspected.payload_version,
            inspected.foreign_kernel.unwrap_or(""),
        ),
        Err(err) => (
            "null",
            "unknown",
            err.clone(),
            None,
            None,
            String::new(),
            None,
            "",
        ),
    };
    let sha = if with_sha {
        sha256_file_hex(&resolved)
            .map(|(_, h)| h)
            .unwrap_or_default()
    } else {
        String::new()
    };
    let (has_backup, backup_path, backup_sha) = backup_stock_exists(PartitionKind::Boot, &active);

    // Probe `init_boot<slot>` availability on this device (GKI Android 13+).
    let init_boot_path = resolve_partition("init_boot", &active);
    let (has_init_boot, init_boot_device, init_boot_bytes) =
        match validate_block_target(PartitionKind::InitBoot, &init_boot_path) {
            Ok((res, sz)) => (true, res.to_string_lossy().to_string(), sz),
            Err(_) => (false, String::new(), 0u64),
        };

    let entry_json = entry_id.map_or("null".to_string(), |e| e.to_string());
    let kdf_json = kdf.map_or("null".to_string(), |k| k.to_string());
    let pv_json = payload_version.map_or("null".to_string(), |v| v.to_string());
    println!(
        "{{\"slot\":\"{}\",\"slot_suffix\":\"{}\",\"device\":\"{}\",\"partition_bytes\":{},\"patched\":{},\"patched_state\":\"{}\",\"inspect_error\":\"{}\",\"entry_id\":{},\"kdf_profile\":{},\"stub_fp\":\"{}\",\"payload_version\":{},\"foreign_kernel\":\"{}\",\"sha256\":\"{}\",\"has_stock_backup\":{},\"backup_path\":\"{}\",\"backup_sha256\":\"{}\",\"has_init_boot\":{},\"init_boot_device\":\"{}\",\"init_boot_bytes\":{}}}",
        json_escape(&slot),
        json_escape(&active),
        json_escape(&resolved.to_string_lossy()),
        size,
        is_patched,
        patched_state,
        json_escape(&inspect_error),
        entry_json,
        kdf_json,
        json_escape(&stub_fp),
        pv_json,
        json_escape(foreign_kernel),
        sha,
        has_backup,
        json_escape(&backup_path),
        json_escape(&backup_sha),
        has_init_boot,
        json_escape(&init_boot_device),
        init_boot_bytes
    );
    if !inspect_error.is_empty() {
        return Err(format!("active boot inspection failed: {inspect_error}"));
    }
    Ok(())
}

/// `prctl boot dump --out <path> [--partition boot|init_boot] [--slot active|inactive|_a|_b] [--chown-uid <uid>]`
pub fn cmd_dump(args: &[String]) -> Result<(), String> {
    let out = crate::take_opt(args, "--out").ok_or("boot dump needs --out <path>")?;
    let partition_arg = crate::take_opt(args, "--partition");
    let kind = parse_partition_kind(partition_arg.as_deref())?;
    let slot_arg = crate::take_opt(args, "--slot");
    let chown_uid = crate::take_opt(args, "--chown-uid").and_then(|s| s.parse::<u32>().ok());
    let (slot, path) = resolve_target_slot(kind, slot_arg.as_deref())?;
    let (resolved, size) = validate_block_target(kind, &path)?;
    let out_path = Path::new(&out);
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
    }
    let tmp = format!("{out}.tmp.{}", std::process::id());
    {
        let mut inf = File::open(&resolved).map_err(|e| format!("open {resolved:?}: {e}"))?;
        let mut outf = File::create(&tmp).map_err(|e| format!("create {tmp}: {e}"))?;
        let mut st = Sha256State::new();
        let mut buf = vec![0u8; 1024 * 1024];
        let mut remaining = size;
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = inf
                .read(&mut buf[..want])
                .map_err(|e| format!("read device: {e}"))?;
            if n == 0 {
                return Err("short read while dumping partition".to_string());
            }
            outf.write_all(&buf[..n])
                .map_err(|e| format!("write dump: {e}"))?;
            st.update(&buf[..n]);
            remaining -= n as u64;
        }
        outf.sync_all().map_err(|e| format!("sync dump: {e}"))?;
        let digest = st.finalize();
        let sha: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            if let Some(uid) = chown_uid {
                let c_path = std::ffi::CString::new(tmp.as_str()).map_err(|_| "invalid path")?;
                let _ = unsafe { libc::chown(c_path.as_ptr(), uid, u32::MAX) };
            }
        }
        let _ = chown_uid;
        fs::rename(&tmp, &out).map_err(|e| format!("rename dump: {e}"))?;
        println!(
            "{{\"partition\":\"{}\",\"slot\":\"{}\",\"device\":\"{}\",\"bytes\":{},\"sha256\":\"{}\",\"out\":\"{}\"}}",
            kind.base(),
            json_escape(&slot),
            json_escape(&resolved.to_string_lossy()),
            size,
            sha,
            json_escape(&out)
        );
    }
    Ok(())
}

/// Core verified write path to the target `boot` / `init_boot` block device.
fn flash_verified(
    kind: PartitionKind,
    input_path: &Path,
    slot_arg: Option<&str>,
    backup_stock: Option<&Path>,
    expect_sha256: Option<&str>,
    allow_raw: bool,
) -> Result<(String, PathBuf, u64, String, String), String> {
    if !input_path.is_file() {
        return Err(format!("input image not found: {}", input_path.display()));
    }
    let file_len = fs::metadata(input_path)
        .map_err(|e| format!("stat {}: {e}", input_path.display()))?
        .len();
    if file_len <= 4096 {
        return Err(format!("input image too small: {file_len} B"));
    }

    // Header + payload verification on the image file before touching any partition.
    {
        let f =
            File::open(input_path).map_err(|e| format!("open {}: {e}", input_path.display()))?;
        let mut reader = std::io::BufReader::new(f);
        let mut ver_buf = vec![0u8; 4096.min(file_len as usize)];
        reader
            .read_exact(&mut ver_buf)
            .map_err(|e| format!("read header: {e}"))?;
        let (_version, kernel_size, ramdisk_size) = parse_boot_header(&ver_buf)?;
        match kind {
            PartitionKind::Boot => {
                if kernel_size == 0 {
                    return Err("boot image has empty kernel payload".to_string());
                }
                if !allow_raw {
                    let mut whole_file = File::open(input_path)
                        .map_err(|e| format!("open {}: {e}", input_path.display()))?;
                    let cfg = find_patch_config_in_boot_reader(&mut whole_file, file_len)?.ok_or(
                        "input boot image is not a valid PhaseRoot-patched image (missing PatchConfig); pass --allow-raw only for stock restore",
                    )?;
                    if cfg.fast_fail_key == 0 || cfg.verify_key == [0u8; 32] {
                        return Err(
                            "input PatchConfig is unconfigured (fast_fail_key/verify_key zero)"
                                .to_string(),
                        );
                    }
                }
            }
            PartitionKind::InitBoot => {
                if ramdisk_size == 0 {
                    return Err("init_boot image has empty ramdisk".to_string());
                }
                if kernel_size != 0 {
                    return Err("init_boot image must not carry a kernel payload".to_string());
                }
            }
        }
    }

    // Compute (or verify) input SHA-256.
    let (actual_len, actual_sha) = sha256_file_hex(input_path)?;
    if actual_len != file_len {
        return Err("input image changed while reading".to_string());
    }
    if let Some(want) = expect_sha256 {
        if !actual_sha.eq_ignore_ascii_case(want.trim()) {
            return Err(format!(
                "input sha256 mismatch: expected {want}, got {actual_sha}"
            ));
        }
    }

    let (slot, path) = resolve_target_slot(kind, slot_arg)?;
    let (resolved, part_size) = validate_block_target(kind, &path)?;
    if actual_len > part_size {
        return Err(format!(
            "input image ({actual_len} B) exceeds partition size ({part_size} B)"
        ));
    }

    // Save stock backup before writing when requested and not yet present.
    let active = detect_active_slot();
    let (has_backup, _, _) = backup_stock_exists(kind, &slot);
    let mut backup_path_final = backup_stock_exists(kind, &slot).1;
    if let Some(stock_src) = backup_stock {
        if !has_backup && slot == active {
            let mut head = vec![0u8; 4096];
            File::open(stock_src)
                .and_then(|mut f| f.read_exact(&mut head))
                .map_err(|e| format!("read stock backup source {}: {e}", stock_src.display()))?;
            let _ = parse_boot_header_version(&head)?;
            let (bp, _) = save_stock_backup(kind, &slot, &resolved, part_size, Some(stock_src))?;
            backup_path_final = bp;
        }
    } else if slot == active {
        if matches!(kind, PartitionKind::Boot) && !has_backup && !allow_raw {
            let ins = inspect_boot_device(&resolved, part_size)
                .map_err(|e| format!("cannot inspect active boot before flashing: {e}"))?;
            if !ins.is_patched {
                let (bp, _) = save_stock_backup(kind, &slot, &resolved, part_size, None)?;
                backup_path_final = bp;
            }
        }
        if matches!(kind, PartitionKind::InitBoot) {
            // First time touching init_boot<slot>, preserve its current contents before overwriting.
            let pre_path = pre_init_boot_backup_path(&slot);
            if !pre_path.is_file() {
                let pre_json = PathBuf::from(format!("{}.json", pre_path.display()));
                let _ = save_stock_backup(kind, &slot, &resolved, part_size, None).and_then(|_| {
                    // Also copy the pre-init_boot state for rollback.
                    let (stock_img, _) = backup_stock_paths(kind, &slot);
                    save_backup_from_file(
                        &pre_path,
                        &pre_json,
                        &slot,
                        &resolved,
                        Path::new(&stock_img),
                    )
                });
            }
        }
    }

    // Write to block device, flush, and read back to verify byte-for-byte SHA-256.
    {
        let mut dev = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&resolved)
            .map_err(|e| format!("open {} O_RDWR: {e}", resolved.display()))?;
        let mut src =
            File::open(input_path).map_err(|e| format!("open {}: {e}", input_path.display()))?;
        dev.seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek device: {e}"))?;
        let mut buf = vec![0u8; 1024 * 1024];
        let mut remaining = actual_len;
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = src
                .read(&mut buf[..want])
                .map_err(|e| format!("read src: {e}"))?;
            if n == 0 {
                return Err("short read while writing partition".to_string());
            }
            dev.write_all(&buf[..n])
                .map_err(|e| format!("write device: {e}"))?;
            remaining -= n as u64;
        }
        // Zero-fill [actual_len, part_size) so a shorter image never leaves stale AVB footers,
        // stale vbmeta blocks, or previous kernel bytes behind on the partition.
        if actual_len < part_size {
            buf.fill(0);
            let mut tail_left = part_size - actual_len;
            while tail_left > 0 {
                let want = tail_left.min(buf.len() as u64) as usize;
                dev.write_all(&buf[..want])
                    .map_err(|e| format!("zero-fill partition tail: {e}"))?;
                tail_left -= want as u64;
            }
        }
        dev.sync_all().map_err(|e| format!("sync device: {e}"))?;
        #[cfg(unix)]
        {
            let fd = std::os::unix::io::AsRawFd::as_raw_fd(&dev);
            let _ = unsafe { libc::ioctl(fd, BLKFLSBUF) };
        }
        dev.seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek readback: {e}"))?;
        let mut st = Sha256State::new();
        let mut remaining = actual_len;
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = dev
                .read(&mut buf[..want])
                .map_err(|e| format!("readback device: {e}"))?;
            if n == 0 {
                return Err("short read during device readback verification".to_string());
            }
            st.update(&buf[..n]);
            remaining -= n as u64;
        }
        let rb = st.finalize();
        let rb_sha: String = rb.iter().map(|b| format!("{b:02x}")).collect();
        if !rb_sha.eq_ignore_ascii_case(&actual_sha) {
            return Err(format!(
                "post-flash readback mismatch: wrote {actual_sha}, read {rb_sha}"
            ));
        }
        dev.seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek header check: {e}"))?;
        let mut m = [0u8; 8];
        dev.read_exact(&mut m)
            .map_err(|e| format!("readback header: {e}"))?;
        if &m != b"ANDROID!" {
            return Err("post-flash readback header is not ANDROID!".to_string());
        }
    }

    if backup_path_final.is_empty() {
        backup_path_final = backup_stock_exists(kind, &slot).1;
    }
    Ok((slot, resolved, actual_len, actual_sha, backup_path_final))
}

/// `prctl boot flash --in <img_path> [--partition boot|init_boot] [--slot active|inactive|_a|_b] [--backup-stock <stock_path>] [--expect-sha256 <hex>] [--allow-raw]`
pub fn cmd_flash(args: &[String]) -> Result<(), String> {
    let input = crate::take_opt(args, "--in").ok_or("boot flash needs --in <img_path>")?;
    let partition_arg = crate::take_opt(args, "--partition");
    let kind = parse_partition_kind(partition_arg.as_deref())?;
    let slot_arg = crate::take_opt(args, "--slot");
    let backup_stock = crate::take_opt(args, "--backup-stock");
    let expect_sha = crate::take_opt(args, "--expect-sha256");
    let allow_raw = crate::has_flag(args, "--allow-raw");
    let (slot, resolved, bytes, sha, backup_path) = flash_verified(
        kind,
        Path::new(&input),
        slot_arg.as_deref(),
        backup_stock.as_deref().map(Path::new),
        expect_sha.as_deref(),
        allow_raw,
    )?;
    println!(
        "{{\"flashed\":true,\"partition\":\"{}\",\"slot\":\"{}\",\"device\":\"{}\",\"bytes\":{},\"sha256\":\"{}\",\"verified\":true,\"backup_path\":\"{}\"}}",
        kind.base(),
        json_escape(&slot),
        json_escape(&resolved.to_string_lossy()),
        bytes,
        sha,
        json_escape(&backup_path)
    );
    Ok(())
}

fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_valid_sha256_hex(s: &str) -> bool {
    let t = s.trim();
    t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

fn read_backup_meta_sha(json_path: &Path) -> Option<String> {
    let s = fs::read_to_string(json_path).ok()?;
    let sha = crate::policy::extract_str(&s, "sha256")?;
    let trimmed = sha.trim().to_string();
    is_valid_sha256_hex(&trimmed).then_some(trimmed)
}

/// Resolves the image and mandatory SHA-256 expectation for `prctl boot restore`.
///
/// The default backup's metadata is only ever bound to the default backup file. A custom
/// `--backup <path>` never borrows the default slot's hash: it must provide `--expect-sha256`
/// or a path-bound `<path>.json` sidecar with a valid 64-hex digest.
fn resolve_restore_source_and_sha(
    default_img: &Path,
    default_json: &Path,
    backup_arg: Option<&str>,
    expect_sha_arg: Option<&str>,
) -> Result<(PathBuf, String), String> {
    if let Some(sha) = expect_sha_arg {
        let trimmed = sha.trim();
        if !is_valid_sha256_hex(trimmed) {
            return Err(format!(
                "invalid --expect-sha256 (must be 64 hex characters): {sha}"
            ));
        }
    }
    match backup_arg {
        None => {
            if !default_img.is_file() {
                return Err(format!(
                    "no stock backup found at {} (pass --backup <path> or --backup-stock during flash)",
                    default_img.display()
                ));
            }
            let sha = match expect_sha_arg {
                Some(s) => s.trim().to_string(),
                None => read_backup_meta_sha(default_json).ok_or_else(|| {
                    format!(
                        "stock backup metadata {} is missing or has no valid sha256; pass --expect-sha256",
                        default_json.display()
                    )
                })?,
            };
            Ok((default_img.to_path_buf(), sha))
        }
        Some(custom) => {
            let src = PathBuf::from(custom);
            if !src.is_file() {
                return Err(format!("custom backup image not found: {}", src.display()));
            }
            let sha = match expect_sha_arg {
                Some(s) => s.trim().to_string(),
                None => {
                    let sidecar = PathBuf::from(format!("{}.json", src.display()));
                    read_backup_meta_sha(&sidecar).ok_or_else(|| {
                        format!(
                            "custom --backup {} requires --expect-sha256 <64hex> or a valid {} sidecar",
                            src.display(),
                            sidecar.display()
                        )
                    })?
                }
            };
            Ok((src, sha))
        }
    }
}

/// `prctl boot restore [--partition boot|init_boot] [--slot active|_a|_b] [--backup <path>] [--expect-sha256 <hex>]`
pub fn cmd_restore(args: &[String]) -> Result<(), String> {
    let partition_arg = crate::take_opt(args, "--partition");
    let kind = parse_partition_kind(partition_arg.as_deref())?;
    let slot_arg = crate::take_opt(args, "--slot");
    let backup_arg = crate::take_opt(args, "--backup");
    let expect_sha_arg = crate::take_opt(args, "--expect-sha256");
    let (slot, _) = resolve_target_slot(kind, slot_arg.as_deref())?;
    let (img_path, json_path) = backup_stock_paths(kind, &slot);
    let (src, expect_sha) = resolve_restore_source_and_sha(
        &img_path,
        &json_path,
        backup_arg.as_deref(),
        expect_sha_arg.as_deref(),
    )?;
    // Repair any root-owned / foreign-MCS keystore files before restoring stock boot:
    // stock keystore2 (uid 1017, u:r:keystore:s0) has neither CAP_DAC_OVERRIDE nor trusted AVC.
    if matches!(kind, PartitionKind::Boot) {
        if let Ok(mods) =
            crate::modules::list_modules(Path::new(crate::modules::DEFAULT_MODULES_DIR))
        {
            for m in &mods {
                let _ = crate::modules::stop_module(
                    Path::new(crate::modules::DEFAULT_MODULES_DIR),
                    &m.id,
                );
            }
        }
    }
    let _ = repair_keystore_dir();
    restorecon_best_effort("/data/misc/keystore");
    if matches!(kind, PartitionKind::Boot) {
        remove_plain_file_best_effort(Path::new("/metadata/vendor-helper/vold.rc"));
        let _ = remove_dir_if_empty_best_effort(Path::new("/metadata/vendor-helper"));
        restorecon_best_effort("/metadata");
    }
    #[cfg(unix)]
    unsafe {
        libc::sync();
    }
    let (slot, resolved, bytes, sha, backup_path) = flash_verified(
        kind,
        &src,
        slot_arg.as_deref(),
        None,
        Some(expect_sha.as_str()),
        true,
    )?;
    println!(
        "{{\"restored\":true,\"partition\":\"{}\",\"slot\":\"{}\",\"device\":\"{}\",\"bytes\":{},\"sha256\":\"{}\",\"verified\":true,\"backup_path\":\"{}\"}}",
        kind.base(),
        json_escape(&slot),
        json_escape(&resolved.to_string_lossy()),
        bytes,
        sha,
        json_escape(&backup_path)
    );
    Ok(())
}

/// Validates a candidate `ksu_backup_<sha1>` file (size, boot header, full-content SHA-1 matching
/// `expected_sha1`) and atomically copies it to `out`, computing SHA-256 in the same streaming pass.
fn validate_and_copy_ksu_backup(
    candidate: &Path,
    expected_sha1: &str,
    out: &Path,
    max_bytes: Option<u64>,
    chown_uid: Option<u32>,
) -> Result<Option<(u64, String)>, String> {
    if !candidate.is_file() {
        return Ok(None);
    }
    let bytes = fs::metadata(candidate)
        .map_err(|e| format!("stat {}: {e}", candidate.display()))?
        .len();
    if bytes <= 4096 {
        return Ok(None);
    }
    if let Some(limit) = max_bytes {
        if bytes > limit {
            return Ok(None);
        }
    }
    {
        let mut head = vec![0u8; 4096];
        File::open(candidate)
            .and_then(|mut f| f.read_exact(&mut head))
            .map_err(|e| format!("read {}: {e}", candidate.display()))?;
        let (_ver, _ksize, ramdisk_size) = match parse_boot_header(&head) {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        if ramdisk_size == 0 {
            return Ok(None);
        }
    }
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
    }
    let tmp = format!("{}.tmp.{}", out.display(), std::process::id());
    let (total, sha1_hex, sha256_hex) = {
        let mut src =
            File::open(candidate).map_err(|e| format!("open {}: {e}", candidate.display()))?;
        let mut dst = File::create(&tmp).map_err(|e| format!("create {tmp}: {e}"))?;
        let mut s1 = crate::sha1::Sha1State::new();
        let mut s256 = Sha256State::new();
        let mut buf = vec![0u8; 1024 * 1024];
        let mut total = 0u64;
        loop {
            let n = src
                .read(&mut buf)
                .map_err(|e| format!("read {}: {e}", candidate.display()))?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n])
                .map_err(|e| format!("write {tmp}: {e}"))?;
            s1.update(&buf[..n]);
            s256.update(&buf[..n]);
            total += n as u64;
        }
        dst.sync_all().map_err(|e| format!("sync {tmp}: {e}"))?;
        let d1 = s1.finalize();
        let d256 = s256.finalize();
        let h1: String = d1.iter().map(|b| format!("{b:02x}")).collect();
        let h256: String = d256.iter().map(|b| format!("{b:02x}")).collect();
        (total, h1, h256)
    };
    let expected_sha1 = expected_sha1.trim().to_ascii_lowercase();
    if !ct_eq_slice(sha1_hex.as_bytes(), expected_sha1.as_bytes()) {
        let _ = fs::remove_file(&tmp);
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        if let Some(uid) = chown_uid {
            if let Ok(c_path) = std::ffi::CString::new(tmp.as_str()) {
                let _ = unsafe { libc::chown(c_path.as_ptr(), uid, u32::MAX) };
            }
        }
    }
    let _ = chown_uid;
    fs::rename(&tmp, out).map_err(|e| format!("rename backup: {e}"))?;
    Ok(Some((total, sha256_hex)))
}

/// `prctl boot find-ksu-backup --sha1 <40hex> --out <path> [--chown-uid <uid>]`
///
/// Locates KernelSU's stock backup `/data/adb/ksu/ksu_backup_<sha1>`, validates it as a
/// boot/init_boot image AND verifies its content SHA-1 equals `<sha1>`, then copies it to `--out`.
/// Falls back cleanly with `{"found":false}`.
pub fn cmd_find_ksu_backup(args: &[String]) -> Result<(), String> {
    let sha1 = crate::take_opt(args, "--sha1").ok_or("find-ksu-backup needs --sha1 <40hex>")?;
    let out = crate::take_opt(args, "--out").ok_or("find-ksu-backup needs --out <path>")?;
    let chown_uid = crate::take_opt(args, "--chown-uid").and_then(|s| s.parse::<u32>().ok());
    let cleaned = sha1.trim().to_ascii_lowercase();
    if cleaned.len() != 40 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid --sha1 (must be 40 hex characters)".to_string());
    }
    let candidate_dirs = [
        "/data/adb/ksu",
        "/data/adb/sukisu",
        "/data/adb/ksun",
        "/data/adb/rksu",
        "/data/adb/wildksu",
        "/data/adb",
    ];
    let mut found_candidate: Option<PathBuf> = None;
    for dir in candidate_dirs {
        let p = PathBuf::from(format!("{dir}/ksu_backup_{cleaned}"));
        if p.is_file() {
            found_candidate = Some(p);
            break;
        }
    }
    let Some(candidate) = found_candidate else {
        println!("{{\"found\":false}}");
        return Ok(());
    };
    let active = detect_active_slot();
    let max_bytes = validate_block_target(
        PartitionKind::InitBoot,
        &resolve_partition("init_boot", &active),
    )
    .ok()
    .map(|(_, part_size)| part_size);
    let copied =
        validate_and_copy_ksu_backup(&candidate, &cleaned, Path::new(&out), max_bytes, chown_uid)?;
    match copied {
        Some((sha_bytes, sha256)) => {
            println!(
                "{{\"found\":true,\"source\":\"{}\",\"out\":\"{}\",\"bytes\":{},\"sha256\":\"{}\"}}",
                json_escape(&candidate.to_string_lossy()),
                json_escape(&out),
                sha_bytes,
                sha256
            );
        }
        None => {
            println!("{{\"found\":false,\"reason\":\"validation_or_sha1_mismatch\"}}");
        }
    }
    Ok(())
}

/// Validates and extracts a Magisk stock backup (`magisk_backup_<sha1>.gz` or raw uncompressed
/// backup) as a clean stock `boot` or `init_boot` image.
fn validate_and_extract_magisk_backup(
    candidate: &Path,
    kind: PartitionKind,
    out: &Path,
    max_bytes: Option<u64>,
    chown_uid: Option<u32>,
) -> Result<Option<(u64, String)>, String> {
    if !candidate.is_file() {
        return Ok(None);
    }
    let raw_len = fs::metadata(candidate)
        .map_err(|e| format!("stat {}: {e}", candidate.display()))?
        .len();
    if raw_len == 0 || raw_len > patch_engine::image::MAX_DECOMPRESSED as u64 {
        return Ok(None);
    }
    let raw = fs::read(candidate).map_err(|e| format!("read {}: {e}", candidate.display()))?;
    let comp = patch_engine::image::Compression::detect(&raw);
    let plain = match comp {
        patch_engine::image::Compression::Gzip => match patch_engine::image::decompress(&raw) {
            Ok(b) => b,
            Err(_) => return Ok(None),
        },
        _ => raw,
    };
    if plain.len() <= 4096 {
        return Ok(None);
    }
    if let Some(limit) = max_bytes {
        if plain.len() as u64 > limit {
            return Ok(None);
        }
    }
    let (_ver, kernel_size, ramdisk_size) = match parse_boot_header(&plain) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    match kind {
        PartitionKind::InitBoot => {
            if ramdisk_size == 0 || kernel_size != 0 {
                return Ok(None);
            }
        }
        PartitionKind::Boot => {
            if kernel_size == 0 {
                return Ok(None);
            }
        }
    }
    let inspect = match patch_engine::inspect_ksu_boot(&plain) {
        Ok(r) => r,
        Err(_) => return Ok(None),
    };
    if inspect.ksu_patched || inspect.magisk_patched {
        return Ok(None);
    }
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
    }
    let tmp = format!("{}.tmp.{}", out.display(), std::process::id());
    {
        let mut dst = File::create(&tmp).map_err(|e| format!("create {tmp}: {e}"))?;
        dst.write_all(&plain)
            .map_err(|e| format!("write {tmp}: {e}"))?;
        dst.sync_all().map_err(|e| format!("sync {tmp}: {e}"))?;
    }
    if matches!(kind, PartitionKind::Boot) && validate_stock_boot_image(Path::new(&tmp)).is_err() {
        let _ = fs::remove_file(&tmp);
        return Ok(None);
    }
    let (_, sha256) = sha256_file_hex(Path::new(&tmp))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        if let Some(uid) = chown_uid {
            if let Ok(c_path) = std::ffi::CString::new(tmp.as_str()) {
                let _ = unsafe { libc::chown(c_path.as_ptr(), uid, u32::MAX) };
            }
        }
    }
    let _ = chown_uid;
    fs::rename(&tmp, out).map_err(|e| format!("rename backup: {e}"))?;
    Ok(Some((plain.len() as u64, sha256)))
}

/// `prctl boot find-magisk-backup --sha1 <40hex> --out <path> [--partition boot|init_boot] [--chown-uid <uid>]`
///
/// Locates Magisk's stock backup (`/data/magisk_backup_<sha1>.gz`, `/data/adb/magisk/magisk_backup_<sha1>.gz`,
/// or uncompressed `/data/magisk_backup_<sha1>`), decompresses and validates it as a clean stock
/// image matching `--partition`, then writes it to `--out`. Falls back cleanly with `{"found":false}`.
pub fn cmd_find_magisk_backup(args: &[String]) -> Result<(), String> {
    let sha1 = crate::take_opt(args, "--sha1").ok_or("find-magisk-backup needs --sha1 <40hex>")?;
    let out = crate::take_opt(args, "--out").ok_or("find-magisk-backup needs --out <path>")?;
    let kind = parse_partition_kind(
        crate::take_opt(args, "--partition")
            .as_deref()
            .or(Some("init_boot")),
    )?;
    let chown_uid = crate::take_opt(args, "--chown-uid").and_then(|s| s.parse::<u32>().ok());
    let cleaned = sha1.trim().to_ascii_lowercase();
    if cleaned.len() != 40 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid --sha1 (must be 40 hex characters)".to_string());
    }
    let candidates = [
        PathBuf::from(format!("/data/magisk_backup_{cleaned}.gz")),
        PathBuf::from(format!("/data/adb/magisk/magisk_backup_{cleaned}.gz")),
        PathBuf::from(format!("/data/adb/kitsune/magisk_backup_{cleaned}.gz")),
        PathBuf::from(format!("/data/magisk_backup_{cleaned}")),
    ];
    let Some(candidate) = candidates.into_iter().find(|p| p.is_file()) else {
        println!("{{\"found\":false}}");
        return Ok(());
    };
    let active = detect_active_slot();
    let max_bytes = validate_block_target(kind, &resolve_partition(kind.base(), &active))
        .ok()
        .map(|(_, part_size)| part_size);
    match validate_and_extract_magisk_backup(
        &candidate,
        kind,
        Path::new(&out),
        max_bytes,
        chown_uid,
    )? {
        Some((bytes, sha256)) => {
            println!(
                "{{\"found\":true,\"source\":\"{}\",\"out\":\"{}\",\"bytes\":{},\"sha256\":\"{}\"}}",
                json_escape(&candidate.to_string_lossy()),
                json_escape(&out),
                bytes,
                sha256
            );
        }
        None => {
            println!("{{\"found\":false,\"reason\":\"validation_failed\"}}");
        }
    }
    Ok(())
}

/// `prctl boot find-apatch-backup --out <path> [--chown-uid <uid>]`
///
/// Locates APatch / FolkPatch's saved stock `boot.img` backup (`ori.img` / `boot_backup.img` /
/// `stock_boot.img`), validates it as a clean stock boot image, and writes it to `--out`.
pub fn cmd_find_apatch_backup(args: &[String]) -> Result<(), String> {
    let out = crate::take_opt(args, "--out").ok_or("find-apatch-backup needs --out <path>")?;
    let chown_uid = crate::take_opt(args, "--chown-uid").and_then(|s| s.parse::<u32>().ok());
    let candidates = [
        PathBuf::from("/data/adb/ap/ori.img"),
        PathBuf::from("/data/adb/ap/boot_backup.img"),
        PathBuf::from("/data/adb/ap/stock_boot.img"),
        PathBuf::from("/data/adb/folkpatch/ori.img"),
    ];
    let active = detect_active_slot();
    let max_bytes = validate_block_target(PartitionKind::Boot, &resolve_partition("boot", &active))
        .ok()
        .map(|(_, part_size)| part_size);
    for candidate in candidates {
        if !candidate.is_file() {
            continue;
        }
        if let Some((bytes, sha256)) = validate_and_extract_magisk_backup(
            &candidate,
            PartitionKind::Boot,
            Path::new(&out),
            max_bytes,
            chown_uid,
        )? {
            println!(
                "{{\"found\":true,\"source\":\"{}\",\"out\":\"{}\",\"bytes\":{},\"sha256\":\"{}\"}}",
                json_escape(&candidate.to_string_lossy()),
                json_escape(&out),
                bytes,
                sha256
            );
            return Ok(());
        }
    }
    println!("{{\"found\":false}}");
    Ok(())
}

fn remove_plain_file_best_effort(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() || meta.file_type().is_symlink() => {
            fs::remove_file(path).is_ok()
        }
        _ => false,
    }
}

/// Summary of keystore SQLite ownership/mode/SELinux label repairs.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct KeystoreRepairReport {
    pub checked: usize,
    pub repaired_owner: usize,
    pub repaired_mode: usize,
    pub repaired_label: usize,
}

impl KeystoreRepairReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"checked\":{},\"repaired_owner\":{},\"repaired_mode\":{},\"repaired_label\":{}}}",
            self.checked, self.repaired_owner, self.repaired_mode, self.repaired_label
        )
    }
}

/// Default SELinux context of keystore2's database directory and files.
const DEFAULT_KEYSTORE_LABEL: &[u8] = b"u:object_r:keystore_data_file:s0";

/// Strips MCS categories (`:c...` suffix after `:s0`) and trailing NULs from a SELinux context,
/// falling back to `u:object_r:keystore_data_file:s0` when the input is empty or lacks `:s0`.
///
/// The returned byte vector is NUL-terminated for kernel `security.selinux` xattr consumers.
#[allow(dead_code)]
fn strip_selinux_mcs(label: &[u8]) -> Vec<u8> {
    let trimmed = &label[..label.iter().position(|&b| b == 0).unwrap_or(label.len())];
    let base = if let Some(pos) = trimmed.windows(3).position(|w| w == b":s0") {
        &trimmed[..pos + 3]
    } else {
        DEFAULT_KEYSTORE_LABEL
    };
    let mut out = base.to_vec();
    out.push(0);
    out
}

/// Normalizes a raw `security.selinux` xattr for comparison (trims trailing NULs, appends one NUL)
/// without stripping MCS categories so contaminated categories are still detected.
#[allow(dead_code)]
fn normalize_raw_selinux_xattr(raw: &[u8]) -> Vec<u8> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let mut out = raw[..end].to_vec();
    out.push(0);
    out
}

#[cfg(unix)]
fn read_selinux_label_fd(fd: libc::c_int) -> Option<Vec<u8>> {
    let name = b"security.selinux\0";
    let mut buf = [0u8; 256];
    let n = unsafe {
        libc::fgetxattr(
            fd,
            name.as_ptr() as *const libc::c_char,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if n > 0 {
        Some(normalize_raw_selinux_xattr(&buf[..n as usize]))
    } else if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENODATA) {
        Some(Vec::new())
    } else {
        None
    }
}

#[cfg(unix)]
#[allow(dead_code)]
fn read_selinux_label_path(path: &Path) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let name = b"security.selinux\0";
    let mut buf = [0u8; 256];
    let n = unsafe {
        libc::getxattr(
            cpath.as_ptr(),
            name.as_ptr() as *const libc::c_char,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if n <= 0 {
        return None;
    }
    Some(strip_selinux_mcs(&buf[..n as usize]))
}

#[cfg(unix)]
fn read_raw_selinux_label_path(path: &Path) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let name = b"security.selinux\0";
    let mut buf = [0u8; 256];
    let n = unsafe {
        libc::lgetxattr(
            cpath.as_ptr(),
            name.as_ptr() as *const libc::c_char,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if n > 0 {
        Some(normalize_raw_selinux_xattr(&buf[..n as usize]))
    } else if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENODATA) {
        Some(Vec::new())
    } else {
        None
    }
}

/// Best-effort SELinux context relabel on Android (`/system/bin/restorecon -RF <path>`).
pub fn restorecon_best_effort(path: &str) {
    let _ = std::process::Command::new("/system/bin/restorecon")
        .arg("-RF")
        .arg(path)
        .status();
}

fn is_keystore_db_name(name: &str) -> bool {
    name.starts_with("persistent.sqlite")
        || name.starts_with("perboot.sqlite")
        || name.starts_with(".masterkey")
}

fn is_teesim_entry(name: &str) -> bool {
    name == ".teesim" || name == ".teesim-ctl"
}

/// Repairs `/data/misc/keystore` (recursively into `user_*` subdirectories) so stock `keystore2`
/// can open its SQLite databases and per-user keystore directories after booting stock `boot.img`.
///
/// Only touches entries when the root directory itself is owned by a non-root keystore uid (1017 on
/// Android), preserving ownership when keystore is not present or the directory belongs to root.
#[allow(dead_code)]
pub fn repair_keystore_dir() -> Result<KeystoreRepairReport, String> {
    repair_keystore_dir_at(Path::new("/data/misc/keystore"), None)
}

#[cfg_attr(not(unix), allow(unused_variables, clippy::only_used_in_recursion))]
fn repair_keystore_dir_inner(
    dir: &Path,
    exp_uid: u32,
    exp_gid: u32,
    expected_label: &[u8],
    depth: u32,
    report: &mut KeystoreRepairReport,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let name_bytes = name.to_string_lossy();
        if depth == 0 && is_teesim_entry(&name_bytes) {
            continue;
        }
        let path = entry.path();
        let Ok(lmeta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if lmeta.file_type().is_symlink() {
            continue;
        }
        if lmeta.is_dir() {
            if depth >= 3 {
                continue;
            }
            if depth > 0 || name_bytes.starts_with("user_") {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt;
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    if lmeta.uid() != exp_uid || lmeta.gid() != exp_gid {
                        if let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
                            if unsafe { libc::lchown(cpath.as_ptr(), exp_uid, exp_gid) } == 0 {
                                report.repaired_owner += 1;
                            }
                        }
                    }
                    if lmeta.mode() & 0o700 != 0o700
                        && fs::set_permissions(
                            &path,
                            fs::Permissions::from_mode((lmeta.mode() & 0o777) | 0o700),
                        )
                        .is_ok()
                    {
                        report.repaired_mode += 1;
                    }
                    if let Some(cur_lbl) = read_raw_selinux_label_path(&path) {
                        if cur_lbl != expected_label {
                            if let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
                                let attr = b"security.selinux\0";
                                if unsafe {
                                    libc::lsetxattr(
                                        cpath.as_ptr(),
                                        attr.as_ptr() as *const libc::c_char,
                                        expected_label.as_ptr() as *const libc::c_void,
                                        expected_label.len(),
                                        0,
                                    )
                                } == 0
                                {
                                    report.repaired_label += 1;
                                }
                            }
                        }
                    }
                }
                repair_keystore_dir_inner(
                    &path,
                    exp_uid,
                    exp_gid,
                    expected_label,
                    depth + 1,
                    report,
                );
            }
            continue;
        }
        if !lmeta.is_file() {
            continue;
        }
        // At depth 0, repair keystore databases and `.masterkey`; inside `user_*` subdirs (depth > 0),
        // repair ALL regular files (`.masterkey`, `*_USRPKEY_*`, `perboot.sqlite*`, etc.).
        if depth == 0 && !is_keystore_db_name(&name_bytes) {
            continue;
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let Ok(file) = opts.open(&path) else {
            continue;
        };
        let Ok(fmeta) = file.metadata() else {
            continue;
        };
        if !fmeta.is_file() {
            continue;
        }
        report.checked += 1;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let fd = std::os::unix::io::AsRawFd::as_raw_fd(&file);
            if (fmeta.uid() != exp_uid || fmeta.gid() != exp_gid)
                && unsafe { libc::fchown(fd, exp_uid, exp_gid) } == 0
            {
                report.repaired_owner += 1;
            }
            if fmeta.mode() & 0o600 != 0o600
                && unsafe { libc::fchmod(fd, (fmeta.mode() & 0o777) | 0o600) } == 0
            {
                report.repaired_mode += 1;
            }
            if let Some(cur_lbl) = read_selinux_label_fd(fd) {
                if cur_lbl != expected_label {
                    let name_c = b"security.selinux\0";
                    if unsafe {
                        libc::fsetxattr(
                            fd,
                            name_c.as_ptr() as *const libc::c_char,
                            expected_label.as_ptr() as *const libc::c_void,
                            expected_label.len(),
                            0,
                        )
                    } == 0
                    {
                        report.repaired_label += 1;
                    }
                }
            }
        }
    }
}

pub fn repair_keystore_dir_at(
    dir: &Path,
    override_owner: Option<(u32, u32)>,
) -> Result<KeystoreRepairReport, String> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(KeystoreRepairReport::default())
        }
        Err(e) => return Err(format!("stat {}: {e}", dir.display())),
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(format!("{} is not a regular directory", dir.display()));
    }
    #[cfg(unix)]
    let (exp_uid, exp_gid) = {
        use std::os::unix::fs::MetadataExt;
        match override_owner {
            Some(pair) => pair,
            None => {
                let uid = meta.uid();
                let gid = meta.gid();
                if uid != 0 {
                    (uid, gid)
                } else if dir == Path::new("/data/misc/keystore") {
                    // On-device root-owned /data/misc/keystore is a contamination symptom; repair to 1017.
                    (1017, 1017)
                } else {
                    (0, 0)
                }
            }
        }
    };
    #[cfg(not(unix))]
    let (exp_uid, exp_gid) = override_owner.unwrap_or((1017, 1017));
    if exp_uid == 0 {
        return Ok(KeystoreRepairReport::default());
    }

    let mut expected_label = DEFAULT_KEYSTORE_LABEL.to_vec();
    expected_label.push(0);

    let mut report = KeystoreRepairReport::default();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != exp_uid || meta.gid() != exp_gid {
            if let Ok(cpath) = std::ffi::CString::new(dir.as_os_str().as_bytes()) {
                if unsafe { libc::lchown(cpath.as_ptr(), exp_uid, exp_gid) } == 0 {
                    report.repaired_owner += 1;
                }
            }
        }
        if meta.mode() & 0o700 != 0o700
            && fs::set_permissions(
                dir,
                fs::Permissions::from_mode((meta.mode() & 0o777) | 0o700),
            )
            .is_ok()
        {
            report.repaired_mode += 1;
        }
        if let Some(cur_lbl) = read_raw_selinux_label_path(dir) {
            if cur_lbl != expected_label {
                if let Ok(cpath) = std::ffi::CString::new(dir.as_os_str().as_bytes()) {
                    let attr = b"security.selinux\0";
                    if unsafe {
                        libc::lsetxattr(
                            cpath.as_ptr(),
                            attr.as_ptr() as *const libc::c_char,
                            expected_label.as_ptr() as *const libc::c_void,
                            expected_label.len(),
                            0,
                        )
                    } == 0
                    {
                        report.repaired_label += 1;
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = &expected_label;

    repair_keystore_dir_inner(dir, exp_uid, exp_gid, &expected_label, 0, &mut report);
    Ok(report)
}

/// `prctl boot repair-keystore`: repairs keystore DB ownership, permissions, and SELinux context.
pub fn cmd_repair_keystore(_args: &[String]) -> Result<(), String> {
    let rep = repair_keystore_dir()?;
    restorecon_best_effort("/data/misc/keystore");
    #[cfg(unix)]
    unsafe {
        libc::sync();
    }
    println!("{}", rep.to_json());
    Ok(())
}

/// `prctl boot prepare-stock [--state DIR]`: cleans PhaseRoot staged hooks/props/privacy and
/// restores keystore DB metadata before flashing or booting stock `boot.img`.
pub fn cmd_prepare_stock(args: &[String]) -> Result<(), String> {
    let (rep, repair_err) = match repair_keystore_dir() {
        Ok(r) => (r, None),
        Err(e) => (KeystoreRepairReport::default(), Some(e)),
    };
    let state = crate::state_dir(args);
    let state_str = state.to_string_lossy().into_owned();

    let files_to_remove = [
        PathBuf::from("/metadata/vendor-helper/vold.rc"),
        PathBuf::from("/data/misc/keystore/.teesim-ctl"),
        PathBuf::from("/data/local/tmp/.pr_su"),
        PathBuf::from("/data/local/tmp/.pr_su.fingerprint"),
        PathBuf::from("/data/local/tmp/.pr_sve"),
        PathBuf::from("/data/adb/phaseroot/phaseroot.rc"),
        state.join("boot-props.conf"),
        state.join("init.rc"),
    ];
    let mut removed_files = 0usize;
    for p in &files_to_remove {
        if remove_plain_file_best_effort(p) {
            removed_files += 1;
        }
    }
    let dir_to_remove = "/data/misc/keystore/.teesim";
    if let Ok(m) = fs::symlink_metadata(dir_to_remove) {
        if m.is_dir() && !m.file_type().is_symlink() && fs::remove_dir_all(dir_to_remove).is_ok() {
            removed_files += 1;
        }
    }
    if let Ok(m) = fs::symlink_metadata("/data/local/tmp/.pr_sve_view") {
        if m.is_dir()
            && !m.file_type().is_symlink()
            && fs::remove_dir_all("/data/local/tmp/.pr_sve_view").is_ok()
        {
            removed_files += 1;
        }
    }

    let mut privacy_reverted = 0usize;
    let mut privacy_failed = 0usize;
    if let Ok(entries) = fs::read_dir(state.join("privacy")) {
        let mut uids: Vec<u32> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter_map(|n| crate::privacy::parse_state_uid(&n))
            .collect();
        uids.sort_unstable();
        uids.dedup();
        for uid in uids {
            match crate::privacy::revert(uid, &state_str) {
                Ok(_) => privacy_reverted += 1,
                Err(_) => privacy_failed += 1,
            }
        }
    }

    let _ = remove_dir_if_empty_best_effort(Path::new("/metadata/vendor-helper"));
    restorecon_best_effort("/data/misc/keystore");
    restorecon_best_effort("/metadata");
    #[cfg(unix)]
    unsafe {
        libc::sync();
    }

    println!(
        "{{\"keystore\":{},\"keystore_error\":{},\"removed_artifacts\":{},\"privacy_reverted\":{},\"privacy_failed\":{}}}",
        rep.to_json(),
        repair_err
            .as_ref()
            .map_or_else(|| "null".to_string(), |e| format!("\"{}\"", json_escape(e))),
        removed_files,
        privacy_reverted,
        privacy_failed
    );
    Ok(())
}

/// Validates that `path` is a stock Android v3/v4 `boot.img` carrying a non-empty kernel and no
/// configured PhaseRoot `PatchConfig` (`fast_fail_key != 0`).
pub fn validate_stock_boot_image(path: &Path) -> Result<(), String> {
    if !path.is_file() {
        return Err(format!("stock boot image not found: {}", path.display()));
    }
    let file_len = fs::metadata(path)
        .map_err(|e| format!("stat {}: {e}", path.display()))?
        .len();
    if file_len <= 4096 {
        return Err(format!("stock boot image too small: {file_len} B"));
    }
    let mut head = vec![0u8; 4096.min(file_len as usize)];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .map_err(|e| format!("read header {}: {e}", path.display()))?;
    let (_version, kernel_size, _ramdisk_size) = parse_boot_header(&head)?;
    if kernel_size == 0 {
        return Err("stock boot image has empty kernel payload".to_string());
    }
    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    if let Some(cfg) = find_patch_config_in_boot_reader(&mut f, file_len)? {
        if cfg.fast_fail_key != 0 {
            return Err(
                "refusing to restore a PhaseRoot-patched boot image (contains active PatchConfig)"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Removes `<state>` only when it is a non-symlink directory with a safe, non-system path.
pub fn remove_state_dir_safely(state: &Path) -> Result<bool, String> {
    if !state.is_absolute() {
        return Err(format!(
            "refusing to remove non-absolute state dir: {}",
            state.display()
        ));
    }
    let Some(name) = state.file_name().and_then(|n| n.to_str()) else {
        return Err(format!(
            "refusing to remove state dir without a file name: {}",
            state.display()
        ));
    };
    if name.is_empty() || name == "." || name == ".." {
        return Err(format!(
            "refusing to remove state dir with unsafe name: {}",
            state.display()
        ));
    }
    let normalized = state
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string();
    const PROTECTED: &[&str] = &[
        "/",
        "/data",
        "/data/adb",
        "/data/local",
        "/data/local/tmp",
        "/system",
        "/vendor",
        "/metadata",
        "/data/misc",
        "/data/misc/keystore",
    ];
    if PROTECTED.contains(&normalized.as_str()) {
        return Err(format!(
            "refusing to remove protected system directory: {normalized}"
        ));
    }
    match fs::symlink_metadata(state) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "refusing to remove non-directory or symlink state path: {}",
                    state.display()
                ));
            }
            fs::remove_dir_all(state)
                .map_err(|e| format!("remove state dir {}: {e}", state.display()))?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("stat state dir {}: {e}", state.display())),
    }
}

fn remove_dir_if_empty_best_effort(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => fs::remove_dir(path).is_ok(),
        _ => false,
    }
}

fn remove_non_symlink_dir_best_effort(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            fs::remove_dir_all(path).is_ok()
        }
        _ => false,
    }
}

/// `prctl boot uninstall [--state DIR] [--modules-dir DIR] [--slot active|_a|_b]
/// [--stock-image <path> [--expect-sha256 <64hex>]] [--clean-foreign]`
///
/// Stops modules/daemon, reverts privacy snapshots, repairs keystore metadata, removes staged
/// runtime artifacts, restores stock `boot<slot>` with readback verification, and only then removes
/// `<state>`. If restoring `boot<slot>` fails, `<state>` and backups are preserved untouched.
pub fn cmd_uninstall(args: &[String]) -> Result<(), String> {
    let state = crate::state_dir(args);
    let mods_dir = crate::take_opt(args, "--modules-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(crate::modules::DEFAULT_MODULES_DIR));
    let slot_arg = crate::take_opt(args, "--slot");
    let stock_image = crate::take_opt(args, "--stock-image");
    let expect_sha = crate::take_opt(args, "--expect-sha256");
    let clean_foreign = crate::has_flag(args, "--clean-foreign");
    // Accept `--partition boot` (default) and reject unsupported partition overrides explicitly.
    let partition_arg = crate::take_opt(args, "--partition");
    if let Some(p) = partition_arg.as_deref() {
        if parse_partition_kind(Some(p))? != PartitionKind::Boot {
            return Err("boot uninstall currently supports partition boot only".to_string());
        }
    }

    let (slot, _) = resolve_target_slot(PartitionKind::Boot, slot_arg.as_deref())?;
    let (default_img, default_json) = backup_stock_paths(PartitionKind::Boot, &slot);
    let (src, expected_sha) = resolve_restore_source_and_sha(
        &default_img,
        &default_json,
        stock_image.as_deref(),
        expect_sha.as_deref(),
    )?;
    validate_stock_boot_image(&src)?;

    // 1. Stop any running PhaseRoot modules.
    let mut modules_stopped = 0usize;
    if let Ok(mods) = crate::modules::list_modules(&mods_dir) {
        for m in &mods {
            if let Ok(true) = crate::modules::stop_module(&mods_dir, &m.id) {
                modules_stopped += 1;
            }
        }
    }

    // 2. Stop the authorization daemon.
    let socket_path = state.join("run").join("core.sock");
    let daemon_stopped = crate::stop_daemon_best_effort(&socket_path.to_string_lossy());

    // 3. Revert all privacy snapshots.
    let state_str = state.to_string_lossy().into_owned();
    let mut privacy_reverted = 0usize;
    let mut privacy_failed = 0usize;
    if let Ok(entries) = fs::read_dir(state.join("privacy")) {
        let mut uids: Vec<u32> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter_map(|n| crate::privacy::parse_state_uid(&n))
            .collect();
        uids.sort_unstable();
        uids.dedup();
        for uid in uids {
            match crate::privacy::revert(uid, &state_str) {
                Ok(_) => privacy_reverted += 1,
                Err(_) => privacy_failed += 1,
            }
        }
    }

    // 4. Repair keystore metadata recursively and clean runtime artifacts before stock boot.
    let (keystore_rep, keystore_err) = match repair_keystore_dir() {
        Ok(r) => (r, None),
        Err(e) => (KeystoreRepairReport::default(), Some(e)),
    };
    let mut removed_artifacts = 0usize;
    let artifact_files = [
        PathBuf::from("/data/misc/keystore/.teesim-ctl"),
        PathBuf::from("/metadata/vendor-helper/vold.rc"),
        PathBuf::from("/data/local/tmp/.pr_su"),
        PathBuf::from("/data/local/tmp/.pr_su.fingerprint"),
        PathBuf::from("/data/local/tmp/.pr_sve"),
        PathBuf::from("/data/local/tmp/.pr_sve.bak"),
        PathBuf::from("/data/local/tmp/.pr_sve.log"),
        PathBuf::from("/data/local/tmp/.pr_bootstrap"),
        PathBuf::from("/data/local/tmp/.prs.sock.lock"),
        PathBuf::from("/data/local/tmp/.prs.sock.log"),
        PathBuf::from("/data/adb/phaseroot/phaseroot.rc"),
    ];
    for p in &artifact_files {
        if remove_plain_file_best_effort(p) {
            removed_artifacts += 1;
        }
    }
    for dir in [
        "/data/misc/keystore/.teesim",
        "/data/local/tmp/.pr_sve_view",
        "/data/local/tmp/.pr_sve_shim",
    ] {
        if remove_non_symlink_dir_best_effort(Path::new(dir)) {
            removed_artifacts += 1;
        }
    }
    let _ = remove_dir_if_empty_best_effort(Path::new("/metadata/vendor-helper"));
    restorecon_best_effort("/data/misc/keystore");

    // 5. Restore stock boot<slot> with readback verification. Fail closed: if this fails, <state>
    // and all backups remain intact so the user can retry.
    let (slot, resolved, bytes, sha, _backup_path) = flash_verified(
        PartitionKind::Boot,
        &src,
        slot_arg.as_deref(),
        None,
        Some(expected_sha.as_str()),
        true,
    )?;

    // 6. Only after verified stock restore succeeds, remove our state directory.
    let state_removed = remove_state_dir_safely(&state)?;

    // 7. Optionally remove foreign manager residues under /data/adb.
    let (foreign_removed, foreign_outcome_json) = if clean_foreign {
        match crate::migrate::clean_with(
            Path::new("/data/adb"),
            crate::migrate::CleanOptions {
                yes: true,
                skip_shared: false,
            },
        ) {
            Ok(outcome) => {
                let n = outcome.removed.len();
                (n, Some(outcome.to_json(false)))
            }
            Err(_) => (0, None),
        }
    } else {
        (0, None)
    };
    if clean_foreign {
        restorecon_best_effort("/data/adb");
    }
    #[cfg(unix)]
    unsafe {
        libc::sync();
    }

    let foreign_json = foreign_outcome_json.unwrap_or_else(|| "null".to_string());
    println!(
        "{{\"uninstalled\":true,\"partition\":\"boot\",\"slot\":\"{}\",\"device\":\"{}\",\"bytes\":{},\"sha256\":\"{}\",\"verified\":true,\"modules_stopped\":{},\"daemon_stopped\":{},\"privacy_reverted\":{},\"privacy_failed\":{},\"removed_artifacts\":{},\"state_removed\":{},\"foreign_removed\":{},\"foreign_outcome\":{},\"keystore\":{},\"keystore_error\":{}}}",
        json_escape(&slot),
        json_escape(&resolved.to_string_lossy()),
        bytes,
        sha,
        modules_stopped,
        daemon_stopped,
        privacy_reverted,
        privacy_failed,
        removed_artifacts,
        state_removed,
        foreign_removed,
        foreign_json,
        keystore_rep.to_json(),
        keystore_err
            .as_ref()
            .map_or_else(|| "null".to_string(), |e| format!("\"{}\"", json_escape(e)))
    );
    Ok(())
}

/// Strict allowlist for `prctl boot reboot --mode`.
fn parse_reboot_mode(arg: Option<&str>) -> Result<Option<&'static str>, String> {
    match arg.unwrap_or("normal").trim() {
        "normal" => Ok(None),
        "userspace" => Ok(Some("userspace")),
        "recovery" => Ok(Some("recovery")),
        "bootloader" => Ok(Some("bootloader")),
        "fastbootd" => Ok(Some("fastboot")),
        other => Err(format!(
            "invalid --mode value: {other} (expected normal|userspace|recovery|bootloader|fastbootd)"
        )),
    }
}

/// `prctl boot reboot [--mode normal|userspace|recovery|bootloader|fastbootd]`
pub fn cmd_reboot(args: &[String]) -> Result<(), String> {
    let mode_arg = crate::take_opt(args, "--mode");
    let mode = parse_reboot_mode(mode_arg.as_deref())?;
    #[cfg(unix)]
    unsafe {
        libc::sync();
    }
    let mode_label = mode_arg.as_deref().unwrap_or("normal");
    let mut svc_args = vec!["power", "reboot"];
    if let Some(m) = mode {
        svc_args.push(m);
    }
    let status = std::process::Command::new("/system/bin/svc")
        .args(&svc_args)
        .status();
    if status.as_ref().is_ok_and(|s| s.success()) {
        println!("{{\"reboot\":true,\"mode\":\"{}\"}}", mode_label);
        return Ok(());
    }
    let status2 = match mode {
        Some(m) => std::process::Command::new("/system/bin/reboot")
            .arg(m)
            .status(),
        None => std::process::Command::new("/system/bin/reboot").status(),
    };
    if status2.as_ref().is_ok_and(|s| s.success()) {
        println!("{{\"reboot\":true,\"mode\":\"{}\"}}", mode_label);
        Ok(())
    } else {
        Err("reboot command failed".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_slot_suffixes() {
        assert!(valid_slot_suffix(""));
        assert!(valid_slot_suffix("_a"));
        assert!(valid_slot_suffix("_b"));
        assert!(!valid_slot_suffix("_c"));
        assert!(!valid_slot_suffix("a"));
    }

    #[test]
    fn parses_v3_and_v4_headers_and_rejects_bad() {
        let mut v4 = vec![0u8; 1584];
        v4[0..8].copy_from_slice(b"ANDROID!");
        v4[40..44].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(parse_boot_header_version(&v4), Ok(4));

        let mut v2 = v4.clone();
        v2[40..44].copy_from_slice(&2u32.to_le_bytes());
        assert!(parse_boot_header_version(&v2).is_err());

        let bad = vec![0u8; 4096];
        assert!(parse_boot_header_version(&bad).is_err());
    }

    #[test]
    fn partition_kinds_are_strict() {
        assert_eq!(parse_partition_kind(None), Ok(PartitionKind::Boot));
        assert_eq!(parse_partition_kind(Some("boot")), Ok(PartitionKind::Boot));
        assert_eq!(
            parse_partition_kind(Some("init_boot")),
            Ok(PartitionKind::InitBoot)
        );
        assert!(parse_partition_kind(Some("userdata")).is_err());
    }

    #[test]
    fn inspect_boot_device_streams_payload_for_patch_config() {
        // Build a synthetic v4 boot image: 1584 B header + padding to 4096, then a kernel payload
        // with a sealed PatchConfig placed past the first chunk boundary (1 MiB + offset).
        let mut img = vec![0u8; 4096 + 2 * 1024 * 1024 + 512];
        img[0..8].copy_from_slice(b"ANDROID!");
        let kernel_size = (2 * 1024 * 1024 + 512) as u32;
        img[8..12].copy_from_slice(&kernel_size.to_le_bytes());
        img[12..16].copy_from_slice(&4096u32.to_le_bytes());
        img[16..20].copy_from_slice(&4096u32.to_le_bytes());
        img[24..28].copy_from_slice(&0x8000u32.to_le_bytes());
        img[28..32].copy_from_slice(&0x1000u32.to_le_bytes());
        img[40..44].copy_from_slice(&4u32.to_le_bytes());

        let tmp_dir = std::env::temp_dir();
        let clean_path = tmp_dir.join(format!("pr-boot-clean-{}.img", std::process::id()));
        fs::write(&clean_path, &img).expect("write clean image");
        let clean_res = inspect_boot_device(&clean_path, img.len() as u64).expect("inspect clean");
        let _ = fs::remove_file(&clean_path);
        assert_eq!(clean_res, BootInspect::UNPATCHED);

        let mut cfg = PatchConfig::placeholder();
        cfg.entry_id = 12;
        cfg.fast_fail_key = 0x1122_3344_5566_7788;
        cfg.verify_key = [0xAB; 32];
        cfg.set_stub_fingerprint(0x0123_4567_89ab_cdef);
        cfg.set_payload_version(4);
        cfg.seal();
        // Place config straddling the 1 MiB chunk boundary inside the kernel payload.
        let at = 4096 + 1024 * 1024 - 100;
        img[at..at + shared_abi::SIZE].copy_from_slice(&cfg.to_bytes());

        let patched_path = tmp_dir.join(format!("pr-boot-patched-{}.img", std::process::id()));
        fs::write(&patched_path, &img).expect("write patched image");
        let patched_res =
            inspect_boot_device(&patched_path, img.len() as u64).expect("inspect patched");
        let _ = fs::remove_file(&patched_path);
        assert!(
            patched_res.is_patched,
            "must detect sealed PatchConfig across chunk boundary"
        );
        assert_eq!(patched_res.entry_id, Some(12));
        assert_eq!(patched_res.stub_fp, Some(0x0123_4567_89ab_cdef));
        assert_eq!(patched_res.payload_version, Some(4));
    }

    #[test]
    fn restore_uses_default_metadata_only_for_default_backup_and_requires_hash_for_custom() {
        let dir = std::env::temp_dir().join(format!("pr-restore-sha-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let default_img = dir.join("stock_boot.img");
        let default_json = dir.join("stock_boot.json");
        let custom_img = dir.join("custom_boot.img");
        let custom_json = dir.join("custom_boot.img.json");
        let default_sha = "a".repeat(64);
        let custom_sha = "b".repeat(64);
        fs::write(&default_img, b"default").unwrap();
        fs::write(&custom_img, b"custom").unwrap();
        fs::write(&default_json, format!("{{\"sha256\":\"{default_sha}\"}}\n")).unwrap();

        // 1. Default backup uses its own metadata.
        let (src, sha) =
            resolve_restore_source_and_sha(&default_img, &default_json, None, None).unwrap();
        assert_eq!(src, default_img);
        assert_eq!(sha, default_sha);

        // 2. Default backup with corrupt metadata is rejected (no silent degradation).
        fs::write(&default_json, "not-json").unwrap();
        assert!(resolve_restore_source_and_sha(&default_img, &default_json, None, None).is_err());

        // 3. Custom backup never borrows default metadata; with --expect-sha256 it works.
        let (src, sha) = resolve_restore_source_and_sha(
            &default_img,
            &default_json,
            Some(custom_img.to_str().unwrap()),
            Some(&custom_sha),
        )
        .unwrap();
        assert_eq!(src, custom_img);
        assert_eq!(sha, custom_sha);

        // 4. Custom backup without --expect-sha256 or sidecar is rejected.
        assert!(resolve_restore_source_and_sha(
            &default_img,
            &default_json,
            Some(custom_img.to_str().unwrap()),
            None,
        )
        .is_err());

        // 5. Custom backup accepts a valid path-bound sidecar and ignores default metadata.
        fs::write(&custom_json, format!("{{\"sha256\":\"{custom_sha}\"}}\n")).unwrap();
        let (src, sha) = resolve_restore_source_and_sha(
            &default_img,
            &default_json,
            Some(custom_img.to_str().unwrap()),
            None,
        )
        .unwrap();
        assert_eq!(src, custom_img);
        assert_eq!(sha, custom_sha);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_ksu_backup_rejects_sha1_mismatch_even_with_valid_boot_header() {
        let dir = std::env::temp_dir().join(format!("pr-ksu-sha1-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Valid v4 boot image header + non-empty ramdisk.
        let mut img = vec![0u8; 8192];
        img[0..8].copy_from_slice(b"ANDROID!");
        img[8..12].copy_from_slice(&0u32.to_le_bytes());
        img[12..16].copy_from_slice(&4096u32.to_le_bytes());
        img[20..24].copy_from_slice(&1584u32.to_le_bytes());
        img[40..44].copy_from_slice(&4u32.to_le_bytes());
        let candidate = dir.join("ksu_backup_candidate");
        fs::write(&candidate, &img).unwrap();
        let out = dir.join("out.img");

        // Wrong SHA-1 must reject and not produce output.
        let wrong = "0".repeat(40);
        let res = validate_and_copy_ksu_backup(&candidate, &wrong, &out, None, None).unwrap();
        assert!(res.is_none());
        assert!(!out.exists());

        // Exact SHA-1 must succeed and copy identical bytes.
        let real = crate::sha1::sha1_hex(&img);
        let res = validate_and_copy_ksu_backup(&candidate, &real, &out, None, None)
            .unwrap()
            .expect("matching sha1 must copy");
        assert_eq!(res.0, img.len() as u64);
        assert_eq!(fs::read(&out).unwrap(), img);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strip_selinux_mcs_drops_categories_and_handles_fallback() {
        assert_eq!(
            strip_selinux_mcs(b"u:object_r:keystore_data_file:s0:c123,c456\0"),
            b"u:object_r:keystore_data_file:s0\0"
        );
        assert_eq!(strip_selinux_mcs(b"u:r:keystore:s0"), b"u:r:keystore:s0\0");
        assert_eq!(
            strip_selinux_mcs(b""),
            b"u:object_r:keystore_data_file:s0\0"
        );
        assert_eq!(
            strip_selinux_mcs(b"garbage-no-level"),
            b"u:object_r:keystore_data_file:s0\0"
        );
        let mcs = b"u:object_r:keystore_data_file:s0:c1,c2\0";
        assert_ne!(normalize_raw_selinux_xattr(mcs), strip_selinux_mcs(mcs));
        assert_eq!(
            normalize_raw_selinux_xattr(mcs),
            b"u:object_r:keystore_data_file:s0:c1,c2\0"
        );
    }

    #[test]
    fn repair_keystore_dir_at_handles_missing_root_owned_and_selective_entries() {
        let base = std::env::temp_dir().join(format!(
            "pr-ks-repair-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let missing = base.join("missing");
        let rep_missing = repair_keystore_dir_at(&missing, None).unwrap();
        assert_eq!(rep_missing, KeystoreRepairReport::default());

        let ks_dir = base.join("keystore");
        fs::create_dir_all(&ks_dir).unwrap();
        fs::write(ks_dir.join("persistent.sqlite"), b"db").unwrap();
        fs::write(ks_dir.join("persistent.sqlite-wal"), b"wal").unwrap();
        fs::write(ks_dir.join("other.sqlite"), b"other").unwrap();

        // Root-owned directory (default on host): must skip without touching anything.
        let rep_root = repair_keystore_dir_at(&ks_dir, Some((0, 0))).unwrap();
        assert_eq!(rep_root, KeystoreRepairReport::default());

        // Override to keystore owner: must visit only persistent/perboot SQLite regular files.
        let rep_ks = repair_keystore_dir_at(&ks_dir, Some((1017, 1017))).unwrap();
        assert_eq!(rep_ks.checked, 2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            fs::set_permissions(
                ks_dir.join("persistent.sqlite"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            let st = fs::metadata(ks_dir.join("persistent.sqlite")).unwrap();
            let target_uid = st.uid();
            let target_gid = st.gid();
            let rep2 = repair_keystore_dir_at(&ks_dir, Some((target_uid, target_gid))).unwrap();
            assert!(rep2.checked >= 2);
            assert_eq!(rep2.repaired_mode, 0);
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn validate_stock_boot_image_rejects_patched_and_accepts_stock() {
        let dir = std::env::temp_dir().join(format!("pr-stock-val-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut img = vec![0u8; 8192];
        img[0..8].copy_from_slice(b"ANDROID!");
        img[8..12].copy_from_slice(&2048u32.to_le_bytes());
        img[12..16].copy_from_slice(&0u32.to_le_bytes());
        img[20..24].copy_from_slice(&1584u32.to_le_bytes());
        img[40..44].copy_from_slice(&4u32.to_le_bytes());

        let stock_path = dir.join("stock.img");
        fs::write(&stock_path, &img).unwrap();
        validate_stock_boot_image(&stock_path).expect("unpatched image must pass");

        // Embed an active PatchConfig inside kernel payload (starting at offset 4096).
        let mut cfg = PatchConfig::placeholder();
        cfg.entry_id = 7;
        cfg.fast_fail_key = 0x1234_5678_9abc_def0;
        cfg.verify_key = [0x5A; 32];
        cfg.seal();
        img[4096 + 64..4096 + 64 + shared_abi::SIZE].copy_from_slice(&cfg.to_bytes());
        let patched_path = dir.join("patched.img");
        fs::write(&patched_path, &img).unwrap();
        let err = validate_stock_boot_image(&patched_path).unwrap_err();
        assert!(
            err.contains("PhaseRoot-patched"),
            "expected patched rejection, got: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_state_dir_safely_refuses_system_roots_and_removes_phaseroot_dir() {
        assert!(remove_state_dir_safely(Path::new("/")).is_err());
        assert!(remove_state_dir_safely(Path::new("/data/adb")).is_err());
        assert!(remove_state_dir_safely(Path::new("/data/local/tmp")).is_err());
        assert!(remove_state_dir_safely(Path::new("/system")).is_err());
        assert!(remove_state_dir_safely(Path::new("relative/path")).is_err());

        let dir = std::env::temp_dir().join(format!("pr-uninst-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("phaseroot").join("keys")).unwrap();
        fs::write(dir.join("phaseroot").join("policy.json"), "{}").unwrap();
        assert!(remove_state_dir_safely(&dir.join("phaseroot")).unwrap());
        assert!(!dir.join("phaseroot").exists());
        assert!(!remove_state_dir_safely(&dir.join("phaseroot")).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn repair_keystore_dir_at_recurses_into_user_subdirs() {
        let base = std::env::temp_dir().join(format!("pr-ks-user-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ks_dir = base.join("keystore");
        let user0 = ks_dir.join("user_0");
        fs::create_dir_all(&user0).unwrap();
        fs::write(ks_dir.join("persistent.sqlite"), b"db").unwrap();
        fs::write(ks_dir.join("persistent.sqlite-wal"), b"wal").unwrap();
        fs::write(user0.join("perboot.sqlite"), b"udb").unwrap();
        fs::write(user0.join(".masterkey"), b"mk").unwrap();
        fs::write(user0.join("1000_USRPKEY_test"), b"key").unwrap();

        let rep = repair_keystore_dir_at(&ks_dir, Some((1017, 1017))).unwrap();
        assert_eq!(
            rep.checked, 5,
            "must repair root persistent.sqlite, persistent.sqlite-wal, user_0/perboot.sqlite, .masterkey, and key blob"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parse_reboot_mode_is_strictly_allowlisted() {
        assert_eq!(parse_reboot_mode(None), Ok(None));
        assert_eq!(parse_reboot_mode(Some("normal")), Ok(None));
        assert_eq!(parse_reboot_mode(Some("userspace")), Ok(Some("userspace")));
        assert_eq!(parse_reboot_mode(Some("recovery")), Ok(Some("recovery")));
        assert_eq!(
            parse_reboot_mode(Some("bootloader")),
            Ok(Some("bootloader"))
        );
        assert_eq!(parse_reboot_mode(Some("fastbootd")), Ok(Some("fastboot")));
        assert!(parse_reboot_mode(Some("sideload")).is_err());
        assert!(parse_reboot_mode(Some(";reboot")).is_err());
    }

    fn make_test_patch_config(entry_id: u16) -> PatchConfig {
        let mut cfg = PatchConfig::placeholder();
        cfg.entry_id = entry_id;
        cfg.fast_fail_key = 0x1122_3344_5566_7788;
        cfg.verify_key = [0xAB; 32];
        cfg.set_stub_fingerprint(0x0123_4567_89ab_cdef);
        cfg.set_payload_version(4);
        cfg.seal();
        cfg
    }

    fn make_v4_boot_with_kernel(kernel: &[u8], page_aligned: bool) -> Vec<u8> {
        let hdr_len = 1584usize;
        let pad = if page_aligned { 4096 - hdr_len } else { 0 };
        let mut img = vec![0u8; hdr_len + pad];
        img[0..8].copy_from_slice(b"ANDROID!");
        img[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        img[20..24].copy_from_slice(&(hdr_len as u32).to_le_bytes());
        img[40..44].copy_from_slice(&4u32.to_le_bytes());
        img.extend_from_slice(kernel);
        if img.len() < 8192 {
            img.resize(8192, 0);
        }
        img
    }

    #[test]
    fn inspects_and_validates_compressed_and_tightly_packed_boot_images() {
        let dir = std::env::temp_dir().join(format!("pr-comp-boot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut plain_clean = vec![0u8; 8192];
        plain_clean[0x38..0x3C].copy_from_slice(b"ARMd");
        let mut plain_patched = plain_clean.clone();
        let cfg = make_test_patch_config(9);
        plain_patched[0x100..0x100 + shared_abi::SIZE].copy_from_slice(&cfg.to_bytes());

        for (label, comp) in [
            ("lz4-legacy", patch_engine::image::Compression::Lz4Legacy),
            ("gzip", patch_engine::image::Compression::Gzip),
            ("lz4-frame", patch_engine::image::Compression::Lz4Frame),
        ] {
            let k_clean = patch_engine::image::compress(&plain_clean, comp).unwrap();
            let k_patched = patch_engine::image::compress(&plain_patched, comp).unwrap();

            for page_aligned in [true, false] {
                let clean_img = make_v4_boot_with_kernel(&k_clean, page_aligned);
                let patched_img = make_v4_boot_with_kernel(&k_patched, page_aligned);
                let clean_path = dir.join(format!("clean_{label}_{page_aligned}.img"));
                let patched_path = dir.join(format!("patched_{label}_{page_aligned}.img"));
                fs::write(&clean_path, &clean_img).unwrap();
                fs::write(&patched_path, &patched_img).unwrap();

                let ins_clean = inspect_boot_device(&clean_path, clean_img.len() as u64)
                    .expect("inspect clean compressed");
                assert_eq!(ins_clean, BootInspect::UNPATCHED, "{label}/{page_aligned}");
                validate_stock_boot_image(&clean_path).expect("clean stock must pass");

                let ins_patched = inspect_boot_device(&patched_path, patched_img.len() as u64)
                    .expect("inspect patched compressed");
                assert!(ins_patched.is_patched, "{label}/{page_aligned}");
                assert_eq!(ins_patched.entry_id, Some(9));
                assert_eq!(ins_patched.stub_fp, Some(0x0123_4567_89ab_cdef));

                let mut f = File::open(&patched_path).unwrap();
                let found = find_patch_config_in_boot_reader(&mut f, patched_img.len() as u64)
                    .unwrap()
                    .expect("flash_verified reader must find PatchConfig");
                assert_eq!(found.entry_id, 9);

                let err = validate_stock_boot_image(&patched_path).unwrap_err();
                assert!(err.contains("PhaseRoot-patched"), "{label}: {err}");
            }
        }

        // zstd must fail closed rather than silently returning unpatched.
        let zstd_img = make_v4_boot_with_kernel(&[0x28, 0xB5, 0x2F, 0xFD, 0, 0, 0, 0], true);
        let zstd_path = dir.join("zstd.img");
        fs::write(&zstd_path, &zstd_img).unwrap();
        let err = inspect_boot_device(&zstd_path, zstd_img.len() as u64).unwrap_err();
        assert!(err.contains("zstd"), "expected zstd error, got: {err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_magisk_backup_extracts_clean_gzip_backup_and_rejects_patched_or_wrong_partition() {
        let dir = std::env::temp_dir().join(format!("pr-magisk-bk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mk_cpio = |entries: Vec<(&str, &[u8])>| -> Vec<u8> {
            let archive = patch_engine::CpioArchive {
                entries: entries
                    .into_iter()
                    .map(|(name, data)| patch_engine::CpioEntry {
                        ino: 1,
                        mode: 0o100755,
                        uid: 0,
                        gid: 0,
                        nlink: 1,
                        mtime: 0,
                        filesize: data.len() as u32,
                        devmajor: 0,
                        devminor: 0,
                        rdevmajor: 0,
                        rdevminor: 0,
                        name: name.as_bytes().to_vec(),
                        data: data.to_vec(),
                    })
                    .collect(),
            };
            archive.serialize()
        };

        let make_init_boot = |ramdisk: &[u8]| -> Vec<u8> {
            let mut img = vec![0u8; 4096];
            img[0..8].copy_from_slice(b"ANDROID!");
            img[8..12].copy_from_slice(&0u32.to_le_bytes());
            img[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
            img[20..24].copy_from_slice(&1584u32.to_le_bytes());
            img[40..44].copy_from_slice(&4u32.to_le_bytes());
            img.extend_from_slice(ramdisk);
            if img.len() < 8192 {
                img.resize(8192, 0);
            }
            img
        };

        // 1. Clean init_boot gzip backup extracts for InitBoot and rejects for Boot.
        let clean_init_raw = make_init_boot(&mk_cpio(vec![("init", b"STOCK_INIT")]));
        let clean_init_gz =
            patch_engine::image::compress(&clean_init_raw, patch_engine::image::Compression::Gzip)
                .unwrap();
        let clean_init_path = dir.join("magisk_backup_init.gz");
        fs::write(&clean_init_path, &clean_init_gz).unwrap();
        let out_init = dir.join("out_init.img");
        let extracted = validate_and_extract_magisk_backup(
            &clean_init_path,
            PartitionKind::InitBoot,
            &out_init,
            None,
            None,
        )
        .unwrap()
        .expect("clean init_boot backup must extract");
        assert_eq!(extracted.0, clean_init_raw.len() as u64);
        assert_eq!(fs::read(&out_init).unwrap(), clean_init_raw);

        let wrong_part = validate_and_extract_magisk_backup(
            &clean_init_path,
            PartitionKind::Boot,
            &dir.join("out_wrong.img"),
            None,
            None,
        )
        .unwrap();
        assert!(wrong_part.is_none());

        // 2. Magisk-patched init_boot backup must be rejected.
        let patched_init_raw = make_init_boot(&mk_cpio(vec![
            ("init", b"MAGISKINIT"),
            (".backup/.magisk", b"KEEPVERITY=true\n"),
        ]));
        let patched_init_gz = patch_engine::image::compress(
            &patched_init_raw,
            patch_engine::image::Compression::Gzip,
        )
        .unwrap();
        let patched_init_path = dir.join("magisk_backup_patched.gz");
        fs::write(&patched_init_path, &patched_init_gz).unwrap();
        assert!(validate_and_extract_magisk_backup(
            &patched_init_path,
            PartitionKind::InitBoot,
            &dir.join("out_patched.img"),
            None,
            None,
        )
        .unwrap()
        .is_none());

        // 3. Clean boot gzip backup extracts for Boot.
        let mut kernel = vec![0u8; 4096];
        kernel[0x38..0x3C].copy_from_slice(b"ARMd");
        let clean_boot_raw = make_v4_boot_with_kernel(&kernel, true);
        let clean_boot_gz =
            patch_engine::image::compress(&clean_boot_raw, patch_engine::image::Compression::Gzip)
                .unwrap();
        let clean_boot_path = dir.join("magisk_backup_boot.gz");
        fs::write(&clean_boot_path, &clean_boot_gz).unwrap();
        let out_boot = dir.join("out_boot.img");
        let extracted_boot = validate_and_extract_magisk_backup(
            &clean_boot_path,
            PartitionKind::Boot,
            &out_boot,
            None,
            None,
        )
        .unwrap()
        .expect("clean boot backup must extract");
        assert_eq!(extracted_boot.0, clean_boot_raw.len() as u64);

        let _ = fs::remove_dir_all(&dir);
    }
}
