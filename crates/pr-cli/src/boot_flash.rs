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
        && !Path::new(&format!("/dev/block/by-name/boot{slot}")).exists()
        && Path::new("/dev/block/by-name/boot").exists()
    {
        return String::new();
    }
    slot
}

/// Returns the partition path `/dev/block/by-name/<base><slot>`.
pub fn resolve_partition(base: &str, slot: &str) -> PathBuf {
    PathBuf::from(format!("/dev/block/by-name/{base}{slot}"))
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

fn find_patch_config(data: &[u8]) -> Option<(usize, PatchConfig)> {
    let magic = shared_abi::MAGIC.to_le_bytes();
    let size = shared_abi::SIZE;
    let mut at = 0usize;
    while at + size <= data.len() {
        if data[at..at + 4] == magic {
            if let Ok(cfg) = PatchConfig::from_bytes(&data[at..at + size]) {
                return Some((at, cfg));
            }
        }
        at += 4;
    }
    None
}

/// Streaming inspection result for the `boot` block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BootInspect {
    is_patched: bool,
    entry_id: Option<u32>,
    kdf_profile: Option<u8>,
    stub_fp: Option<u64>,
    payload_version: Option<u16>,
}

impl BootInspect {
    const UNPATCHED: Self = Self {
        is_patched: false,
        entry_id: None,
        kdf_profile: None,
        stub_fp: None,
        payload_version: None,
    };
}

/// Streaming inspection of the `boot` block device: validates the Android boot header and scans the
/// kernel payload in bounded chunks (with a `shared_abi::SIZE` overlap window) for a sealed
/// `PatchConfig` whose `fast_fail_key != 0`.
fn inspect_boot_device(dev_path: &Path, part_size: u64) -> Result<BootInspect, String> {
    let mut f = File::open(dev_path).map_err(|e| format!("open {}: {e}", dev_path.display()))?;
    let head_len = 4096usize.min(part_size as usize);
    let mut head = vec![0u8; head_len];
    f.read_exact(&mut head)
        .map_err(|e| format!("read header {}: {e}", dev_path.display()))?;
    let (_version, kernel_size, _ramdisk_size) = parse_boot_header(&head)?;
    if kernel_size == 0 {
        return Ok(BootInspect::UNPATCHED);
    }
    let scan_end = (4096u64.saturating_add(kernel_size as u64)).min(part_size);
    if scan_end <= 4096 {
        return Ok(BootInspect::UNPATCHED);
    }
    f.seek(SeekFrom::Start(4096))
        .map_err(|e| format!("seek {}: {e}", dev_path.display()))?;
    let chunk_cap = 1024usize * 1024;
    let cfg_size = shared_abi::SIZE;
    let mut carry: Vec<u8> = Vec::new();
    let mut remaining = scan_end - 4096;
    while remaining > 0 {
        let want = remaining.min(chunk_cap as u64) as usize;
        let old_len = carry.len();
        carry.resize(old_len + want, 0u8);
        f.read_exact(&mut carry[old_len..])
            .map_err(|e| format!("read kernel payload {}: {e}", dev_path.display()))?;
        if let Some((_, cfg)) = find_patch_config(&carry) {
            if cfg.fast_fail_key != 0 {
                let fp = cfg.stub_fingerprint();
                let pv = cfg.payload_version();
                return Ok(BootInspect {
                    is_patched: true,
                    entry_id: Some(cfg.entry_id as u32),
                    kdf_profile: Some(cfg.kdf_profile()),
                    stub_fp: (fp != 0).then_some(fp),
                    payload_version: (pv != 0).then_some(pv),
                });
            }
        }
        if carry.len() > cfg_size {
            let keep_from = carry.len() - cfg_size;
            carry.drain(..keep_from);
        }
        remaining -= want as u64;
    }
    Ok(BootInspect::UNPATCHED)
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
    let (is_patched, patched_state, inspect_error, entry_id, kdf, stub_fp, payload_version) =
        match inspected_result {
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
            ),
            Err(err) => (
                "null",
                "unknown",
                err.clone(),
                None,
                None,
                String::new(),
                None,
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
        "{{\"slot\":\"{}\",\"slot_suffix\":\"{}\",\"device\":\"{}\",\"partition_bytes\":{},\"patched\":{},\"patched_state\":\"{}\",\"inspect_error\":\"{}\",\"entry_id\":{},\"kdf_profile\":{},\"stub_fp\":\"{}\",\"payload_version\":{},\"sha256\":\"{}\",\"has_stock_backup\":{},\"backup_path\":\"{}\",\"backup_sha256\":\"{}\",\"has_init_boot\":{},\"init_boot_device\":\"{}\",\"init_boot_bytes\":{}}}",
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
                    let mut whole = Vec::with_capacity(file_len as usize);
                    reader
                        .seek(SeekFrom::Start(0))
                        .map_err(|e| format!("seek: {e}"))?;
                    reader
                        .read_to_end(&mut whole)
                        .map_err(|e| format!("read whole image: {e}"))?;
                    let (_, cfg) = find_patch_config(&whole).ok_or(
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
    let candidate = PathBuf::from(format!("/data/adb/ksu/ksu_backup_{cleaned}"));
    if !candidate.is_file() {
        println!("{{\"found\":false}}");
        return Ok(());
    }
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
}
