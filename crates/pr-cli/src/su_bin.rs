// SPDX-License-Identifier: GPL-2.0-only
//! `pr-su`: Minimal standalone static `su` binary backed by PhaseRoot `PHASE_SU = 3`.
//!
//! `SU_CONFIG` holds a patchable 24-byte slot (`magic = "PRSU0001"`, `sys_nr`, `fast_fail_key`).
//! Knowing `(sys_nr, fast_fail_key)` grants zero privilege by itself: the kernel stub's `PHASE_SU`
//! path strictly checks `State::is_uid_allowed(current_uid)` and returns `-EPERM` unless the
//! Manager explicitly authorized this UID via `SetPolicyUid (0x4B08)`.

use std::env;
#[cfg(unix)]
use std::fs;

#[cfg(unix)]
#[path = "sha256.rs"]
#[allow(dead_code)]
mod sha256;

// Shares the same policy parser as other CLI subcommands (pure std, no extra dependencies).
#[cfg(unix)]
#[path = "policy.rs"]
#[allow(dead_code)]
mod policy;
#[cfg(unix)]
use std::path::Path;
use std::process::{Command, ExitCode};

const CONFIG_MAGIC: [u8; 8] = *b"PRSU0001";
#[cfg(unix)]
const SU_TARGET_PATH: &str = "/product/bin/su";
#[cfg(unix)]
fn su_backup_path() -> &'static str {
    static C: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        dp(&[
            117, 62, 59, 46, 59, 117, 59, 62, 56, 117, 42, 50, 59, 41, 63, 40, 53, 53, 46, 117, 56,
            51, 52, 117, 41, 47,
        ])
    })
    .as_str()
}
#[cfg(unix)]
/// Runtime `su` staging path: must be **reachable by the caller**.
///
/// Any path under `/data/adb` is unreachable to non-root callers—SELinux denies shell and app domains
/// search access to `adb_data_file`, and relaxing DAC to 0711 does not help (tested: uid 2000 still gets Permission denied).
/// The kernel `filename_lookup` hook redirects `/product/bin/su` here, so the staging path must be
/// executable via `execve` by callers, or root granting fails completely.
#[cfg(unix)]
#[cfg(unix)]
fn su_runtime_path() -> &'static str {
    static C: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        dp(&[
            117, 62, 59, 46, 59, 117, 54, 53, 57, 59, 54, 117, 46, 55, 42, 117, 116, 42, 40, 5, 41,
            47,
        ])
    })
    .as_str()
}
#[cfg(unix)]
fn policy_path() -> &'static str {
    static C: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        dp(&[
            117, 62, 59, 46, 59, 117, 59, 62, 56, 117, 42, 50, 59, 41, 63, 40, 53, 53, 46, 117, 42,
            53, 54, 51, 57, 35, 116, 48, 41, 53, 52,
        ])
    })
    .as_str()
}
#[cfg(unix)]
const SYS_KILL: usize = 129;
#[cfg(unix)]
const SYS_GETPID: usize = 172;
#[cfg(unix)]
const SYS_GETPGID: usize = 155;
#[cfg(unix)]
const SYS_CLOSE: usize = 57;
#[cfg(unix)]
const SYS_PIDFD_OPEN: usize = 434;
#[cfg(unix)]
const SYS_PIDFD_SEND_SIGNAL: usize = 424;
#[cfg(unix)]
const SYS_CAPSET: usize = 91;
#[cfg(unix)]
const SYS_PRCTL: usize = 167;
#[cfg(unix)]
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
#[cfg(unix)]
const PR_SET_PDEATHSIG: usize = 1;
#[cfg(unix)]
const PR_CAPBSET_DROP: usize = 24;
#[cfg(unix)]
const PR_CAP_AMBIENT: usize = 47;
#[cfg(unix)]
const PR_CAP_AMBIENT_CLEAR_ALL: usize = 4;
#[cfg(unix)]
fn revoke_log_path() -> &'static str {
    static C: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        dp(&[
            117, 62, 59, 46, 59, 117, 59, 62, 56, 117, 42, 50, 59, 41, 63, 40, 53, 53, 46, 117, 40,
            63, 44, 53, 49, 63, 116, 54, 53, 61,
        ])
    })
    .as_str()
}
#[cfg(unix)]
const SYS_SETXATTR: usize = 5;
#[cfg(unix)]
const SELINUX_SU_LABEL: &[u8] = b"u:object_r:system_file:s0\0";

#[repr(C, align(8))]
struct SuConfig {
    magic: [u8; 8],
    sys_nr: u64,
    fast_fail_key: u64,
    /// User public key (65-byte uncompressed SEC1, public data).
    ///
    /// Embedded directly **inside the binary** instead of read from a file: the entry runs in the app domain
    /// and cannot read `/data/adb`; the public key is non-secret, so embedding it at install time is simplest and most reliable.
    pubkey: [u8; 65],
    /// Actual public key length (0 means unconfigured -> gate disabled).
    pubkey_len: u32,
}

#[used]
#[no_mangle]
static SU_CONFIG: SuConfig = SuConfig {
    magic: CONFIG_MAGIC,
    sys_nr: 0,
    fast_fail_key: 0,
    pubkey: [0u8; 65],
    pubkey_len: 0,
};

#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn raw_syscall6(
    nr: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> isize {
    let ret: isize;
    core::arch::asm!(
        "svc #0",
        in("x8") nr,
        inlateout("x0") a0 as isize => ret,
        in("x1") a1,
        in("x2") a2,
        in("x3") a3,
        in("x4") a4,
        in("x5") a5,
        options(nostack)
    );
    ret
}

#[cfg(not(target_arch = "aarch64"))]
#[allow(dead_code)]
unsafe fn raw_syscall6(
    _nr: usize,
    _a0: usize,
    _a1: usize,
    _a2: usize,
    _a3: usize,
    _a4: usize,
    _a5: usize,
) -> isize {
    -38
}

#[allow(dead_code)]
fn read_config() -> (u64, u64) {
    let ptr = &raw const SU_CONFIG;
    // SAFETY: `SU_CONFIG` is a valid static; volatile reads prevent LLVM constant folding.
    unsafe {
        let nr = core::ptr::read_volatile(&(*ptr).sys_nr);
        let key = core::ptr::read_volatile(&(*ptr).fast_fail_key);
        (nr, key)
    }
}

/// Decodes paths at runtime so directory names do not appear directly in `strings | grep`.
///
/// Not cryptographic protection (the binary can still be analyzed), merely raises the bar against
/// naive root-detection heuristics so common grep/strings rules do not match plaintext paths at a glance.
fn dp(encoded: &[u8]) -> String {
    encoded
        .iter()
        .map(|b| (b ^ 0x5A) as char)
        .collect::<String>()
}
#[allow(dead_code)]
fn current_uid() -> u32 {
    unsafe {
        raw_syscall6(174 /* SYS_GETUID */, 0, 0, 0, 0, 0, 0) as u32
    }
}

#[allow(dead_code)]
fn current_euid() -> u32 {
    unsafe {
        raw_syscall6(175 /* SYS_GETEUID */, 0, 0, 0, 0, 0, 0) as u32
    }
}

#[cfg(unix)]
fn normalize_elevated_selinux_domain() {
    if current_euid() != 0 {
        return;
    }
    let Ok(cur) = fs::read_to_string("/proc/self/attr/current") else {
        return;
    };
    let cur = cur.trim_end_matches('\0').trim();
    let dirty = cur.starts_with("u:r:untrusted_app")
        || cur.starts_with("u:r:priv_app")
        || cur.starts_with("u:r:isolated_app")
        || cur.contains(":s0:c");
    if dirty {
        let _ = fs::write("/proc/self/attr/current", b"u:r:shell:s0\0");
    }
}

#[cfg(unix)]
fn escape_process_cgroups_and_lifecycle() {
    let pid = std::process::id().to_string();
    for path in [
        "/sys/fs/cgroup/cgroup.procs",
        "/dev/freezer/cgroup.procs",
        "/dev/cpuset/cgroup.procs",
        "/dev/cpuctl/cgroup.procs",
        "/dev/blkio/cgroup.procs",
        "/dev/memcg/cgroup.procs",
    ] {
        let _ = fs::write(path, &pid);
    }
    let _ = unsafe { raw_syscall6(SYS_PRCTL, PR_SET_PDEATHSIG, 0, 0, 0, 0, 0) };
    let _ = fs::write("/proc/self/oom_score_adj", "0");
}

#[cfg(unix)]
fn enter_mount_master() -> bool {
    use std::fs::File;
    use std::os::unix::io::AsRawFd;
    if let Ok(f) = File::open("/proc/1/ns/mnt") {
        // SYS_SETNS = 268 on aarch64, CLONE_NEWNS = 0x0002_0000
        let rc = unsafe { raw_syscall6(268, f.as_raw_fd() as usize, 0x0002_0000, 0, 0, 0, 0) };
        rc == 0
    } else {
        false
    }
}

#[cfg(not(unix))]
fn enter_mount_master() -> bool {
    false
}

#[cfg(unix)]
fn sys_umount2(target: &str, flags: usize) -> isize {
    let mut t = target.as_bytes().to_vec();
    t.push(0);
    // SYS_UMOUNT2 = 39 on aarch64
    unsafe { raw_syscall6(39, t.as_ptr() as usize, flags, 0, 0, 0, 0) }
}

#[cfg(unix)]
fn sys_setxattr(path: &str, name: &[u8], value: &[u8]) -> isize {
    let mut p = path.as_bytes().to_vec();
    p.push(0);
    // SYS_SETXATTR = 5 on aarch64
    unsafe {
        raw_syscall6(
            SYS_SETXATTR,
            p.as_ptr() as usize,
            name.as_ptr() as usize,
            value.as_ptr() as usize,
            value.len(),
            0,
            0,
        )
    }
}

#[cfg(unix)]
fn cleanup_legacy_su_overlay() {
    if let Ok(mi) = fs::read_to_string("/proc/self/mountinfo") {
        let mut mounted_product_bin = false;
        let mut mounted_stage = false;
        for line in mi.lines() {
            let mut cols = line.split_whitespace();
            let mp = cols.nth(4).unwrap_or("");
            if mp == "/product/bin" {
                mounted_product_bin = true;
            } else if mp
                == dp(&[
                    117, 62, 63, 44, 117, 116, 42, 40, 5, 41, 47, 5, 41, 46, 59, 61, 63,
                ])
            {
                mounted_stage = true;
            }
        }
        if mounted_product_bin {
            let _ = sys_umount2("/product/bin", 2 /* MNT_DETACH */);
        }
        if mounted_stage {
            let stage_path = dp(&[
                117, 62, 63, 44, 117, 116, 42, 40, 5, 41, 47, 5, 41, 46, 59, 61, 63,
            ]);
            let _ = sys_umount2(&stage_path, 2 /* MNT_DETACH */);
        }
    }
    let stage_buf = dp(&[
        117, 62, 63, 44, 117, 116, 42, 40, 5, 41, 47, 5, 41, 46, 59, 61, 63,
    ]);
    let stage = Path::new(&stage_buf);
    if stage.exists() {
        let _ = fs::remove_dir_all(stage);
    }
}

#[cfg(unix)]
fn find_config_slot(buf: &[u8]) -> Option<usize> {
    // Compare via XOR mask so the literal "PRSU0001" bytes only exist in `SU_CONFIG`.
    const MASKED: [u8; 8] = [
        b'P' ^ 0x5A,
        b'R' ^ 0x5A,
        b'S' ^ 0x5A,
        b'U' ^ 0x5A,
        b'0' ^ 0x5A,
        b'0' ^ 0x5A,
        b'0' ^ 0x5A,
        b'1' ^ 0x5A,
    ];
    let mut hit = None;
    let mut i = 0usize;
    while i + 24 <= buf.len() {
        let mut ok = true;
        for (j, &m) in MASKED.iter().enumerate() {
            if (buf[i + j] ^ 0x5A) != m {
                ok = false;
                break;
            }
        }
        if ok {
            if hit.is_some() {
                return None;
            }
            hit = Some(i);
            i += 8;
        } else {
            i += 1;
        }
    }
    hit
}

/// Whether a `SuConfig` record starting at `off` fits in a binary of `len` bytes.
#[cfg(unix)]
fn config_slot_fits(off: usize, len: usize) -> bool {
    off.checked_add(core::mem::size_of::<SuConfig>())
        .is_some_and(|end| end <= len)
}

#[cfg(unix)]
fn parse_u64_auto(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if let Ok(v) = s.parse::<u64>() {
        Some(v)
    } else if let Ok(v) = s.parse::<i64>() {
        Some(v as u64)
    } else {
        None
    }
}

#[cfg(unix)]
#[allow(dead_code)]
fn sys_getxattr(path: &str, name: &[u8], buf: &mut [u8]) -> isize {
    let mut p = path.as_bytes().to_vec();
    p.push(0);
    // SYS_GETXATTR = 8 on aarch64
    unsafe {
        raw_syscall6(
            8,
            p.as_ptr() as usize,
            name.as_ptr() as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
            0,
            0,
        )
    }
}

#[cfg(unix)]
fn set_mode_0755(path: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod {path}: {e}"))
}

#[cfg(unix)]
fn set_selinux_su_label(path: &str) -> Result<(), String> {
    let rc = sys_setxattr(path, b"security.selinux\0", SELINUX_SU_LABEL);
    if rc != 0 {
        return Err(format!("setxattr {path}: rc={rc}"));
    }
    Ok(())
}

#[cfg(unix)]
fn sys_fgetxattr(fd: i32, name: &[u8], buf: &mut [u8]) -> isize {
    unsafe {
        raw_syscall6(
            10,
            fd as usize,
            name.as_ptr() as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
            0,
            0,
        )
    }
}

#[cfg(unix)]
fn sys_fsetxattr(fd: i32, name: &[u8], val: &[u8]) -> isize {
    unsafe {
        raw_syscall6(
            7,
            fd as usize,
            name.as_ptr() as usize,
            val.as_ptr() as usize,
            val.len(),
            0,
            0,
        )
    }
}

#[cfg(unix)]
fn random_tmp_suffix() -> String {
    let mut buf = [0u8; 8];
    if getrandom::getrandom(&mut buf).is_ok() {
        return buf.iter().map(|b| format!("{b:02x}")).collect();
    }
    format!("{:x}{:x}", std::process::id(), rand_nanos())
}

#[cfg(unix)]
fn rand_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[cfg(unix)]
fn verify_artifact_fd(f: &mut fs::File, path: &str, expected: &[u8]) -> Result<(), String> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;
    let meta = f.metadata().map_err(|e| format!("fstat {path}: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("{path}: not a regular file"));
    }
    if meta.uid() != 0 {
        return Err(format!("{path}: owner uid={} (expected 0)", meta.uid()));
    }
    if meta.mode() & 0o777 != 0o755 {
        return Err(format!(
            "{path}: mode={:o} (expected 755)",
            meta.mode() & 0o777
        ));
    }
    let mut actual = Vec::new();
    f.read_to_end(&mut actual)
        .map_err(|e| format!("read {path}: {e}"))?;
    if actual != expected {
        return Err(format!("{path}: content mismatch"));
    }
    let mut buf = [0u8; 64];
    let n = sys_fgetxattr(f.as_raw_fd(), b"security.selinux\0", &mut buf);
    if n <= 0 {
        return Err(format!("{path}: fgetxattr rc={n}"));
    }
    let raw = &buf[..n as usize];
    let label = raw.strip_suffix(&[0]).unwrap_or(raw);
    let want = SELINUX_SU_LABEL
        .strip_suffix(&[0])
        .unwrap_or(SELINUX_SU_LABEL);
    if label != want {
        return Err(format!(
            "{path}: label mismatch: {}",
            String::from_utf8_lossy(label)
        ));
    }
    Ok(())
}

/// Verifies a path item-by-item: owner, permissions, content, and SELinux label must all match expectations.
///
/// This file participates in privileged entry execution, so "looks like it exists" is never enough:
/// any mismatch must fail explicitly and prevent the caller from entering the ready state.
/// Metadata, content, and label are all read from the **same path**.
#[cfg(unix)]
fn verify_artifact(path: &str, expected: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open {path}: {e}"))?;
    verify_artifact_fd(&mut f, path, expected)
}

#[cfg(unix)]
fn verify_runtime_target(expected: &[u8]) -> Result<(), String> {
    verify_artifact(su_runtime_path(), expected)
}

#[cfg(unix)]
fn sidecar_path() -> String {
    format!("{}.fingerprint", su_runtime_path())
}

/// Writes the sidecar fingerprint via **temp file + rename**, then immediately verifies all reuse criteria.
///
/// Mode 0600 only constrains newly created files; an existing file might have looser permissions or not be a regular file,
/// so write an exclusive temp file, verify it, atomically replace, and re-verify.
#[cfg(unix)]
fn write_sidecar(bin: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::os::unix::io::AsRawFd;
    let path = sidecar_path();
    let tmp = format!("{path}.{}.tmp", random_tmp_suffix());
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = opts.open(&tmp).map_err(|e| format!("create {tmp}: {e}"))?;
        f.write_all(artifact_fingerprint(bin).as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("write {tmp}: {e}"))?;
        if unsafe { libc::fchmod(f.as_raw_fd(), 0o600) } != 0 {
            return Err(format!("fchmod {tmp}: {}", std::io::Error::last_os_error()));
        }
        let meta = f.metadata().map_err(|e| format!("fstat {tmp}: {e}"))?;
        if !meta.file_type().is_file() || meta.uid() != 0 || (meta.mode() & 0o777) != 0o600 {
            return Err(format!("untrusted sidecar temp {tmp}"));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            let _ = fs::remove_file(&tmp);
            return Err(format!("refusing to replace symlink: {path}"));
        }
    }
    fs::rename(&tmp, &path).map_err(|e| format!("rename -> {path}: {e}"))?;
    if !sidecar_verified() {
        return Err(format!("sidecar verification failed after publish: {path}"));
    }
    Ok(())
}

/// Enforces mode 0600 on the sidecar file.
#[cfg(unix)]
#[allow(dead_code)]
fn set_sidecar_mode(path: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod {path}: {e}"))
}

/// Single-file sidecar validation (reused before and after write): regular file + root-owned + mode 0600.
#[cfg(unix)]
#[allow(dead_code)]
fn verify_sidecar_at(path: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {path}: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("{path}: not a regular file"));
    }
    if meta.uid() != 0 {
        return Err(format!("{path}: owner uid={} (expected 0)", meta.uid()));
    }
    if meta.mode() & 0o777 != 0o600 {
        return Err(format!(
            "{path}: mode={:o} (expected 600)",
            meta.mode() & 0o777
        ));
    }
    Ok(())
}

/// Validates the sidecar itself: must be a root-owned regular file with mode 0600 and not a symlink.
#[cfg(unix)]
fn sidecar_verified() -> bool {
    use std::os::unix::fs::MetadataExt;
    let path = sidecar_path();
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(_) => return false,
    };
    if !meta.file_type().is_file() {
        return false;
    }
    if meta.uid() != 0 {
        return false;
    }
    if meta.mode() & 0o777 != 0o600 {
        return false;
    }
    true
}

/// Reads the sidecar fingerprint; returns `None` if missing or unreadable (caller must rewrite and verify).
#[cfg(unix)]
fn read_sidecar() -> Option<String> {
    fs::read_to_string(sidecar_path())
        .ok()
        .map(|s| s.trim().to_string())
}

/// Artifact provenance binding: records the length and content fingerprint of the runtime entry binary
/// so the next preparation must match the current APK-bundled artifact rather than reusing a stale backup.
#[cfg(unix)]
fn artifact_fingerprint(bin: &[u8]) -> String {
    format!("len={} sha256={}", bin.len(), sha256::sha256_hex(bin))
}

/// Writes the runtime entry binary: creates temp file with `create_new` (never opening or truncating an existing file),
/// **verifies every check on the temp file first, publishes via rename, and re-verifies after publish**.
#[cfg(unix)]
fn repair_runtime_target(bin: &[u8]) -> Result<(), String> {
    use std::io::{Seek, SeekFrom, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let tmp = format!("{}.{}.tmp", su_runtime_path(), random_tmp_suffix());
    {
        let mut opts = fs::OpenOptions::new();
        opts.read(true)
            .write(true)
            .create_new(true)
            .mode(0o755)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = opts
            .open(&tmp)
            .map_err(|e| format!("create_new {tmp}: {e}"))?;
        if let Err(e) = f.write_all(bin).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(format!("write {tmp}: {e}"));
        }
        if unsafe { libc::fchmod(f.as_raw_fd(), 0o755) } != 0 {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(format!("fchmod {tmp}: {}", std::io::Error::last_os_error()));
        }
        let rc = sys_fsetxattr(f.as_raw_fd(), b"security.selinux\0", SELINUX_SU_LABEL);
        if rc != 0 {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(format!("fsetxattr {tmp}: rc={rc}"));
        }
        f.seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek {tmp}: {e}"))?;
        verify_artifact_fd(&mut f, &tmp, bin)?;
    }
    if let Err(e) = fs::rename(&tmp, su_runtime_path()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename -> {}: {e}", su_runtime_path()));
    }
    verify_runtime_target(bin)?;
    write_sidecar(bin)?;
    Ok(())
}

/// Reads the user public key hex file during installation; returns `None` if missing or malformed.
#[cfg(unix)]
fn read_install_pubkey() -> Option<Vec<u8>> {
    let raw = fs::read_to_string(pubkey_path()).ok()?;
    let text = raw.trim();
    if text.len() % 2 != 0 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    if matches!(out.len(), 64 | 65) {
        Some(out)
    } else {
        None
    }
}

#[cfg(unix)]
fn install_su(sys_nr: u64, fast_fail_key: u64) -> Result<(), String> {
    if current_uid() != 0 {
        return Err("install-su requires uid 0".into());
    }
    if sys_nr == 0 || fast_fail_key == 0 {
        return Err("invalid sys_nr or fast_fail_key".into());
    }

    // Enter PID 1 mount namespace and detach any legacy /product/bin overlay mount.
    if !enter_mount_master() {
        return Err("cannot enter init mount namespace".into());
    }
    cleanup_legacy_su_overlay();

    if let Some(parent) = Path::new(su_backup_path()).parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        if let Some(ps) = parent.to_str() {
            set_mode_0755(ps)?;
        }
    }
    // Compute the expected content ("current APK-bundled artifact + this config") first;
    // a backup is reused only when **byte-for-byte identical** so stale artifacts are never treated as ready.
    let exe_path = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut bin = fs::read(&exe_path).map_err(|e| format!("read {}: {e}", exe_path.display()))?;
    let off = find_config_slot(&bin).ok_or("su config slot missing or ambiguous")?;
    // The whole SU_CONFIG record must be inside the file before any field is written: a truncated
    // or half-copied binary can carry the magic at its very end, and the writes below would run
    // past the end of the buffer instead of failing cleanly.
    if !config_slot_fits(off, bin.len()) {
        return Err(format!(
            "su config slot at {off} does not fit in the binary ({} bytes)",
            bin.len()
        ));
    }
    bin[off + 8..off + 16].copy_from_slice(&sys_nr.to_le_bytes());
    bin[off + 16..off + 24].copy_from_slice(&fast_fail_key.to_le_bytes());

    // Embed the user public key into the binary itself: the entry runs in the app domain and cannot read `/data/adb`; the public key is non-secret.
    // Leave len=0 when unconfigured (gate disabled, for migration compatibility).
    let pub_off = off + core::mem::offset_of!(SuConfig, pubkey);
    let len_off = off + core::mem::offset_of!(SuConfig, pubkey_len);
    // Refuse to install without a public key: installing an entry without a trust anchor creates an ungated su.
    let pk = read_install_pubkey().ok_or_else(|| {
        format!(
            "refusing to install unbound entry: pubkey not found at {}",
            pubkey_path()
        )
    })?;
    bin[pub_off..pub_off + pk.len()].copy_from_slice(&pk);
    bin[len_off..len_off + 4].copy_from_slice(&(pk.len() as u32).to_le_bytes());

    // Reuse criteria (all three must hold):
    // 1) Sidecar fingerprint matches the current artifact;
    // 2) Sidecar itself is a verified regular file (root-owned, mode 0600, not a symlink);
    // 3) Backup is byte-for-byte identical to the current artifact.
    let sidecar_ok = sidecar_verified()
        && read_sidecar().as_deref() == Some(artifact_fingerprint(&bin).as_str());
    if sidecar_ok
        && fs::read(su_backup_path())
            .map(|b| b == bin)
            .unwrap_or(false)
    {
        set_mode_0755(su_backup_path())?;
        set_selinux_su_label(su_backup_path())?;
        // Idempotent repair with item-by-item verification; propagate failure rather than treating as ready.
        repair_runtime_target(&bin)?;
        println!(
            "SU_ALREADY_INSTALLED ({}, virtual={})",
            su_backup_path(),
            Path::new(SU_TARGET_PATH).exists()
        );
        return Ok(());
    }
    let tmp_path = format!(
        "{}/.su.{}.{}.tmp",
        dp(&[
            117, 62, 59, 46, 59, 117, 59, 62, 56, 117, 42, 50, 59, 41, 63, 40, 53, 53, 46, 117, 56,
            51, 52
        ]),
        std::process::id(),
        random_tmp_suffix()
    );
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
            .map_err(|e| format!("create {tmp_path}: {e}"))?;
        f.write_all(&bin)
            .map_err(|e| format!("write {tmp_path}: {e}"))?;
        f.sync_all().map_err(|e| format!("sync {tmp_path}: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp_path, &bin).map_err(|e| format!("write {tmp_path}: {e}"))?;
    }
    set_mode_0755(&tmp_path)?;
    set_selinux_su_label(&tmp_path)?;
    fs::rename(&tmp_path, su_backup_path())
        .map_err(|e| format!("rename -> {}: {e}", su_backup_path()))?;
    set_mode_0755(su_backup_path())?;
    set_selinux_su_label(su_backup_path())?;

    // Runtime entry path must be ready and pass all checks; any failure fails the whole install.
    repair_runtime_target(&bin)?;

    println!(
        "SU_INSTALLED ({} virtual={})",
        su_backup_path(),
        Path::new(SU_TARGET_PATH).exists()
    );
    Ok(())
}

/// Three-state session authorization verdict: Allowed / Denied / Unknown.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Authz {
    Allowed,
    Denied,
    Unknown,
}

/// Pure authorization verdict evaluator used by [`current_authz`] and unit tests.
///
/// 1. Evaluates `policy.json` rules first (`Ok(None)` -> `Denied`, `Err(_)` -> `Unknown`,
///    missing/revoked/wrong-user/bad-caps rule -> `Denied`, unverifiable identity -> `Unknown`);
/// 2. Evaluates `policy-journal`: any revoke intent (`!desired`) for `uid` -> `Denied` immediately;
///    any in-flight allow intent (`desired`) for `uid` -> `Unknown` (uses the watchdog's 3-tick
///    debounce so transient ~100ms allow writes do not kill active sessions); corrupt -> `Unknown`;
/// 3. Evaluates `pending-runtime`: `uid` present while still allowed in policy with no revoke
///    journal -> `Unknown` (3-tick debounce; still fails closed if stuck); corrupt -> `Unknown`;
/// 4. Otherwise -> `Allowed`.
#[cfg(unix)]
fn eval_authz_state(
    uid: u32,
    rules_res: Result<Option<Vec<policy::AppRule>>, String>,
    journal_state: policy::JournalRecords,
    pending_state: policy::PendingState,
) -> Authz {
    let rules = match rules_res {
        Ok(Some(rules)) => rules,
        Ok(None) => return Authz::Denied,
        Err(_) => return Authz::Unknown,
    };
    let current_user = uid / 100_000;
    let Some(rule) = rules.iter().find(|r| r.uid == uid && r.allowed) else {
        return Authz::Denied;
    };
    if rule.identity.user_id != current_user {
        return Authz::Denied;
    }
    if rule.identity.sig_certs.is_none() && rule.identity.kind != policy::KIND_SYSTEM {
        // Identity unverifiable: fail closed. Platform/synthetic subjects are an explicitly registered exception.
        return Authz::Unknown;
    }
    if rule.caps_mask == 0 || (rule.caps_mask & !policy::FULL_CAPS_MASK) != 0 {
        return Authz::Denied;
    }
    match journal_state {
        policy::JournalRecords::Missing => {}
        policy::JournalRecords::Corrupt(_) => return Authz::Unknown,
        policy::JournalRecords::Ok(entries) => {
            if entries.iter().any(|e| e.uid == uid && !e.desired) {
                return Authz::Denied;
            }
            if entries.iter().any(|e| e.uid == uid && e.desired) {
                return Authz::Unknown;
            }
        }
    }
    match pending_state {
        policy::PendingState::Missing => {}
        policy::PendingState::Corrupt(_) => return Authz::Unknown,
        policy::PendingState::Ok(uids) => {
            if uids.contains(&uid) {
                return Authz::Unknown;
            }
        }
    }
    Authz::Allowed
}

/// Authorization check used for retroactive revocation—**uses the same denial rules as runtime reconciliation**:
///
/// Does not re-invoke package manager during session lifetime: runtime identity changes are handled by reconciliation; this only keeps criteria aligned.
#[cfg(unix)]
fn current_authz(uid: u32) -> Authz {
    let path = Path::new(policy_path());
    eval_authz_state(
        uid,
        policy::read_rules(path),
        policy::read_journal_records(path),
        policy::read_pending(path),
    )
}

/// Extracts the effective `caps_mask` for `uid` from already-parsed policy rules.
#[cfg(unix)]
fn effective_caps_mask_from_rules(rules: &[policy::AppRule], uid: u32) -> Option<u64> {
    let current_user = uid / 100_000;
    for rule in rules {
        if rule.uid != uid || !rule.allowed || rule.identity.user_id != current_user {
            continue;
        }
        if rule.identity.sig_certs.is_none() && rule.identity.kind != policy::KIND_SYSTEM {
            return None;
        }
        if rule.caps_mask == 0 || (rule.caps_mask & !policy::FULL_CAPS_MASK) != 0 {
            return None;
        }
        return Some(rule.caps_mask);
    }
    None
}

/// Reads the effective `caps_mask` for an authorized UID from `policy.json`.
#[cfg(unix)]
fn lookup_policy_caps_mask(path: &Path, uid: u32) -> Option<u64> {
    let rules = policy::read_rules(path).ok().flatten()?;
    effective_caps_mask_from_rules(&rules, uid)
}

/// Splits a 64-bit capability mask into `(low32, high32)` for Linux capability v3 structs.
#[cfg(unix)]
fn split_caps_u32(caps_mask: u64) -> (u32, u32) {
    ((caps_mask & 0xffff_ffff) as u32, (caps_mask >> 32) as u32)
}

/// Drops bounding-set bits outside `caps_mask` and narrows `effective`/`permitted`/`inheritable`.
///
/// Fails closed if any drop (other than `EINVAL` for capabilities above `cap_last_cap`) or
/// `capset` fails, so a restricted rule never executes with full root capabilities.
#[cfg(unix)]
fn enforce_caps_mask(caps_mask: u64) -> Result<(), String> {
    if caps_mask == 0 || (caps_mask & !policy::FULL_CAPS_MASK) != 0 {
        return Err(format!("invalid caps_mask {caps_mask:#x}"));
    }
    if caps_mask == policy::FULL_CAPS_MASK {
        return Ok(());
    }
    #[repr(C)]
    struct CapUserHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapUserData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    for cap in 0u32..=40 {
        if (caps_mask & (1u64 << cap)) == 0 {
            let rc = unsafe { raw_syscall6(SYS_PRCTL, PR_CAPBSET_DROP, cap as usize, 0, 0, 0, 0) };
            if rc != 0 && rc != -22 {
                return Err(format!("PR_CAPBSET_DROP({cap}) failed: rc={rc}"));
            }
        }
    }
    let _ = unsafe {
        raw_syscall6(
            SYS_PRCTL,
            PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
            0,
        )
    };
    let (lo, hi) = split_caps_u32(caps_mask);
    let mut hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [
        CapUserData {
            effective: lo,
            permitted: lo,
            inheritable: lo,
        },
        CapUserData {
            effective: hi,
            permitted: hi,
            inheritable: hi,
        },
    ];
    let rc = unsafe {
        raw_syscall6(
            SYS_CAPSET,
            &mut hdr as *mut CapUserHeader as usize,
            data.as_mut_ptr() as usize,
            0,
            0,
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(format!("capset failed: rc={rc}"));
    }
    Ok(())
}

/// Process probe result: distinguishes "confirmed gone", "start time read", and "unverifiable".
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum ProcProbe {
    Gone,
    Start(String),
    Unreadable,
}

/// Reads a process's start time (field 22 of `/proc/<pid>/stat`).
///
/// Only ENOENT proves the process has exited; permission errors, other I/O errors, and parse failures are
/// **unverifiable** and must never be collapsed into "exited".
#[cfg(unix)]
fn probe_proc(pid: i32) -> ProcProbe {
    let raw = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ProcProbe::Gone,
        Err(_) => return ProcProbe::Unreadable,
    };
    let Some(rparen) = raw.rfind(')') else {
        return ProcProbe::Unreadable;
    };
    let Some(rest) = raw.get(rparen + 2..) else {
        return ProcProbe::Unreadable;
    };
    let mut fields = rest.split_whitespace();
    if fields.next().is_none() {
        return ProcProbe::Unreadable;
    }
    // Field layout: after `state` come `ppid` ... `starttime` (field 22).
    // After consuming `state` and `ppid`, the iterator is at `pgrp`; advance 17 more fields to reach `starttime`.
    if fields.next().is_none() {
        return ProcProbe::Unreadable;
    }
    match fields.nth(17) {
        Some(s) => ProcProbe::Start(s.to_string()),
        None => ProcProbe::Unreadable,
    }
}

/// Legacy helper: returns start time only when confirmed readable.
#[cfg(unix)]
fn proc_starttime(pid: i32) -> Option<String> {
    match probe_proc(pid) {
        ProcProbe::Start(s) => Some(s),
        _ => None,
    }
}

/// Session identity: PID + start time + PGID (recorded only). Start time prevents mis-killing on PID reuse.
#[cfg(unix)]
struct SessionIdentity {
    pid: i32,
    starttime: String,
    pgid: i32,
}

#[cfg(unix)]
impl SessionIdentity {
    fn capture() -> Option<Self> {
        let pid = unsafe { raw_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) } as i32;
        let starttime = proc_starttime(pid)?;
        // Process group: pgid == pid when running under setsid semantics; otherwise fall back to own pid.
        let pgid = unsafe { raw_syscall6(SYS_GETPGID, pid as usize, 0, 0, 0, 0, 0) } as i32;
        Some(Self {
            pid,
            starttime,
            pgid: if pgid > 0 { pgid } else { pid },
        })
    }

    /// Three-state status of the main session process: uses the same predicate as `Target` to avoid treating unreadable as exited.
    fn state(&self) -> TargetState {
        match probe_proc(self.pid) {
            ProcProbe::Gone => TargetState::Exited,
            ProcProbe::Start(now) if now == self.starttime => TargetState::Alive,
            ProcProbe::Start(_) | ProcProbe::Unreadable => TargetState::Unknown,
        }
    }

    #[allow(dead_code)]
    fn still_same(&self) -> bool {
        self.state() == TargetState::Alive
    }
}

/// Records a revocation outcome for post-hoc verification.
#[cfg(unix)]
/// Session identifiers used in audit lines: `host` is supervisor-generated, `csid` is a client diagnostic tag.
#[cfg(unix)]
static SESSION_SID: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// 64-bit FNV-1a digest (shared by session identity and content binding).
#[cfg(unix)]
fn fnv1a(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Host-generated session ID derived from PID and start time, unforgeable by clients.
#[cfg(unix)]
fn host_sid(sess: &SessionIdentity) -> String {
    format!(
        "{:08x}",
        fnv1a(&format!("{}:{}", sess.pid, sess.starttime)) as u32
    )
}

/// Client-supplied diagnostic tag: must match the restricted format or be discarded.
#[cfg(unix)]
fn client_sid() -> Option<String> {
    let raw = env::var("P_SS").ok()?;
    if raw.is_empty() || raw.len() > 16 {
        return None;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    Some(raw)
}

/// Sets the identifier used by this supervision run (set once).
#[cfg(unix)]
fn set_session_sid(sess: &SessionIdentity) {
    let host = host_sid(sess);
    let csid = client_sid().unwrap_or_else(|| "none".to_string());
    let _ = SESSION_SID.set(format!("sid={host} csid={csid}"));
}

#[cfg(unix)]
fn log_revoke(line: &str) {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // Include a millisecond timestamp on every record to align with revocation commit timestamps in acceptance scripts.
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let line = match SESSION_SID.get() {
        Some(sid) => format!("at={at} {sid} {line}"),
        None => format!("at={at} {line}"),
    };
    let _ = fs::create_dir_all(dp(&[
        117, 62, 59, 46, 59, 117, 59, 62, 56, 117, 42, 50, 59, 41, 63, 40, 53, 53, 46,
    ]));
    let mut opts = fs::OpenOptions::new();
    opts.create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    if let Ok(mut f) = opts.open(revoke_log_path()) {
        let ok = f
            .metadata()
            .is_ok_and(|m| m.file_type().is_file() && m.uid() == 0 && (m.mode() & 0o077) == 0);
        if ok {
            let _ = writeln!(f, "{line}");
        }
    }
}
/// A target to terminate: PID + start time (to verify identity and exclude PID reuse).
#[cfg(unix)]
struct Target {
    pid: i32,
    starttime: String,
    /// Handle bound to the process lifetime; closed by Drop on early return.
    fd: PidFd,
}

/// Process record captured in a single observation: pid, ppid, and start time **come from the same read**.
#[cfg(unix)]
#[derive(Debug, Clone)]
struct ProcRow {
    pid: i32,
    ppid: i32,
    starttime: String,
}

/// Parses `/proc/<pid>/stat` and returns `(ppid, starttime)`, or None on malformed input.
#[cfg_attr(not(unix), allow(dead_code))]
fn parse_stat_line(raw: &str) -> Option<(i32, String)> {
    let rparen = raw.rfind(')')?;
    let rest = raw.get(rparen + 2..)?;
    let mut fields = rest.split_whitespace();
    fields.next()?;
    let ppid = fields.next()?.parse::<i32>().ok()?;
    // After consuming `state` and `ppid`, iterator is at `pgrp`; advance 17 more fields to reach `starttime` (field 22).
    let starttime = fields.nth(17)?.to_string();
    Some((ppid, starttime))
}

/// Result of a single `/proc` scan; `complete=false` means some entries were unreadable or malformed.
#[cfg(unix)]
struct ProcScan {
    rows: Vec<ProcRow>,
    complete: bool,
}

/// Scans `/proc` once and collects `(pid, ppid, starttime)` for every process.
#[cfg(unix)]
fn scan_procs() -> ProcScan {
    let mut rows = Vec::new();
    let mut complete = true;
    let dir = match fs::read_dir("/proc") {
        Ok(d) => d,
        Err(_) => {
            return ProcScan {
                rows,
                complete: false,
            }
        }
    };
    for entry in dir {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                complete = false;
                continue;
            }
        };
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let raw = match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                complete = false;
                continue;
            }
        };
        match parse_stat_line(&raw) {
            Some((ppid, starttime)) => rows.push(ProcRow {
                pid,
                ppid,
                starttime,
            }),
            None => complete = false,
        }
    }
    ProcScan { rows, complete }
}

/// Collects descendants via `/proc/<pid>/task/<tid>/children`: inspects only this process tree without scanning other apps.
#[cfg(unix)]
fn collect_children(root: i32) -> Option<(Vec<ProcRow>, bool)> {
    let mut out: Vec<ProcRow> = Vec::new();
    let mut complete = true;
    let mut queue: Vec<i32> = vec![root];
    let mut seen: std::collections::HashSet<i32> = std::collections::HashSet::new();
    seen.insert(root);
    let mut used_children_file = false;
    while let Some(pid) = queue.pop() {
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => match parse_stat_line(&stat) {
                Some((ppid, starttime)) => out.push(ProcRow {
                    pid,
                    ppid,
                    starttime,
                }),
                None => complete = false,
            },
            Err(_) => complete = false,
        }
        let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) else {
            complete = false;
            continue;
        };
        for task in tasks {
            let Ok(task) = task else {
                complete = false;
                continue;
            };
            let Ok(list) = fs::read_to_string(task.path().join("children")) else {
                if !used_children_file {
                    return None;
                }
                complete = false;
                continue;
            };
            used_children_file = true;
            for token in list.split_whitespace() {
                match token.parse::<i32>() {
                    Ok(child) => {
                        if seen.insert(child) {
                            queue.push(child);
                        }
                    }
                    Err(_) => complete = false,
                }
            }
        }
    }
    Some((out, complete))
}

/// Descendant enumeration result: identity records from a single observation plus completeness flag.
#[cfg(unix)]
struct Descendants {
    rows: Vec<ProcRow>,
    complete: bool,
}

/// Lists all descendants of a process (including itself).
#[cfg(unix)]
fn descendants(root: i32) -> Descendants {
    if let Some((rows, complete)) = collect_children(root) {
        return Descendants { rows, complete };
    }
    // Fallback: full table scan (older kernels lack the `children` file).
    use std::collections::HashMap;
    let scan = scan_procs();
    let mut children: HashMap<i32, Vec<usize>> = HashMap::new();
    for (idx, row) in scan.rows.iter().enumerate() {
        children.entry(row.ppid).or_default().push(idx);
    }
    let mut out: Vec<ProcRow> = Vec::new();
    let mut seen: HashMap<i32, bool> = HashMap::new();
    if let Some(row) = scan.rows.iter().find(|r| r.pid == root) {
        seen.insert(root, true);
        out.push(row.clone());
    }
    let mut stack = vec![root];
    while let Some(p) = stack.pop() {
        if let Some(kids) = children.get(&p) {
            for idx in kids {
                let row = &scan.rows[*idx];
                if seen.insert(row.pid, true).is_none() {
                    out.push(row.clone());
                    stack.push(row.pid);
                }
            }
        }
    }
    Descendants {
        rows: out,
        complete: scan.complete,
    }
}

/// Snapshots the session tree: the session itself plus all descendants, with all identities from the **same scan**.
#[cfg(unix)]
fn snapshot_targets(sess: &SessionIdentity) -> (Vec<Target>, bool) {
    let me = std::process::id() as i32;
    let found = descendants(sess.pid);
    let mut out = Vec::new();
    let mut complete = found.complete;
    let mut saw_session = false;
    for row in found.rows {
        if row.pid == me {
            continue;
        }
        if row.pid == sess.pid {
            saw_session = true;
            if row.starttime != sess.starttime {
                // Session PID was reused: invalidate the entire snapshot (never drop only the root and keep other candidates).
                return (Vec::new(), false);
            }
        }
        out.push(Target {
            pid: row.pid,
            starttime: row.starttime,
            fd: PidFd::open(row.pid),
        });
    }
    if !saw_session {
        // Session itself is absent from the scan: either exited or unreadable; cannot claim completeness.
        complete = false;
        out.push(Target {
            pid: sess.pid,
            starttime: sess.starttime.clone(),
            fd: PidFd::open(sess.pid),
        });
    }
    (out, complete)
}
/// Attempts to open a pidfd for a process (returns -1 if unsupported by the kernel; caller falls back to kill).
#[cfg(unix)]
fn open_pidfd(pid: i32) -> i32 {
    let fd = unsafe { raw_syscall6(SYS_PIDFD_OPEN, pid as usize, 0, 0, 0, 0, 0) } as i32;
    if fd >= 0 {
        fd
    } else {
        -1
    }
}

/// Sends a signal to a target, preferring pidfd (bound to the real process to avoid PID-reuse mis-kills).
#[cfg(unix)]
fn signal_target(target: &Target, sig: u64) -> i64 {
    if target.fd.valid() {
        // When a pidfd is held, use **only** pidfd: report errors as-is without falling back to a potentially reused numeric PID.
        return unsafe {
            raw_syscall6(
                SYS_PIDFD_SEND_SIGNAL,
                target.fd.0 as usize,
                sig as usize,
                0,
                0,
                0,
                0,
            )
        } as i64;
    }
    unsafe { raw_syscall6(SYS_KILL, target.pid as usize, sig as usize, 0, 0, 0, 0) as i64 }
}

/// RAII wrapper for pidfd: closes on any early return to avoid leaking descriptors in retry loops.
#[cfg(unix)]
struct PidFd(i32);

#[cfg(unix)]
impl PidFd {
    fn open(pid: i32) -> Self {
        PidFd(open_pidfd(pid))
    }

    fn valid(&self) -> bool {
        self.0 >= 0
    }
}

#[cfg(unix)]
impl Drop for PidFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                raw_syscall6(SYS_CLOSE, self.0 as usize, 0, 0, 0, 0, 0);
            }
        }
    }
}

/// Target state: confirmed exited / still alive / unknown identity (unreadable or start time mismatch).
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetState {
    Exited,
    Alive,
    Unknown,
}

#[cfg(unix)]
impl Target {
    fn state(&self) -> TargetState {
        match probe_proc(self.pid) {
            ProcProbe::Gone => TargetState::Exited,
            ProcProbe::Start(now) if now == self.starttime => TargetState::Alive,
            // Different start time (PID reuse) or unreadable: cannot confirm, never count as exited.
            ProcProbe::Start(_) | ProcProbe::Unreadable => TargetState::Unknown,
        }
    }

    fn alive(&self) -> bool {
        self.state() == TargetState::Alive
    }
}

/// Termination result: distinguishes "all exited / partial exit / unknown state" and records the signal actually used.
#[cfg(unix)]
struct Termination {
    signal: &'static str,
    total: usize,
    exited: usize,
    survivors: usize,
    unknown: usize,
    enumeration_complete: bool,
    signal_failures: usize,
}

/// Exit evidence classifier (pure function for offline regression tests).
#[cfg_attr(not(unix), allow(dead_code))]
///
/// Only when enumeration is complete, no unknown identities, no signal failures, and targets are non-empty can we claim all exited;
/// contradictory counts (exited + unknown > total) invalidate the evidence.
fn classify_exit(
    total: usize,
    exited: usize,
    unknown: usize,
    complete: bool,
    signal_errors: usize,
) -> &'static str {
    if exited + unknown > total {
        return "invalid";
    }
    if !complete || unknown > 0 || signal_errors > 0 || total == 0 {
        return "state_unknown";
    }
    if exited == total {
        "all_exited"
    } else if exited == 0 {
        "none_exited"
    } else {
        "partial_exit"
    }
}

/// Cleanup verdict: confirmed complete / retry / escalate (timeout or insufficient evidence).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cleanup {
    Confirmed,
    Retry,
    Escalate,
}

#[cfg_attr(not(unix), allow(dead_code))]
fn cleanup_result(
    group_verified: bool,
    remaining: Option<usize>,
    errors: usize,
    deadline_reached: bool,
) -> Cleanup {
    if group_verified && remaining == Some(0) && errors == 0 {
        return Cleanup::Confirmed;
    }
    if deadline_reached {
        return Cleanup::Escalate;
    }
    Cleanup::Retry
}

#[cfg(unix)]
fn cleanup_label(c: Cleanup) -> &'static str {
    match c {
        Cleanup::Confirmed => "confirmed",
        Cleanup::Retry => "retry",
        Cleanup::Escalate => "escalate",
    }
}

#[cfg(unix)]
impl Termination {
    fn outcome(&self) -> &'static str {
        classify_exit(
            self.total,
            self.exited,
            self.unknown,
            self.enumeration_complete,
            self.signal_failures,
        )
    }
}

/// Terminates the session tree: verifies identity, signals, and waits on **each registered target** individually.
///
/// Never uses process-group signaling: the session inherits the caller's process group, so signaling the group would also kill the caller app.
/// The main process exiting first does not mark descendants exited—each target verifies its own start time.
#[cfg(unix)]
fn terminate_session(sess: &SessionIdentity) -> Termination {
    let (targets, enumeration_complete) = snapshot_targets(sess);
    let total = targets.len();
    if total == 0 || targets.iter().all(|t| t.state() == TargetState::Exited) {
        return Termination {
            signal: "already_exited",
            total,
            exited: total,
            survivors: 0,
            unknown: 0,
            enumeration_complete,
            signal_failures: 0,
        };
    }
    let mut failures = 0usize;
    for target in &targets {
        if !target.alive() {
            continue;
        }
        let rc = signal_target(target, 15);
        // -3 = ESRCH: process is already gone, not a failure.
        if rc != 0 && rc != -3 {
            failures += 1;
        }
    }
    let step = std::time::Duration::from_millis(100);
    for _ in 0..15 {
        std::thread::sleep(step);
        if targets.iter().all(|t| t.state() == TargetState::Exited) {
            return Termination {
                signal: "sigterm",
                total,
                exited: total,
                survivors: 0,
                unknown: 0,
                enumeration_complete,
                signal_failures: failures,
            };
        }
    }
    for target in &targets {
        if !target.alive() {
            continue;
        }
        let rc = signal_target(target, 9);
        if rc != 0 && rc != -3 {
            failures += 1;
        }
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    let mut survivors = 0usize;
    let mut unknown = 0usize;
    for target in &targets {
        match target.state() {
            TargetState::Alive => survivors += 1,
            TargetState::Unknown => unknown += 1,
            TargetState::Exited => {}
        }
    }
    Termination {
        signal: "sigkill",
        total,
        exited: total - survivors - unknown,
        survivors,
        unknown,
        enumeration_complete,
        signal_failures: failures,
    }
}
/// Revocation watchdog: terminates **already-running** privileged sessions after authorization is revoked.
///
/// Entry gating only guards new execs; this adds retroactive enforcement by polling during session lifetime
/// and terminating the session process tree once persistence no longer allows the UID (or repeatedly cannot verify).
#[cfg(unix)]
fn run_watchdog(sess: SessionIdentity, uid: u32) -> ! {
    set_session_sid(&sess);
    log_revoke(&format!(
        "session pid={} uid={uid} outcome=watching",
        sess.pid
    ));
    // Takeover confirmation: run an initial identity and policy check before declaring ready.
    // The ready line carries session identity (pid + start time) so the parent can verify it matches this session.
    let initial = (sess.state(), current_authz(uid));
    {
        use std::io::Write;
        let mut out = std::io::stdout();
        match initial {
            (TargetState::Alive, Authz::Allowed) => {
                let _ = writeln!(out, "READY pid={} starttime={}", sess.pid, sess.starttime);
            }
            (TargetState::Exited, _) => {
                let _ = writeln!(out, "NOT_READY reason=session_gone");
            }
            (TargetState::Unknown, _) => {
                let _ = writeln!(out, "NOT_READY reason=session_unreadable");
            }
            (_, Authz::Unknown) => {
                let _ = writeln!(out, "NOT_READY reason=authz_unknown");
            }
            (_, Authz::Denied) => {
                let _ = writeln!(out, "NOT_READY reason=authz_denied");
            }
        }
        let _ = out.flush();
    }
    if !matches!(initial, (TargetState::Alive, Authz::Allowed)) {
        // Refuse takeover if initial state cannot be confirmed; the parent will abort launching the session.
        log_revoke(&format!(
            "session pid={} uid={uid} outcome=not_ready",
            sess.pid
        ));
        std::process::exit(3);
    }
    // Two independent counters: unknown process observation and unknown authz do not interfere; each resets only on recovery.
    let mut proc_unknown = 0u32;
    let mut authz_unknown = 0u32;
    // Once cleanup starts, it **never rolls back**: re-enabling authorization does not cancel this termination
    // until cleanup is confirmed complete or escalated on timeout.
    let mut in_cleanup = false;
    let mut cleanup_deadline: Option<std::time::Instant> = None;
    loop {
        std::thread::sleep(std::time::Duration::from_millis(1000));
        let authz = current_authz(uid);
        let observed = sess.state();
        let deny = matches!(authz, Authz::Denied);
        let authz_lost = matches!(authz, Authz::Unknown) && authz_unknown + 1 >= 3;
        let proc_lost = observed == TargetState::Unknown && proc_unknown + 1 >= 3;
        if !in_cleanup && (deny || authz_lost || proc_lost) {
            in_cleanup = true;
            cleanup_deadline = Some(std::time::Instant::now());
            log_revoke(&format!(
                "session pid={} uid={uid} outcome=cleanup_begin authz={:?} proc={:?}",
                sess.pid, authz, observed
            ));
        }
        if !in_cleanup {
            match observed {
                TargetState::Exited => {
                    log_revoke(&format!(
                        "session pid={} uid={uid} outcome=exited result=confirmed_exit",
                        sess.pid
                    ));
                    std::process::exit(0);
                }
                TargetState::Alive => proc_unknown = 0,
                TargetState::Unknown => {
                    proc_unknown += 1;
                    log_revoke(&format!(
                        "session pid={} uid={uid} outcome=proc_unreadable streak={proc_unknown}",
                        sess.pid
                    ));
                }
            }
            match authz {
                Authz::Allowed => authz_unknown = 0,
                Authz::Unknown => {
                    authz_unknown += 1;
                    log_revoke(&format!(
                        "session pid={} uid={uid} outcome=authz_unreadable streak={authz_unknown}",
                        sess.pid
                    ));
                }
                Authz::Denied => {}
            }
            continue;
        }
        // Cleanup phase: attempt termination and verify results on every tick.
        let t = terminate_session(&sess);
        let remaining = Some(t.survivors + t.unknown);
        let deadline = cleanup_deadline
            .map(|d| d.elapsed().as_secs() >= 10)
            .unwrap_or(false);
        let cleanup = cleanup_result(
            t.enumeration_complete,
            remaining,
            t.signal_failures,
            deadline,
        );
        log_revoke(&format!(
            "session pid={} uid={uid} outcome=revoked signal={} result={} cleanup={} total={} exited={} survivors={} unknown={} enum_complete={} signal_failures={}",
            sess.pid,
            t.signal,
            t.outcome(),
            cleanup_label(cleanup),
            t.total,
            t.exited,
            t.survivors,
            t.unknown,
            t.enumeration_complete,
            t.signal_failures
        ));
        match cleanup {
            Cleanup::Confirmed => std::process::exit(0),
            Cleanup::Retry => continue,
            Cleanup::Escalate => std::process::exit(4),
        }
    }
}
/// Starts the watchdog and confirms supervision is ready. Returns an error on failure—the caller must abort session launch.
#[cfg(unix)]
fn spawn_watchdog(sess: &SessionIdentity, caller_uid: u32) -> Result<(), String> {
    let exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut child = Command::new(exe)
        .arg("--watchdog")
        .arg(sess.pid.to_string())
        .arg(caller_uid.to_string())
        .arg(&sess.starttime)
        .arg(sess.pgid.to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn watchdog: {e}"))?;
    // Readiness handshake: supervisor prints "READY <pid>" after takeover; parent proceeds only after reading it.
    // Merely checking `/proc` for the child cannot distinguish initialized from exited-not-reaped.
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "watchdog stdout unavailable".to_string())?;
    let expected = format!("READY pid={} starttime={}", sess.pid, sess.starttime);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead;
        let mut line = String::new();
        let mut reader = std::io::BufReader::new(stdout);
        let read = reader.read_line(&mut line);
        let _ = tx.send((read.map(|_| ()), line.trim().to_string()));
    });
    match rx.recv_timeout(std::time::Duration::from_millis(1500)) {
        Ok((Ok(()), line)) if line == expected => Ok(()),
        Ok((Ok(()), line)) if line.starts_with("NOT_READY") => {
            let _ = child.kill();
            Err(format!("watchdog refused takeover: {line}"))
        }
        Ok((Ok(()), line)) => {
            let _ = child.kill();
            Err(format!(
                "watchdog readiness mismatch: got '{line}', expected '{expected}'"
            ))
        }
        Ok((Err(e), _)) => {
            let _ = child.kill();
            Err(format!("watchdog handshake read failed: {e}"))
        }
        Err(_) => {
            // Timeout: supervisor did not confirm takeover; refuse to launch session.
            let _ = child.kill();
            Err("watchdog readiness timeout".to_string())
        }
    }
}

/// User public key path: presence enables the key gate, requiring a signed allow grant from the daemon.
#[cfg(unix)]
fn pubkey_path() -> &'static str {
    static C: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        dp(&[
            117, 62, 59, 46, 59, 117, 59, 62, 56, 117, 42, 50, 59, 41, 63, 40, 53, 53, 46, 117, 49,
            63, 35, 41, 117, 42, 47, 56, 116, 50, 63, 34,
        ])
    })
    .as_str()
}
/// Reads the user public key embedded **inside this binary**; returned only when length is valid (= gate enabled).
#[cfg(unix)]
fn read_pubkey() -> Option<Vec<u8>> {
    let ptr = &raw const SU_CONFIG;
    // SAFETY: Static struct; volatile reads prevent the compiler from constant-folding the patchable slot.
    let len = unsafe { core::ptr::read_volatile(&(*ptr).pubkey_len) } as usize;
    if !matches!(len, 64 | 65) {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let byte = unsafe { core::ptr::read_volatile(&(*ptr).pubkey[i]) };
        out.push(byte);
    }
    Some(out)
}

/// Denial identical word-for-word to "no root on device": leaves no distinguishable signal.
#[cfg(unix)]
fn stealth_deny(uid: u32, reason: &str) -> ExitCode {
    // Audit writes only to a root-0600 log, invisible to callers.
    log_revoke(&format!(
        "session uid={uid} outcome=key_denied reason={reason}"
    ));
    eprintln!("/system/bin/sh: su: inaccessible or not found");
    ExitCode::from(127)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();

    #[cfg(unix)]
    if args.first().map(|s| s.as_str()) == Some("--install-su") {
        // Denied by default in release builds: installing a writable entry is only allowed in test builds with `dev-entry`.
        // Runtime check (not cfg) so the rest of the branch stays reachable in feature-less builds.
        if !cfg!(feature = "dev-entry") {
            println!("ENTRY_STATE=disabled reason=release-build-refuses-writable-entry");
            eprintln!(
                "ERR: high-risk entry install is disabled in this build (dev-entry not enabled)"
            );
            return ExitCode::from(78);
        }
        let Some(nr) = args.get(1).and_then(|s| parse_u64_auto(s)) else {
            eprintln!("ERR: --install-su <sys_nr> <fast_fail_key>");
            return ExitCode::from(2);
        };
        let Some(key) = args.get(2).and_then(|s| parse_u64_auto(s)) else {
            eprintln!("ERR: --install-su <sys_nr> <fast_fail_key>");
            return ExitCode::from(2);
        };
        return match install_su(nr, key) {
            Ok(()) => {
                // Machine-readable status so Manager can distinguish confirmed vs failed.
                println!("ENTRY_STATE=confirmed");
                ExitCode::SUCCESS
            }
            Err(e) => {
                println!("ENTRY_STATE=failed reason={e}");
                eprintln!("ERR: {e}");
                ExitCode::FAILURE
            }
        };
    }

    #[cfg(unix)]
    if args.first().map(|s| s.as_str()) == Some("--pubkey-fp") {
        if !cfg!(feature = "dev-entry") && current_uid() != 0 {
            eprintln!("/system/bin/sh: su: inaccessible or not found");
            return ExitCode::from(127);
        }
        match read_pubkey() {
            Some(pk) => {
                println!(
                    "EMBEDDED_PUBKEY={}",
                    pk.iter().map(|b| format!("{b:02x}")).collect::<String>()
                );
                return ExitCode::SUCCESS;
            }
            None => {
                println!("EMBEDDED_PUBKEY=none");
                return ExitCode::from(1);
            }
        }
    }

    #[cfg(unix)]
    if args.first().map(|s| s.as_str()) == Some("--authz-probe") {
        if !cfg!(feature = "dev-entry") && current_uid() != 0 {
            eprintln!("/system/bin/sh: su: inaccessible or not found");
            return ExitCode::from(127);
        }
        let uid = args.get(1).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
        println!(
            "authz={:?} path={} len={}",
            current_authz(uid),
            policy_path(),
            fs::read_to_string(policy_path())
                .map(|s| s.len())
                .unwrap_or(0)
        );
        return ExitCode::SUCCESS;
    }

    #[cfg(unix)]
    if args.first().map(|s| s.as_str()) == Some("--watchdog") {
        let pid = args.get(1).and_then(|s| s.parse::<i32>().ok()).unwrap_or(0);
        let uid = args.get(2).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
        let starttime = args.get(3).cloned().unwrap_or_default();
        let pgid = args
            .get(4)
            .and_then(|s| s.parse::<i32>().ok())
            .unwrap_or(pid);
        if pid <= 0 || uid == 0 || starttime.is_empty() {
            eprintln!("watchdog: invalid arguments");
            return ExitCode::from(2);
        }
        run_watchdog(
            SessionIdentity {
                pid,
                starttime,
                pgid,
            },
            uid,
        );
    }

    let mut shell = String::from("/system/bin/sh");
    let mut cmd: Option<String> = None;
    let mut extra_args: Vec<String> = Vec::new();
    // `su -- cmd args...`: everything after `--` is a **command**; exec directly without wrapping in sh.
    let mut direct: Option<Vec<String>> = None;
    let mut mount_master = false;
    let mut preserve_env = false;
    let mut i = 0usize;

    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-v" | "--version" => {
                println!("SU:OK");
                return ExitCode::SUCCESS;
            }
            "-V" => {
                println!("10000");
                return ExitCode::SUCCESS;
            }
            "-h" | "--help" => {
                println!("Usage: su [options] [USER] [--] [COMMAND...]");
                return ExitCode::SUCCESS;
            }
            "-M" | "-mm" | "--mount-master" => {
                mount_master = true;
                i += 1;
            }
            "-m" | "-p" | "--preserve-environment" => {
                preserve_env = true;
                i += 1;
            }
            "-l" | "-" => {
                i += 1;
            }
            "-s" | "--shell" => {
                if let Some(s) = args.get(i + 1) {
                    shell = s.clone();
                    i += 2;
                } else {
                    eprintln!("su: missing argument for {a}");
                    return ExitCode::from(2);
                }
            }
            "-g" | "-G" | "-cn" | "--context" => {
                i += if i + 1 < args.len() { 2 } else { 1 };
            }
            "-c" | "--command" => {
                if i + 1 < args.len() {
                    let rest = &args[i + 1..];
                    cmd = Some(rest.join(" "));
                    break;
                } else {
                    eprintln!("su: missing argument for {a}");
                    return ExitCode::from(2);
                }
            }
            "--" => {
                let rest = args[i + 1..].to_vec();
                if rest.is_empty() {
                    break;
                }
                extra_args.extend_from_slice(&rest);
                direct = Some(rest);
                break;
            }
            "0" | "root" if cmd.is_none() && extra_args.is_empty() => {
                i += 1;
            }
            _ if a.starts_with('-') => {
                i += 1;
            }
            _ => {
                let rest = &args[i..];
                cmd = Some(rest.join(" "));
                break;
            }
        }
    }

    // Caller UID (recorded before elevation): watchdog re-checks whether this UID remains authorized.
    #[cfg(unix)]
    let caller_uid = current_uid();

    // Elevate only after checks pass.
    #[cfg(unix)]
    if current_uid() != 0 || current_euid() != 0 {
        let (sys_nr, fast_fail_key) = read_config();
        if sys_nr == 0 || fast_fail_key == 0 {
            return stealth_deny(caller_uid, "no_config");
        }
        let rc = unsafe {
            raw_syscall6(
                sys_nr as usize,
                fast_fail_key as usize,
                3, // PHASE_SU
                0,
                0,
                0,
                0,
            )
        };
        if rc != 0 {
            // Same denial shape as "no su on this device": unauthorized callers must not be able
            // to tell "not installed" from "not approved".
            return stealth_deny(caller_uid, "kernel_denied");
        }
    }

    #[cfg(unix)]
    normalize_elevated_selinux_domain();

    #[cfg(unix)]
    if caller_uid != 0 {
        escape_process_cgroups_and_lifecycle();
    }

    #[cfg(unix)]
    let effective_caps_mask = if caller_uid != 0 {
        match lookup_policy_caps_mask(Path::new(policy_path()), caller_uid) {
            Some(mask) => mask,
            None => return stealth_deny(caller_uid, "caps_lookup_failed"),
        }
    } else {
        policy::FULL_CAPS_MASK
    };

    #[cfg(unix)]
    if mount_master && (effective_caps_mask & (1u64 << 21)) == 0 {
        eprintln!("capability denied: mount-master requires CAP_SYS_ADMIN");
        return ExitCode::FAILURE;
    }

    // The daemon is started only through the supported management entry (Manager / reviewed
    // service path). An entry that launches a background service from a debug directory was
    // rejected in review: service identity and health must be verifiable, not inferred from a pid.
    if mount_master && !enter_mount_master() {
        eprintln!("cannot enter init mount namespace");
        return ExitCode::FAILURE;
    }

    // Authorization contract (A01): the approval artifact is the rule written by the daemon /
    // Manager, and enforcement happens in the kernel allowlist *before* any credential change
    // (the PHASE_SU call above fails closed for UIDs without an approved rule). The daemon socket
    // therefore does not sit on the decision path: it cannot be reached by an unprivileged caller,
    // and making the decision depend on it would require elevating first.
    #[cfg(unix)]
    let _ = caller_uid;

    // Direct command form: bypasses shell so arguments are not treated as script names (`su -- id` previously failed with "id: not found").
    let mut proc_cmd = match &direct {
        Some(argv) => {
            let mut c = Command::new(&argv[0]);
            c.args(&argv[1..]);
            c
        }
        None => Command::new(&shell),
    };
    if !preserve_env {
        let cur_path = env::var("PATH").unwrap_or_default();
        let default_path = dp(&[
            117, 42, 40, 53, 62, 47, 57, 46, 117, 56, 51, 52, 96, 117, 41, 35, 41, 46, 63, 55, 117,
            56, 51, 52, 96, 117, 44, 63, 52, 62, 53, 40, 117, 56, 51, 52, 96, 117, 53, 62, 55, 117,
            56, 51, 52, 96, 117, 62, 59, 46, 59, 117, 59, 62, 56, 117, 42, 50, 59, 41, 63, 40, 53,
            53, 46, 117, 56, 51, 52,
        ]);
        let new_path = if cur_path.is_empty() {
            default_path.to_string()
        } else if cur_path.contains("/product/bin") {
            cur_path
        } else {
            format!("/product/bin:{cur_path}")
        };
        proc_cmd.env("PATH", new_path);
        proc_cmd.env("USER", "root");
        proc_cmd.env("LOGNAME", "root");
        proc_cmd.env("HOME", "/data/adb");
    }

    if direct.is_none() {
        if let Some(c) = cmd {
            proc_cmd.arg("-c").arg(c);
        } else if !extra_args.is_empty() {
            proc_cmd.args(extra_args);
        }
    }

    #[cfg(unix)]
    {
        // Retroactive revocation: poll authorization throughout the session; supervisor must be ready or session will not start.
        if caller_uid != 0 {
            let sess = match SessionIdentity::capture() {
                Some(s) => s,
                None => {
                    // Uniform denial: no distinguishable text, no distinct exit code.
                    return stealth_deny(caller_uid, "session_identity_unknown");
                }
            };
            if let Err(e) = spawn_watchdog(&sess, caller_uid) {
                // Fail closed **and** indistinguishable: the reason goes to the root-only log, never
                // to the caller's stderr (a distinct string is itself a detection signal).
                log_revoke(&format!(
                    "session uid={caller_uid} outcome=watchdog_failed {e}"
                ));
                return stealth_deny(caller_uid, "watchdog_unavailable");
            }
            if let Err(e) = enforce_caps_mask(effective_caps_mask) {
                log_revoke(&format!(
                    "session uid={caller_uid} outcome=caps_enforce_failed {e}"
                ));
                return stealth_deny(caller_uid, "caps_enforce_failed");
            }
        }
        use std::os::unix::process::CommandExt;
        let err = proc_cmd.exec();
        eprintln!("su: exec {shell}: {err}");
        ExitCode::from(127)
    }
    #[cfg(not(unix))]
    {
        eprintln!("su: unsupported platform");
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod exit_tests {
    use super::classify_exit;

    #[test]
    fn matches_expected_exit_evidence_matrix() {
        let cases = [
            ((2usize, 2usize, 0usize, true, 0usize), "all_exited"),
            ((2, 2, 0, false, 0), "state_unknown"),
            ((2, 1, 1, true, 0), "state_unknown"),
            ((2, 1, 0, true, 0), "partial_exit"),
            ((2, 0, 0, true, 0), "none_exited"),
            ((2, 3, 0, true, 0), "invalid"),
            ((2, 2, 0, true, 1), "state_unknown"),
            ((0, 0, 0, true, 0), "state_unknown"),
        ];
        for ((total, exited, unknown, complete, errors), expected) in cases {
            assert_eq!(
                classify_exit(total, exited, unknown, complete, errors),
                expected
            );
        }
    }
}

#[cfg(test)]
mod stat_tests {
    use super::parse_stat_line;

    #[test]
    fn parses_ppid_and_starttime_from_real_layout() {
        // Field order: pid (comm) state ppid pgrp session tty tpgid flags ... starttime(22)
        let mut fields = vec!["1234", "(sh)", "S", "1000"];
        // 17 fields from pgrp..itrealvalue
        for i in 0..17 {
            fields.push(Box::leak(format!("{i}").into_boxed_str()));
        }
        fields.push("987654"); // starttime
        let raw = fields.join(" ");
        let parsed = parse_stat_line(&raw).expect("should parse");
        assert_eq!(parsed.0, 1000, "ppid parse error");
        assert_eq!(parsed.1, "987654", "starttime must come from field 22");
    }

    #[test]
    fn rejects_truncated_stat() {
        assert!(parse_stat_line("1234 (sh) S 1000").is_none());
    }
}

#[cfg(test)]
mod cleanup_tests {
    use super::{cleanup_result, Cleanup};

    #[test]
    fn matches_expected_cleanup_matrix() {
        let cases = [
            ((true, Some(0), 0, false), Cleanup::Confirmed),
            ((false, None, 0, false), Cleanup::Retry),
            ((true, Some(1), 1, true), Cleanup::Escalate),
            ((true, Some(0), 1, false), Cleanup::Retry),
            ((false, Some(0), 0, true), Cleanup::Escalate),
        ];
        for ((verified, remaining, errors, deadline), expected) in cases {
            assert_eq!(
                cleanup_result(verified, remaining, errors, deadline),
                expected
            );
        }
    }
}

#[cfg(all(test, unix))]
mod config_slot_tests {
    use super::{config_slot_fits, SuConfig};

    #[test]
    fn slot_must_hold_the_whole_config_record() {
        let size = core::mem::size_of::<SuConfig>();
        assert!(config_slot_fits(0, size));
        assert!(config_slot_fits(16, size + 16));
        // One byte short: the pubkey write would run past the end of the binary.
        assert!(!config_slot_fits(16, size + 15));
        // A magic that lands at the very end of a truncated binary.
        assert!(!config_slot_fits(120, 128));
        // Overflow of the offset itself is not "fits".
        assert!(!config_slot_fits(usize::MAX, 4096));
    }

    #[test]
    fn restricted_caps_mask_is_accepted_and_split_accurately() {
        use super::{effective_caps_mask_from_rules, policy, split_caps_u32};
        assert_eq!(split_caps_u32(0x1ff_ffff_ffff), (0xffff_ffff, 0x1ff));
        assert_eq!(split_caps_u32(0x200002), (0x200002, 0));

        let rules = policy::parse_rules(
            r#"[
              {"uid":10310,"package":"com.example.min","allowed":true,"caps_mask":2097154,"user_id":0,"sig_certs":"ab"},
              {"uid":10311,"package":"com.example.zero","allowed":true,"caps_mask":0,"user_id":0,"sig_certs":"ab"}
            ]"#,
        )
        .unwrap();
        assert_eq!(
            effective_caps_mask_from_rules(&rules, 10310),
            Some(0x200002)
        );
        assert_eq!(effective_caps_mask_from_rules(&rules, 10311), None);
    }
}

#[cfg(all(test, unix))]
mod authz_tests {
    use super::{eval_authz_state, policy, Authz};

    fn sample_rule(uid: u32, allowed: bool) -> policy::AppRule {
        policy::AppRule {
            uid,
            package: "com.example.app".to_string(),
            allowed,
            caps_mask: policy::FULL_CAPS_MASK,
            updated_at: 1_700_000_000,
            identity: policy::RuleIdentity {
                user_id: uid / 100_000,
                sig_token: None,
                sig_certs: Some("ab".repeat(32)),
                kind: policy::KIND_APP.to_string(),
            },
        }
    }

    fn journal_entry(uid: u32, desired: bool) -> policy::JournalEntry {
        policy::JournalEntry {
            uid,
            package: "com.example.app".to_string(),
            desired,
            stage: "intent".to_string(),
            at: 1_700_000_000_000,
            txn: Some("txn-1".to_string()),
        }
    }

    #[test]
    fn clean_allow_returns_allowed() {
        let uid = 10310;
        let res = eval_authz_state(
            uid,
            Ok(Some(vec![sample_rule(uid, true)])),
            policy::JournalRecords::Missing,
            policy::PendingState::Missing,
        );
        assert_eq!(res, Authz::Allowed);
    }

    #[test]
    fn revoked_or_missing_rule_returns_denied() {
        let uid = 10310;
        assert_eq!(
            eval_authz_state(
                uid,
                Ok(Some(vec![sample_rule(uid, false)])),
                policy::JournalRecords::Missing,
                policy::PendingState::Missing,
            ),
            Authz::Denied
        );
        assert_eq!(
            eval_authz_state(
                uid,
                Ok(Some(vec![sample_rule(10311, true)])),
                policy::JournalRecords::Missing,
                policy::PendingState::Missing,
            ),
            Authz::Denied
        );
        assert_eq!(
            eval_authz_state(
                uid,
                Ok(None),
                policy::JournalRecords::Missing,
                policy::PendingState::Missing,
            ),
            Authz::Denied
        );
    }

    #[test]
    fn journal_revoke_intent_returns_denied_immediately() {
        let uid = 10310;
        assert_eq!(
            eval_authz_state(
                uid,
                Ok(Some(vec![sample_rule(uid, true)])),
                policy::JournalRecords::Ok(vec![journal_entry(uid, false)]),
                policy::PendingState::Missing,
            ),
            Authz::Denied
        );
        // Revoke intent takes precedence even when an allow intent also exists for the same UID.
        assert_eq!(
            eval_authz_state(
                uid,
                Ok(Some(vec![sample_rule(uid, true)])),
                policy::JournalRecords::Ok(vec![
                    journal_entry(uid, true),
                    journal_entry(uid, false),
                ]),
                policy::PendingState::Missing,
            ),
            Authz::Denied
        );
    }

    #[test]
    fn journal_allow_intent_while_allowed_returns_unknown_for_debounce() {
        let uid = 10310;
        assert_eq!(
            eval_authz_state(
                uid,
                Ok(Some(vec![sample_rule(uid, true)])),
                policy::JournalRecords::Ok(vec![journal_entry(uid, true)]),
                policy::PendingState::Missing,
            ),
            Authz::Unknown
        );
    }

    #[test]
    fn pending_while_allowed_returns_unknown_for_debounce() {
        let uid = 10310;
        assert_eq!(
            eval_authz_state(
                uid,
                Ok(Some(vec![sample_rule(uid, true)])),
                policy::JournalRecords::Missing,
                policy::PendingState::Ok(vec![uid]),
            ),
            Authz::Unknown
        );
    }
}
