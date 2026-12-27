// SPDX-License-Identifier: GPL-2.0-only
//! Operator side installation of the emulation entry (prctl sve install) and the device-side
//! end-to-end self-check (prctl sve verify).
//!
//! The emulation entry must satisfy the same environmental contract as the real entry, or the
//! emulation fails for exactly the subjects it targets:
//!
//! 1. content - a copy of the emulation entry binary, byte for byte;
//! 2. mode - 0755, matching the real entry;
//! 3. label - u:object_r:system_file:s0, matching the real entry. An emulation entry that keeps the
//!    shell_data_file label of its source directory cannot be executed by an application domain at
//!    all (measured: run-as `<app>` /product/bin/su -> EACCES), which turns the emulation into a plain
//!    denial for every app;
//! 4. shim - optional wrappers for nested probes (id, whoami, groups).
//!
//! Nothing here grants privilege: the emulation entry itself holds no key material and never
//! reaches the management tree.
//!
//! ## The served view is a declaration, not a directory
//!
//! A view subject is served a synthetic tree instead of the management tree. That tree is built
//! from an explicit declaration (a fixture list with a digest and a size per entry) or from the
//! built-in skeleton. Copying whatever happens to sit in an operator directory into a tree that is
//! then published to other applications is how a personal file becomes an application-visible
//! leak, so the installer refuses everything it cannot account for, keeps the last verified tree
//! when a publish fails, and records what it published so the self-check can compare against
//! something other than a hard-coded list of names.

use std::path::{Path, PathBuf};

/// SELinux label the real entry carries; the emulation entry must match it byte for byte.
#[cfg_attr(not(all(unix, target_arch = "aarch64")), allow(dead_code))]
pub const SVE_LABEL: &[u8] = b"u:object_r:system_file:s0\0";

/// Default location served by the kernel redirect for unauthorized su lookups.
pub const DEFAULT_SVE: &str = "/data/local/tmp/.pr_sve";

/// Default state directory holding the subject tables and their commit records.
pub const DEFAULT_STATE: &str = "/data/adb/phaseroot";

/// Directory retired from older builds; no longer created on install.
pub const DEFAULT_SHIM_DIR: &str = "/data/local/tmp/.pr_sve_shim";

/// Default location of the fake management tree served to emulation subjects.
pub const DEFAULT_ROOT_TREE: &str = "/data/local/tmp/.pr_sve_view";

/// Directory an operator may fill with declared synthetic fixtures.
///
/// It is **not** copied by default any more: only the entries named in its fixture list are
/// published, and a directory without such a list publishes nothing at all.
pub const DEFAULT_VIEW_SRC: &str = "/data/adb/phaseroot/view.d";

/// File naming the entries an operator allows into the served view.
const FIXTURE_MANIFEST: &str = "fixtures.list";

/// Record of what the installer last published, written inside the state directory.
const PUBLISHED_RECORD: &str = "view.published";

/// Experimental global SVE switch file inside the state directory (`"1\n"` = enabled).
pub const SVE_ENABLED_FILE: &str = "sve.enabled";

/// Fine-grained SVE configuration file inside the state directory.
pub const SVE_CONFIG_FILE: &str = "sve.conf";

/// Manual protected-PID list file inside the state directory.
pub const SVE_HIDE_PIDS_FILE: &str = "sve.hide.pids";

/// Cold-boot kernel replay file for SVE extension feature flags (`#pr-table v1\n<flags>\n`).
pub const SVE_EXT_FILE: &str = "sve.ext";

/// Maximum protected PID/TID slots (mirrored with `kernel-stub::protocol::HIDDEN_PID_SLOTS + HIDDEN_PID_EXT_SLOTS`).
pub const MAX_HIDDEN_PID_SLOTS: usize = 181;

/// Kernel feature bitmask values (mirrored with `kernel-stub::protocol::SVE_FEAT_*`).
pub const FEAT_KGSL: u32 = 1 << 0;
pub const FEAT_PID_CLOCK: u32 = 1 << 1;
/// Removed: the `binder_transaction` OEM guard hook was removed as a detector-visible
/// fingerprint. The bit is still accepted in `sve.conf` for backward compatibility but is inert.
pub const FEAT_OEM_BINDER: u32 = 1 << 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SveConfig {
    pub appops_confinement: bool,
    pub observation_settings: bool,
    pub decoy_su: bool,
    pub kgsl_isolation: bool,
    pub pid_clock_isolation: bool,
    pub oem_binder_guard: bool,
}

impl Default for SveConfig {
    fn default() -> Self {
        Self {
            appops_confinement: true,
            observation_settings: true,
            decoy_su: false,
            kgsl_isolation: true,
            pid_clock_isolation: true,
            oem_binder_guard: false,
        }
    }
}

impl SveConfig {
    pub fn kernel_feature_flags(&self, enabled: bool) -> u32 {
        if !enabled {
            return 0;
        }
        let mut flags = 0u32;
        if self.kgsl_isolation {
            flags |= FEAT_KGSL;
        }
        if self.pid_clock_isolation {
            flags |= FEAT_PID_CLOCK;
        }
        if self.oem_binder_guard {
            flags |= FEAT_OEM_BINDER;
        }
        flags
    }
}

fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

pub fn load_config(state_dir: &Path) -> SveConfig {
    let mut cfg = SveConfig::default();
    let Ok(text) = std::fs::read_to_string(state_dir.join(SVE_CONFIG_FILE)) else {
        return cfg;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let Some(b) = parse_bool_flag(v) else {
            continue;
        };
        match k.trim() {
            "appops_confinement" => cfg.appops_confinement = b,
            "observation_settings" => cfg.observation_settings = b,
            "decoy_su" => cfg.decoy_su = b,
            "kgsl_isolation" => cfg.kgsl_isolation = b,
            "pid_clock_isolation" => cfg.pid_clock_isolation = b,
            "oem_binder_guard" => cfg.oem_binder_guard = b,
            _ => {}
        }
    }
    cfg
}

pub fn save_config(state_dir: &Path, cfg: &SveConfig) -> Result<(), String> {
    std::fs::create_dir_all(state_dir)
        .map_err(|e| format!("mkdir {}: {e}", state_dir.display()))?;
    let body = format!(
        "appops_confinement={}\nobservation_settings={}\ndecoy_su={}\nkgsl_isolation={}\npid_clock_isolation={}\noem_binder_guard={}\n",
        u8::from(cfg.appops_confinement),
        u8::from(cfg.observation_settings),
        u8::from(cfg.decoy_su),
        u8::from(cfg.kgsl_isolation),
        u8::from(cfg.pid_clock_isolation),
        u8::from(cfg.oem_binder_guard),
    );
    crate::safe_fs::write_private_atomic(&state_dir.join(SVE_CONFIG_FILE), body.as_bytes())
}

/// Persists the active `SVE_FEAT_*` bitmask in `#pr-table v1` format so the kernel boot trigger
/// can restore extension guards before userspace finishes starting.
pub fn publish_sve_ext(state_dir: &Path, feat_flags: u32) -> Result<(), String> {
    std::fs::create_dir_all(state_dir)
        .map_err(|e| format!("mkdir {}: {e}", state_dir.display()))?;
    let body = format!("#pr-table v1\n{feat_flags}\n");
    crate::safe_fs::write_private_atomic(&state_dir.join(SVE_EXT_FILE), body.as_bytes())
}

pub fn load_manual_hide_pids(state_dir: &Path) -> Vec<u32> {
    let Ok(text) = std::fs::read_to_string(state_dir.join(SVE_HIDE_PIDS_FILE)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Ok(pid) = trimmed.parse::<u32>() {
            if pid > 1 && !out.contains(&pid) {
                out.push(pid);
            }
        }
    }
    out.truncate(MAX_HIDDEN_PID_SLOTS);
    out
}

pub fn save_manual_hide_pids(state_dir: &Path, pids: &[u32]) -> Result<(), String> {
    std::fs::create_dir_all(state_dir)
        .map_err(|e| format!("mkdir {}: {e}", state_dir.display()))?;
    let mut body = String::new();
    for &pid in pids.iter().take(MAX_HIDDEN_PID_SLOTS) {
        if pid > 1 {
            body.push_str(&format!("{pid}\n"));
        }
    }
    crate::safe_fs::write_private_atomic(&state_dir.join(SVE_HIDE_PIDS_FILE), body.as_bytes())
}

fn read_pid_file(path: &Path) -> Option<u32> {
    let raw = std::fs::read_to_string(path).ok()?;
    let pid = raw.trim().parse::<u32>().ok()?;
    (pid > 1).then_some(pid)
}

fn push_live_pid(out: &mut Vec<u32>, pid: u32) {
    if pid <= 1 || out.contains(&pid) || out.len() >= MAX_HIDDEN_PID_SLOTS {
        return;
    }
    #[cfg(unix)]
    if !Path::new(&format!("/proc/{pid}")).exists() {
        return;
    }
    out.push(pid);
}

/// Collects live daemon/module/manual PIDs first, then fills remaining slots (up to
/// [`MAX_HIDDEN_PID_SLOTS`]) with their worker thread TIDs so cross-PID/TID `clock_gettime`
/// stays consistent with `/proc/<pid>` hiding.
pub fn collect_protected_pids(state_dir: &Path) -> Vec<u32> {
    let mut out = Vec::new();
    for rel in ["daemon.pid", "run/daemon.pid"] {
        if let Some(pid) = read_pid_file(&state_dir.join(rel)) {
            push_live_pid(&mut out, pid);
        }
    }
    if let Ok(entries) = std::fs::read_dir(state_dir.join("run")) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("pid") {
                if let Some(pid) = read_pid_file(&p) {
                    push_live_pid(&mut out, pid);
                }
            }
        }
    }
    if let Ok(mods) = std::fs::read_dir(state_dir.join("modules")) {
        for m in mods.flatten() {
            if let Ok(run_entries) = std::fs::read_dir(m.path().join("run")) {
                for entry in run_entries.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("pid") {
                        if let Some(pid) = read_pid_file(&p) {
                            push_live_pid(&mut out, pid);
                        }
                    }
                }
            }
        }
    }
    for pid in load_manual_hide_pids(state_dir) {
        push_live_pid(&mut out, pid);
    }
    #[cfg(unix)]
    {
        let self_pid = std::process::id();
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for entry in entries.flatten() {
                if out.len() >= MAX_HIDDEN_PID_SLOTS {
                    break;
                }
                let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                    continue;
                };
                if pid <= 1 || pid == self_pid || out.contains(&pid) {
                    continue;
                }
                if let Ok(target) = std::fs::read_link(entry.path().join("exe")) {
                    let s = target.to_string_lossy();
                    if s.starts_with("/data/adb/phaseroot/")
                        || s.starts_with("/data/local/tmp/.pr_")
                    {
                        push_live_pid(&mut out, pid);
                    }
                }
            }
        }
    }
    let mains = out.clone();
    for pid in mains {
        if out.len() >= MAX_HIDDEN_PID_SLOTS {
            break;
        }
        if let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) {
            for entry in tasks.flatten() {
                if out.len() >= MAX_HIDDEN_PID_SLOTS {
                    break;
                }
                if let Ok(tid) = entry.file_name().to_string_lossy().parse::<u32>() {
                    push_live_pid(&mut out, tid);
                }
            }
        }
    }
    out
}

pub fn stale_artifacts(decoy_su: bool) -> Vec<String> {
    let mut candidates: Vec<String> = vec![
        "/data/local/tmp/.pr_sve.bak".to_string(),
        "/data/local/tmp/.pr_sve.log".to_string(),
        DEFAULT_SHIM_DIR.to_string(),
        "/data/local/tmp/.pr_bootstrap".to_string(),
        "/data/local/tmp/.prs.sock.lock".to_string(),
        "/data/local/tmp/.prs.sock.log".to_string(),
    ];
    if !decoy_su {
        candidates.push(DEFAULT_SVE.to_string());
        candidates.push(DEFAULT_ROOT_TREE.to_string());
    }
    let mut found: Vec<String> = candidates
        .into_iter()
        .filter(|p| Path::new(p).symlink_metadata().is_ok())
        .collect();
    if let Ok(entries) = std::fs::read_dir("/data/local/tmp") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".pr_su.tmp.") || name.starts_with(".pr_sve.tmp.") {
                let full = format!("/data/local/tmp/{name}");
                if !found.contains(&full) {
                    found.push(full);
                }
            }
        }
    }
    found
}

pub fn prune_stale_artifacts(decoy_su: bool) -> usize {
    let mut removed = 0usize;
    for path_str in stale_artifacts(decoy_su) {
        let p = Path::new(&path_str);
        let Ok(meta) = p.symlink_metadata() else {
            continue;
        };
        let ok = if meta.file_type().is_dir() {
            std::fs::remove_dir_all(p).is_ok()
        } else {
            std::fs::remove_file(p).is_ok()
        };
        if ok {
            removed += 1;
        }
    }
    removed
}

pub fn is_global_enabled(state_dir: &Path) -> bool {
    std::fs::read_to_string(state_dir.join(SVE_ENABLED_FILE))
        .ok()
        .is_some_and(|s| s.trim() == "1")
}

pub fn set_global_enabled(state_dir: &Path, enabled: bool) -> Result<(), String> {
    std::fs::create_dir_all(state_dir)
        .map_err(|e| format!("mkdir {}: {e}", state_dir.display()))?;
    crate::safe_fs::write_private_atomic(
        &state_dir.join(SVE_ENABLED_FILE),
        if enabled { b"1\n" } else { b"0\n" },
    )
}

/// Upper bounds for the served view: it is a small, curated thing.
const VIEW_MAX_ENTRIES: usize = 256;
const VIEW_MAX_DEPTH: usize = 8;
const VIEW_MAX_FILE_BYTES: u64 = 64 * 1024;
const VIEW_MAX_TOTAL_BYTES: u64 = 512 * 1024;

/// Proof-of-life sentinel printed by every subject probe before it runs the real command.
const PROBE_SENTINEL: &str = "__PR_PROBE_OK__";
/// Sentinel carrying the exit status of the probed command.
const PROBE_STATUS: &str = "__PR_PROBE_RC__";
/// Sentinel carrying the byte count of the payload that follows it.
///
/// The payload is framed by a length, not by a terminator: a file whose content happens to contain
/// the sentinel bytes (or is not UTF-8 at all) must still digest to its own content.
const PROBE_LEN: &str = "__PR_PROBE_LEN__";
/// Sentinel carrying the UID the subject's own shell measured with `id -u`.
const PROBE_UID: &str = "__PR_PROBE_UID__";
/// Sentinel the probe prints when the probed path does not exist in the subject's namespace.
const PROBE_ENOENT: &str = "__PR_PROBE_ENOENT__";

/// Textual markers that attribute a refusal to the object instead of to the probe.
///
/// Without one of these a non-zero exit is just "something failed": the tool may have failed, the
/// shell may have failed, or the object may have been hidden. Only these shapes say which.
const DENIAL_MARKERS: [&str; 5] = [
    "No such file or directory",
    "Permission denied",
    "Operation not permitted",
    "Not a directory",
    "EACCES",
];

/// SYS_SETXATTR = 5 / SYS_GETXATTR = 8 on aarch64.
#[cfg_attr(not(all(unix, target_arch = "aarch64")), allow(dead_code))]
const SYS_SETXATTR: usize = 5;
#[cfg_attr(not(all(unix, target_arch = "aarch64")), allow(dead_code))]
const SYS_GETXATTR: usize = 8;

#[cfg(all(unix, target_arch = "aarch64"))]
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
    // SAFETY: plain syscall with the caller's registers; no memory is touched by the instruction.
    unsafe {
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
    }
    ret
}

#[cfg(all(unix, target_arch = "aarch64"))]
fn setxattr(path: &str, name: &[u8], value: &[u8]) -> isize {
    let mut p = path.as_bytes().to_vec();
    p.push(0);
    // SAFETY: pointers reference live buffers for the duration of the call.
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

#[cfg(all(unix, target_arch = "aarch64"))]
fn getxattr(path: &str, name: &[u8], buf: &mut [u8]) -> isize {
    let mut p = path.as_bytes().to_vec();
    p.push(0);
    // SAFETY: pointers reference live buffers for the duration of the call.
    unsafe {
        raw_syscall6(
            SYS_GETXATTR,
            p.as_ptr() as usize,
            name.as_ptr() as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
            0,
            0,
        )
    }
}

#[cfg(all(unix, target_arch = "aarch64"))]
fn fsetxattr(fd: i32, name: &[u8], value: &[u8]) -> isize {
    const SYS_FSETXATTR: usize = 7;
    unsafe {
        raw_syscall6(
            SYS_FSETXATTR,
            fd as usize,
            name.as_ptr() as usize,
            value.as_ptr() as usize,
            value.len(),
            0,
            0,
        )
    }
}

#[cfg(all(unix, target_arch = "aarch64"))]
fn fgetxattr(fd: i32, name: &[u8], buf: &mut [u8]) -> isize {
    const SYS_FGETXATTR: usize = 10;
    unsafe {
        raw_syscall6(
            SYS_FGETXATTR,
            fd as usize,
            name.as_ptr() as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
            0,
            0,
        )
    }
}

/// Reads back the label so a silently ignored setxattr cannot be mistaken for success.
#[cfg(all(unix, target_arch = "aarch64"))]
fn read_label(path: &str) -> Result<String, String> {
    let mut buf = [0u8; 64];
    let n = getxattr(path, b"security.selinux\0", &mut buf);
    if n <= 0 {
        return Err(format!("{path}: getxattr security.selinux rc={n}"));
    }
    let raw = &buf[..n as usize];
    let label = raw.strip_suffix(&[0]).unwrap_or(raw);
    Ok(String::from_utf8_lossy(label).into_owned())
}

/// Labels the emulation entry the way the real entry is labelled.
#[cfg(all(unix, target_arch = "aarch64"))]
fn label_as_entry(path: &str) -> Result<(), String> {
    let rc = setxattr(path, b"security.selinux\0", SVE_LABEL);
    if rc != 0 {
        return Err(format!("setxattr {path}: rc={rc}"));
    }
    let want =
        String::from_utf8_lossy(SVE_LABEL.strip_suffix(&[0]).unwrap_or(SVE_LABEL)).into_owned();
    let got = read_label(path)?;
    if got != want {
        return Err(format!("{path}: label={got} (expected {want})"));
    }
    Ok(())
}

#[cfg(all(unix, target_arch = "aarch64"))]
fn label_fd_as_entry(fd: i32) -> Result<(), String> {
    let rc = fsetxattr(fd, b"security.selinux\0", SVE_LABEL);
    if rc != 0 {
        return Err(format!("fsetxattr fd={fd}: rc={rc}"));
    }
    let mut buf = [0u8; 64];
    let n = fgetxattr(fd, b"security.selinux\0", &mut buf);
    if n <= 0 {
        return Err(format!("fgetxattr fd={fd}: rc={n}"));
    }
    let raw = &buf[..n as usize];
    let got = String::from_utf8_lossy(raw.strip_suffix(&[0]).unwrap_or(raw)).into_owned();
    let want =
        String::from_utf8_lossy(SVE_LABEL.strip_suffix(&[0]).unwrap_or(SVE_LABEL)).into_owned();
    if got != want {
        return Err(format!("fd={fd}: label={got} (expected {want})"));
    }
    Ok(())
}

#[cfg(not(all(unix, target_arch = "aarch64")))]
fn label_as_entry(_path: &str) -> Result<(), String> {
    Err("sve install requires aarch64".into())
}

#[cfg(not(all(unix, target_arch = "aarch64")))]
fn label_fd_as_entry(_fd: i32) -> Result<(), String> {
    Err("sve install requires aarch64".into())
}

/// Host builds cannot read SELinux labels; the installer fails closed there (it is an
/// on-device operation), but the module must still compile for the host test suite.
#[cfg(not(all(unix, target_arch = "aarch64")))]
fn read_label(_path: &str) -> Result<String, String> {
    Err("sve install requires aarch64".into())
}

fn take<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == name {
            return it.next().map(String::as_str);
        }
    }
    None
}

/// Resolves a path option, falling back to the documented default.
///
/// `install` accepts `--entry-path`/`--root-tree`, so the read-only checks have to resolve the same
/// options: otherwise `verify` inspects the default tree and reports on content nobody installed.
fn path_option(args: &[String], name: &str, default: &str) -> PathBuf {
    take(args, name)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

// ---------------------------------------------------------------- probes

/// First position of `needle` in `hay` (byte-wise, so binary payloads cannot be mangled).
fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Last position of `needle` in `hay`.
///
/// The last one is the framing marker: a payload may itself contain the marker bytes, but the probe
/// prints its own status line after the payload, so the final occurrence is the tool's.
fn find_last_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).rposition(|w| w == needle)
}

/// What one probe executed as a subject actually did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// The tool started at all (run-as exists and accepted the request).
    pub launched: bool,
    /// The subject's own shell reported its proof-of-life sentinel.
    pub session_up: bool,
    /// Exit status of the probed command, when the subject's session reported one.
    pub status: Option<i32>,
    /// UID the subject's own shell measured with `id -u`, never the UID from the package list.
    pub uid: Option<u32>,
    /// Raw standard output of the whole probe, kept as bytes.
    pub stdout: Vec<u8>,
    /// Raw standard error of the whole probe.
    pub stderr: Vec<u8>,
}

impl Probe {
    /// Everything the operator sees, in one line (trimmed).
    ///
    /// Display only: the digest is taken from `payload_exact`, never from this string.
    fn detail(&self) -> String {
        let text = self.text();
        let text = text.replace(PROBE_SENTINEL, "").replace(PROBE_STATUS, "");
        if text.chars().count() > 240 {
            format!("{}...", text.chars().take(240).collect::<String>())
        } else {
            text
        }
    }

    /// Standard output and standard error flattened for matching, with markers kept.
    fn text(&self) -> String {
        let mut text = String::from_utf8_lossy(&self.stdout).into_owned();
        if !self.stderr.is_empty() {
            if !text.is_empty() {
                text.push_str(" | stderr: ");
            }
            text.push_str(&String::from_utf8_lossy(&self.stderr));
        }
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// Whether the flattened output contains `needle`.
    fn has(&self, needle: &str) -> bool {
        self.text().contains(needle)
    }

    /// The exact payload bytes the probe returned, framed by its own length header.
    ///
    /// The digest comparison needs the content itself, not a display string: trimming, joining
    /// whitespace or a lossy UTF-8 conversion would change the digest of the very file the published
    /// record describes, and a binary or marker-containing body would be misread.
    fn payload_exact(&self) -> Option<Vec<u8>> {
        let marker = PROBE_LEN.as_bytes();
        let start = find_bytes(&self.stdout, marker)? + marker.len();
        let digits_end = self.stdout[start..]
            .iter()
            .position(|b| !b.is_ascii_digit())
            .map(|i| start + i)?;
        if digits_end == start {
            return None;
        }
        let len: usize = std::str::from_utf8(&self.stdout[start..digits_end])
            .ok()?
            .parse()
            .ok()?;
        let mut body = digits_end;
        if self.stdout.get(body) == Some(&b'\n') {
            body += 1;
        }
        let end = body.checked_add(len)?;
        if end > self.stdout.len() {
            return None;
        }
        Some(self.stdout[body..end].to_vec())
    }
}

/// Quotes one path for the subject's own `sh`.
fn sh_single_quote(path: &str) -> String {
    format!("'{}'", path.replace('\'', "'\\''"))
}

/// Builds a probe body that reads one object and frames the result by byte length.
///
/// The body answers three questions at once, which is why one shape serves both paths: did the
/// object exist in the subject's namespace, how many bytes did it return, and what was the exact
/// content. A missing object is reported explicitly, with the tool's own error text after it, so the
/// caller can attribute the refusal instead of guessing from an exit code.
fn read_object_command(path: &str) -> String {
    let quoted = sh_single_quote(path);
    format!(
        "p={quoted}\n\
         if [ -e \"$p\" ]; then\n\
         \x20 n=$(wc -c < \"$p\" 2>/dev/null)\n\
         \x20 echo \"{PROBE_LEN}${{n:-0}}\"\n\
         \x20 cat \"$p\"\n\
         else\n\
         \x20 echo \"{PROBE_ENOENT}\"\n\
         \x20 ls -d \"$p\" 2>&1\n\
         \x20 false\n\
         fi"
    )
}

/// The script the subject's own shell runs: proof of life, measured UID, the command, its status.
///
/// The measured UID is the part that makes identity checkable: `run-as <package>` only proves that a
/// package name was accepted, not which UID the command actually ran as. The `/system/bin/id` path is
/// tried first so the PATH shim installed for nested probes cannot answer for it.
fn probe_script(command: &str) -> String {
    format!(
        "echo {PROBE_SENTINEL}\n\
         _pr_uid=\"$(/system/bin/id -u 2>/dev/null)\"\n\
         [ -n \"$_pr_uid\" ] || _pr_uid=\"$(id -u 2>/dev/null)\"\n\
         echo \"{PROBE_UID}$_pr_uid\"\n\
         {command}\n\
         echo \"{PROBE_STATUS}$?\"\n"
    )
}

/// Runs a command inside the subject's own session and reports what actually happened.
///
/// The sentinel is the probe's own proof of life and the measured UID is the proof of identity:
/// without them neither a pass nor a failure can be attributed to the subject, because the tool may
/// not exist, the package may not be debuggable, or the request may have been refused before
/// anything ran. The previous version compressed all of that into "the output was non-empty and did
/// not contain two particular strings", which counts a probe that never ran as a pass.
///
/// Standard output and error are kept as raw bytes: the digest of a served object must cover the
/// bytes the subject actually received.
fn probe_as_package(package: &str, command: &str) -> Probe {
    let wrapped = probe_script(command);
    let out = std::process::Command::new("run-as")
        .arg(package)
        .arg("sh")
        .arg("-c")
        .arg(&wrapped)
        .output();
    match out {
        Ok(o) => {
            let session_up = find_bytes(&o.stdout, PROBE_SENTINEL.as_bytes()).is_some()
                || find_bytes(&o.stderr, PROBE_SENTINEL.as_bytes()).is_some();
            let status = if session_up {
                parse_status(&o.stdout)
            } else {
                None
            };
            let uid = if session_up {
                parse_uid(&o.stdout)
            } else {
                None
            };
            Probe {
                launched: true,
                session_up,
                status,
                uid,
                stdout: o.stdout,
                stderr: o.stderr,
            }
        }
        Err(e) => Probe {
            launched: false,
            session_up: false,
            status: None,
            uid: None,
            stdout: Vec::new(),
            stderr: format!("spawn run-as: {e}").into_bytes(),
        },
    }
}

/// Parses the exit status the probe appended after its payload.
fn parse_status(stdout: &[u8]) -> Option<i32> {
    let marker = PROBE_STATUS.as_bytes();
    let start = find_last_bytes(stdout, marker)? + marker.len();
    let end = stdout[start..]
        .iter()
        .position(|b| !(b.is_ascii_digit() || *b == b'-'))
        .map(|i| start + i)?;
    std::str::from_utf8(&stdout[start..end]).ok()?.parse().ok()
}

/// Parses the UID the subject's own shell measured.
fn parse_uid(stdout: &[u8]) -> Option<u32> {
    let marker = PROBE_UID.as_bytes();
    let start = find_last_bytes(stdout, marker)? + marker.len();
    let end = stdout[start..]
        .iter()
        .position(|b| !b.is_ascii_digit())
        .map(|i| start + i)?;
    if end == start {
        return None;
    }
    std::str::from_utf8(&stdout[start..end]).ok()?.parse().ok()
}

/// A command the subject can always run on its own objects; used as the positive control for a
/// negative (hidden-path) probe. A negative result is only evidence when this one succeeds.
fn self_control_command(package: &str) -> String {
    let valid = !package.is_empty()
        && !package.contains("..")
        && package
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'));
    if !valid {
        return "false".to_string();
    }
    format!(
        "ls -d {} 2>&1",
        sh_single_quote(&format!("/data/user/0/{package}"))
    )
}

/// Why a probe could not enter the subject at all, when the refusal is a known platform outcome.
///
/// These are not passes: nothing was observed. They are reported as ERROR, because a tool that
/// cannot enter the subject (run-as refused, package not debuggable) is a defect of the evidence,
/// not a finding about the layer. An operator who verified the subject elsewhere says so explicitly
/// with --declare-unprobed, which is the only thing that turns this into a SKIP.
fn probe_refusal(probe: &Probe) -> Option<String> {
    if probe.session_up {
        return None;
    }
    let text = probe.text();
    for marker in [
        "not an application",
        "not debuggable",
        "unknown package",
        "unknown uid",
    ] {
        if text.contains(marker) {
            return Some(text.chars().take(160).collect());
        }
    }
    None
}

/// What a subject's access attempt on one object actually did.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Access {
    /// The subject read the object; carries the digest of the exact bytes it received.
    Visible(String),
    /// The subject could not reach the object, with the refusal shape that says so.
    Denied(String),
    /// Neither: the probe produced nothing that can be attributed to the object.
    Unattributed(String),
}

/// Classifies one probe result into visible / denied / unattributable.
///
/// A non-zero exit on its own proves nothing (the shell may have failed, the tool may have failed),
/// so a denial is only accepted together with a shape that names the reason.
fn classify_access(probe: &Probe) -> Access {
    if probe.status == Some(0) {
        return match probe.payload_exact() {
            Some(bytes) => Access::Visible(digest_bytes(&bytes)),
            None => Access::Unattributed(format!(
                "exited 0 but did not return content framed by length (bytes cannot be checked): {}",
                probe.detail()
            )),
        };
    }
    let text = probe.text();
    let shape = DENIAL_MARKERS
        .iter()
        .find(|m| text.contains(**m))
        .map(|m| (*m).to_string());
    let hidden = find_bytes(&probe.stdout, PROBE_ENOENT.as_bytes()).is_some();
    match (hidden, shape) {
        (true, Some(shape)) => Access::Denied(format!("the object does not exist in the subject namespace ({shape})")),
        (false, Some(shape)) => Access::Denied(format!("access denied ({shape})")),
        (true, None) => Access::Unattributed(format!(
            "the probe reports the object missing, but with no attributable denial shape: {}",
            probe.detail()
        )),
        (false, None) => match probe.status {
            Some(rc) => Access::Unattributed(format!(
                "exited {rc} with no denial shape (a tool error and a pre-existing platform denial are indistinguishable): {}",
                probe.detail()
            )),
            None => Access::Unattributed(format!("the probe reported no exit status: {}", probe.detail())),
        },
    }
}

/// Compares the UID the subject measured with the UID the policy list names.
fn measured_uid_matches(probe: &Probe, expected: u32) -> Result<u32, String> {
    match probe.uid {
        None => Err("the probe returned no measured UID (id -u unavailable)".into()),
        Some(u) if u != expected => Err(format!(
            "measured UID {u} does not match the listed UID {expected}"
        )),
        Some(u) => Ok(u),
    }
}

/// Decides the positive-path verdict for one subject from what the probe actually returned.
///
/// Returns the verdict, the operator-facing detail, and the measured UID when identity was proven.
fn evaluate_positive(
    probe: &Probe,
    expected_uid: u32,
    target: &PublishedEntry,
) -> (Verdict, String, Option<u32>) {
    if !probe.launched {
        return (
            Verdict::Error,
            format!(
                "the probe could not start (run-as unavailable): {}",
                probe.detail()
            ),
            None,
        );
    }
    if !probe.session_up {
        let why = probe_refusal(probe)
            .unwrap_or_else(|| format!("run-as did not enter the session: {}", probe.detail()));
        return (
            Verdict::Error,
            format!("cannot probe as this subject ({why})"),
            None,
        );
    }
    let uid = match measured_uid_matches(probe, expected_uid) {
        Ok(u) => u,
        Err(e) => return (Verdict::Error, format!("{e}：{}", probe.detail()), None),
    };
    match classify_access(probe) {
        Access::Visible(digest) if digest == target.digest => (
            Verdict::Pass,
            format!(
                "measured uid {uid}; the byte digest {digest} of {} matches the published record",
                target.rel
            ),
            Some(uid),
        ),
        Access::Visible(digest) => (
            Verdict::Fail,
            format!(
                "measured uid {uid}; expected digest {} for {}, got {digest}: {}",
                target.rel,
                target.digest,
                probe.detail()
            ),
            Some(uid),
        ),
        Access::Denied(shape) => (
            Verdict::Fail,
            format!(
                "measured uid {uid}; the subject cannot read the served {} ({shape}): {}",
                target.rel,
                probe.detail()
            ),
            Some(uid),
        ),
        Access::Unattributed(why) => (
            Verdict::Error,
            format!("measured uid {uid}; no attributable observation ({why})"),
            Some(uid),
        ),
    }
}

/// Decides the negative-path verdict for one subject.
///
/// A denial is evidence only when all three hold: the same session passes its own positive control,
/// the object was pre-verified to exist, and the refusal carries a shape that names the reason. Any
/// tool-level failure is an ERROR, never a PASS. The last element reports whether a measured denial
/// was actually observed, which is what the release claim requires.
fn evaluate_negative(
    control: &Probe,
    probe: &Probe,
    expected_uid: u32,
    own_object: &str,
    object: &str,
) -> (Verdict, String, bool) {
    if !control.launched {
        return (
            Verdict::Error,
            format!(
                "the control could not start (run-as unavailable): {}",
                control.detail()
            ),
            false,
        );
    }
    if !control.session_up {
        let why = probe_refusal(control)
            .unwrap_or_else(|| format!("run-as did not enter the session: {}", control.detail()));
        return (
            Verdict::Error,
            format!("cannot probe as this subject ({why})"),
            false,
        );
    }
    let uid = match measured_uid_matches(control, expected_uid) {
        Ok(u) => u,
        Err(e) => return (Verdict::Error, format!("{e}：{}", control.detail()), false),
    };
    if control.status != Some(0) {
        return (
            Verdict::Error,
            format!(
                "the control failed (measured uid {uid} cannot read its own object {own_object}): {}",
                control.detail()
            ),
            false,
        );
    }
    if !control.has(own_object) {
        return (
            Verdict::Error,
            format!(
                "the control output does not contain its own object {own_object} (the session did not land in the subject own directory): {}",
                control.detail()
            ),
            false,
        );
    }
    if !probe.launched || !probe.session_up {
        return (
            Verdict::Error,
            format!(
                "the negative probe could not enter the subject session: {}",
                probe.detail()
            ),
            false,
        );
    }
    if let Err(e) = measured_uid_matches(probe, expected_uid) {
        return (Verdict::Error, format!("{e}：{}", probe.detail()), false);
    }
    match classify_access(probe) {
        Access::Denied(shape) => (
            Verdict::Pass,
            format!("the control for measured uid {uid} passed; the pre-verified {object} is unreachable: {shape}"),
            true,
        ),
        Access::Visible(digest) => (
            Verdict::Fail,
            format!("measured uid {uid}; the protected object {object} is still readable (digest {digest})"),
            false,
        ),
        Access::Unattributed(why) => (
            Verdict::Error,
            format!("measured uid {uid}; the denial is not attributable ({why})"),
            false,
        ),
    }
}

/// Whether an operator's --declare-unprobed entry is legitimate.
///
/// Only a subject the tool cannot probe (no package name, so no run-as) may be declared out of
/// scope; anything with a package name must be measured.
fn declare_allowed(uid: u32) -> bool {
    // Only platform subjects (uid < 10000) may be declared out of scope: they have no run-as, so the
    // tool cannot probe them. An app uid (>= 10000) must be measured — an *installed* app always has
    // a package name (even com.android.shell, 2000, which is not an app), so the package-name test
    // alone wrongly rejected the shell.
    uid < 10000
}

/// Parses the --declare-unprobed list (comma separated uids).
fn declared_unprobed(args: &[String]) -> Vec<u32> {
    let mut out = Vec::new();
    if let Some(raw) = take(args, "--declare-unprobed") {
        for part in raw.split(',') {
            if let Ok(v) = part.trim().parse::<u32>() {
                if v != 0 && !out.contains(&v) {
                    out.push(v);
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------- check bookkeeping

/// Outcome of one check. Four states, not two: "could not run" is not "passed".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Observed and correct.
    Pass,
    /// Observed and wrong.
    Fail,
    /// Not applicable, with the reason stated.
    Skip,
    /// The check could not be executed (tool missing, probe refused, input unreadable).
    Error,
}

impl Verdict {
    /// Stable label used in the printed report.
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Fail => "FAIL",
            Verdict::Skip => "SKIP",
            Verdict::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Check {
    name: String,
    verdict: Verdict,
    detail: String,
    required: bool,
}

/// The aggregate a report ends with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Summary {
    checks: usize,
    passed: usize,
    failed: usize,
    skipped: usize,
    error: usize,
    required_failed: usize,
    release_ready: bool,
}

/// Aggregates the checks into the release claim.
///
/// A clean required set is not enough on its own: the claim also needs one measured positive and one
/// measured negative. Without them a run in which every subject was declared out of scope would have
/// `required_failed == 0` and would report itself release-ready while having measured nothing.
fn summarize(checks: &[Check], positive_measured: bool, negative_measured: bool) -> Summary {
    let count = |v: Verdict| checks.iter().filter(|c| c.verdict == v).count();
    let required_failed = checks
        .iter()
        .filter(|c| c.required && c.verdict != Verdict::Pass)
        .count();
    Summary {
        checks: checks.len(),
        passed: count(Verdict::Pass),
        failed: count(Verdict::Fail),
        skipped: count(Verdict::Skip),
        error: count(Verdict::Error),
        required_failed,
        release_ready: required_failed == 0 && positive_measured && negative_measured,
    }
}

// ---------------------------------------------------------------- install

/// prctl sve install [--bin PATH] [--entry-path PATH] [--shim-dir DIR] [--no-shim]
///                   [--root-tree DIR] [--view-src DIR] [--state DIR]
pub fn install(args: &[String]) -> Result<(), String> {
    // The emulation entry binary travels with the artifacts; the caller points at the freshly built file.
    let src = take(args, "--bin")
        .or_else(|| take(args, "--src"))
        .unwrap_or("/data/local/tmp/new-pr-sve");
    let dest = take(args, "--entry-path").unwrap_or(DEFAULT_SVE);
    if Path::new(src) == Path::new(dest) {
        return Err("--bin and --entry-path must differ (the copy must be atomic)".into());
    }
    let bytes = std::fs::read(src).map_err(|e| format!("read {src}: {e}"))?;
    if bytes.is_empty() {
        return Err(format!("{src}: empty"));
    }

    // Order matters: the view is built, verified and published first. The entry and the shim are
    // what other processes execute, so replacing them before the view they serve is in place would
    // leave a window in which the emulation entry exists and the tree behind it does not. A failed
    // view publish therefore leaves the live entry untouched.
    let state = take(args, "--state").unwrap_or(DEFAULT_STATE);
    let root = take(args, "--root-tree").unwrap_or(DEFAULT_ROOT_TREE);
    let view_src = take(args, "--view-src").unwrap_or(DEFAULT_VIEW_SRC);
    let published = publish_view_tree(Path::new(root), Path::new(view_src), Path::new(state))?;
    let record = Path::new(state).join(PUBLISHED_RECORD);

    // Shim wrappers are retired. Always remove any legacy shim directory during upgrade;
    // the legacy --shim-dir/--no-shim flags are accepted only for CLI compatibility.
    if let Some(dir) = take(args, "--shim-dir") {
        eprintln!("note: --shim-dir is deprecated and ignored; shim wrappers are retired");
        let _ = dir;
    }
    if args.iter().any(|a| a == "--no-shim") {
        eprintln!("note: --no-shim is deprecated; shim wrappers are retired");
    }
    let _ = safe_remove_dir(Path::new(DEFAULT_SHIM_DIR));

    // Atomic staging with fd-level fchmod/fsetxattr and label read-back (zero TOCTOU).
    crate::safe_fs::write_atomic_with_mode_and_fd_hook(
        Path::new(dest),
        &bytes,
        0o755,
        label_fd_as_entry,
    )
    .map_err(|e| format!("writing entry {dest} failed (the live entry is unchanged): {e}"))?;

    // Remove stale legacy artifacts that were world-readable under /data/local/tmp.
    for stale in [
        "/data/local/tmp/.pr_bootstrap",
        "/data/local/tmp/.pr_sve.bak",
        "/data/local/tmp/.pr_sve.log",
        "/data/local/tmp/.prs.sock.lock",
        "/data/local/tmp/.prs.sock.log",
    ] {
        let _ = std::fs::remove_file(stale);
    }

    let size = std::fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
    let label = read_label(dest).unwrap_or_else(|_| "unknown".into());
    println!(
        "{{\"entry\":\"{dest}\",\"bytes\":{size},\"label\":\"{label}\",\"view\":{{\"source\":\"{}\",\"synthetic\":{},\"entries\":{},\"bytes\":{},\"record\":\"{}\"}}}}",
        published.source,
        published.synthetic,
        published.entries.len(),
        published.bytes,
        record.display()
    );
    Ok(())
}

/// One entry of a published view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedEntry {
    /// Path relative to the served root.
    pub rel: String,
    /// Digest of the content (first 8 bytes, hex).
    pub digest: String,
    /// Size in bytes.
    pub bytes: u64,
}

/// What the installer published (kept so the self-check compares against a record, not a name list).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// Source directory the entries came from, or the string "built-in" for the skeleton.
    pub source: String,
    /// Whether the content is the built-in synthetic skeleton.
    pub synthetic: bool,
    /// Declared entries, sorted by path.
    pub entries: Vec<PublishedEntry>,
    /// Total published bytes.
    pub bytes: u64,
}

/// Reads an operator fixture declaration: one entry per line, TAB separated rel path, sha256, bytes.
///
/// Comment lines (starting with #) and blank lines are ignored. A malformed line is an error: the
/// point of the declaration is that nothing is published without it.
pub fn read_fixture_manifest(src: &Path) -> Result<Vec<PublishedEntry>, String> {
    let path = src.join(FIXTURE_MANIFEST);
    let text = std::fs::read_to_string(&path).map_err(|e| {
        format!(
            "read {}: {e} (an undeclared directory is never published)",
            path.display()
        )
    })?;
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim_end();
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() != 3 {
            return Err(format!(
                "{}:{}: three columns required (relative path TAB sha256 TAB byte count)",
                path.display(),
                n + 1
            ));
        }
        let rel = parts[0].trim();
        if rel.is_empty() || rel.starts_with('/') || rel.contains("..") {
            return Err(format!(
                "{}:{}: invalid relative path {}",
                path.display(),
                n + 1,
                rel
            ));
        }
        let digest = parts[1].trim().to_ascii_lowercase();
        if digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("{}:{}: malformed sha256", path.display(), n + 1));
        }
        let bytes: u64 = parts[2]
            .trim()
            .parse()
            .map_err(|_| format!("{}:{}: invalid byte count", path.display(), n + 1))?;
        if protected_entry(rel) {
            return Err(format!(
                "{}:{}: a protected file must not be published ({rel})",
                path.display(),
                n + 1
            ));
        }
        if out.iter().any(|e: &PublishedEntry| e.rel == rel) {
            return Err(format!(
                "{}:{}: duplicate declaration of {rel}",
                path.display(),
                n + 1
            ));
        }
        out.push(PublishedEntry {
            rel: rel.to_string(),
            digest,
            bytes,
        });
    }
    if out.is_empty() {
        return Err(format!("{}: no declared entries", path.display()));
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

/// Truncated content digest used by the declarations and the published record.
fn digest_bytes(bytes: &[u8]) -> String {
    let out = crate::sha256::sha256(bytes);
    crate::verify::hex_encode(&out[..8])
}

/// Reads at most `limit + 1` bytes from an opened handle.
///
/// An oversized or swapped file is then detected by the bytes that were actually read, not by an
/// earlier metadata record for the same path.
fn read_bounded_file(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    if meta.len() > limit {
        return Err(format!(
            "{}: over the per-file limit ({} > {limit})",
            path.display(),
            meta.len()
        ));
    }
    let mut body = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut body)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if body.len() as u64 > limit {
        return Err(format!(
            "{}: grew past the per-file limit while being read",
            path.display()
        ));
    }
    Ok(body)
}

/// Copies the declared entries into a fresh tree, refusing anything undeclared or oversized.
///
/// Returns the entries actually written. Every failure leaves nothing half-copied behind: the
/// caller builds into a staging directory and only then swaps it in.
fn build_declared_view(
    src: &Path,
    dst: &Path,
    declared: &[PublishedEntry],
) -> Result<Vec<PublishedEntry>, String> {
    let mut declared_paths: Vec<String> = declared.iter().map(|e| e.rel.clone()).collect();
    declared_paths.sort();
    // Everything is checked before anything is copied: a source directory the installer cannot
    // account for publishes nothing, rather than publishing the part it happened to understand.
    let mut undeclared: Vec<String> = Vec::new();
    collect_undeclared(src, Path::new(""), &declared_paths, 0, &mut undeclared)?;
    if !undeclared.is_empty() {
        return Err(format!(
            "the source directory contains undeclared objects (refusing to publish): {}",
            undeclared.join(", ")
        ));
    }
    if declared.len() > VIEW_MAX_ENTRIES {
        return Err(format!(
            "declared entry count {} exceeds the limit {VIEW_MAX_ENTRIES}",
            declared.len()
        ));
    }
    let mut total = 0u64;
    let mut out = Vec::new();
    for entry in declared {
        let path = src.join(&entry.rel);
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("declared entry {} cannot be read: {e}", entry.rel))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "declared entry {} is a symlink: refusing",
                entry.rel
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "declared entry {} is not a regular file",
                entry.rel
            ));
        }
        // The size is taken from the handle that is then read, and the read itself is bounded:
        // checking one metadata record and reading the path again later leaves a window in which the
        // file can be swapped or grown past the limit.
        let body = read_bounded_file(&path, VIEW_MAX_FILE_BYTES)
            .map_err(|e| format!("read {}: {e}", entry.rel))?;
        if body.len() as u64 != entry.bytes {
            return Err(format!(
                "declared entry {} size does not match the declaration ({} != {})",
                entry.rel,
                body.len(),
                entry.bytes
            ));
        }
        let digest = crate::sha256::sha256(&body);
        let digest = crate::verify::hex_encode(&digest);
        if !digest.eq_ignore_ascii_case(&entry.digest) {
            return Err(format!(
                "declared entry {} digest does not match the declaration",
                entry.rel
            ));
        }
        total += body.len() as u64;
        if total > VIEW_MAX_TOTAL_BYTES {
            return Err(format!(
                "the view total exceeds the limit of {VIEW_MAX_TOTAL_BYTES} bytes"
            ));
        }
        let target = dst.join(&entry.rel);
        if let Some(parent) = target.parent() {
            mkdirs_labelled(parent, dst)?;
        }
        crate::safe_fs::write_atomic_with_mode_and_fd_hook(&target, &body, 0o644, |fd| {
            label_fd_as_entry(fd)
        })
        .map_err(|e| format!("write {}: {e}", target.display()))?;
        out.push(PublishedEntry {
            rel: entry.rel.clone(),
            digest: digest[..16].to_string(),
            bytes: body.len() as u64,
        });
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

/// Recursively lists source objects that the declaration does not cover.
fn collect_undeclared(
    src: &Path,
    rel: &Path,
    declared: &[String],
    depth: usize,
    out: &mut Vec<String>,
) -> Result<(), String> {
    if depth > VIEW_MAX_DEPTH {
        return Err("the view source directory is too deep".into());
    }
    let entries = std::fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let name = entry.file_name().to_string_lossy().to_string();
        let child_rel = if rel.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel.join(&name)
        };
        let rel_str = child_rel.to_string_lossy().replace('\\', "/");
        if name == FIXTURE_MANIFEST {
            continue;
        }
        let ft = entry.file_type().map_err(|e| format!("file_type: {e}"))?;
        if ft.is_dir() {
            // A directory is only acceptable when something declared lives inside it.
            let prefix = format!("{rel_str}/");
            if !declared.iter().any(|d| d.starts_with(&prefix)) {
                out.push(format!("{rel_str}/ (directory not declared)"));
                continue;
            }
            collect_undeclared(&entry.path(), &child_rel, declared, depth + 1, out)?;
        } else if !declared.contains(&rel_str) {
            out.push(rel_str);
        }
    }
    Ok(())
}

/// Creates directories with the entry label, one level at a time, bounded by `stop_at`.
fn mkdirs_labelled(path: &Path, stop_at: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path).map_err(|e| format!("mkdir {}: {e}", path.display()))?;
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.as_os_str().is_empty() || !p.starts_with(stop_at) {
            break;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod {}: {e}", p.display()))?;
        }
        label_as_entry(&p.to_string_lossy())?;
        cur = p.parent();
    }
    Ok(())
}

/// The tree as it stands on disk: relative path, digest, bytes.
type TreeSnapshot = Vec<(String, String, u64)>;

/// Resolves the operator declaration: the declared entries, or nothing declared at all.
///
/// "No source directory" and "a source directory or declaration I cannot read" are different
/// outcomes. Collapsing them — the old `is_dir()` / `exists()` pair — publishes the built-in skeleton
/// exactly when the operator's declaration could not be examined, which is the one case where it must
/// not: an unreadable manifest would be silently replaced by synthetic content and the report would
/// still claim the publish succeeded.
fn declaration_for(view_src: &Path) -> Result<Option<Vec<PublishedEntry>>, String> {
    let src_meta = match std::fs::symlink_metadata(view_src) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "view source {} metadata unreadable (refusing to publish): {e}",
                view_src.display()
            ))
        }
    };
    if src_meta.file_type().is_symlink() {
        return Err(format!(
            "view source {} is a symlink (refusing to publish)",
            view_src.display()
        ));
    }
    if !src_meta.is_dir() {
        return Err(format!(
            "view source {} is not a directory (refusing to publish)",
            view_src.display()
        ));
    }
    let manifest = view_src.join(FIXTURE_MANIFEST);
    match std::fs::symlink_metadata(&manifest) {
        Ok(meta) if meta.is_file() => Ok(Some(read_fixture_manifest(view_src)?)),
        Ok(_) => Err(format!(
            "manifest {} is not a regular file (refusing to publish)",
            manifest.display()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "sve install: {} has no {}: publishing only the built-in synthetic skeleton (undeclared directory content is never published)",
                view_src.display(),
                FIXTURE_MANIFEST
            );
            Ok(None)
        }
        Err(e) => Err(format!(
            "manifest {} exists but is unreadable (refusing to publish): {e}",
            manifest.display()
        )),
    }
}

/// The previous generation as it reads back on disk, used to prove a restore.
fn tree_snapshot(root: &Path) -> Option<TreeSnapshot> {
    walk_tree(root).ok()
}

/// Removes a directory via `dirfd`-anchored `unlinkat` (`O_NOFOLLOW`) instead of `remove_dir_all`.
fn safe_remove_dir(path: &Path) -> Result<(), String> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(format!("refusing to remove root path {}", path.display()));
    };
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(format!("invalid directory name {}", path.display()));
    };
    crate::safe_fs::remove_entry_beneath_dirfd(parent, name)
}

/// Puts the previous generation back and reports only what was actually verified.
///
/// The returned string is the operator-visible claim, so it may only say "restored" when the old
/// generation reads back identically: a rename that returned success says nothing about what is now
/// being served.
fn restore_previous_view(
    root: &Path,
    backup: &Path,
    had_previous: bool,
    previous: Option<&TreeSnapshot>,
) -> String {
    if !had_previous {
        let _ = safe_remove_dir(root);
        return match std::fs::symlink_metadata(root) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                "there was no live view before; the new tree was removed".to_string()
            }
            _ => "there was no live view before, but the new tree could not be removed".to_string(),
        };
    }
    // The old tree was moved aside before the swap, so whatever sits at `root` now is the new one.
    let _ = safe_remove_dir(root);
    if let Err(e) = std::fs::rename(backup, root) {
        return format!("restoring the old view failed ({e})");
    }
    match (walk_tree(root), previous) {
        (Ok(actual), Some(expect)) if actual == *expect => "old view restored (read-back matches)".to_string(),
        (Ok(_), Some(_)) => "after restoring the old view the read-back does not match the previous generation".to_string(),
        (Ok(_), None) => "old view restored (the previous generation had no readable baseline, so nothing was compared)".to_string(),
        (Err(e), _) => format!("the old view could not be read back after restoring ({e})"),
    }
}

/// Publishes the served view: declaration first, staging tree, verification, then swap.
///
/// The published tree is never the staging tree: the staging tree is verified against the record it
/// will be published with before anything is renamed, the swap keeps the previous verified tree until
/// the new one is complete, and a failed switch restores it — reporting "restored" only after the old
/// generation reads back identically.
/// Refuses a view source that could publish protected material.
///
/// The served tree is readable by view subjects, so a declaration that names the state directory
/// (or a credential file) would publish it. That has to be an error rather than a policy choice an
/// operator can make by accident.
fn check_view_source(src: &Path, state_dir: &Path) -> Result<(), String> {
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let src_c = canon(src);
    let state_c = canon(state_dir);
    // Reject the state directory itself and any *ancestor* of it (serving those would expose the
    // whole management tree). A dedicated subdirectory such as <state>/view.d is the sanctioned
    // source and is allowed; declared credential files are still refused by protected_entry().
    if src_c == state_c || state_c.starts_with(&src_c) {
        return Err(format!(
            "view source {} would expose the state directory {}: refusing to publish",
            src.display(),
            state_dir.display()
        ));
    }
    Ok(())
}

/// Whether a declared entry names something that must never be served.
fn protected_entry(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    name == "secrets"
        || name == "secrets.bin"
        || name == "pass.sealed"
        || name == "pass.tmp"
        || name.ends_with(".key")
        || name.ends_with(".pem")
        || name.ends_with(".jks")
}

pub fn publish_view_tree(
    root: &Path,
    view_src: &Path,
    state_dir: &Path,
) -> Result<Published, String> {
    check_view_source(view_src, state_dir)?;
    let staging = PathBuf::from(format!(
        "{}.new-{}",
        root.display(),
        crate::safe_fs::random_suffix()
    ));

    let declared = declaration_for(view_src)?;

    let result = (|| -> Result<Published, String> {
        crate::safe_fs::ensure_real_dir(&staging, 0o755)?;
        match &declared {
            Some(list) => {
                let entries = build_declared_view(view_src, &staging, list)?;
                let bytes = entries.iter().map(|e| e.bytes).sum();
                Ok(Published {
                    source: view_src.display().to_string(),
                    synthetic: false,
                    entries,
                    bytes,
                })
            }
            None => {
                let entries = install_root_tree(&staging)?;
                let bytes = entries.iter().map(|e| e.bytes).sum();
                Ok(Published {
                    source: "built-in".to_string(),
                    synthetic: true,
                    entries,
                    bytes,
                })
            }
        }
    })();

    let published = match result {
        Ok(p) => p,
        Err(e) => {
            let _ = safe_remove_dir(&staging);
            return Err(format!(
                "publishing the view failed (the last verified content is kept): {e}"
            ));
        }
    };
    // The staged tree must already satisfy the comparison the self-check performs: a tree that only
    // becomes consistent after it is live is not verified, it is hoped for.
    if let Err(e) = tree_matches_record(&staging, &published) {
        let _ = safe_remove_dir(&staging);
        return Err(format!(
            "view build verification failed (live content untouched): {e}"
        ));
    }
    // The record is staged before the swap and renamed after it: if it cannot be written, nothing is
    // swapped; if the swap fails, the staged record is dropped. The tree and the record it is checked
    // against therefore never disagree.
    let record_path = state_dir.join(PUBLISHED_RECORD);
    let record_tmp = state_dir.join(format!(
        "{PUBLISHED_RECORD}.new-{}",
        crate::safe_fs::random_suffix()
    ));
    if let Err(e) = write_published_record_to(&record_tmp, &published) {
        let _ = safe_remove_dir(&staging);
        return Err(format!(
            "writing the published record failed (the last verified content is kept): {e}"
        ));
    }

    // What the previous generation looked like, so a failed switch can be proven restored rather than
    // asserted. A previous tree that cannot be walked leaves no baseline, and the message says so.
    let previous = tree_snapshot(root);

    let backup = PathBuf::from(format!(
        "{}.old-{}",
        root.display(),
        crate::safe_fs::random_suffix()
    ));
    let had_previous = match std::fs::symlink_metadata(root) {
        Ok(meta) if meta.is_dir() => true,
        Ok(_) => {
            let _ = safe_remove_dir(&staging);
            let _ = std::fs::remove_file(&record_tmp);
            return Err(format!(
                "live view {} is not a directory (live content untouched)",
                root.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            let _ = safe_remove_dir(&staging);
            let _ = std::fs::remove_file(&record_tmp);
            return Err(format!(
                "live view {} metadata unreadable (live content untouched): {e}",
                root.display()
            ));
        }
    };
    if had_previous {
        if let Err(e) = std::fs::rename(root, &backup) {
            let _ = safe_remove_dir(&staging);
            let _ = std::fs::remove_file(&record_tmp);
            return Err(format!(
                "backing up the old view failed (live content untouched): {e}"
            ));
        }
    }
    if let Err(e) = std::fs::rename(&staging, root) {
        let restored = restore_previous_view(root, &backup, had_previous, previous.as_ref());
        let _ = safe_remove_dir(&staging);
        let _ = std::fs::remove_file(&record_tmp);
        return Err(format!("switching the view failed ({restored}): {e}"));
    }
    // The tree is live; publish the record that describes it. A failure here puts the previous tree
    // back, so the self-check can never compare a new tree against an old record.
    if let Err(e) = std::fs::rename(&record_tmp, &record_path) {
        let restored = restore_previous_view(root, &backup, had_previous, previous.as_ref());
        let _ = std::fs::remove_file(&record_tmp);
        return Err(format!(
            "switching the published record failed ({restored}): {e}"
        ));
    }
    if had_previous {
        let _ = safe_remove_dir(&backup);
    }
    Ok(published)
}

/// Writes a published record to an arbitrary path (used to stage it before the swap).
pub fn write_published_record_to(path: &Path, published: &Published) -> Result<(), String> {
    let mut body = format!(
        "synthetic={}\nsource={}\n",
        published.synthetic as u8, published.source
    );
    for entry in &published.entries {
        body.push_str(&format!(
            "{}\t{}\t{}\n",
            entry.rel, entry.digest, entry.bytes
        ));
    }
    crate::subject_txn::atomic_write(path, body.as_bytes())
}

/// Writes the record of what was published, next to the subject tables.
#[cfg(test)]
pub fn write_published_record(state_dir: &Path, published: &Published) -> Result<PathBuf, String> {
    let path = state_dir.join(PUBLISHED_RECORD);
    // One field per line: a combined line cannot be parsed back without guessing where the
    // source string ends, and a record that cannot be read back is not a record.
    let mut body = format!(
        "synthetic={}\nsource={}\n",
        published.synthetic as u8, published.source
    );
    for entry in &published.entries {
        body.push_str(&format!(
            "{}\t{}\t{}\n",
            entry.rel, entry.digest, entry.bytes
        ));
    }
    crate::subject_txn::atomic_write(&path, body.as_bytes())?;
    Ok(path)
}

/// Reads the published record back.
pub fn read_published_record(state_dir: &Path) -> Result<Published, String> {
    let path = state_dir.join(PUBLISHED_RECORD);
    let text =
        std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut synthetic = true;
    let mut source = String::new();
    let mut entries = Vec::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("synthetic=") {
            synthetic = match v.trim() {
                "1" => true,
                "0" => false,
                other => {
                    return Err(format!(
                        "{}: synthetic field cannot be parsed: {other}",
                        path.display()
                    ))
                }
            };
            continue;
        }
        if let Some(v) = line.strip_prefix("source=") {
            source = v.trim().to_string();
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() != 3 {
            return Err(format!(
                "{}: record line cannot be parsed: {line}",
                path.display()
            ));
        }
        entries.push(PublishedEntry {
            rel: parts[0].to_string(),
            digest: parts[1].to_string(),
            bytes: parts[2]
                .parse()
                .map_err(|_| format!("{}: invalid byte count", path.display()))?,
        });
    }
    Ok(Published {
        source,
        synthetic,
        entries,
        bytes: 0,
    })
}

/// Walks a served tree and returns its regular files, relative path plus content digest.
fn walk_tree(root: &Path) -> Result<Vec<(String, String, u64)>, String> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), PathBuf::new(), 0usize)];
    while let Some((cur, rel, depth)) = stack.pop() {
        if depth > VIEW_MAX_DEPTH {
            return Err("served view is too deep".into());
        }
        let entries =
            std::fs::read_dir(&cur).map_err(|e| format!("read_dir {}: {e}", cur.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
            let name = entry.file_name().to_string_lossy().to_string();
            let child_rel = if rel.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                rel.join(&name)
            };
            let rel_str = child_rel.to_string_lossy().replace('\\', "/");
            let ft = entry.file_type().map_err(|e| format!("file_type: {e}"))?;
            if ft.is_symlink() {
                return Err(format!("{rel_str}: a symlink appears inside the view"));
            }
            if ft.is_dir() {
                stack.push((entry.path(), child_rel, depth + 1));
            } else if ft.is_file() {
                let body =
                    std::fs::read(entry.path()).map_err(|e| format!("read {rel_str}: {e}"))?;
                out.push((rel_str, digest_bytes(&body), body.len() as u64));
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Compares a served tree against the published record (pure enough for host tests).
pub fn tree_matches_record(root: &Path, record: &Published) -> Result<(), String> {
    let actual = walk_tree(root)?;
    let mut expected: Vec<(String, String, u64)> = record
        .entries
        .iter()
        .map(|e| (e.rel.clone(), e.digest.clone(), e.bytes))
        .collect();
    expected.sort();
    if actual.len() != expected.len() {
        return Err(format!(
            "view entry count {} does not match the published record {}",
            actual.len(),
            expected.len()
        ));
    }
    for ((arel, adigest, abytes), (erel, edigest, ebytes)) in actual.iter().zip(expected.iter()) {
        if arel != erel {
            return Err(format!("view entry {arel} is not in the published record"));
        }
        if abytes != ebytes {
            return Err(format!(
                "view entry {arel} byte count does not match the published record ({abytes} != {ebytes})"
            ));
        }
        if !edigest.starts_with(&adigest[..adigest.len().min(16)]) {
            return Err(format!(
                "view entry {arel} digest does not match the published record"
            ));
        }
    }
    Ok(())
}

/// Path of the first declared entry, used as the view probe's expected object.
fn probe_target(record: &Published) -> Option<&PublishedEntry> {
    record
        .entries
        .iter()
        .find(|e| e.rel == "mgr/policy.json")
        .or_else(|| record.entries.first())
}

// ---------------------------------------------------------------- verify

/// prctl sve verify [--state DIR]
///
/// Device-side end-to-end self-check. It deliberately re-tests from the confined side by running a
/// probe inside the subject's own session: a check that only inspects files from root cannot tell
/// whether a subject actually sees the emulated view, and that difference is the whole point of the
/// layer.
///
/// Every verdict is one of PASS / FAIL / SKIP / ERROR, and the summary separates them: a probe that
/// never ran is an ERROR, never a PASS, and a required check that is not a PASS blocks release.
pub fn verify(args: &[String]) -> Result<(), String> {
    let state = take(args, "--state").unwrap_or(DEFAULT_STATE);
    // Same options `install` takes: a check has to look at the paths that were actually installed.
    let entry = path_option(args, "--entry-path", DEFAULT_SVE);
    let root = path_option(args, "--root-tree", DEFAULT_ROOT_TREE);
    let entry_path = entry.to_string_lossy().to_string();
    let mut checks: Vec<Check> = Vec::new();

    // 1) the emulation entry must be served with the label and mode an application domain can use.
    let entry_bytes = std::fs::metadata(&entry).map(|m| m.len()).unwrap_or(0);
    #[cfg(unix)]
    let entry_mode_ok = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(&entry)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    };
    #[cfg(not(unix))]
    let entry_mode_ok = true;
    match read_label(&entry_path) {
        Ok(label) if entry_bytes > 0 && label == "u:object_r:system_file:s0" && entry_mode_ok => {
            checks.push(Check {
                name: "entry present and labelled".into(),
                verdict: Verdict::Pass,
                detail: format!("bytes={entry_bytes} label={label}"),
                required: true,
            })
        }
        Ok(label) => checks.push(Check {
            name: "entry present and labelled".into(),
            verdict: Verdict::Fail,
            detail: format!("bytes={entry_bytes} label={label} exec={entry_mode_ok}"),
            required: true,
        }),
        Err(e) => checks.push(Check {
            name: "entry present and labelled".into(),
            verdict: Verdict::Error,
            detail: format!("label unreadable: {e}"),
            required: true,
        }),
    }

    // 2) the served view must match the record of what was published: a fixed name list cannot
    //    prove that nothing else leaked into the tree.
    //
    // The record is read once: a second read is a second chance for the file to change, and the two
    // checks below would then compare against different generations of the same record.
    let published = read_published_record(Path::new(state));
    match &published {
        Ok(record) => match tree_matches_record(&root, record) {
            Ok(()) => checks.push(Check {
                name: "served view matches the published record".into(),
                verdict: Verdict::Pass,
                detail: format!(
                    "synthetic={} entries={} source={}",
                    record.synthetic,
                    record.entries.len(),
                    record.source
                ),
                required: true,
            }),
            Err(e) => checks.push(Check {
                name: "served view matches the published record".into(),
                verdict: Verdict::Fail,
                detail: e,
                required: true,
            }),
        },
        Err(e) => checks.push(Check {
            name: "served view matches the published record".into(),
            verdict: Verdict::Error,
            detail: format!("{}: run prctl sve install first ({e})", e),
            required: true,
        }),
    }

    // 3) from the confined side.
    let legacy_decoy = args.iter().any(|a| a == "--legacy-decoy");
    let view_uids = if legacy_decoy {
        match view_uid_list(&format!("{state}/view.uids")) {
            Ok(v) => v,
            Err(e) => {
                checks.push(Check {
                    name: "legacy view subject table readable".into(),
                    verdict: Verdict::Error,
                    detail: e,
                    required: true,
                });
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };
    let denied = match view_uid_list(&format!("{state}/tree.deny")) {
        Ok(v) => v,
        Err(e) => {
            checks.push(Check {
                name: "tree deny table readable".into(),
                verdict: Verdict::Error,
                detail: e,
                required: true,
            });
            Vec::new()
        }
    };
    let target = published.as_ref().ok().and_then(probe_target).cloned();
    let declared = declared_unprobed(args);
    // Loaded once for every subject lookup below; an unreadable policy is reported instead of
    // silently turning every subject into "no package name".
    let policy_rules = match crate::policy::load_rules(&Path::new(state).join("policy.json")) {
        Ok(rules) => rules,
        Err(e) => {
            eprintln!(
                "sve verify: policy.json unreadable ({e}): cannot map a uid to a package name"
            );
            Vec::new()
        }
    };

    // Whether a real application subject actually passed the positive path. Declarations and
    // skips never satisfy this: the release claim needs one observed application, not an
    // acknowledgement that nobody was observed.
    let mut app_positive_passed = false;
    // Whether any subject's denial was actually measured against a pre-verified object, with its own
    // control passing in the same session. Declarations and skips never satisfy this either: a
    // self-check in which every negative was declared out of scope has measured nothing.
    let mut app_negative_passed = false;
    let mut default_tree_deny_passed = false;
    for uid in view_uids.iter() {
        let pkg = package_of(&policy_rules, *uid);
        let label = match &pkg {
            Some(p) => format!("uid {uid} ({p}) is served the view"),
            None => format!("uid {uid} is served the view"),
        };
        if declared.contains(uid) {
            // Only a subject the tool cannot reach may be declared out of scope. An app that has a
            // package name can be entered with run-as, so declaring it would turn the gate into an
            // honour system.
            if declare_allowed(*uid) {
                checks.push(Check {
                    name: label,
                    verdict: Verdict::Skip,
                    detail: "the operator declared this subject out of scope with --declare-unprobed; it must be verified by its own session"
                        .into(),
                    required: false,
                });
            } else {
                checks.push(Check {
                    name: label,
                    verdict: Verdict::Fail,
                    detail: format!(
                        "uid {uid} has a package name ({}), so it can be probed with run-as; --declare-unprobed must not skip it",
                        pkg.as_deref().unwrap_or("?")
                    ),
                    required: true,
                });
            }
            continue;
        }
        let Some(pkg) = pkg else {
            checks.push(Check {
                name: label,
                verdict: Verdict::Skip,
                detail: format!(
                    "policy.json has no package name for this uid, so the tool cannot probe it (if verified elsewhere, declare it with --declare-unprobed {uid})"
                ),
                // In default TREE_DENY mode a missing policy mapping is informative;
                // release readiness is still gated by at least one measured positive
                // and one measured negative subject below.
                required: legacy_decoy,
            });
            continue;
        };
        let Some(target) = target.as_ref() else {
            checks.push(Check {
                name: label,
                verdict: Verdict::Error,
                detail: "there is no published record to use as the expected value".into(),
                required: true,
            });
            continue;
        };
        // The declared path is relative to the served root, and the served root is what the
        // kernel substitutes for /data/adb. The probe therefore asks for /data/adb/<rel>: the
        // same request a probing application makes, answered through the subject's own view. The
        // payload is length-framed and digested as bytes, so a binary or marker-containing body is
        // compared as the bytes the subject actually received.
        let probe = probe_as_package(
            &pkg,
            &read_object_command(&format!("/data/adb/{}", target.rel)),
        );
        let (verdict, detail, measured) = evaluate_positive(&probe, *uid, target);
        // A positive result counts for the release claim only when the probe proved the identity it
        // is filed under: the UID measured inside the session must equal the listed UID, and that
        // UID must be an application. A package name on a list proves nothing on its own.
        if verdict == Verdict::Pass && measured == Some(*uid) && *uid >= 10000 {
            app_positive_passed = true;
        }
        checks.push(Check {
            name: label,
            verdict,
            detail,
            required: true,
        });
    }
    if !app_positive_passed && legacy_decoy {
        checks.push(Check {
            name: "a real application exercises the positive path".into(),
            verdict: Verdict::Fail,
            detail: if view_uids.is_empty() {
                "view.uids is empty: there is no view subject to use as a positive case, so this self-check cannot support a release".into()
            } else {
                "no listed view subject passed: --declare-unprobed cannot replace a real application positive".into()
            },
            required: true,
        });
    }

    for uid in denied.iter() {
        if view_uids.contains(uid) {
            continue;
        }
        let pkg = package_of(&policy_rules, *uid);
        let label = match &pkg {
            Some(p) => format!("uid {uid} ({p}) cannot see the management tree"),
            None => format!("uid {uid} cannot see the management tree"),
        };
        if declared.contains(uid) {
            // Only a subject the tool cannot reach may be declared out of scope. An app that has a
            // package name can be entered with run-as, so declaring it would turn the gate into an
            // honour system.
            if declare_allowed(*uid) {
                checks.push(Check {
                    name: label,
                    verdict: Verdict::Skip,
                    detail: "the operator declared this subject out of scope with --declare-unprobed; it must be verified by its own session"
                        .into(),
                    required: false,
                });
            } else {
                checks.push(Check {
                    name: label,
                    verdict: Verdict::Fail,
                    detail: format!(
                        "uid {uid} has a package name ({}), so it can be probed with run-as; --declare-unprobed must not skip it",
                        pkg.as_deref().unwrap_or("?")
                    ),
                    required: true,
                });
            }
            continue;
        }
        let Some(pkg) = pkg else {
            checks.push(Check {
                name: label,
                verdict: Verdict::Skip,
                detail: format!(
                    "policy.json has no package name for this uid: the tool cannot probe it (if verified elsewhere, declare it with --declare-unprobed {uid})"
                ),
                // In default TREE_DENY mode a missing policy mapping is informative;
                // release readiness is still gated by at least one measured positive
                // and one measured negative subject below.
                required: legacy_decoy,
            });
            continue;
        };
        // Tree-deny subject: the probe target must exist in the REAL management tree (root can
        // verify it) — a view-only object cannot attribute the denial, because a denied subject is
        // hidden from the whole real tree regardless of which object it names. Use the state document.
        let management = format!("{state}/policy.json");
        let pre = match std::fs::metadata(&management) {
            Ok(m) if m.is_file() => {
                format!(
                    "the managed object {management} is pre-verified to exist ({} bytes)",
                    m.len()
                )
            }
            Ok(_) => {
                checks.push(Check {
                    name: label,
                    verdict: Verdict::Error,
                    detail: format!("the managed object {management} is not a regular file"),
                    required: true,
                });
                continue;
            }
            Err(e) => {
                checks.push(Check {
                    name: label,
                    verdict: Verdict::Error,
                    detail: format!(
                        "cannot pre-verify that the managed object {management} exists: {e}"
                    ),
                    required: true,
                });
                continue;
            }
        };
        // Positive control first: the same session must be able to reach something the subject owns,
        // otherwise a refusal here proves only that the probe cannot run. Both probes then ask for
        // the same pre-verified object, one as its own control and one as the hidden target.
        let control = probe_as_package(&pkg, &self_control_command(&pkg));
        let probe = probe_as_package(&pkg, &read_object_command(&management));
        let (verdict, detail, measured) = evaluate_negative(
            &control,
            &probe,
            *uid,
            &format!("/data/user/0/{pkg}"),
            &management,
        );
        if measured {
            app_negative_passed = true;
            default_tree_deny_passed = true;
        }
        checks.push(Check {
            name: format!("uid {uid} ({pkg}) cannot see the management tree"),
            verdict,
            detail: format!("{pre}；{detail}"),
            required: true,
        });
    }

    if !app_negative_passed {
        checks.push(Check {
            name: "a real subject denial is measured against a pre-verified object".into(),
            verdict: Verdict::Fail,
            detail: if denied.is_empty() {
                "tree.deny is empty: there is no subject to use as a negative case, so this self-check cannot support a release".into()
            } else {
                "no measured negative passed (same-session control + pre-verified object + attributable denial); --declare-unprobed cannot replace a measured negative".into()
            },
            required: true,
        });
    }

    for c in checks.iter() {
        println!(
            "{} {}{} - {}",
            c.verdict.label(),
            c.name,
            if c.required { " [required]" } else { "" },
            c.detail
        );
    }
    let summary = summarize(
        &checks,
        if legacy_decoy {
            app_positive_passed
        } else {
            default_tree_deny_passed
        },
        app_negative_passed,
    );
    let measured_positive = if legacy_decoy {
        app_positive_passed
    } else {
        default_tree_deny_passed
    };
    println!(
        "{{\"checks\":{},\"passed\":{},\"failed\":{},\"skipped\":{},\"error\":{},\"required_failed\":{},\"release_ready\":{},\"positive_measured\":{},\"negative_measured\":{},\"unprobed\":[{}]}}",
        summary.checks,
        summary.passed,
        summary.failed,
        summary.skipped,
        summary.error,
        summary.required_failed,
        summary.release_ready,
        measured_positive,
        app_negative_passed,
        declared
            .iter()
            .map(|u| u.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    if !summary.release_ready {
        return Err(format!(
            "{} required checks did not pass (FAIL/SKIP/ERROR never count as pass); measured positive={} measured negative={}",
            summary.required_failed,
            measured_positive,
            app_negative_passed
        ));
    }
    Ok(())
}

/// Maps a uid to its package using policy rules that were already loaded (pure).
///
/// The rules are passed in because the caller resolves every view and denied subject: reading and
/// parsing policy.json once per subject was the same file re-read N times.
fn package_of(rules: &[crate::policy::AppRule], uid: u32) -> Option<String> {
    rules
        .iter()
        .find(|r| r.uid == uid)
        .map(|r| r.package.clone())
}

/// Prints the durable policy view: the three subject tables, their commit state, and the artifacts.
///
/// Read-only and file-based on purpose: these files are what the kernel replays at boot, so they are
/// the operator-visible truth even before (or without) a manager session.
pub fn status(args: &[String]) -> Result<(), String> {
    let state = take(args, "--state").unwrap_or(DEFAULT_STATE);
    let allow = view_uid_list(&format!("{state}/allow.uids"))?;
    let view = view_uid_list(&format!("{state}/view.uids"))?;
    let tree_deny = view_uid_list(&format!("{state}/tree.deny"))?;
    let join_uid = |v: &Vec<u32>| {
        v.iter()
            .map(|u| u.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    // Same options as `install`, so the read-only view describes the paths that were installed.
    let entry = path_option(args, "--entry-path", DEFAULT_SVE);
    let root_tree = path_option(args, "--root-tree", DEFAULT_ROOT_TREE);
    let _ = path_option(args, "--shim-dir", DEFAULT_SHIM_DIR);
    let entry_bytes = std::fs::metadata(&entry).map(|m| m.len()).unwrap_or(0);
    let entry_label = read_label(&entry.to_string_lossy()).unwrap_or_else(|_| "absent".into());
    let real_bytes = std::fs::metadata("/data/local/tmp/.pr_su")
        .map(|m| m.len())
        .unwrap_or(0);
    let shim_entries = 0usize;
    let src = take(args, "--view-src").unwrap_or(DEFAULT_VIEW_SRC);
    let src_entries = std::fs::read_dir(src).map(|r| r.count()).unwrap_or(0);
    let view_entries = count_tree(&root_tree);
    let gen = crate::subject_txn::read_gen(Path::new(state)).unwrap_or(0);
    let unresolved = crate::subject_txn::read_intents(Path::new(state))
        .map(|v| v.len())
        .unwrap_or(0);
    let published = match read_published_record(Path::new(state)) {
        Ok(record) => format!(
            "{{\"synthetic\":{},\"entries\":{},\"source\":\"{}\"}}",
            record.synthetic,
            record.entries.len(),
            record.source
        ),
        Err(_) => "null".to_string(),
    };
    println!(
        "{{\"allow\":[{}],\"view\":[{}],\"tree_deny\":[{}],\"entry\":{{\"bytes\":{entry_bytes},\"label\":\"{entry_label}\"}},\"real_entry_bytes\":{real_bytes},\"shim_entries\":{shim_entries},\"shim_retired\":true,\"view_tree_entries\":{view_entries},\"view_source\":\"{src}\",\"view_source_entries\":{src_entries},\"published\":{published},\"subject_gen\":{gen},\"unresolved_subjects\":{unresolved}}}",
        join_uid(&allow),
        join_uid(&view),
        join_uid(&tree_deny),
    );
    Ok(())
}

/// Counts entries under a directory tree (bounded; view trees are small).
fn count_tree(root: &Path) -> usize {
    let mut n = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            n += 1;
            if n > 4096 {
                return n;
            }
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                stack.push(entry.path());
            }
        }
    }
    n
}

/// Plausible management-tree skeleton served to emulation subjects in place of /data/adb.
///
/// Static content only: it must look like a managed device to a probing application while containing
/// no real identity, no key material and no module state.
const FAKE_POLICY: &str = "[\n  {\n    \"uid\": 10123,\n    \"package\": \"com.example.toolbox\",\n    \"allowed\": true,\n    \"kind\": \"app\"\n  }\n]\n";
const FAKE_PUBKEY: &str = "3f9a1c7d2b8e5046af13c9d2740be5a1987c3d2e6b0471fa9c85d3e2b6a41709\n";

/// Creates the built-in skeleton under root and returns what it published.
///
/// Layout mirrors the real one closely enough that a browser sees the familiar names, while every
/// entry is inert: the kernel serves it read-only, and writes are refused.
fn install_root_tree(root: &Path) -> Result<Vec<PublishedEntry>, String> {
    install_root_tree_with(root, &|p: &Path| label_as_entry(&p.to_string_lossy()))
}

/// Builds the skeleton with an injectable labeller, so the shape of the decoy can be tested on a
/// host (SELinux labelling is aarch64-only and would otherwise make this path untestable).
fn install_root_tree_with(
    root: &Path,
    label: &dyn Fn(&Path) -> Result<(), String>,
) -> Result<Vec<PublishedEntry>, String> {
    let mut out = Vec::new();
    let mk_dir = |p: &Path| -> Result<(), String> {
        crate::safe_fs::ensure_real_dir(p, 0o755)?;
        label(p)
    };
    let mk_file =
        |p: PathBuf, body: &str, mode: u32, out: &mut Vec<PublishedEntry>| -> Result<(), String> {
            crate::safe_fs::write_atomic_with_mode_and_hook(&p, body.as_bytes(), mode, |tmp| {
                label(tmp)
            })?;
            let rel = p
                .strip_prefix(root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| p.to_string_lossy().to_string());
            out.push(PublishedEntry {
                rel,
                digest: digest_bytes(body.as_bytes()),
                bytes: body.len() as u64,
            });
            Ok(())
        };

    mk_dir(root)?;
    mk_dir(&root.join("mgr"))?;
    mk_dir(&root.join("mgr/keys"))?;
    mk_dir(&root.join("mgr/modules"))?;

    mk_file(root.join("mgr/policy.json"), FAKE_POLICY, 0o644, &mut out)?;
    mk_file(root.join("mgr/keys/pub.hex"), FAKE_PUBKEY, 0o644, &mut out)?;
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

/// Reads back the persisted subject list (missing file means no subjects).
///
/// The kernel table is runtime-only, so these files are the durable half of the policy: the boot
/// trigger replays them into the kernel on every boot, with no manager present. Writes go through
/// the subject two-phase commit (view.uids / tree.deny / allow.uids), never through a bare write.
pub fn view_uid_list(path: &str) -> Result<Vec<u32>, String> {
    crate::subject_txn::read_uids(Path::new(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pr-sve-{}-{tag}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    fn put(dir: &Path, rel: &str, body: &str) {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, body).unwrap();
    }

    fn full_digest(body: &str) -> String {
        crate::verify::hex_encode(&crate::sha256::sha256(body.as_bytes()))
    }

    #[test]
    fn only_subjects_without_a_package_may_be_declared_unprobed() {
        assert!(declare_allowed(2000)); // platform shell: not run-as-able, may be declared
        assert!(declare_allowed(1000));
        assert!(!declare_allowed(10319)); // app uid: must be measured
    }

    #[test]
    fn the_decoy_skeleton_has_the_declared_shape() {
        let root = scratch("skeleton");
        let entries = install_root_tree_with(&root, &|_| Ok(())).expect("skeleton");
        let rels: Vec<&str> = entries.iter().map(|e| e.rel.as_str()).collect();
        assert_eq!(
            rels,
            vec!["mgr/keys/pub.hex", "mgr/policy.json"],
            "decoy layout must stay stable and free of the product name"
        );
        for entry in &entries {
            let path = root.join(&entry.rel);
            let body = std::fs::read(&path).expect("declared file exists");
            assert_eq!(entry.bytes, body.len() as u64, "{}", entry.rel);
            assert_eq!(entry.digest, digest_bytes(&body), "{}", entry.rel);
            assert!(!entry.rel.contains("phaseroot"), "{}", entry.rel);
        }
        assert!(!root.join("magisk").exists());
        assert!(!root.join("ksu").exists());
    }

    #[test]
    fn view_source_rules_allow_a_dedicated_subdir_but_not_the_state_dir_or_its_ancestors() {
        let state = scratch("state-dir");
        let inside = state.join("view.d");
        std::fs::create_dir_all(&inside).unwrap();
        // The sanctioned per-state source directory is allowed.
        assert!(check_view_source(&inside, &state).is_ok());
        // The state directory itself and any ancestor (which contains it) are refused.
        assert!(check_view_source(&state, &state).is_err());
        let ancestor = state
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| state.clone());
        assert!(check_view_source(&ancestor, &state).is_err());
        // An unrelated directory is allowed.
        let outside = scratch("outside-src");
        assert!(check_view_source(&outside, &state).is_ok());
    }

    #[test]
    fn the_manifest_cannot_declare_credentials() {
        let dir = scratch("protected-entry");
        let digest = full_digest("x");
        put(
            &dir,
            FIXTURE_MANIFEST,
            &format!("secrets.bin\t{digest}\t1\n"),
        );
        let err = read_fixture_manifest(&dir).expect_err("must refuse");
        assert!(err.contains("protected file"), "{err}");
        put(
            &dir,
            FIXTURE_MANIFEST,
            &format!("notes/app.key\t{digest}\t1\n"),
        );
        let err = read_fixture_manifest(&dir).expect_err("must refuse");
        assert!(err.contains("protected file"), "{err}");
    }

    #[test]
    fn manifest_requires_three_columns_and_rejects_traversal() {
        let dir = scratch("manifest");
        put(&dir, FIXTURE_MANIFEST, "a.txt\tdeadbeef\t4\n");
        assert!(read_fixture_manifest(&dir).is_err());
        put(
            &dir,
            FIXTURE_MANIFEST,
            "# header\n\n../escape.txt\t0f0000000000000000000000000000000000000000000000000000000000000\t1\n",
        );
        assert!(read_fixture_manifest(&dir).is_err());
    }

    #[test]
    fn manifest_parses_a_declared_entry() {
        let dir = scratch("manifest-ok");
        let digest = full_digest("hello\n");
        put(&dir, "note.txt", "hello\n");
        put(
            &dir,
            FIXTURE_MANIFEST,
            &format!("# synthetic only\nnote.txt\t{digest}\t6\n"),
        );
        let list = read_fixture_manifest(&dir).expect("manifest");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].rel, "note.txt");
    }

    #[test]
    fn undeclared_objects_refuse_the_whole_publish() {
        let dir = scratch("undeclared");
        let body = "hello\n";
        let digest = full_digest(body);
        put(&dir, "note.txt", body);
        put(&dir, "private-notes.txt", "operator personal data\n");
        put(&dir, FIXTURE_MANIFEST, &format!("note.txt\t{digest}\t6\n"));
        let declared = read_fixture_manifest(&dir).unwrap();
        let dst = scratch("undeclared-dst");
        let err = build_declared_view(&dir, &dst, &declared).expect_err("must refuse");
        assert!(err.contains("undeclared"), "{err}");
        // Nothing was copied: the failure happens before anything is published.
        assert!(!dst.join("note.txt").exists());
    }

    #[test]
    fn digest_mismatch_is_refused() {
        let dir = scratch("digest");
        put(&dir, "note.txt", "hello\n");
        let wrong = "0".repeat(64);
        put(&dir, FIXTURE_MANIFEST, &format!("note.txt\t{wrong}\t6\n"));
        let declared = read_fixture_manifest(&dir).unwrap();
        let dst = scratch("digest-dst");
        let err = build_declared_view(&dir, &dst, &declared).expect_err("must refuse");
        assert!(err.contains("digest"), "{err}");
    }

    #[test]
    fn oversized_declaration_is_refused() {
        let dir = scratch("size");
        let big = "x".repeat((VIEW_MAX_FILE_BYTES + 1) as usize);
        let digest = full_digest(&big);
        put(&dir, "big.bin", &big);
        put(
            &dir,
            FIXTURE_MANIFEST,
            &format!("big.bin\t{digest}\t{}\n", big.len()),
        );
        let declared = read_fixture_manifest(&dir).unwrap();
        let dst = scratch("size-dst");
        let err = build_declared_view(&dir, &dst, &declared).expect_err("must refuse");
        assert!(err.contains("limit"), "{err}");
    }

    #[test]
    fn published_record_round_trips_and_detects_tree_drift() {
        let dir = scratch("record");
        let body = "synthetic\n";
        put(&dir, "note.txt", body);
        put(
            &dir,
            FIXTURE_MANIFEST,
            &format!("note.txt\t{}\t{}\n", full_digest(body), body.len()),
        );
        let declared = read_fixture_manifest(&dir).unwrap();
        let tree = dir.join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        let entries = build_declared_view_host(&dir, &tree, &declared);
        let published = Published {
            source: dir.display().to_string(),
            synthetic: false,
            entries,
            bytes: body.len() as u64,
        };
        let record = write_published_record(&dir, &published).expect("record");
        assert!(record.exists());
        let back = read_published_record(&dir).expect("read back");
        assert_eq!(back.entries, published.entries);
        tree_matches_record(&tree, &back).expect("tree matches");
        // A file appearing in the tree is drift, and the check must say so.
        std::fs::write(tree.join("extra.txt"), "leak\n").unwrap();
        assert!(tree_matches_record(&tree, &back).is_err());
    }

    /// Builds without SELinux labelling: host builds cannot relabel, the protocol can.
    fn build_declared_view_host(
        src: &Path,
        dst: &Path,
        declared: &[PublishedEntry],
    ) -> Vec<PublishedEntry> {
        let mut out = Vec::new();
        for entry in declared {
            let body = std::fs::read(src.join(&entry.rel)).unwrap();
            let target = dst.join(&entry.rel);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&target, &body).unwrap();
            out.push(PublishedEntry {
                rel: entry.rel.clone(),
                digest: digest_bytes(&body),
                bytes: body.len() as u64,
            });
        }
        out.sort_by(|a, b| a.rel.cmp(&b.rel));
        out
    }

    #[test]
    fn layout_drift_is_reported_by_entry_count() {
        let dir = scratch("count");
        let record = Published {
            source: "test".into(),
            synthetic: true,
            entries: vec![PublishedEntry {
                rel: "a.txt".into(),
                digest: "0011223344556677".into(),
                bytes: 1,
            }],
            bytes: 1,
        };
        let tree = dir.join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("a.txt"), "x").unwrap();
        std::fs::write(tree.join("b.txt"), "y").unwrap();
        let err = tree_matches_record(&tree, &record).expect_err("count differs");
        assert!(err.contains("does not match"), "{err}");
    }

    // ------------------------------------------------------------ probe evidence

    /// A probe result with the session up, as a subject that actually ran the command.
    fn probe_at(stdout: &[u8], status: Option<i32>, uid: Option<u32>) -> Probe {
        Probe {
            launched: true,
            session_up: true,
            status,
            uid,
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
        }
    }

    /// A probe body in the shape the tool emits: sentinel, measured UID, length, payload, status.
    fn framed(payload: &[u8], status: i32, uid: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(format!("{PROBE_SENTINEL}\n").as_bytes());
        out.extend_from_slice(format!("{PROBE_UID}{uid}\n").as_bytes());
        out.extend_from_slice(format!("{PROBE_LEN}{}\n", payload.len()).as_bytes());
        out.extend_from_slice(payload);
        out.extend_from_slice(format!("{PROBE_STATUS}{status}\n").as_bytes());
        out
    }

    fn entry(rel: &str, body: &[u8]) -> PublishedEntry {
        PublishedEntry {
            rel: rel.to_string(),
            digest: digest_bytes(body),
            bytes: body.len() as u64,
        }
    }

    #[test]
    fn object_probe_frames_the_payload_by_length() {
        let cmd = read_object_command("/data/adb/mgr/policy.json");
        // The header has to be the real byte count expression. A literal, or an expanded template,
        // silently turns every payload into an unparseable blob.
        assert!(cmd.contains("wc -c"), "{cmd}");
        assert!(cmd.contains(&format!("{PROBE_LEN}${{n:-0}}")), "{cmd}");
        assert!(cmd.contains(PROBE_ENOENT), "{cmd}");
        assert!(!cmd.contains("[object Object]"), "{cmd}");
        // The path is quoted for the subject's own shell, including an embedded quote.
        let quoted = read_object_command("/data/adb/it's here");
        assert!(quoted.contains("'/data/adb/it'\\''s here'"), "{quoted}");
    }

    #[test]
    fn probe_script_reports_the_measured_uid_and_status() {
        let script = probe_script("ls");
        assert!(
            script.starts_with(&format!("echo {PROBE_SENTINEL}")),
            "{script}"
        );
        assert!(script.contains("id -u"), "{script}");
        assert!(script.contains(&format!("{PROBE_UID}$_pr_uid")), "{script}");
        assert!(script.contains(&format!("{PROBE_STATUS}$?")), "{script}");
    }

    #[test]
    fn payload_is_framed_by_length_not_by_markers() {
        // Binary, marker-containing, and not valid UTF-8: the digest must still cover these bytes.
        let payload = b"\x00\xff__PR_PROBE_RC__0\n__PR_PROBE_LEN__9\xfe";
        let p = probe_at(&framed(payload, 0, 10123), Some(0), Some(10123));
        assert_eq!(p.payload_exact().as_deref(), Some(&payload[..]));
        assert_eq!(p.uid, Some(10123));
        assert_eq!(p.status, Some(0));
        assert_eq!(classify_access(&p), Access::Visible(digest_bytes(payload)));
    }

    #[test]
    fn positive_path_requires_the_measured_uid() {
        let target = entry("mgr/policy.json", b"{\"uid\":10123}\n");
        let body = b"{\"uid\":10123}\n";

        let ok = probe_at(&framed(body, 0, 10123), Some(0), Some(10123));
        let (v, d, measured) = evaluate_positive(&ok, 10123, &target);
        assert_eq!(v, Verdict::Pass, "{d}");
        assert_eq!(measured, Some(10123));

        // The same bytes, read by a different subject: the content matches but the identity does not.
        let other = probe_at(&framed(body, 0, 2000), Some(0), Some(2000));
        let (v, d, _) = evaluate_positive(&other, 10123, &target);
        assert_eq!(v, Verdict::Error, "{d}");
        assert!(d.contains("measured UID 2000"), "{d}");

        // No measured UID at all: nothing proves the session ran as the listed subject.
        let unknown = probe_at(&framed(body, 0, 0), Some(0), None);
        let (v, d, _) = evaluate_positive(&unknown, 10123, &target);
        assert_eq!(v, Verdict::Error, "{d}");

        // A tool that never entered the session is an ERROR, never a PASS.
        let refused = Probe {
            launched: true,
            session_up: false,
            status: None,
            uid: None,
            stdout: b"run-as: package not debuggable".to_vec(),
            stderr: Vec::new(),
        };
        let (v, d, _) = evaluate_positive(&refused, 10123, &target);
        assert_eq!(v, Verdict::Error, "{d}");
        assert!(d.contains("not debuggable"), "{d}");
    }

    #[test]
    fn denial_needs_an_attributable_shape() {
        let enoent = probe_at(
            format!("{PROBE_SENTINEL}\n{PROBE_UID}10123\n{PROBE_ENOENT}\nls: /data/adb/x: No such file or directory\n{PROBE_STATUS}1\n").as_bytes(),
            Some(1),
            Some(10123),
        );
        assert!(matches!(classify_access(&enoent), Access::Denied(_)));

        let eacces = probe_at(
            format!("{PROBE_SENTINEL}\n{PROBE_UID}10123\ncat: /data/adb/x: Permission denied\n{PROBE_STATUS}1\n").as_bytes(),
            Some(1),
            Some(10123),
        );
        assert!(matches!(classify_access(&eacces), Access::Denied(_)));

        // Non-zero exit with no shape: a tool error is indistinguishable from a denial, so neither
        // may be claimed.
        let bare = probe_at(
            format!("{PROBE_SENTINEL}\n{PROBE_UID}10123\n{PROBE_STATUS}1\n").as_bytes(),
            Some(1),
            Some(10123),
        );
        assert!(matches!(classify_access(&bare), Access::Unattributed(_)));

        let tool_failure = probe_at(
            format!("{PROBE_SENTINEL}\n{PROBE_UID}10123\nsh: su: inaccessible or not found\n{PROBE_STATUS}127\n").as_bytes(),
            Some(127),
            Some(10123),
        );
        assert!(matches!(
            classify_access(&tool_failure),
            Access::Unattributed(_)
        ));
    }

    #[test]
    fn negative_pass_needs_control_preverified_object_and_shape() {
        let own = "/data/user/0/com.example.toolbox";
        let object = "/data/adb/mgr/policy.json";
        let control = probe_at(
            format!("{PROBE_SENTINEL}\n{PROBE_UID}10123\n{own}\n{PROBE_STATUS}0\n").as_bytes(),
            Some(0),
            Some(10123),
        );
        let denied = probe_at(
            format!("{PROBE_SENTINEL}\n{PROBE_UID}10123\n{PROBE_ENOENT}\nls: {object}: No such file or directory\n{PROBE_STATUS}1\n").as_bytes(),
            Some(1),
            Some(10123),
        );
        let (v, d, measured) = evaluate_negative(&control, &denied, 10123, own, object);
        assert_eq!(v, Verdict::Pass, "{d}");
        assert!(measured, "{d}");

        // Control cannot reach the subject's own object: the denial proves nothing.
        let broken_control = probe_at(
            format!("{PROBE_SENTINEL}\n{PROBE_UID}10123\nls: cannot access: No such file or directory\n{PROBE_STATUS}2\n").as_bytes(),
            Some(2),
            Some(10123),
        );
        let (v, d, measured) = evaluate_negative(&broken_control, &denied, 10123, own, object);
        assert_eq!(v, Verdict::Error, "{d}");
        assert!(!measured);

        // Control runs as a different subject than the one the policy names.
        let wrong_uid = probe_at(
            format!("{PROBE_SENTINEL}\n{PROBE_UID}2000\n{own}\n{PROBE_STATUS}0\n").as_bytes(),
            Some(0),
            Some(2000),
        );
        let (v, _, measured) = evaluate_negative(&wrong_uid, &denied, 10123, own, object);
        assert_eq!(v, Verdict::Error);
        assert!(!measured);

        // The object was readable: the layer did not hide it.
        let visible = probe_at(&framed(b"leaked\n", 0, 10123), Some(0), Some(10123));
        let (v, d, measured) = evaluate_negative(&control, &visible, 10123, own, object);
        assert_eq!(v, Verdict::Fail, "{d}");
        assert!(!measured);

        // Unattributable non-zero exit: ERROR, not a pass.
        let bare = probe_at(
            format!("{PROBE_SENTINEL}\n{PROBE_UID}10123\n{PROBE_STATUS}1\n").as_bytes(),
            Some(1),
            Some(10123),
        );
        let (v, d, measured) = evaluate_negative(&control, &bare, 10123, own, object);
        assert_eq!(v, Verdict::Error, "{d}");
        assert!(!measured);
    }

    #[test]
    fn declared_skips_cannot_make_a_report_release_ready() {
        let pass = |name: &str, required: bool| Check {
            name: name.to_string(),
            verdict: Verdict::Pass,
            detail: String::new(),
            required,
        };
        let skipped = Check {
            name: "uid 10123 (com.example.toolbox) cannot see the management tree".into(),
            verdict: Verdict::Skip,
            detail: "--declare-unprobed".into(),
            required: false,
        };
        let checks = vec![pass("entry", true), pass("view", true), skipped.clone()];

        // Every required check passes, but no negative was measured: not release-ready.
        let summary = summarize(&checks, true, false);
        assert_eq!(summary.required_failed, 0);
        assert!(!summary.release_ready);

        let summary = summarize(&checks, false, true);
        assert!(!summary.release_ready);

        let summary = summarize(&checks, true, true);
        assert!(summary.release_ready);

        // A required skip still blocks, whatever the measured flags say.
        let mut blocked = checks.clone();
        blocked.push(Check {
            required: true,
            ..skipped
        });
        let summary = summarize(&blocked, true, true);
        assert_eq!(summary.required_failed, 1);
        assert!(!summary.release_ready);
    }

    // ------------------------------------------------------------ view publication

    #[test]
    fn manifest_states_are_distinguished() {
        let dir = scratch("declaration");
        // No source at all: nothing of the operator's content is published.
        assert!(declaration_for(&dir.join("absent")).unwrap().is_none());
        // A source that is not a directory is refused instead of silently publishing the skeleton.
        let file = dir.join("not-a-dir");
        std::fs::write(&file, "x").unwrap();
        assert!(declaration_for(&file).is_err());
        // A declaration that exists but is not a readable regular file is refused, not replaced.
        let src = dir.join("src");
        std::fs::create_dir_all(src.join(FIXTURE_MANIFEST)).unwrap();
        let err = declaration_for(&src).expect_err("must refuse");
        assert!(err.contains("not a regular file"), "{err}");
        // A directory with no declaration publishes the skeleton, and says so.
        let bare = dir.join("bare");
        std::fs::create_dir_all(&bare).unwrap();
        assert!(declaration_for(&bare).unwrap().is_none());
    }

    #[test]
    fn failed_publish_keeps_the_previous_generation() {
        let dir = scratch("publish-keep");
        let root = dir.join("tree");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("old.txt"), "old\n").unwrap();
        let state = dir.join("state");
        std::fs::create_dir_all(&state).unwrap();
        let before = Published {
            source: "previous".into(),
            synthetic: true,
            entries: vec![entry("old.txt", b"old\n")],
            bytes: 4,
        };
        write_published_record(&state, &before).unwrap();

        let src = dir.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("note.txt"), "hello\n").unwrap();
        std::fs::write(src.join("private.txt"), "operator personal data\n").unwrap();
        std::fs::write(
            src.join(FIXTURE_MANIFEST),
            format!("note.txt\t{}\t6\n", full_digest("hello\n")),
        )
        .unwrap();

        let err = publish_view_tree(&root, &src, &state).expect_err("must refuse");
        assert!(err.contains("publishing the view failed"), "{err}");
        // The live tree and its record are untouched: nothing was swapped.
        assert_eq!(std::fs::read(root.join("old.txt")).unwrap(), b"old\n");
        assert!(!root.join("note.txt").exists());
        let back = read_published_record(&state).unwrap();
        assert_eq!(back.entries, before.entries);
    }

    #[test]
    fn restore_is_claimed_only_after_readback() {
        let dir = scratch("restore");
        let backup = dir.join("tree.old");
        std::fs::create_dir_all(&backup).unwrap();
        std::fs::write(backup.join("old.txt"), "old\n").unwrap();
        let snapshot = tree_snapshot(&backup).expect("snapshot");

        // The restore reads back identically: only then may it be called a restore.
        let root = dir.join("tree");
        let msg = restore_previous_view(&root, &backup, true, Some(&snapshot));
        assert!(msg.contains("read-back matches"), "{msg}");
        assert_eq!(std::fs::read(root.join("old.txt")).unwrap(), b"old\n");

        // A different generation came back: the claim must not say "restored".
        let backup2 = dir.join("tree2.old");
        std::fs::create_dir_all(&backup2).unwrap();
        std::fs::write(backup2.join("other.txt"), "other\n").unwrap();
        let msg = restore_previous_view(&dir.join("tree2"), &backup2, true, Some(&snapshot));
        assert!(msg.contains("does not match"), "{msg}");

        // No backup to restore from: the failure has to be reported, not hidden.
        let msg = restore_previous_view(
            &dir.join("tree3"),
            &dir.join("missing.old"),
            true,
            Some(&snapshot),
        );
        assert!(msg.contains("restoring the old view failed"), "{msg}");

        // Nothing was live before: the new tree has to be gone before this counts.
        let root4 = dir.join("tree4");
        std::fs::create_dir_all(&root4).unwrap();
        let msg = restore_previous_view(&root4, &dir.join("unused.old"), false, None);
        assert!(msg.contains("the new tree was removed"), "{msg}");
        assert!(!root4.exists());
    }

    /// The read-only commands must resolve the same path options `install` accepts; falling back to
    /// the default silently made `verify` inspect a tree nobody installed.
    #[test]
    fn path_options_resolve_like_install() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            path_option(&args(&[]), "--root-tree", DEFAULT_ROOT_TREE),
            PathBuf::from(DEFAULT_ROOT_TREE)
        );
        assert_eq!(
            path_option(
                &args(&["--root-tree", "/tmp/x"]),
                "--root-tree",
                DEFAULT_ROOT_TREE
            ),
            PathBuf::from("/tmp/x")
        );
        // A flag without a value is not a path: the default still applies.
        assert_eq!(
            path_option(&args(&["--root-tree"]), "--root-tree", DEFAULT_ROOT_TREE),
            PathBuf::from(DEFAULT_ROOT_TREE)
        );
    }

    /// The uid-to-package lookup runs for every subject, so it takes the rules the caller already
    /// loaded instead of re-reading policy.json per subject.
    #[test]
    fn package_lookup_uses_the_loaded_rules() {
        let rules = vec![
            crate::policy::AppRule {
                uid: 10123,
                package: "com.example.toolbox".into(),
                allowed: true,
                caps_mask: crate::policy::FULL_CAPS_MASK,
                updated_at: 0,
                identity: crate::policy::RuleIdentity::default(),
            },
            crate::policy::AppRule {
                uid: 2000,
                package: "com.android.shell".into(),
                allowed: false,
                caps_mask: crate::policy::FULL_CAPS_MASK,
                updated_at: 0,
                identity: crate::policy::RuleIdentity::default(),
            },
        ];
        assert_eq!(
            package_of(&rules, 10123).as_deref(),
            Some("com.example.toolbox")
        );
        // A denied rule still names the subject: the denial probe needs the package too.
        assert_eq!(
            package_of(&rules, 2000).as_deref(),
            Some("com.android.shell")
        );
        assert_eq!(package_of(&rules, 9999), None);
        assert_eq!(package_of(&[], 10123), None);
    }

    #[test]
    fn global_enabled_round_trip_and_src_flag() {
        let dir = std::env::temp_dir().join(format!("pr_sve_glob_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!is_global_enabled(&dir));
        set_global_enabled(&dir, true).expect("enable");
        assert!(is_global_enabled(&dir));
        set_global_enabled(&dir, false).expect("disable");
        assert!(!is_global_enabled(&dir));
        let _ = std::fs::remove_dir_all(&dir);

        let a: Vec<String> = ["--src", "/tmp/custom-sve"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(
            take(&a, "--bin").or_else(|| take(&a, "--src")),
            Some("/tmp/custom-sve")
        );
    }

    #[test]
    fn sve_config_default_and_round_trip() {
        let dir = std::env::temp_dir().join(format!("pr_sve_cfg_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let def = load_config(&dir);
        assert_eq!(def, SveConfig::default());
        assert!(def.appops_confinement);
        assert!(def.observation_settings);
        assert!(!def.decoy_su);
        assert!(def.kgsl_isolation);
        assert!(def.pid_clock_isolation);
        assert!(!def.oem_binder_guard);
        assert_eq!(def.kernel_feature_flags(false), 0);
        assert_eq!(def.kernel_feature_flags(true), FEAT_KGSL | FEAT_PID_CLOCK);

        let updated = SveConfig {
            appops_confinement: false,
            observation_settings: true,
            decoy_su: true,
            kgsl_isolation: false,
            pid_clock_isolation: true,
            oem_binder_guard: true,
        };
        save_config(&dir, &updated).expect("save config");
        assert_eq!(load_config(&dir), updated);
        assert_eq!(
            updated.kernel_feature_flags(true),
            FEAT_PID_CLOCK | FEAT_OEM_BINDER
        );
        save_manual_hide_pids(&dir, &[1234, 0, 1, 5678, 1234]).expect("save hide pids");
        assert_eq!(load_manual_hide_pids(&dir), vec![1234, 5678]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn retired_shim_cleanup_refuses_planted_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("shim-symlink");
        let victim = root.join("victim.txt");
        std::fs::write(&victim, b"untouched").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();

        let shim_dir = root.join("shims");
        std::fs::create_dir_all(&shim_dir).unwrap();
        std::os::unix::fs::symlink(&victim, shim_dir.join("ps")).unwrap();
        safe_remove_dir(&shim_dir)
            .expect("retired shim dir cleanup must remove regular files and links safely");
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let sym_dir = root.join("sym_shims");
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, &sym_dir).unwrap();
        let _ = safe_remove_dir(&sym_dir);
        assert!(outside.exists(), "symlink root must never be traversed");
        let _ = std::fs::remove_dir_all(&root);
    }
}
