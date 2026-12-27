// SPDX-License-Identifier: GPL-2.0-only
//! R3: `secontext` domain-switch selftest (`prctl mod selftest --dir <module-dir>`).
//!
//! Previously, `module.prop`'s `secontext` field was only parsed and written to `/proc/self/attr/current`
//! without verification. This module turns that step into a repeatable, archivable check:
//!
//! 1. `clone` a child process with the module's credentials (`register_mod_proc(mod_proc_arg(meta))`);
//! 2. In the child, `write("/proc/self/attr/current", secontext + "\0")` and record `write` return value and errno;
//! 3. Re-read `/proc/self/attr/current` as `observed_after`;
//! 4. The child writes the raw tuple into an anonymous shared mapping shared with the parent, and the parent
//!    converts it into `selftest.json` (`target`/`write_ret`/`errno`/`observed_after`/`timestamp`).
//!
//! **Why a shared mapping instead of a file or pipe**: after a successful domain switch, the child is already
//! in the new domain (`system_app`/`keystore`, etc.), where writing `shell_data_file` is denied by SELinux;
//! even with a pre-opened fd, subsequent `ftruncate` (`setattr`) and `write` are re-checked against the
//! **current** SID. An anonymous shared mapping involves no file-class permissions, so the child can always
//! report back regardless of which domain it switched into.
//!
//! On failure, `errno` provides an actionable diagnosis:
//! - `EINVAL`: domain does not exist or context string is malformed (`security_context_to_sid` failed);
//! - `EACCES`: loaded policy explicitly denies the domain transition;
//! - `EPERM`: missing `process setcurrent` (or `dyntransition`) permission;
//! - `ENOSYS`/`EOPNOTSUPP`: SELinux is disabled in the kernel or `selinuxfs` is not mounted.

use std::fs;
use std::path::Path;

use crate::modules::{parse_module_prop, ModuleMeta};

#[cfg(unix)]
use crate::policy::json_escape;
#[cfg(unix)]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use crate::client::{
    raw_syscall6, PhaseRootSession, Secrets, SYS_CLONE, SYS_EXIT_GROUP, SYS_WAIT4,
};
#[cfg(unix)]
use crate::modules::mod_proc_arg;

/// Filename of `selftest.json` (also checked by `run_module`'s daemon gate).
pub const SELFTEST_FILE: &str = "selftest.json";

/// Diagnostic copy filename inside the module directory (diagnostic only, not used by gates).
#[allow(dead_code)]
pub const DIAGNOSTIC_COPY: &str = SELFTEST_FILE;

/// Size of the shared report buffer (sufficient for one tuple including context strings).
const REPORT_BYTES: usize = 1024;
/// `__NR_mmap` (aarch64 generic unistd).
const SYS_MMAP: usize = 222;
/// `__NR_munmap`.
const SYS_MUNMAP: usize = 215;
const PROT_READ_WRITE: usize = 0x1 | 0x2;
const MAP_SHARED_ANON: usize = 0x1 | 0x20;

// Host (Windows) builds only run pure-logic unit tests; mmap constants and SharedReport have no non-Unix callers.
#[cfg(not(unix))]
#[allow(dead_code)]
const _: (usize, usize, usize, usize, usize) = (
    REPORT_BYTES,
    SYS_MMAP,
    SYS_MUNMAP,
    PROT_READ_WRITE,
    MAP_SHARED_ANON,
);

/// Anonymous mapping shared between parent and child (writable by child after domain switch, readable by parent).
#[cfg(unix)]
#[allow(dead_code)]
struct SharedReport {
    base: *mut u8,
    len: usize,
}

#[cfg(unix)]
#[allow(dead_code)]
impl SharedReport {
    fn new() -> Result<Self, String> {
        // SAFETY: Anonymous mapping has no file dependency; returns negative errno on failure.
        let addr = unsafe {
            raw_syscall6(
                SYS_MMAP,
                0,
                REPORT_BYTES,
                PROT_READ_WRITE,
                MAP_SHARED_ANON,
                usize::MAX,
                0,
            )
        };
        if addr <= 0 {
            return Err(format!("mmap shared report failed: {addr}"));
        }
        let base = addr as usize as *mut u8;
        // Zero-fill so the parent can read up to the first NUL byte.
        // SAFETY: `base` points to the newly mapped writable region of `REPORT_BYTES` bytes.
        unsafe { core::ptr::write_bytes(base, 0, REPORT_BYTES) };
        Ok(Self {
            base,
            len: REPORT_BYTES,
        })
    }

    /// Writes the report from the child (truncated to fit the mapping and NUL-terminated).
    fn write(&self, text: &str) {
        let bytes = text.as_bytes();
        let n = bytes.len().min(self.len.saturating_sub(1));
        // SAFETY: `n < self.len`, and the source slice length is clamped.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.base, n) };
        // SAFETY: `n <= len-1`, so the NUL terminator is in bounds.
        unsafe { *self.base.add(n) = 0 };
    }

    /// Reads the report from the parent (truncated at NUL).
    fn read(&self) -> String {
        let mut out = Vec::with_capacity(self.len);
        for i in 0..self.len {
            // SAFETY: `i < self.len` and the mapping remains valid throughout.
            let b = unsafe { *self.base.add(i) };
            if b == 0 {
                break;
            }
            out.push(b);
        }
        String::from_utf8_lossy(&out).to_string()
    }
}

#[cfg(unix)]
impl Drop for SharedReport {
    fn drop(&mut self) {
        // SAFETY: `base`/`len` came from this struct's own mmap call.
        unsafe { raw_syscall6(SYS_MUNMAP, self.base as usize, self.len, 0, 0, 0, 0) };
    }
}
/// Maps an errno value to a human-readable diagnostic message (R3 item 1.4).
#[cfg_attr(not(unix), allow(dead_code))]
pub fn errno_explanation(errno: i32) -> &'static str {
    match errno {
        0 => "ok: domain transition succeeded",
        22 => "EINVAL: target domain missing, or malformed context string (security_context_to_sid failed)",
        13 => "EACCES: the loaded policy explicitly denies this transition",
        1 => "EPERM: missing process setcurrent / dyntransition permission",
        38 => "ENOSYS: SELinux not enabled or selinuxfs not mounted",
        95 => "EOPNOTSUPP: this kernel cannot rewrite a process context at runtime",
        2 => "ENOENT: /proc/self/attr/current does not exist (no selinuxfs)",
        _ => "unclassified error code; see the raw write_ret/errno value",
    }
}

/// Symbolic name of `errno` (recorded in `selftest.json` for human review).
#[cfg_attr(not(unix), allow(dead_code))]
pub fn errno_name(errno: i32) -> &'static str {
    match errno {
        0 => "OK",
        1 => "EPERM",
        2 => "ENOENT",
        13 => "EACCES",
        22 => "EINVAL",
        38 => "ENOSYS",
        95 => "EOPNOTSUPP",
        _ => "OTHER",
    }
}

/// Reads `/proc/self/attr/current` and strips trailing `\0` and newlines.
#[cfg_attr(not(unix), allow(dead_code))]
fn read_attr_current() -> Result<String, std::io::Error> {
    let raw = fs::read_to_string("/proc/self/attr/current")?;
    Ok(raw.trim_end_matches(['\0', '\n', '\r']).to_string())
}

/// Parses `<module-dir>/module.prop` (same parsing path as `list_modules`).
#[cfg_attr(not(unix), allow(dead_code))]
pub fn load_meta(mod_dir: &Path) -> Result<ModuleMeta, String> {
    let dir_name = mod_dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .ok_or_else(|| "module dir must have a final component".to_string())?;
    let raw = crate::module_manifest::read_manifest(mod_dir)?;
    let enabled = !mod_dir.join("disable").exists();
    parse_module_prop(&raw, &dir_name, enabled)
}

/// Checks whether `selftest.json` exists and reports success (without binding to a specific domain; for callers checking existence only).
#[allow(dead_code)]
pub fn selftest_passed(mod_dir: &Path) -> bool {
    selftest_passed_for(mod_dir, None)
}

/// Host-controlled state directory: gate-authoritative records live here; the copy in the module directory is diagnostic only.
pub const STATE_DIR: &str = "/data/adb/phaseroot/state/selftest";

/// Actual location of the host-controlled state directory.
/// Production gates always use the host-created directory and **never read any environment variable**.
pub fn state_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(STATE_DIR)
}

/// Host-controlled record path (for diagnostic output).
pub fn state_record_path(id: &str) -> std::path::PathBuf {
    state_dir().join(format!("{id}.json"))
}

/// Selftest verification bound to current runtime conditions (controlled location + single-handle check + strict schema).
///
/// The record must satisfy:
/// - Resides in the host-controlled directory; regular file, root-owned, not group/world-writable;
/// - Metadata and content come from the **same open file handle** to avoid TOCTOU;
/// - Strict JSON: top-level object, no duplicate keys, valid field types, all required fields present;
/// - `schema_version=2`, `id` matches module directory, `ok=true`, `target` equals the currently declared domain;
/// - `observed_context` equals the target domain **exactly** (no suffixes or placeholders).
pub fn selftest_passed_for(mod_dir: &Path, expected_target: Option<&str>) -> bool {
    selftest_passed_in(&state_dir(), mod_dir, expected_target)
}

/// Verification implementation against a specified state directory (called directly by tests to avoid global env vars).
///
/// Beyond structural validity, the record must be **bound to current conditions**: module content digest,
/// declared capabilities, host build, environment binding, and the required evidence type (domain-switch
/// vs context-only). Any mismatch is treated as unverified.
pub fn selftest_passed_in(
    state_root: &Path,
    mod_dir: &Path,
    expected_target: Option<&str>,
) -> bool {
    let Some(id) = mod_dir.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let Some(raw) = read_trusted_record(state_root, id) else {
        return false;
    };
    let Some(record) = parse_record(&raw) else {
        return false;
    };
    if field_num(&record, "schema_version") != Some(2.0) {
        return false;
    }
    if field_str(&record, "id").as_deref() != Some(id) {
        return false;
    }
    if field_bool(&record, "ok") != Some(true) {
        return false;
    }
    for key in ["write_ret", "child_rc", "timestamp"] {
        if field_num(&record, key).is_none() {
            return false;
        }
    }
    if field_bool(&record, "elevated").is_none() {
        return false;
    }
    // Module content and capabilities must match the record: changing artifacts or capability declarations requires re-testing.
    let Ok(meta) = load_meta(mod_dir) else {
        return false;
    };
    let Some(digest) = module_digest(mod_dir) else {
        return false;
    };
    if field_str(&record, "module_digest").as_deref() != Some(digest.as_str()) {
        return false;
    }
    let caps = format!("0x{:x}", meta.caps);
    if field_str(&record, "caps").as_deref() != Some(caps.as_str()) {
        return false;
    }
    if field_str(&record, "host").as_deref() != Some(host_build().as_str()) {
        return false;
    }
    // Changes to the verification environment (SELinux policy version / enforcing mode) invalidate old evidence.
    if field_str(&record, "env").as_deref() != Some(env_binding().as_str()) {
        return false;
    }
    // Policy digest is diagnostic only: domain-switch evidence is independent of policy entries,
    // and binding to policy digest would invalidate selftests on every grant/revoke change.
    if field_str(&record, "policy").is_none() {
        return false;
    }
    // Evidence type must match the verification condition required by this module.
    let expected = expected_target.unwrap_or("none");
    let (want_mode, want_probe) = if expected == "none" {
        ("context-only", "readable")
    } else {
        ("domain-switch", "written")
    };
    if field_str(&record, "mode").as_deref() != Some(want_mode) {
        return false;
    }
    if field_str(&record, "probe").as_deref() != Some(want_probe) {
        return false;
    }
    if field_str(&record, "target").as_deref() != Some(expected) {
        return false;
    }
    let Some(observed) = field_str(&record, "observed_context") else {
        return false;
    };
    if expected == "none" {
        observed.starts_with("u:")
    } else {
        observed == expected
    }
}
/// Maximum record size: anything larger is treated as untrusted.
const MAX_RECORD_BYTES: u64 = 64 * 1024;

/// Verifies the host-controlled state directory: regular directory, root-owned, mode `0700`, and not a symlink.
#[cfg(unix)]
fn verify_state_dir(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match fs::symlink_metadata(dir) {
        Ok(m) => m.file_type().is_dir() && m.uid() == 0 && m.mode() & 0o777 == 0o700,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn verify_state_dir(dir: &Path) -> bool {
    fs::symlink_metadata(dir)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false)
}

/// Opens a host-controlled record: rejects symlinks, caps read length, and reads metadata and content from the **same handle**.
fn read_trusted_record(state_root: &Path, id: &str) -> Option<String> {
    use std::io::Read;
    if !verify_state_dir(state_root) {
        return None;
    }
    let path = state_root.join(format!("{id}.json"));
    let meta_link = fs::symlink_metadata(&path).ok()?;
    if meta_link.file_type().is_symlink() || !meta_link.file_type().is_file() {
        return None;
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW: never follow even if replaced by a symlink in a race.
        opts.custom_flags(0o400000);
    }
    let mut file = opts.open(&path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return None;
        }
    }
    if meta.len() > MAX_RECORD_BYTES {
        return None;
    }
    let mut raw = String::new();
    // Bounded read: prevents unbounded growth even if the file is appended concurrently.
    let mut limited = std::io::Read::take(&mut file, MAX_RECORD_BYTES + 1);
    limited.read_to_string(&mut raw).ok()?;
    if raw.len() as u64 > MAX_RECORD_BYTES {
        return None;
    }
    Some(raw)
}
/// Strict JSON value representation (covering only types needed by selftest records).
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(std::collections::BTreeMap<String, Json>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && (self.bytes[self.pos] as char).is_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn eat(&mut self, ch: u8) -> Option<()> {
        self.skip_ws();
        if self.peek()? == ch {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            let ch = self.peek()?;
            self.pos += 1;
            match ch {
                b'"' => return Some(out),
                b'\\' => {
                    let esc = self.peek()?;
                    self.pos += 1;
                    match esc {
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        _ => return None,
                    }
                }
                _ => out.push(ch as char),
            }
        }
    }

    fn parse_number(&mut self) -> Option<f64> {
        let start = self.pos;
        while let Some(ch) = self.peek() {
            let c = ch as char;
            if c.is_ascii_digit() || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E' {
                self.pos += 1;
            } else {
                break;
            }
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()?
            .parse::<f64>()
            .ok()
    }

    fn parse_value(&mut self) -> Option<Json> {
        self.skip_ws();
        match self.peek()? {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(Json::Str),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            _ => self.parse_number().map(Json::Num),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Option<Json> {
        if self.bytes.get(self.pos..self.pos + word.len())? == word.as_bytes() {
            self.pos += word.len();
            Some(value)
        } else {
            None
        }
    }

    fn parse_array(&mut self) -> Option<Json> {
        self.eat(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek()? == b']' {
            self.pos += 1;
            return Some(Json::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(Json::Arr(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_object(&mut self) -> Option<Json> {
        self.eat(b'{')?;
        let mut map = std::collections::BTreeMap::new();
        self.skip_ws();
        if self.peek()? == b'}' {
            self.pos += 1;
            return Some(Json::Obj(map));
        }
        loop {
            let key = self.parse_string()?;
            self.eat(b':')?;
            let value = self.parse_value()?;
            // Always reject duplicate keys so later entries cannot silently overwrite earlier ones.
            if map.insert(key, value).is_some() {
                return None;
            }
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(Json::Obj(map));
                }
                _ => return None,
            }
        }
    }
}

/// Strictly parses a selftest record: must be a complete JSON object with no duplicate keys.
fn parse_record(raw: &str) -> Option<std::collections::BTreeMap<String, Json>> {
    let mut parser = JsonParser {
        bytes: raw.as_bytes(),
        pos: 0,
    };
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return None;
    }
    match value {
        Json::Obj(map) => Some(map),
        _ => None,
    }
}

/// Extracts a string field.
fn field_str(map: &std::collections::BTreeMap<String, Json>, key: &str) -> Option<String> {
    match map.get(key)? {
        Json::Str(s) => Some(s.clone()),
        _ => None,
    }
}

/// Extracts a numeric field.
fn field_num(map: &std::collections::BTreeMap<String, Json>, key: &str) -> Option<f64> {
    match map.get(key)? {
        Json::Num(n) => Some(*n),
        _ => None,
    }
}

/// Extracts a boolean field.
fn field_bool(map: &std::collections::BTreeMap<String, Json>, key: &str) -> Option<bool> {
    match map.get(key)? {
        Json::Bool(b) => Some(*b),
        _ => None,
    }
}
/// Uses the repository's existing SHA-256 implementation (`sha256.rs`) to avoid duplicating crypto code.
fn sha256(data: &[u8]) -> [u8; 32] {
    crate::sha256::sha256(data)
}
fn sha256_hex(data: &[u8]) -> String {
    sha256(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Module content digest: manifest + entry + all regular files under the directory (sorted and hashed).
///
/// Returns `None` if any file cannot be read—gates treat this as unverified rather than unchanged.
pub fn module_digest(mod_dir: &Path) -> Option<String> {
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    collect_files(mod_dir, &mut files, 0)?;
    files.sort();
    let mut buf: Vec<u8> = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(mod_dir)
            .ok()?
            .to_string_lossy()
            .to_string();
        let bytes = fs::read(&path).ok()?;
        buf.extend_from_slice(rel.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&sha256(&bytes));
    }
    Some(sha256_hex(&buf))
}

/// Recursively collects regular files in the module directory (skipping diagnostic copies and runtime dirs).
fn collect_files(dir: &Path, out: &mut Vec<std::path::PathBuf>, depth: usize) -> Option<()> {
    if depth > 4 {
        return Some(());
    }
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries {
        let entry = entry.ok()?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == "data" || name == "run" || name == SELFTEST_FILE {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path()).ok()?;
        if meta.file_type().is_symlink() {
            // Do not follow symlinks: their target content is not reproducible.
            continue;
        }
        if meta.is_dir() {
            collect_files(&entry.path(), out, depth + 1)?;
        } else if meta.is_file() {
            out.push(entry.path());
        }
    }
    Some(())
}

/// Verification environment binding: SELinux policy version and enforcing mode (changes when image/env changes).
pub fn env_binding() -> String {
    let policy_vers = fs::read_to_string("/sys/fs/selinux/policyvers")
        .map(|v| v.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());
    let enforce = fs::read_to_string("/sys/fs/selinux/enforce")
        .map(|v| v.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());
    format!("{policy_vers}:{enforce}")
}
/// Current policy content digest (**diagnostic only**: domain-switch evidence is independent of policy entries and not gated on it).
#[cfg_attr(not(unix), allow(dead_code))]
pub fn policy_generation() -> String {
    match fs::read(crate::policy::DEFAULT_POLICY_PATH) {
        Ok(bytes) => sha256_hex(&bytes),
        Err(_) => "missing".to_string(),
    }
}

/// Host build identifier: package version + ABI version + target architecture.
pub fn host_build() -> String {
    format!(
        "{}:abi{}:{}",
        env!("CARGO_PKG_VERSION"),
        crate::modules::HOST_ABI_VERSION,
        std::env::consts::ARCH
    )
}
/// Runs a selftest and returns the JSON text written to `selftest.json`.
///
/// When `secrets` is `None`, performs an unprivileged probe only: verifies domain syntax and policy
/// allowance for the current domain, without covering the post-`register_mod_proc` credential state.
#[cfg(unix)]
pub fn run_selftest(secrets: Option<&Secrets>, mod_dir: &Path) -> Result<String, String> {
    let meta = load_meta(mod_dir)?;
    // Modules without a declared domain still need a verification record (e.g. device-dependent capabilities):
    // record target as "none" to prove launchability under current conditions.
    let target = meta.secontext.clone().unwrap_or_else(|| "none".to_string());
    let fail_target = target.clone();
    let _ = &fail_target;
    if target == "none" {
        // Even without a declared domain, run a real probe: read the current context as launchability evidence.
        let observed = fs::read_to_string("/proc/self/attr/current")
            .map(|s| s.trim_end_matches(['\n', '\0']).to_string())
            .map_err(|e| format!("read /proc/self/attr/current: {e}"))?;
        let elevated = current_uid_is_root();
        let json = format!(
            "{{\"schema_version\":2,\"id\":\"{}\",\"target\":\"none\",\"write_ret\":0,\"errno\":0,\"errno_name\":\"\",\"observed_after\":\"{}\",\"observed_context\":\"{}\",\"elevated\":{},\"child_rc\":0,\"ok\":true,\"mode\":\"context-only\",\"probe\":\"readable\",\"module_digest\":\"{}\",\"caps\":\"{}\",\"host\":\"{}\",\"env\":\"{}\",\"policy\":\"{}\",\"explanation\":\"module declares no secontext; verified current context is readable\",\"timestamp\":{}}}",
            crate::policy::json_escape(&meta.id),
            crate::policy::json_escape(&observed),
            crate::policy::json_escape(&observed),
            elevated,
            crate::policy::json_escape(&module_digest(mod_dir).unwrap_or_default()),
            crate::policy::json_escape(&format!("0x{:x}", meta.caps)),
            crate::policy::json_escape(&host_build()),
            crate::policy::json_escape(&env_binding()),
            crate::policy::json_escape(&policy_generation()),
            now_secs()
        );
        write_record(mod_dir, &json)?;
        return Ok(json);
    }
    if target.is_empty() || target.contains(['\0', '\n']) {
        return Err("secontext must be a single NUL-free line".into());
    }
    if !target.starts_with("u:") || target.split(':').count() != 4 {
        return Err(format!(
            "secontext '{target}' is not a full SELinux context (expected u:role:type:level)"
        ));
    }

    // Parent/child shared mapping: child can still write back results after switching domains (see module doc).
    let shared = SharedReport::new()?;
    shared.write("PRE");

    let pid = unsafe { raw_syscall6(SYS_CLONE, 17, 0, 0, 0, 0, 0) };
    if pid < 0 {
        return Err(format!("clone failed: {pid}"));
    }
    if pid == 0 {
        // Child process: optionally elevate to module credentials, probe, write raw result to shared mapping, and exit.
        //
        // **Every** failure must write a report (even `<child-error: ...>`), otherwise the parent
        // only sees the PRE marker and cannot distinguish "child failed to start" from "write denied".
        let line = {
            let elevated = match secrets {
                Some(s) => match PhaseRootSession::open(s) {
                    Ok(sess) => {
                        let ok = sess.register_mod_proc(mod_proc_arg(&meta)).is_ok();
                        if ok {
                            sess.close_keeping_creds();
                        }
                        ok
                    }
                    Err(_) => false,
                },
                None => false,
            };
            let before = read_attr_current().unwrap_or_else(|e| format!("<unreadable: {e}>"));
            let mut payload = target.as_bytes().to_vec();
            payload.push(0);
            // `/proc/self/attr/current` expects a single write of the full string plus trailing NUL;
            // use `OpenOptions` with explicit truncate to keep std on the expected O_TRUNC path.
            let write_ret = match fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open("/proc/self/attr/current")
                .and_then(|mut f| {
                    use std::io::Write;
                    f.write_all(&payload)
                }) {
                Ok(()) => 0i64,
                Err(e) => -i64::from(e.raw_os_error().unwrap_or(0)),
            };
            let errno = if write_ret == 0 {
                0
            } else {
                i32::try_from(-write_ret).unwrap_or(0)
            };
            let after = read_attr_current().unwrap_or_else(|e| format!("<unreadable: {e}>"));
            format!(
                "{}\x1f{}\x1f{}\x1f{}\x1f{}\n",
                write_ret,
                errno,
                before,
                after,
                u8::from(elevated)
            )
        };
        shared.write(&line);
        unsafe { raw_syscall6(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0) };
    }

    let mut status: i32 = 0;
    let w = unsafe {
        raw_syscall6(
            SYS_WAIT4,
            pid as usize,
            (&mut status as *mut i32) as usize,
            0,
            0,
            0,
            0,
        )
    };
    let child_rc = (status >> 8) & 0xff;
    let term_sig = status & 0x7f;
    if w != pid {
        return Err(format!("wait4 failed: w={w} pid={pid}"));
    }
    let raw = shared.read();
    let died_by_signal = term_sig != 0 && term_sig != 0x7f;
    if died_by_signal {
        return Err(format!(
            "selftest child terminated by signal {term_sig} (raw status=0x{status:x}); \
             report={raw:?} - the domain switch killed the process (the kernel no longer lets that domain run after setcurrent)"
        ));
    }

    if raw == "PRE" || raw.is_empty() {
        return Err(format!(
            "selftest child produced no report (child_rc={child_rc}, term_sig={term_sig}); \
             child died between clone and the domain write"
        ));
    }
    let mut parts = raw.trim_end_matches('\n').split('\x1f');
    let write_ret = parts
        .next()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(-1);
    let errno = parts
        .next()
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(0);
    let before = parts.next().unwrap_or("<missing>").to_string();
    let after = parts.next().unwrap_or("<missing>").to_string();
    let elevated = parts.next().and_then(|s| s.parse::<u8>().ok()).unwrap_or(0) != 0;
    let observed_after = format!("{before} -> {after}");

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Early-exit failures must mark the record failed: domain write failure, abnormal child exit, or missing credentials never pass.
    let ok = write_ret == 0 && child_rc == 0;
    if !ok {
        // Active verification failed: immediately write a failure record to invalidate any prior passing record.
        let _ = record_failure(
            mod_dir,
            &target,
            &format!("verification failed (write_ret={write_ret}, child_rc={child_rc})"),
        );
    }
    let module_digest = module_digest(mod_dir).unwrap_or_else(|| "unknown".to_string());
    let caps = format!("0x{:x}", meta.caps);
    let host = host_build();
    let env = env_binding();
    let policy = policy_generation();
    let json = format!(
        "{{\"schema_version\":2,\"id\":\"{}\",\"target\":\"{}\",\"write_ret\":{},\"errno\":{},\"errno_name\":\"{}\",\"observed_after\":\"{}\",\"observed_context\":\"{}\",\"elevated\":{},\"child_rc\":{},\"ok\":{},\"mode\":\"domain-switch\",\"probe\":\"written\",\"module_digest\":\"{}\",\"caps\":\"{}\",\"host\":\"{}\",\"env\":\"{}\",\"policy\":\"{}\",\"explanation\":\"{}\",\"timestamp\":{}}}",
        json_escape(&meta.id),
        json_escape(&target),
        write_ret,
        errno,
        errno_name(errno),
        json_escape(&observed_after),
        // Observed final context: gates compare this field for exact equality.
        json_escape(after.trim()),
        elevated,
        child_rc,
        ok,
        json_escape(&module_digest),
        json_escape(&caps),
        json_escape(&host),
        json_escape(&env),
        json_escape(&policy),
        json_escape(errno_explanation(errno)),
        ts
    );
    write_record(mod_dir, &json)?;
    Ok(json)
}

/// Writes a failure record on active verification failure so any prior passing record is immediately invalidated.
#[cfg(unix)]
fn record_failure(mod_dir: &Path, target: &str, reason: &str) -> Result<String, String> {
    let meta = load_meta(mod_dir)?;
    let module_digest = module_digest(mod_dir).unwrap_or_else(|| "unknown".to_string());
    let json = format!(
        "{{\"schema_version\":2,\"id\":\"{}\",\"target\":\"{}\",\"write_ret\":-1,\"errno\":-1,\"errno_name\":\"\",\"observed_after\":\"\",\"observed_context\":\"\",\"elevated\":false,\"child_rc\":-1,\"ok\":false,\"mode\":\"failed\",\"probe\":\"failed\",\"module_digest\":\"{}\",\"caps\":\"0x{:x}\",\"host\":\"{}\",\"env\":\"{}\",\"policy\":\"{}\",\"explanation\":\"{}\",\"timestamp\":{}}}",
        crate::policy::json_escape(&meta.id),
        crate::policy::json_escape(target),
        json_escape(&module_digest),
        meta.caps,
        json_escape(&host_build()),
        json_escape(&env_binding()),
        crate::policy::json_escape(&policy_generation()),
        crate::policy::json_escape(reason),
        now_secs()
    );
    write_record(mod_dir, &json)?;
    Ok(json)
}
/// Writes the selftest record to the host-controlled directory via **temp file + verify + atomic rename + dir fsync**.
///
/// Never truncates an existing record in place: an interrupted commit leaves the old record intact.
#[cfg(unix)]
fn write_record(mod_dir: &Path, json: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let state_root = state_dir();
    fs::create_dir_all(&state_root).map_err(|e| format!("create {}: {e}", state_root.display()))?;
    fs::set_permissions(&state_root, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod {}: {e}", state_root.display()))?;
    if !verify_state_dir(&state_root) {
        return Err(format!("untrusted state dir: {}", state_root.display()));
    }
    let id = mod_dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "module dir has no name".to_string())?;
    let target = state_root.join(format!("{id}.json"));
    let tmp = state_root.join(format!(".{id}.json.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);
        let mut file = opts
            .open(&tmp)
            .map_err(|e| format!("create {}: {e}", tmp.display()))?;
        // Verify metadata via the open handle before writing content.
        let meta = file
            .metadata()
            .map_err(|e| format!("stat {}: {e}", tmp.display()))?;
        if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o777 != 0o600 {
            let _ = fs::remove_file(&tmp);
            return Err(format!("temp record untrusted: {}", tmp.display()));
        }
        file.write_all(format!("{json}\n").as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("write {}: {e}", tmp.display())
            })?;
    }
    fs::rename(&tmp, &target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename -> {}: {e}", target.display())
    })?;
    // Fsync the directory entry as well to avoid half-committed state after reboot.
    if let Ok(dir) = fs::File::open(&state_root) {
        let _ = dir.sync_all();
    }
    // Re-verify the final path under the same trust criteria after rename.
    if read_trusted_record(&state_root, id).is_none() {
        return Err(format!(
            "record at {} is not trusted after publish",
            target.display()
        ));
    }
    // Module-directory copy: diagnostic only, also replaced via temp file; failure does not affect gating.
    let copy = mod_dir.join(DIAGNOSTIC_COPY);
    let copy_tmp = mod_dir.join(format!(".{}.{}.tmp", DIAGNOSTIC_COPY, std::process::id()));
    let _ = fs::remove_file(&copy_tmp);
    let mut copy_opts = fs::OpenOptions::new();
    copy_opts.write(true).create_new(true).mode(0o600);
    if let Ok(mut f) = copy_opts.open(&copy_tmp) {
        let _ = f.write_all(format!("{json}\n").as_bytes());
        let _ = f.sync_all();
        drop(f);
        let _ = fs::rename(&copy_tmp, &copy);
    }
    Ok(())
}
/// Whether the current process is running as root (recorded in the selftest result for human review).
#[cfg(unix)]
fn current_uid_is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|raw| {
            raw.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1).map(|s| s.to_string()))
        })
        .map(|uid| uid == "0")
        .unwrap_or(false)
}

/// Unix timestamp in seconds (matches the `timestamp` field in records).
#[cfg(unix)]
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Non-Unix hosts lack `/proc/self/attr/current` and cannot probe (stubbed so workspace tests/clippy pass).
#[cfg(not(unix))]
pub fn run_selftest(
    _secrets: Option<&crate::client::Secrets>,
    _mod_dir: &Path,
) -> Result<String, String> {
    Err("secontext selftest requires Linux/Android (/proc/self/attr/current)".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Creates a fixture module directory with `module.prop` and entry script, returning `(state_dir, module_dir)`.
    fn fixture(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/tmp")
            .join(format!("pr-selftest-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let module = root.join("mods/demo");
        std::fs::create_dir_all(&module).unwrap();
        std::fs::write(
            module.join("module.prop"),
            "id=demo\nname=demo\nversion=1\nentry=run.sh\nmode=oneshot\ncaps=0x200002\n",
        )
        .unwrap();
        std::fs::write(module.join("run.sh"), "echo hi\n").unwrap();
        (root.join("state"), module)
    }

    /// Builds a structurally complete record bound to current conditions (schema 2).
    fn record(target: &str, mode: &str, probe: &str, observed: &str, ok: bool) -> String {
        let digest = module_digest(std::path::Path::new("")).unwrap_or_else(|| "x".into());
        let _ = digest;
        format!(
            "{{\"schema_version\":2,\"id\":\"demo\",\"target\":\"{target}\",\"write_ret\":0,\"errno\":0,\"errno_name\":\"OK\",\"observed_after\":\"x\",\"observed_context\":\"{observed}\",\"elevated\":true,\"child_rc\":0,\"ok\":{ok},\"mode\":\"{mode}\",\"probe\":\"{probe}\",\"module_digest\":\"__D__\",\"caps\":\"__C__\",\"host\":\"__H__\",\"env\":\"__E__\",\"policy\":\"__P__\",\"explanation\":\"ok\",\"timestamp\":1}}"
        )
    }

    fn bind(mut body: String, module: &Path) -> String {
        let meta = load_meta(module).unwrap();
        body = body.replace("__D__", &module_digest(module).unwrap());
        body = body.replace("__C__", &format!("0x{:x}", meta.caps));
        body = body.replace("__H__", &host_build());
        body = body.replace("__E__", &env_binding());
        body.replace("__P__", &policy_generation())
    }

    /// Whether this process could forge a trusted state directory.
    ///
    /// read_trusted_record refuses any state dir (and record) that is not root-owned with mode 0700,
    /// which is the point of the check. The accept path therefore cannot be exercised by an ordinary
    /// user at all - not a product gap, but a test-environment requirement worth stating explicitly.
    #[cfg(unix)]
    fn can_forge_trusted_state() -> bool {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self")
            .map(|m| m.uid() == 0)
            .unwrap_or(false)
    }

    #[cfg(not(unix))]
    #[allow(dead_code)]
    fn can_forge_trusted_state() -> bool {
        false
    }

    fn put(state: &std::path::Path, body: &str) {
        std::fs::create_dir_all(state).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(state, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::write(state.join("demo.json"), body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                state.join("demo.json"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
    }

    fn good(module: &Path) -> String {
        bind(
            record(
                "u:r:shell:s0",
                "domain-switch",
                "written",
                "u:r:shell:s0",
                true,
            ),
            module,
        )
    }

    #[cfg(unix)]
    #[test]
    fn accepts_bound_record() {
        let (state, module) = fixture("accept");
        put(&state, &good(&module));
        if !can_forge_trusted_state() {
            // Running as an ordinary user: the state dir is not root-owned, so the record reader must
            // refuse it. Assert exactly that instead of pretending the accept path was verified.
            assert!(!selftest_passed_in(&state, &module, Some("u:r:shell:s0")));
            return;
        }
        assert!(selftest_passed_in(&state, &module, Some("u:r:shell:s0")));
    }

    #[test]
    fn rejects_when_module_changed() {
        let (state, module) = fixture("changed");
        put(&state, &good(&module));
        // Modifying the entry script changes the digest and invalidates the old record.
        std::fs::write(module.join("run.sh"), "echo changed\n").unwrap();
        assert!(!selftest_passed_in(&state, &module, Some("u:r:shell:s0")));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_wrong_caps_host_policy_and_evidence() {
        let (state, module) = fixture("binding");
        put(
            &state,
            &good(&module).replace(&format!("0x{:x}", load_meta(&module).unwrap().caps), "0x1"),
        );
        assert!(!selftest_passed_in(&state, &module, Some("u:r:shell:s0")));

        let (s2, m2) = fixture("host");
        put(&s2, &good(&m2).replace(&host_build(), "other-build"));
        assert!(!selftest_passed_in(&s2, &m2, Some("u:r:shell:s0")));

        // Policy digest is diagnostic only: changing it does not affect gating (though the field must still exist).
        let (s3, m3) = fixture("policy");
        put(&s3, &good(&m3).replace(&policy_generation(), "stale"));
        if can_forge_trusted_state() {
            assert!(selftest_passed_in(&s3, &m3, Some("u:r:shell:s0")));
        } else {
            // Same reason as accepts_bound_record: without a root-owned state dir nothing can be
            // accepted, so the diagnostic-only policy field cannot be exercised on this host.
            assert!(!selftest_passed_in(&s3, &m3, Some("u:r:shell:s0")));
        }
        // Missing field must be rejected.
        let (s3b, m3b) = fixture("policy-missing");
        let body = good(&m3b);
        let no_policy = body.replace(",\"policy\":\"", ",\"policy_unused\":\"");
        put(&s3b, &no_policy);
        assert!(!selftest_passed_in(&s3b, &m3b, Some("u:r:shell:s0")));

        let (s4, m4) = fixture("evidence");
        put(
            &s4,
            &bind(
                record(
                    "u:r:shell:s0",
                    "context-only",
                    "readable",
                    "u:r:shell:s0",
                    true,
                ),
                &m4,
            ),
        );
        assert!(!selftest_passed_in(&s4, &m4, Some("u:r:shell:s0")));
    }

    #[test]
    fn rejects_duplicate_keys_types_and_truncation() {
        let (state, module) = fixture("struct");
        let dup = good(&module).replace("\"ok\":true", "\"ok\":false,\"ok\":true");
        put(&state, &dup);
        assert!(!selftest_passed_in(&state, &module, Some("u:r:shell:s0")));

        let wrong = good(&module).replace("\"ok\":true", "\"ok\":\"true\"");
        put(&state, &wrong);
        assert!(!selftest_passed_in(&state, &module, Some("u:r:shell:s0")));

        let full = good(&module);
        put(&state, &full[..full.len() / 2]);
        assert!(!selftest_passed_in(&state, &module, Some("u:r:shell:s0")));
    }

    #[test]
    fn rejects_missing_old_schema_and_loose_permissions() {
        let (state, module) = fixture("legacy");
        put(
            &state,
            &good(&module).replace("\"schema_version\":2", "\"schema_version\":1"),
        );
        assert!(!selftest_passed_in(&state, &module, Some("u:r:shell:s0")));

        // Ownership/permission checks only apply on Unix (Windows hosts lack these attributes).
        #[cfg(unix)]
        {
            let (s2, m2) = fixture("perm");
            put(&s2, &good(&m2));
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(s2.join("demo.json"), std::fs::Permissions::from_mode(0o666))
                .unwrap();
            assert!(!selftest_passed_in(&s2, &m2, Some("u:r:shell:s0")));
        }
    }
}
