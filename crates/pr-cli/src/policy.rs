// SPDX-License-Identifier: GPL-2.0-only
//! Root-owned app authorization policy store (`/data/adb/phaseroot/policy.json`).

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_POLICY_PATH: &str = "/data/adb/phaseroot/policy.json";
/// Kernel-facing plaintext allowlist (`/data/adb/phaseroot/allow.uids`, beside the policy file).
///
/// The kernel cannot parse JSON, so boot replay reads this derived artifact through its own file
/// API. One decimal UID per line; only `allowed == true` rules, `uid 0` excluded.
pub const ALLOW_UIDS_FILE: &str = "allow.uids";
pub const FULL_CAPS_MASK: u64 = 0x0000_01FF_FFFF_FFFF;

/// App identity recorded at authorization time.
///
/// Before replaying a grant, these fields must be verified against current system state:
/// uninstall/reinstall, UID reuse, or signature change/rotation all mean that this rule
/// must no longer apply to the app currently occupying the UID.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuleIdentity {
    /// User ID under which authorization was granted (the same package has different UIDs across users).
    pub user_id: u32,
    /// Signature token at authorization time (`signatures:[...]` from `cmd package dump`, sorted and comma-joined).
    /// Auxiliary check only; identity verification is anchored on `sig_certs`.
    pub sig_token: Option<String>,
    /// **Full signing certificate set** at authorization time: SHA-256 hex digest per certificate, sorted and comma-joined.
    /// Both the CLI and Manager must verify this field.
    pub sig_certs: Option<String>,
    /// Subject kind: `app` (regular app, requires signature binding) or `system` (platform/synthetic subject
    /// explicitly registered by the operator, with no APK signature to verify). Defaults to `app`.
    pub kind: String,
}

/// Default subject kind.
pub const KIND_APP: &str = "app";
/// Explicitly registered platform/synthetic subject.
pub const KIND_SYSTEM: &str = "system";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRule {
    pub uid: u32,
    pub package: String,
    pub allowed: bool,
    pub caps_mask: u64,
    pub updated_at: u64,
    pub identity: RuleIdentity,
}

impl AppRule {
    pub fn to_json(&self) -> String {
        let mut out = format!(
            "{{\"uid\":{},\"package\":\"{}\",\"allowed\":{},\"caps_mask\":{},\"updated_at\":{},\"user_id\":{}",
            self.uid,
            json_escape(&self.package),
            self.allowed,
            self.caps_mask,
            self.updated_at,
            self.identity.user_id
        );
        if let Some(t) = &self.identity.sig_token {
            out.push_str(&format!(",\"sig_token\":\"{}\"", json_escape(t)));
        }
        if let Some(s) = &self.identity.sig_certs {
            out.push_str(&format!(",\"sig_certs\":\"{}\"", json_escape(s)));
        }
        if self.identity.kind != KIND_APP {
            out.push_str(&format!(
                ",\"kind\":\"{}\"",
                json_escape(&self.identity.kind)
            ));
        }
        out.push('}');
        out
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn serialize_rules(rules: &[AppRule]) -> String {
    let mut out = String::from("[\n");
    for (i, r) in rules.iter().enumerate() {
        out.push_str("  ");
        out.push_str(&r.to_json());
        if i + 1 < rules.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push(']');
    out
}

pub fn parse_rules(raw: &str) -> Result<Vec<AppRule>, String> {
    let mut rules: Vec<AppRule> = Vec::new();
    let trimmed = raw.trim();
    // Treat an empty or truncated file as corrupt: interpreting it as an empty set would cause reconciliation to revoke all existing grants.
    if trimmed.is_empty() {
        return Err("policy file is empty".into());
    }
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return Err("policy file is not a JSON array".into());
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let spans = split_json_object_spans(inner);
    // Only whitespace and commas are allowed outside rule objects; anything else is treated as corruption.
    // Exactly one comma (with optional whitespace) is required between objects; no empty elements or extra commas.
    let mut cursor = 0usize;
    for (idx, (start, end)) in spans.iter().enumerate() {
        let gap = &inner[cursor..*start];
        let commas = gap.chars().filter(|c| *c == ',').count();
        let others = gap
            .chars()
            .filter(|c| !c.is_whitespace() && *c != ',')
            .count();
        if others != 0 {
            return Err(format!("unexpected content outside rule objects: {gap:?}"));
        }
        let expected = if idx == 0 { 0 } else { 1 };
        if commas != expected {
            return Err(format!("invalid separator before rule #{idx}: {gap:?}"));
        }
        cursor = *end;
    }
    let tail = &inner[cursor..];
    if tail.chars().any(|c| !c.is_whitespace()) {
        return Err(format!("unexpected trailing content: {tail:?}"));
    }
    for (start, end) in &spans {
        let obj = &inner[*start..*end];
        let uid_raw =
            extract_u64(obj, "uid").ok_or_else(|| format!("missing uid in rule: {obj}"))?;
        // An over-wide UID must be an error: a plain `as u32` truncates silently, and the daemon then rejects the whole document.
        let uid = u32::try_from(uid_raw).map_err(|_| format!("uid out of range: {uid_raw}"))?;
        if uid == 0 {
            return Err(format!("invalid uid 0 in rule: {obj}"));
        }
        if rules.iter().any(|r| r.uid == uid) {
            return Err(format!("duplicate rule for uid {uid}"));
        }
        let package =
            extract_str(obj, "package").ok_or_else(|| format!("missing package in rule: {obj}"))?;
        if package.is_empty() || package.chars().any(|c| c.is_control()) {
            return Err(format!("invalid package in rule: {obj}"));
        }
        let allowed = extract_bool(obj, "allowed").unwrap_or(false);
        let caps_mask = extract_u64(obj, "caps_mask").unwrap_or(FULL_CAPS_MASK);
        if caps_mask > FULL_CAPS_MASK {
            return Err(format!("caps_mask out of range in rule: {obj}"));
        }
        let updated_at = extract_u64(obj, "updated_at").unwrap_or(0);
        // Same contract as the uid field: a value that does not fit is corruption, never a
        // truncation. A silently truncated user_id would bind the rule to a different Android user
        // than the one that was authorized, and the identity re-check would compare the wrong user.
        let user_id_raw = extract_u64(obj, "user_id").unwrap_or(0);
        let user_id = u32::try_from(user_id_raw)
            .map_err(|_| format!("user_id out of range: {user_id_raw} in rule for uid {uid}"))?;
        let identity = RuleIdentity {
            user_id,
            sig_token: extract_str(obj, "sig_token"),
            // Backward compatibility for legacy rules recording only a single cert digest; verification compares
            // the full set, so multi-cert apps are rejected on mismatch and prompted to re-authorize.
            sig_certs: {
                let primary = extract_str(obj, "sig_certs");
                let legacy = extract_str(obj, "sig_sha256");
                // When both compatibility fields are present and disagree, never just pick one.
                if let (Some(a), Some(b)) = (&primary, &legacy) {
                    if a != b {
                        return Err(format!("conflicting signature fields for uid {uid}"));
                    }
                }
                primary.or(legacy)
            },
            kind: extract_str(obj, "kind").unwrap_or_else(|| KIND_APP.to_string()),
        };
        rules.push(AppRule {
            uid,
            package,
            allowed,
            caps_mask,
            updated_at,
            identity,
        });
    }
    Ok(rules)
}

/// Reads the policy file, distinguishing three states:
/// - `Ok(None)`: file does not exist (**confirmed** empty set);
/// - `Ok(Some(rules))`: read and parsed successfully;
/// - `Err(_)`: exists but is unreadable or corrupt—the caller must abort the transaction
///   and must never treat unreadable as empty, which would silently wipe existing grants.
pub fn read_rules(path: &Path) -> Result<Option<Vec<AppRule>>, String> {
    // Use `metadata` to distinguish "not found" from "exists but inaccessible"; `exists()` returns false when uncertain.
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat {}: {e}", path.display())),
    };
    let _ = &meta;
    // The policy file is the authorization trust root: an untrusted owner or a group/other
    // writable file must be refused, not parsed. This check used to live only in the daemon,
    // which is no longer on the decision path.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != 0 || meta.mode() & 0o077 != 0 {
            return Err(format!(
                "policy {}: untrusted owner/permissions (uid={} mode={:o})",
                path.display(),
                meta.uid(),
                meta.mode() & 0o7777
            ));
        }
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    parse_rules(&raw).map(Some)
}

pub fn load_rules(path: &Path) -> Result<Vec<AppRule>, String> {
    Ok(read_rules(path)?.unwrap_or_default())
}

pub fn save_rules(path: &Path, rules: &[AppRule]) -> Result<(), String> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut dirs = fs::DirBuilder::new();
    dirs.recursive(true);
    #[cfg(unix)]
    dirs.mode(0o700);
    dirs.create(parent)
        .map_err(|e| format!("policy directory: {e}"))?;
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let (tmp, mut file) = loop {
        let seq = SERIAL.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".pr-policy-{}-{seq}.tmp", std::process::id()));
        match opts.open(&tmp) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create policy: {e}")),
        }
    };
    let result = (|| -> std::io::Result<()> {
        file.write_all(serialize_rules(rules).as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|e| format!("commit policy: {e}"))
}

/// Path of the derived kernel allowlist belonging to a given policy file.
pub fn allow_uids_path(policy_path: &Path) -> std::path::PathBuf {
    policy_path.with_file_name(ALLOW_UIDS_FILE)
}

/// Renders the boot-replay allowlist body.
///
/// Only `allowed == true` rules survive, `uid 0` is dropped (the kernel rejects it anyway), and the
/// result is sorted plus deduplicated so identical policy state always renders identical bytes.
/// An empty set renders an empty file: the kernel then replays nothing.
/// Header every derived table carries; the kernel refuses to replay a table without it.
pub const TABLE_HEADER: &str = "#pr-table v1";

/// Reads the subject generation recorded next to the policy file (0 when absent).
///
/// Parsed here rather than borrowed from the subject module: this file is also compiled into the
/// small pr-su / pr-sve binaries, which do not carry the transaction machinery.
fn policy_dir_gen(dir: &Path) -> u64 {
    std::fs::read_to_string(dir.join("subject.gen"))
        .ok()
        .and_then(|text| {
            text.lines().find_map(|l| {
                l.trim()
                    .strip_prefix("GEN=")
                    .and_then(|v| v.trim().parse::<u64>().ok())
            })
        })
        .unwrap_or(0)
}

/// Renders the derived allow table with its format header and generation.
pub fn render_allow_uids(dir: &Path, rules: &[AppRule]) -> String {
    let mut uids: Vec<u32> = rules
        .iter()
        .filter(|r| r.allowed && r.uid != 0)
        .map(|r| r.uid)
        .collect();
    uids.sort_unstable();
    uids.dedup();
    // The header is not decoration: the kernel refuses to replay a table without it, which is what
    // keeps a file from an older writer (or a hand edit) from restoring an authorization. It also
    // carries the generation this table was rendered under, so a reader can tell which commit it
    // belongs to instead of only which format it uses.
    let gen = policy_dir_gen(dir);
    let mut out = format!("{TABLE_HEADER} gen={gen}\n");
    for uid in uids {
        out.push_str(&uid.to_string());
        out.push('\n');
    }
    out
}

/// Publishes the derived allowlist atomically (same-directory temp file + fsync + rename, mode 0600).
///
/// Failure is always returned: a stale table would let the next boot replay grants the policy file
/// no longer authorizes, so callers must report it instead of continuing silently.
pub fn save_allow_uids(policy_path: &Path, rules: &[AppRule]) -> Result<(), String> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let path = allow_uids_path(policy_path);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut dirs = fs::DirBuilder::new();
    dirs.recursive(true);
    #[cfg(unix)]
    dirs.mode(0o700);
    dirs.create(parent)
        .map_err(|e| format!("allowlist directory: {e}"))?;
    let body = render_allow_uids(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
        rules,
    );
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let (tmp, mut file) = loop {
        let seq = SERIAL.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".pr-allow-{}-{seq}.tmp", std::process::id()));
        match opts.open(&tmp) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create {}: {e}", path.display())),
        }
    };
    let result = (|| -> std::io::Result<()> {
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &path)?;
        #[cfg(unix)]
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|e| format!("commit {}: {e}", path.display()))?;
    // Read back immediately: "renamed" alone does not prove the bytes the kernel will read.
    let read = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if read != body {
        return Err(format!("commit {}: read-back mismatch", path.display()));
    }
    Ok(())
}

pub fn check_rule(path: &Path, uid: u32, package: &str) -> Result<Option<AppRule>, String> {
    let rules = load_rules(path)?;
    Ok(rules
        .into_iter()
        .find(|r| r.uid == uid && r.package == package && r.allowed))
}

fn split_json_object_spans(s: &str) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut start = None;
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                if depth == 0 {
                    start = Some(i);
                }
                depth += 1;
            }
            b'}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    if let Some(st) = start.take() {
                        out.push((st, i + 1));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

pub fn extract_str(obj: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let pos = obj.find(&pat)?;
    let rest = obj[pos + pat.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

pub fn extract_u64(obj: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\"");
    let pos = obj.find(&pat)?;
    let rest = obj[pos + pat.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let num_end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if num_end == 0 {
        return None;
    }
    rest[..num_end].parse::<u64>().ok()
}

pub fn extract_bool(obj: &str, key: &str) -> Option<bool> {
    let pat = format!("\"{key}\"");
    let pos = obj.find(&pat)?;
    let rest = obj[pos + pat.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// Shadow ledger of the runtime grant table: records UIDs this tool has written to the kernel.
///
/// Because the kernel grant table cannot be enumerated, replay reconciles against this shadow:
/// any UID present in the shadow but absent from currently verified rules must be explicitly revoked,
/// distinguishing "revoked" from "revocation failed".
pub fn shadow_path(policy_path: &Path) -> std::path::PathBuf {
    policy_path.with_file_name("runtime-shadow")
}

/// Three-state representation of the shadow ledger.
///
/// "Unreadable" must be distinguished from "confirmed empty": continuing reconciliation when the
/// ledger is corrupt or unreadable would miss revoking stale grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShadowState {
    /// File does not exist: confirmed no UID has ever been written.
    Missing,
    Ok(Vec<u32>),
    /// Exists but is unreadable or contains invalid data.
    Corrupt(String),
}

impl ShadowState {
    #[allow(dead_code)]
    pub fn label(&self) -> &'static str {
        match self {
            ShadowState::Missing => "missing",
            ShadowState::Ok(_) => "ok",
            ShadowState::Corrupt(_) => "corrupt",
        }
    }

    pub fn uids(&self) -> Option<&[u32]> {
        match self {
            ShadowState::Ok(v) => Some(v),
            _ => None,
        }
    }
}

pub fn read_shadow(policy_path: &Path) -> ShadowState {
    let path = shadow_path(policy_path);
    match fs::metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ShadowState::Missing,
        Err(e) => return ShadowState::Corrupt(format!("stat {}: {e}", path.display())),
    }
    let raw = match fs::read_to_string(&path) {
        Ok(r) => r,
        Err(e) => return ShadowState::Corrupt(format!("read {}: {e}", path.display())),
    };
    let mut out: Vec<u32> = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        match t.parse::<u32>() {
            Ok(u) if u != 0 => out.push(u),
            _ => {
                return ShadowState::Corrupt(format!("invalid entry '{t}'"));
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    ShadowState::Ok(out)
}

/// Legacy helper: returns the UID list only when confirmed empty or read successfully;
/// returns an empty Vec on corruption—**callers must use [`read_shadow`] instead to detect corruption**.
#[allow(dead_code)]
pub fn load_shadow(policy_path: &Path) -> Vec<u32> {
    match read_shadow(policy_path) {
        ShadowState::Ok(v) => v,
        _ => Vec::new(),
    }
}

/// Atomically writes the shadow ledger; returns an error on failure (callers must report it rather than silently ignoring it).
pub fn save_shadow(policy_path: &Path, uids: &[u32]) -> Result<(), String> {
    use std::io::Write;
    let path = shadow_path(policy_path);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut dirs = fs::DirBuilder::new();
    dirs.recursive(true);
    #[cfg(unix)]
    dirs.mode(0o700);
    dirs.create(parent)
        .map_err(|e| format!("shadow directory: {e}"))?;
    let tmp = parent.join(format!(".pr-shadow-{}.tmp", std::process::id()));
    let mut sorted: Vec<u32> = uids.iter().copied().filter(|u| *u != 0).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let body = sorted
        .iter()
        .map(|u| u.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(&tmp).map_err(|e| format!("create shadow: {e}"))?;
    let result = (|| -> std::io::Result<()> {
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &path)?;
        // Directory fsync: a rename that never reaches the disk can be lost on power loss, and this
        // ledger is what keeps an unconfirmed revocation from being replayed as a grant.
        #[cfg(unix)]
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|e| format!("commit shadow: {e}"))
}

/// Subjects with an unconfirmed mutation, from every ledger that can carry one.
///
/// An unreadable ledger is an error, not an empty set: "we could not check" must not authorize a
/// grant. Callers turn that error into "do not publish" (or "keep the previous table").
pub fn unconfirmed_uids(policy_path: &Path) -> Result<Vec<u32>, String> {
    let mut out: Vec<u32> = Vec::new();
    // A set next to the vector: the union is built once per publish, and a linear membership test
    // inside the loop made it O(n^2) with many unconfirmed subjects.
    let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
    match read_pending(policy_path) {
        PendingState::Ok(v) => {
            for u in v {
                if seen.insert(u) {
                    out.push(u);
                }
            }
        }
        PendingState::Missing => {}
        PendingState::Corrupt(e) => return Err(format!("pending-runtime unreadable ({e})")),
    }
    match read_journal(policy_path) {
        JournalState::Ok(v) => {
            for u in v {
                if seen.insert(u) {
                    out.push(u);
                }
            }
        }
        JournalState::Missing => {}
        JournalState::Corrupt(e) => return Err(format!("policy-journal unreadable ({e})")),
    }
    let dir = policy_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // Unclosed subject transactions: only the allow table matters for this table's publication.
    let txn_path = dir.join("subject.txn");
    match std::fs::read_to_string(&txn_path) {
        Ok(text) => {
            for (n, line) in text.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                let mut table = None;
                let mut uid = None;
                for field in line.split_whitespace() {
                    if let Some(v) = field.strip_prefix("table=") {
                        table = v.parse::<u32>().ok();
                    }
                    if let Some(v) = field.strip_prefix("uid=") {
                        uid = v.parse::<u32>().ok();
                    }
                }
                match (table, uid) {
                    (Some(t), Some(u)) => {
                        if t == 1 && u != 0 && seen.insert(u) {
                            out.push(u);
                        }
                    }
                    _ => {
                        return Err(format!(
                            "{}:{}: subject record cannot be parsed",
                            txn_path.display(),
                            n + 1
                        ))
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("subject.txn unreadable ({e})")),
    }
    Ok(out)
}

/// The single publish path for the derived allow table.
///
/// Every writer (direct commit, ADMIN, boot stage, first generation) goes through here so the table
/// is always the same function of the same inputs: the rules, the ledgers, and the generation. The
/// subjects named in `exempt` are the ones this very commit decides - their own intent must not
/// suppress the decision being made now.
pub fn publish_allow_table(
    policy_path: &Path,
    rules: &[AppRule],
    exempt: &[u32],
) -> Result<(), String> {
    let mut excluded = unconfirmed_uids(policy_path)?;
    excluded.retain(|u| !exempt.contains(u));
    // Membership sets: this runs on every policy commit and boot publish, over the whole rule set.
    let excluded: std::collections::HashSet<u32> = excluded.into_iter().collect();
    let filtered: Vec<AppRule> = rules
        .iter()
        .map(|r| {
            if excluded.contains(&r.uid) {
                let mut copy = r.clone();
                copy.allowed = false;
                copy
            } else {
                r.clone()
            }
        })
        .collect();
    save_allow_uids(policy_path, &filtered)
}

/// Commits rules and reads them back to verify on-disk integrity before updating runtime state.
///
/// The kernel-replay allowlist is republished in the same step: policy.json is the trust root and
/// `allow.uids` only mirrors it, so the derived table must never lag behind the rules it describes.
/// Callers (`policy allow/deny/revoke`, `flush`, rollback, `boot install-hooks`) therefore all get
/// the table refresh without any change to the policy file's own semantics.
pub fn commit_rules(path: &Path, rules: &[AppRule]) -> Result<(), String> {
    commit_rules_ex(path, rules, &[])
}

/// Same commit, naming the subjects this transaction decides (exempt from the ledger filter).
/// Exclusive lock held while a policy document is written by a *direct* writer.
///
/// The daemon is the preferred writer; this lock is what keeps a direct write (used when the daemon
/// is absent or cannot represent the rule) from interleaving with a daemon commit in another
/// process. It is deliberately taken only around the file write, never around a call to the daemon,
/// so the two cannot deadlock on each other.
pub struct PolicyLock(#[allow(dead_code)] std::fs::File);

/// Takes the exclusive policy lock for the state directory that owns `policy_path`.
pub fn lock_policy(policy_path: &Path) -> Result<PolicyLock, String> {
    let dir = policy_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let path = dir.join("policy.lock");
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(&path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    file.lock()
        .map_err(|e| format!("lock {}: {e}", path.display()))?;
    Ok(PolicyLock(file))
}

pub fn commit_rules_ex(path: &Path, rules: &[AppRule], exempt: &[u32]) -> Result<(), String> {
    save_rules(path, rules)?;
    let back = load_rules(path)?;
    if back != rules {
        return Err("policy commit verification failed".into());
    }
    // Failure here is an error, never a warning: the next boot would replay a stale grant set.
    publish_allow_table(path, rules, exempt)
        .map_err(|e| format!("kernel allowlist sync failed: {e}"))?;
    Ok(())
}

/// Rolls back rules and verifies read-back; returns the actual recovery result for the caller to report accurately.
pub fn restore_rules(path: &Path, before: &[AppRule]) -> Result<(), String> {
    commit_rules(path, before)
}

/// Pending ledger: UIDs whose runtime state is unknown and must be re-checked on the next reconciliation.
///
/// Same three-state contract as the shadow ledger: unreadable != confirmed empty. On read failure,
/// callers must **never** treat it as empty, or failed grants for those UIDs would be re-applied next time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingState {
    Missing,
    Ok(Vec<u32>),
    Corrupt(String),
}

impl PendingState {
    #[allow(dead_code)]
    pub fn label(&self) -> &'static str {
        match self {
            PendingState::Missing => "missing",
            PendingState::Ok(_) => "ok",
            PendingState::Corrupt(_) => "corrupt",
        }
    }

    pub fn uids(&self) -> &[u32] {
        match self {
            PendingState::Ok(v) => v,
            _ => &[],
        }
    }
}

pub fn pending_path(policy_path: &Path) -> std::path::PathBuf {
    policy_path.with_file_name("pending-runtime")
}

pub fn read_pending(policy_path: &Path) -> PendingState {
    let path = pending_path(policy_path);
    match fs::metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return PendingState::Missing,
        Err(e) => return PendingState::Corrupt(format!("stat {}: {e}", path.display())),
    }
    let raw = match fs::read_to_string(&path) {
        Ok(r) => r,
        Err(e) => return PendingState::Corrupt(format!("read {}: {e}", path.display())),
    };
    let mut out: Vec<u32> = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        match t.parse::<u32>() {
            Ok(u) if u != 0 => out.push(u),
            _ => return PendingState::Corrupt(format!("invalid entry '{t}'")),
        }
    }
    out.sort_unstable();
    out.dedup();
    PendingState::Ok(out)
}

/// Writes the pending ledger (atomic replace, mode 0600).
pub fn save_pending(policy_path: &Path, uids: &[u32]) -> Result<(), String> {
    use std::io::Write;
    let path = pending_path(policy_path);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut dirs = fs::DirBuilder::new();
    dirs.recursive(true);
    #[cfg(unix)]
    dirs.mode(0o700);
    dirs.create(parent)
        .map_err(|e| format!("pending directory: {e}"))?;
    let tmp = parent.join(format!(".pr-pending-{}.tmp", std::process::id()));
    let mut sorted: Vec<u32> = uids.iter().copied().filter(|u| *u != 0).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let body = sorted
        .iter()
        .map(|u| u.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("create pending: {e}"))?;
    let result = (|| -> std::io::Result<()> {
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &path)?;
        // Directory fsync: a rename that never reaches the disk can be lost on power loss, and this
        // ledger is what keeps an unconfirmed revocation from being replayed as a grant.
        #[cfg(unix)]
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|e| format!("commit pending: {e}"))
}

/// Mutation transaction journal (shared file and format with Manager): each line is
/// `uid|package|desired|stage|at` (legacy) or `uid|package|desired|stage|at|txn` (current).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalState {
    Missing,
    Ok(Vec<u32>),
    Corrupt(String),
}

impl JournalState {
    #[allow(dead_code)]
    pub fn label(&self) -> &'static str {
        match self {
            JournalState::Missing => "missing",
            JournalState::Ok(_) => "valid",
            JournalState::Corrupt(_) => "corrupt",
        }
    }

    pub fn uids(&self) -> &[u32] {
        match self {
            JournalState::Ok(v) => v,
            _ => &[],
        }
    }
}

pub fn journal_path(policy_path: &Path) -> std::path::PathBuf {
    policy_path.with_file_name("policy-journal")
}

/// One parsed journal line.
///
/// The trailing `txn` field is new: it names the mutation that produced the record, so a writer
/// can clear exactly its own record instead of every record touching the same UID. Lines written
/// by older builds (and by Manager) carry no `txn` field and stay readable — `txn` is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub uid: u32,
    pub package: String,
    pub desired: bool,
    pub stage: String,
    pub at: u64,
    pub txn: Option<String>,
}

/// Stages shared with Manager; anything else marks the whole journal corrupt.
const JOURNAL_STAGES: [&str; 4] = ["intent", "remove-intent", "runtime-pending", "recovered"];
/// Upper bound on a transaction id, matching the ADMIN request field budget.
pub const MAX_TXN_LEN: usize = 64;

/// Transaction ids accepted in the journal and on the ADMIN request line: 1..=64 bytes over
/// `A-Za-z0-9._:-` — the same domain the daemon enforces, and free of the `|` separator so a
/// value cannot forge another MAC field.
pub fn valid_txn(txn: &str) -> bool {
    !txn.is_empty()
        && txn.len() <= MAX_TXN_LEN
        && txn
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

/// Three-state journal contents (records, not just UIDs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalRecords {
    Missing,
    Ok(Vec<JournalEntry>),
    Corrupt(String),
}

impl JournalRecords {
    pub fn label(&self) -> &'static str {
        match self {
            JournalRecords::Missing => "missing",
            JournalRecords::Ok(_) => "valid",
            JournalRecords::Corrupt(_) => "corrupt",
        }
    }

    pub fn entries(&self) -> &[JournalEntry] {
        match self {
            JournalRecords::Ok(v) => v,
            _ => &[],
        }
    }
}

/// Parses journal text. Accepts both the legacy five-field form and the current six-field form
/// (with `txn`); anything else is corruption, never "empty".
fn parse_journal_entries(raw: &str) -> Result<Vec<JournalEntry>, String> {
    let mut out: Vec<JournalEntry> = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let parts: Vec<&str> = t.split('|').collect();
        if parts.len() != 5 && parts.len() != 6 {
            return Err(format!("bad entry '{t}'"));
        }
        // Same contract as Manager: UID range, desired flag, stage, and timestamp must all validate.
        // Matches Kotlin's value domain: uid in [1000, i32::MAX].
        let uid = match parts[0].parse::<i64>() {
            Ok(uid) if (1_000..=i32::MAX as i64).contains(&uid) => uid as u32,
            _ => return Err(format!("bad uid in '{t}'")),
        };
        if parts[2] != "0" && parts[2] != "1" {
            return Err(format!("bad desired in '{t}'"));
        }
        let stage = parts[3];
        if !JOURNAL_STAGES.contains(&stage) {
            return Err(format!("bad stage in '{t}'"));
        }
        // Timestamp is also bounded to values representable accurately in Kotlin Long / JS safe integer range.
        let at = match parts[4].parse::<i64>() {
            Ok(at) if (0..=9_007_199_254_740_991).contains(&at) => at as u64,
            _ => return Err(format!("bad time in '{t}'")),
        };
        let txn = match parts.get(5) {
            Some(raw_txn) => {
                let txn = raw_txn.trim();
                if !valid_txn(txn) {
                    return Err(format!("bad txn in '{t}'"));
                }
                Some(txn.to_string())
            }
            None => None,
        };
        // A repeated (uid, txn) pair is corruption. The same UID under *different* transactions is
        // legitimate: two writers may touch one subject, and each must keep its own addressable record.
        if out.iter().any(|e| e.uid == uid && e.txn == txn) {
            return Err(format!("duplicate entry for uid {uid}"));
        }
        out.push(JournalEntry {
            uid,
            package: parts[1].to_string(),
            desired: parts[2] == "1",
            stage: stage.to_string(),
            at,
            txn,
        });
    }
    Ok(out)
}

/// Serializes records back to the line format; legacy (no-txn) entries stay five-field.
fn serialize_journal(entries: &[JournalEntry]) -> String {
    entries
        .iter()
        .map(|e| {
            let mut line = format!(
                "{}|{}|{}|{}|{}",
                e.uid,
                sanitize_journal_field(&e.package),
                if e.desired { 1 } else { 0 },
                e.stage,
                e.at
            );
            if let Some(txn) = &e.txn {
                line.push('|');
                line.push_str(txn);
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Strips the field separator and line breaks so one record cannot inject another.
fn sanitize_journal_field(value: &str) -> String {
    value
        .chars()
        .filter(|c| *c != '|' && *c != '\n' && *c != '\r')
        .collect()
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn read_journal_records(policy_path: &Path) -> JournalRecords {
    let path = journal_path(policy_path);
    match fs::metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return JournalRecords::Missing,
        Err(e) => return JournalRecords::Corrupt(format!("stat {}: {e}", path.display())),
    }
    let raw = match fs::read_to_string(&path) {
        Ok(r) => r,
        Err(e) => return JournalRecords::Corrupt(format!("read {}: {e}", path.display())),
    };
    match parse_journal_entries(&raw) {
        Ok(v) => JournalRecords::Ok(v),
        Err(e) => JournalRecords::Corrupt(e),
    }
}

/// UID-level view of the journal (used by boot reconciliation): any UID with an outstanding
/// record must be reconciled toward revoke, regardless of which transaction left it.
pub fn read_journal(policy_path: &Path) -> JournalState {
    match read_journal_records(policy_path) {
        JournalRecords::Missing => JournalState::Missing,
        JournalRecords::Corrupt(e) => JournalState::Corrupt(e),
        JournalRecords::Ok(entries) => {
            let mut uids: Vec<u32> = entries.iter().map(|e| e.uid).collect();
            uids.sort_unstable();
            uids.dedup();
            JournalState::Ok(uids)
        }
    }
}

/// Loads the journal records, refusing to continue on corruption or read failure.
fn journal_entries_for_write(policy_path: &Path) -> Result<Vec<JournalEntry>, String> {
    match read_journal_records(policy_path) {
        JournalRecords::Missing => Ok(Vec::new()),
        JournalRecords::Corrupt(e) => Err(format!("journal corrupt: {e}")),
        JournalRecords::Ok(v) => Ok(v),
    }
}

fn journal_write_verified(policy_path: &Path, entries: &[JournalEntry]) -> Result<(), String> {
    let path = journal_path(policy_path);
    if entries.is_empty() {
        return match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("remove journal: {e}")),
        };
    }
    let body = serialize_journal(entries);
    write_text_atomic(&path, &body)?;
    match fs::read_to_string(&path) {
        Ok(read) if read == body => Ok(()),
        Ok(_) => Err("journal read-back mismatch".into()),
        Err(e) => Err(format!("journal read-back failed: {e}")),
    }
}

/// Inserts or updates the record of one transaction for `uid`, preserving records left by other
/// transactions (and by other writers) for the same subject, then verifies read-back.
pub fn journal_upsert_txn(
    policy_path: &Path,
    txn: &str,
    uid: u32,
    package: &str,
    desired: bool,
    stage: &str,
) -> Result<(), String> {
    if !valid_txn(txn) {
        return Err(format!("invalid txn id: {txn:?}"));
    }
    if !JOURNAL_STAGES.contains(&stage) {
        return Err(format!("invalid journal stage: {stage}"));
    }
    if uid == 0 {
        return Err("invalid uid 0".into());
    }
    let mut entries = journal_entries_for_write(policy_path)?;
    // Match on (uid, txn), never on uid alone: another writer's record for this subject must survive.
    entries.retain(|e| !(e.uid == uid && e.txn.as_deref() == Some(txn)));
    entries.push(JournalEntry {
        uid,
        package: sanitize_journal_field(package),
        desired,
        stage: stage.to_string(),
        at: now_millis(),
        txn: Some(txn.to_string()),
    });
    journal_write_verified(policy_path, &entries)
}

/// Records one intent per subject under a single transaction id (one atomic write).
///
/// Used for batch operations so cleanup can later match on the transaction id instead of a UID list.
pub fn journal_record_batch(
    policy_path: &Path,
    txn: &str,
    subjects: &[(u32, &str)],
    desired: bool,
    stage: &str,
) -> Result<(), String> {
    if !valid_txn(txn) {
        return Err(format!("invalid txn id: {txn:?}"));
    }
    if !JOURNAL_STAGES.contains(&stage) {
        return Err(format!("invalid journal stage: {stage}"));
    }
    let mut entries = journal_entries_for_write(policy_path)?;
    // Re-issuing the same transaction replaces its previous records as a whole.
    entries.retain(|e| e.txn.as_deref() != Some(txn));
    let at = now_millis();
    for (uid, package) in subjects {
        if *uid == 0 {
            return Err("invalid uid 0".into());
        }
        entries.push(JournalEntry {
            uid: *uid,
            package: sanitize_journal_field(package),
            desired,
            stage: stage.to_string(),
            at,
            txn: Some(txn.to_string()),
        });
    }
    journal_write_verified(policy_path, &entries)
}

/// Legacy entry point without a transaction id: replaces only the untagged record for `uid`
/// (records carrying a `txn` belong to a specific transaction and are left alone).
pub fn journal_upsert(
    policy_path: &Path,
    uid: u32,
    package: &str,
    desired: bool,
    stage: &str,
) -> Result<(), String> {
    if !JOURNAL_STAGES.contains(&stage) {
        return Err(format!("invalid journal stage: {stage}"));
    }
    let mut entries = journal_entries_for_write(policy_path)?;
    entries.retain(|e| !(e.uid == uid && e.txn.is_none()));
    entries.push(JournalEntry {
        uid,
        package: sanitize_journal_field(package),
        desired,
        stage: stage.to_string(),
        at: now_millis(),
        txn: None,
    });
    journal_write_verified(policy_path, &entries)
}

/// Clears every record produced by `txn`, preserving records of other transactions.
///
/// Matching on the transaction id (not the UID) is what keeps a batch cleanup from deleting an
/// unrelated writer's outstanding intent for the same subject.
pub fn journal_clear_txn(policy_path: &Path, txn: &str) -> Result<(), String> {
    if !valid_txn(txn) {
        return Err(format!("invalid txn id: {txn:?}"));
    }
    let entries = journal_entries_for_write(policy_path)?;
    let total = entries.len();
    let kept: Vec<JournalEntry> = entries
        .into_iter()
        .filter(|e| e.txn.as_deref() != Some(txn))
        .collect();
    if kept.len() == total {
        return Ok(());
    }
    journal_write_verified(policy_path, &kept)
}

/// Clears the untagged record for `uid`, preserving transaction-tagged records.
pub fn journal_clear(policy_path: &Path, uid: u32) -> Result<(), String> {
    let entries = journal_entries_for_write(policy_path)?;
    let kept: Vec<JournalEntry> = entries
        .into_iter()
        .filter(|e| !(e.uid == uid && e.txn.is_none()))
        .collect();
    journal_write_verified(policy_path, &kept)
}

/// Clears all journal records for `uid` (including stale failed transactions), preserving other UIDs.
pub fn journal_clear_uid_all(policy_path: &Path, uid: u32) -> Result<(), String> {
    let entries = journal_entries_for_write(policy_path)?;
    let total = entries.len();
    let kept: Vec<JournalEntry> = entries.into_iter().filter(|e| e.uid != uid).collect();
    if kept.len() == total {
        return Ok(());
    }
    journal_write_verified(policy_path, &kept)
}

/// Atomic text write: same-directory temp file + fsync + rename + directory fsync.
fn write_text_atomic(path: &Path, body: &str) -> Result<(), String> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp = parent.join(format!(".journal.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp).map_err(|e| format!("create tmp: {e}"))?;
    file.write_all(body.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("write tmp: {e}"))?;
    drop(file);
    fs::rename(&tmp, path).map_err(|e| format!("rename journal: {e}"))?;
    // Directory fsync failure must be reported; otherwise "committed" may only be in page cache.
    // Windows hosts cannot open directories as regular file handles, so this check only runs on Unix.
    #[cfg(unix)]
    {
        let dir = fs::File::open(parent).map_err(|e| format!("open dir: {e}"))?;
        dir.sync_all().map_err(|e| format!("sync dir: {e}"))?;
    }
    Ok(())
}

/// Recovery gate decision (pure function for offline regression tests): block whenever the journal is corrupt
/// or the subject has an outstanding entry.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryGate {
    Blocked,
    NormalReview,
}

#[allow(dead_code)]
pub fn recovery_gate(state: &JournalState, outstanding: &[u32], subject: u32) -> RecoveryGate {
    if matches!(state, JournalState::Corrupt(_)) {
        return RecoveryGate::Blocked;
    }
    if outstanding.contains(&subject) {
        return RecoveryGate::Blocked;
    }
    RecoveryGate::NormalReview
}

#[cfg(test)]
mod journal_tests {
    use super::*;

    #[test]
    fn blocks_on_corrupt_or_outstanding() {
        let corrupt = JournalState::Corrupt("bad".into());
        assert_eq!(recovery_gate(&corrupt, &[], 7), RecoveryGate::Blocked);
        let valid = JournalState::Ok(vec![7]);
        assert_eq!(recovery_gate(&valid, &[7], 7), RecoveryGate::Blocked);
        assert_eq!(recovery_gate(&valid, &[9], 7), RecoveryGate::NormalReview);
        assert_eq!(
            recovery_gate(&JournalState::Missing, &[], 7),
            RecoveryGate::NormalReview
        );
    }

    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pr-policy-journal-{}-{}-{n}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn reads_legacy_five_field_entries() {
        let dir = scratch_dir("legacy");
        let policy = dir.join("policy.json");
        fs::write(
            policy.with_file_name("policy-journal"),
            "10001|com.demo|1|intent|1700000000000",
        )
        .unwrap();
        match read_journal(&policy) {
            JournalState::Ok(uids) => assert_eq!(uids, vec![10001]),
            other => panic!("unexpected: {other:?}"),
        }
        let records = read_journal_records(&policy);
        assert_eq!(records.label(), "valid");
        assert_eq!(records.entries()[0].txn, None);
        assert_eq!(records.entries()[0].package, "com.demo");
    }

    #[test]
    fn keeps_records_of_different_transactions_for_one_uid() {
        let dir = scratch_dir("multi");
        let policy = dir.join("policy.json");
        journal_upsert_txn(&policy, "txn-a", 10002, "com.demo", true, "intent").unwrap();
        journal_upsert_txn(&policy, "txn-b", 10002, "com.demo", false, "remove-intent").unwrap();
        let records = read_journal_records(&policy);
        assert_eq!(records.label(), "valid");
        assert_eq!(records.entries().len(), 2);
        // The UID view still reports the subject once.
        match read_journal(&policy) {
            JournalState::Ok(uids) => assert_eq!(uids, vec![10002]),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn clear_by_txn_leaves_other_transactions_intact() {
        let dir = scratch_dir("clear");
        let policy = dir.join("policy.json");
        journal_upsert_txn(&policy, "txn-a", 10003, "com.demo", true, "intent").unwrap();
        journal_upsert_txn(&policy, "txn-b", 10003, "com.demo", false, "remove-intent").unwrap();
        journal_clear_txn(&policy, "txn-a").unwrap();
        let records = read_journal_records(&policy);
        assert_eq!(records.entries().len(), 1);
        assert_eq!(records.entries()[0].txn.as_deref(), Some("txn-b"));
        // Clearing the last record removes the file (confirmed empty, not corrupt).
        journal_clear_txn(&policy, "txn-b").unwrap();
        assert_eq!(read_journal_records(&policy).label(), "missing");
        assert_eq!(read_journal(&policy).label(), "missing");
    }

    #[test]
    fn upsert_replaces_only_its_own_record() {
        let dir = scratch_dir("upsert");
        let policy = dir.join("policy.json");
        journal_upsert_txn(&policy, "txn-a", 10004, "com.demo", true, "intent").unwrap();
        journal_upsert_txn(&policy, "txn-a", 10004, "com.demo", true, "runtime-pending").unwrap();
        let records = read_journal_records(&policy);
        assert_eq!(records.entries().len(), 1);
        assert_eq!(records.entries()[0].stage, "runtime-pending");
        // Read-back of the six-field form keeps the txn field.
        let raw = fs::read_to_string(policy.with_file_name("policy-journal")).unwrap();
        assert!(raw.ends_with("|txn-a"), "{raw}");
    }

    #[test]
    fn rejects_unsafe_txn_and_corrupt_lines() {
        let dir = scratch_dir("bad");
        let policy = dir.join("policy.json");
        assert!(journal_upsert_txn(&policy, "txn a", 10005, "com.demo", true, "intent").is_err());
        assert!(journal_upsert_txn(&policy, "", 10005, "com.demo", true, "intent").is_err());
        assert!(journal_upsert_txn(&policy, "txn-a", 10005, "com.demo", true, "bogus").is_err());
        // A line whose txn carries a separator would forge another field: corruption, never "empty".
        fs::write(
            policy.with_file_name("policy-journal"),
            "10005|com.demo|1|intent|1700000000000|a|b",
        )
        .unwrap();
        assert!(matches!(read_journal(&policy), JournalState::Corrupt(_)));
    }
}
#[cfg(test)]
mod allowlist_tests {
    use super::*;

    fn rule(uid: u32, allowed: bool) -> AppRule {
        AppRule {
            uid,
            package: format!("com.example.p{uid}"),
            allowed,
            caps_mask: FULL_CAPS_MASK,
            updated_at: 0,
            identity: RuleIdentity {
                user_id: 0,
                sig_token: None,
                sig_certs: Some("00".repeat(32)),
                kind: KIND_APP.to_string(),
            },
        }
    }

    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pr-policy-allow-{}-{}-{n}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    /// The kernel table must mirror policy state: allow rules only, never uid 0, never denies.
    #[test]
    fn document_and_ledger_parsers_never_panic_on_garbage() {
        // The policy document is written by the daemon and read by both sides; a panic there would
        // take down the CLI (or the daemon) on a file any root writer can produce.
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..4000 {
            let len = (next() % 96) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| (next() & 0xff) as u8).collect();
            let text = String::from_utf8_lossy(&bytes).into_owned();
            let _ = parse_rules(&text);
            let _ = parse_journal_entries(&text);
            let _ = extract_u64(&text, "uid");
            let _ = extract_bool(&text, "allowed");
        }
    }

    #[test]
    fn policy_lock_is_exclusive_and_reusable() {
        let dir = scratch_dir("policy-lock");
        let policy = dir.join("policy.json");
        let first = lock_policy(&policy).expect("first lock");
        let path = dir.join("policy.lock");
        let second = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open")
            .try_lock();
        assert!(second.is_err(), "a second writer must not get the lock");
        drop(first);
        let third = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open")
            .try_lock();
        assert!(third.is_ok(), "the lock must be reusable after release");
    }

    #[test]
    fn allowlist_contains_only_allowed_nonzero_uids() {
        let dir = scratch_dir("uids");
        let policy = dir.join("policy.json");
        // Two allow rules, one deny, plus a uid-0 allow rule: exactly the two allow rules survive.
        let rules = vec![
            rule(10101, true),
            rule(10102, true),
            rule(10103, false),
            rule(0, true),
        ];
        save_allow_uids(&policy, &rules).expect("write allowlist");
        let path = allow_uids_path(&policy);
        assert_eq!(
            path.file_name().and_then(|n| n.to_str()),
            Some("allow.uids")
        );
        let body = fs::read_to_string(&path).expect("read allowlist");
        assert!(
            body.starts_with(&format!("{TABLE_HEADER} gen=")),
            "unexpected header: {body:?}"
        );
        let subjects: Vec<&str> = body
            .lines()
            .skip(1)
            .filter(|l| !l.trim().is_empty())
            .collect();
        assert_eq!(
            subjects,
            vec!["10101", "10102"],
            "unexpected body: {body:?}"
        );
        // Root-owned root-only artifact: the kernel reads it, no app may rewrite it.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "allowlist must be 0600, got {mode:o}");
        }
    }

    /// Denying the last grant must leave a header-only table: "committed and empty" is a decision,
    /// and it has to stay distinguishable from "nobody ever wrote this file".
    #[test]
    fn empty_allow_set_writes_a_header_only_table() {
        let dir = scratch_dir("empty");
        let policy = dir.join("policy.json");
        save_allow_uids(&policy, &[rule(10104, false)]).expect("write allowlist");
        let path = allow_uids_path(&policy);
        let body = fs::read_to_string(&path).unwrap();
        assert!(
            body.starts_with(&format!("{TABLE_HEADER} gen=")),
            "{body:?}"
        );
        assert!(
            !body.lines().any(|l| l.trim().parse::<u32>().is_ok()),
            "{body:?}"
        );
    }
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    /// A rule whose user_id does not fit in u32 is corruption: truncating it would bind the rule to
    /// a different Android user, and the identity re-check would then compare the wrong user.
    #[test]
    fn rejects_out_of_range_user_id_instead_of_truncating() {
        let body =
            "{\"uid\":10315,\"package\":\"com.demo\",\"allowed\":true,\"user_id\":4294967297}";
        let err = parse_rules(&format!("[{body}]")).expect_err("must refuse");
        assert!(err.contains("user_id out of range"), "{err}");
        // The in-range value is accepted and recorded verbatim.
        let ok = parse_rules(&format!("[{}]", body.replace("4294967297", "10")))
            .expect("in-range user_id");
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].identity.user_id, 10);
    }

    #[test]
    fn rejects_out_of_range_caps_mask() {
        let body = "{\"uid\":10315,\"package\":\"com.demo\",\"allowed\":true,\"caps_mask\":18446744073709551615}";
        let err = parse_rules(&format!("[{body}]")).expect_err("must refuse");
        assert!(err.contains("caps_mask out of range"), "{err}");
    }

    #[test]
    fn journal_clear_uid_all_removes_stale_txns_for_target_uid_only() {
        let dir = std::env::temp_dir().join(format!("pr-journal-clear-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let policy = dir.join("policy.json");

        journal_upsert_txn(
            &policy,
            "stale-txn-1",
            2000,
            "com.android.shell",
            true,
            "intent",
        )
        .unwrap();
        journal_upsert_txn(
            &policy,
            "other-txn-1",
            10310,
            "com.maple.detect",
            true,
            "intent",
        )
        .unwrap();
        journal_clear_uid_all(&policy, 2000).unwrap();

        match read_journal(&policy) {
            JournalState::Ok(uids) => assert_eq!(uids, vec![10310]),
            other => panic!("unexpected journal state: {other:?}"),
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
