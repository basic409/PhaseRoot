//! Privacy enforcement for isolated subjects, on the root channel.
//!
//! The kernel payload already isolates the file and process dimensions (see docs/DESIGN.md section 17).
//! The channels that hand one application another application data - screen capture, accessibility node
//! trees, clipboard, notification content - live in the framework, not in the VFS, so they are closed
//! here instead: `appops` denies the capture operations and the two secure settings lists are rewritten
//! to drop the subject own components.
//!
//! Every step is read back and reported per item. A step that cannot be verified is reported as
//! unconfirmed and its prior value stays in the backup, so a later revert never guesses.

use std::process::Command;

/// Application operations that hand one app another app data.
/// Application operations that hand one app another app data.
///
/// `MANAGE_EXTERNAL_STORAGE` and `LEGACY_STORAGE` are included because broad external-storage access is the
/// one cross-application data channel SELinux does not close: a scoped app still cannot read another app
/// private directory, but an app holding broad storage access can read another app external files.
const DENIED_OPS: [&str; 6] = [
    "PROJECT_MEDIA",
    "READ_CLIPBOARD",
    "MANAGE_EXTERNAL_STORAGE",
    "LEGACY_STORAGE",
    "GET_USAGE_STATS",
    "LOADER_USAGE_STATS",
];

/// Secure settings whose component lists grant cross-application observation.
const OBSERVATION_SETTINGS: [&str; 2] = [
    "enabled_accessibility_services",
    "enabled_notification_listeners",
];

/// Runs one platform tool, resolved through the device profile.
///
/// A build may ship the per-tool wrapper, only the cmd multiplexer, or place the wrapper outside
/// /system/bin; the resolver decides, so this module keeps no path assumptions of its own.
fn run_tool(name: &str, args: &[&str]) -> Result<String, String> {
    let mut argv = crate::device::tool_argv(std::path::Path::new("/"), name);
    argv.extend(args.iter().map(|a| a.to_string()));
    run_argv(&argv)
}

fn run_argv(argv: &[String]) -> Result<String, String> {
    let program = argv.first().cloned().unwrap_or_default();
    let out = Command::new(&program)
        .args(&argv[1..])
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{} failed ({}): {}",
            argv.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Packages owned by `uid`, from `pm list packages -U`.
pub fn packages_for_uid(uid: u32) -> Result<Vec<String>, String> {
    // pm is a shell script that execs app_process and therefore needs the caller environment that
    // init's services do not provide (measured: exit 20, "Can't find service: package" from a boot
    // service, while the same call works from a shell). The native cmd multiplexer has no such
    // dependency, so it is the primary path and pm stays as the fallback.
    let text = match run_tool("cmd", &["package", "list", "packages", "-U"]) {
        Ok(text) => text,
        Err(_) => run_tool("pm", &["list", "packages", "-U"])?,
    };
    Ok(parse_pm_packages(&text, uid))
}

/// Pure: pick the package names whose `uid:<n>` matches, preserving output order.
pub fn parse_pm_packages(text: &str, uid: u32) -> Vec<String> {
    let wanted = format!("uid:{uid}");
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("package:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(pkg) = parts.next() else { continue };
        if parts.any(|p| p == wanted) && !out.iter().any(|p: &String| p == pkg) {
            out.push(pkg.to_string());
        }
    }
    out
}

/// Pure: drop every component whose package is `pkg` from a `:`-separated component list.
///
/// A component is `package/class` or `package/class:package/class`. An empty result is returned as the
/// empty string, which is what `settings put` expects when the last observer is removed.
pub fn remove_package_components(list: &str, pkg: &str) -> String {
    list.split(':')
        .filter(|c| !c.is_empty())
        .filter(|c| c.split('/').next() != Some(pkg))
        .collect::<Vec<_>>()
        .join(":")
}

/// Pure: whether a component list already mentions `pkg`.
pub fn list_contains_package(list: &str, pkg: &str) -> bool {
    list.split(':').any(|c| c.split('/').next() == Some(pkg))
}

/// Pure: read the mode out of appops get output.
///
/// Shapes accepted:
/// - `Default mode: <mode>`
/// - `<OP>: <mode>`
/// - `Uid mode: <OP>: <mode>` (Android/OEM wrapper output)
///
/// The last matching mode on a line wins so wrapper prefixes do not hide the
/// actual mode.
pub fn parse_appops_mode(text: &str) -> Option<String> {
    const MODES: [&str; 6] = ["allow", "deny", "ignore", "default", "foreground", "ask"];
    let mut found: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        let mut cursor = line;
        while let Some((_, rest)) = cursor.split_once(':') {
            let candidate = rest
                .split(';')
                .next()
                .unwrap_or(rest)
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim();
            if MODES.contains(&candidate) {
                found = Some(candidate.to_string());
            }
            cursor = rest;
        }
    }
    found
}

/// Whether an observed mode means "not granted".
///
/// `default` counts as not granted: for a runtime-granted op such as MANAGE_EXTERNAL_STORAGE the platform
/// reports `default` until the user grants it, so treating it as a failure would report a false alarm on
/// an app that never held the permission.
pub fn is_denied(mode: &str) -> bool {
    matches!(mode, "ignore" | "deny" | "default")
}

/// One verification item: what was attempted and whether the read-back agrees.
pub struct Item {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

fn backup_path(state_dir: &str, uid: u32) -> String {
    format!("{state_dir}/privacy/{uid}.state")
}

fn read_setting(key: &str) -> Result<String, String> {
    let raw = run_tool("settings", &["get", "secure", key])?;
    let value = raw.trim();
    Ok(if value == "null" {
        String::new()
    } else {
        value.to_string()
    })
}

fn write_setting(key: &str, value: &str) -> Result<(), String> {
    run_tool("settings", &["put", "secure", key, value]).map(|_| ())
}

fn delete_setting(key: &str) -> Result<(), String> {
    run_tool("settings", &["delete", "secure", key]).map(|_| ())
}

pub trait PlatformTools {
    fn packages_for_uid(&self, uid: u32) -> Result<Vec<String>, String>;
    fn read_setting(&self, key: &str) -> Result<String, String>;
    fn write_setting(&self, key: &str, value: &str) -> Result<(), String>;
    fn delete_setting(&self, key: &str) -> Result<(), String> {
        self.write_setting(key, "")
    }
    fn appops_mode(&self, pkg: &str, op: &str) -> Result<String, String>;
    fn set_appops(&self, pkg: &str, op: &str, mode: &str) -> Result<(), String>;
}

pub struct RealPlatformTools;

impl PlatformTools for RealPlatformTools {
    fn packages_for_uid(&self, uid: u32) -> Result<Vec<String>, String> {
        packages_for_uid(uid)
    }

    fn read_setting(&self, key: &str) -> Result<String, String> {
        read_setting(key)
    }

    fn write_setting(&self, key: &str, value: &str) -> Result<(), String> {
        write_setting(key, value)
    }

    fn delete_setting(&self, key: &str) -> Result<(), String> {
        delete_setting(key)
    }

    fn appops_mode(&self, pkg: &str, op: &str) -> Result<String, String> {
        let out = run_tool("appops", &["get", pkg, op])?;
        parse_appops_mode(&out)
            .ok_or_else(|| format!("unparseable appops output for {pkg} {op}: {}", out.trim()))
    }

    fn set_appops(&self, pkg: &str, op: &str, mode: &str) -> Result<(), String> {
        run_tool("appops", &["set", pkg, op, mode]).map(|_| ())
    }
}

fn lock_uid_privacy(state_dir: &str, uid: u32) -> Result<std::fs::File, String> {
    let dir = format!("{state_dir}/privacy");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{dir}: {e}"))?;
    let path = format!("{dir}/{uid}.lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| format!("open {path}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        unsafe extern "C" {
            fn flock(fd: i32, operation: i32) -> i32;
        }
        const LOCK_EX: i32 = 2;
        if unsafe { flock(file.as_raw_fd(), LOCK_EX) } != 0 {
            return Err(format!("flock {path}: {}", std::io::Error::last_os_error()));
        }
    }
    Ok(file)
}

/// Snapshot of everything this module is about to change, so revert never guesses.
fn snapshot_with(
    tools: &dyn PlatformTools,
    uid: u32,
    packages: &[String],
) -> Result<String, String> {
    let mut body = String::new();
    body.push_str(&format!("uid={uid}\n"));
    for key in OBSERVATION_SETTINGS {
        body.push_str(&format!("setting={key}={}\n", tools.read_setting(key)?));
    }
    for pkg in packages {
        for op in DENIED_OPS {
            let mode = tools.appops_mode(pkg, op)?;
            body.push_str(&format!("op={pkg} {op} {mode}\n"));
        }
    }
    let digest = crate::sha256::sha256_hex(body.as_bytes());
    Ok(format!("#privacy v2\n{body}sha256={digest}\n"))
}

/// Per-dimension switches for framework-level privacy confinement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivacyPolicy {
    pub appops: bool,
    pub observation_settings: bool,
}

impl Default for PrivacyPolicy {
    fn default() -> Self {
        Self {
            appops: true,
            observation_settings: true,
        }
    }
}

impl PrivacyPolicy {
    pub fn from_state_dir(state_dir: &str) -> Self {
        let cfg = crate::sve::load_config(std::path::Path::new(state_dir));
        Self {
            appops: cfg.appops_confinement,
            observation_settings: cfg.observation_settings,
        }
    }
}

/// Applies the isolation and verifies every step by reading it back.
pub fn apply(uid: u32, state_dir: &str) -> Result<String, String> {
    apply_with(&RealPlatformTools, uid, state_dir)
}

pub fn apply_policy(uid: u32, state_dir: &str, policy: PrivacyPolicy) -> Result<String, String> {
    apply_with_policy(&RealPlatformTools, uid, state_dir, policy)
}

pub fn apply_with(tools: &dyn PlatformTools, uid: u32, state_dir: &str) -> Result<String, String> {
    apply_with_policy(tools, uid, state_dir, PrivacyPolicy::default())
}

pub fn apply_with_policy(
    tools: &dyn PlatformTools,
    uid: u32,
    state_dir: &str,
    policy: PrivacyPolicy,
) -> Result<String, String> {
    if !policy.appops && !policy.observation_settings {
        return revert_with(tools, uid, state_dir);
    }
    let _lock = lock_uid_privacy(state_dir, uid)?;
    let packages = tools.packages_for_uid(uid)?;
    if packages.is_empty() {
        return Err(format!("no installed package belongs to uid {uid}"));
    }
    let path = backup_path(state_dir, uid);
    if !std::path::Path::new(&path).exists() {
        if let Some(dir) = std::path::Path::new(&path).parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let snap = snapshot_with(tools, uid, &packages)?;
        crate::safe_fs::write_private_atomic(std::path::Path::new(&path), snap.as_bytes())?;
    }
    let mut items = Vec::new();
    if policy.appops {
        let snap_orig_ops: std::collections::BTreeMap<(String, String), String> =
            std::fs::read_to_string(&path)
                .ok()
                .and_then(|s| {
                    verify_and_extract_snapshot_lines(&s).ok().map(|lines| {
                        let mut m = std::collections::BTreeMap::new();
                        for line in lines {
                            if let Some(rest) = line.strip_prefix("op=") {
                                let mut parts = rest.split_whitespace();
                                if let (Some(p), Some(o), Some(mode)) =
                                    (parts.next(), parts.next(), parts.next())
                                {
                                    m.insert((p.to_string(), o.to_string()), mode.to_string());
                                }
                            }
                        }
                        m
                    })
                })
                .unwrap_or_default();
        for pkg in &packages {
            for op in DENIED_OPS {
                // Leave ops that are already at native `default` / `ignore` untouched so
                // SVE-on does not stamp an explicit override. Normalize legacy `deny`
                // (`MODE_ERRORED`) back to `ignore` (`MODE_IGNORED`) only when our own
                // snapshot recorded `allow` as the original baseline.
                let current = tools.appops_mode(pkg, op);
                if let Ok(ref mode) = current {
                    let is_legacy_stamp = mode == "deny"
                        && snap_orig_ops
                            .get(&(pkg.clone(), op.to_string()))
                            .is_some_and(|orig| orig == "allow");
                    if !is_legacy_stamp && matches!(mode.as_str(), "default" | "ignore" | "deny") {
                        items.push(Item {
                            name: format!("appops {pkg} {op}"),
                            ok: true,
                            detail: format!("already native {mode} (no override written)"),
                        });
                        continue;
                    }
                }
                let applied = tools.set_appops(pkg, op, "ignore");
                let observed = tools.appops_mode(pkg, op);
                let ok = applied.is_ok() && observed.as_deref().is_ok_and(is_denied);
                items.push(Item {
                    name: format!("appops {pkg} {op}"),
                    ok,
                    detail: match (&applied, &observed) {
                        (Err(e), _) => e.clone(),
                        (_, Ok(mode)) => format!("read back: {mode}"),
                        (_, Err(e)) => format!("read back: {e}"),
                    },
                });
            }
        }
    }
    if policy.observation_settings {
        for key in OBSERVATION_SETTINGS {
            let current = tools.read_setting(key)?;
            let mut next = current.clone();
            for pkg in &packages {
                next = remove_package_components(&next, pkg);
            }
            if next == current {
                items.push(Item {
                    name: format!("setting {key}"),
                    ok: true,
                    detail: "already free of this subject".to_string(),
                });
                continue;
            }
            // Removing the last observer must delete the setting (restoring native `null`), not write "".
            let wrote = if next.is_empty() {
                tools.delete_setting(key)
            } else {
                tools.write_setting(key, &next)
            };
            match tools.read_setting(key) {
                Ok(observed) => {
                    let still = packages
                        .iter()
                        .find(|p| list_contains_package(&observed, p));
                    items.push(Item {
                        name: format!("setting {key}"),
                        ok: wrote.is_ok() && still.is_none(),
                        detail: match (wrote, still) {
                            (Err(e), _) => e,
                            (_, Some(p)) => format!("read back still lists {p}"),
                            (_, None) => "read back: cleared".to_string(),
                        },
                    });
                }
                Err(e) => items.push(Item {
                    name: format!("setting {key}"),
                    ok: false,
                    detail: match wrote {
                        Err(we) => format!("write error: {we}; read back error: {e}"),
                        Ok(()) => format!("read back error: {e}"),
                    },
                }),
            }
        }
    }
    Ok(render_with_retention(uid, &packages, &path, &items, true))
}

fn verify_and_extract_snapshot_lines(snap: &str) -> Result<Vec<&str>, String> {
    let mut lines = snap.lines();
    let header = lines.next().unwrap_or("");
    if header != "#privacy v2" {
        return Err(format!("unsupported privacy snapshot header: {header:?}"));
    }
    let all: Vec<&str> = lines.collect();
    let Some((last, body_lines)) = all.split_last() else {
        return Err("corrupt privacy v2 snapshot: missing checksum".into());
    };
    let Some(expected_hex) = last.strip_prefix("sha256=") else {
        return Err("corrupt privacy v2 snapshot: missing sha256 line".into());
    };
    let mut body = body_lines.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    let actual_hex = crate::sha256::sha256_hex(body.as_bytes());
    if actual_hex != expected_hex {
        return Err("corrupt privacy v2 snapshot: sha256 mismatch".into());
    }
    Ok(body_lines.to_vec())
}

/// Restores the snapshot taken by apply. A missing snapshot is treated as an
/// idempotent no-op (nothing was applied for this UID); corrupt/tampered
/// snapshots remain hard errors.
pub fn revert(uid: u32, state_dir: &str) -> Result<String, String> {
    revert_with(&RealPlatformTools, uid, state_dir)
}

pub fn revert_with(tools: &dyn PlatformTools, uid: u32, state_dir: &str) -> Result<String, String> {
    let _lock = lock_uid_privacy(state_dir, uid)?;
    let path = backup_path(state_dir, uid);
    if !std::path::Path::new(&path).exists() {
        return Ok(render_with_retention(uid, &[], &path, &[], false));
    }
    let snap = {
        #[cfg(unix)]
        {
            use std::io::Read;
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)
                .map_err(|e| format!("{path}: {e}"))?;
            let meta = f.metadata().map_err(|e| format!("{path}: {e}"))?;
            if !meta.file_type().is_file() {
                return Err(format!("{path}: not a regular file"));
            }
            if crate::client::current_euid() == 0 && (meta.uid() != 0 || (meta.mode() & 0o077) != 0)
            {
                return Err(format!("{path}: untrusted snapshot owner/mode"));
            }
            let mut s = String::new();
            f.read_to_string(&mut s)
                .map_err(|e| format!("{path}: {e}"))?;
            s
        }
        #[cfg(not(unix))]
        {
            std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?
        }
    };
    let body_lines = verify_and_extract_snapshot_lines(&snap)?;
    let mut packages: Vec<String> = Vec::new();
    let mut items = Vec::new();
    for line in body_lines {
        if let Some(rest) = line.strip_prefix("setting=") {
            let Some((key, value)) = rest.split_once('=') else {
                continue;
            };
            if !OBSERVATION_SETTINGS.contains(&key) || value.chars().any(|c| c.is_control()) {
                continue;
            }
            let wrote = if value.is_empty() {
                tools.delete_setting(key)
            } else {
                tools.write_setting(key, value)
            };
            match tools.read_setting(key) {
                Ok(observed) => items.push(Item {
                    name: format!("setting {key}"),
                    ok: wrote.is_ok() && observed == value,
                    detail: if observed == value {
                        "restored".to_string()
                    } else {
                        format!("read back: {observed:?}")
                    },
                }),
                Err(e) => items.push(Item {
                    name: format!("setting {key}"),
                    ok: false,
                    detail: match wrote {
                        Err(we) => format!("write error: {we}; read back error: {e}"),
                        Ok(()) => format!("read back error: {e}"),
                    },
                }),
            }
            continue;
        }
        let Some(rest) = line.strip_prefix("op=") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let (Some(pkg), Some(op), Some(mode)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let valid_pkg = !pkg.is_empty()
            && !pkg.contains("..")
            && pkg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'));
        let valid_mode = matches!(
            mode,
            "allow" | "deny" | "ignore" | "default" | "foreground" | "ask"
        );
        if !valid_pkg || !DENIED_OPS.contains(&op) || !valid_mode {
            continue;
        }
        // If apply_with skipped a native `default` op without writing an override, do not write
        // an explicit `default` or `allow` back during revert.
        if mode == "default" {
            if !packages.iter().any(|p| p == pkg) {
                packages.push(pkg.to_string());
            }
            items.push(Item {
                name: format!("appops {pkg} {op}"),
                ok: true,
                detail: "left at native default".to_string(),
            });
            continue;
        }
        let wrote = tools.set_appops(pkg, op, mode);
        let observed = tools.appops_mode(pkg, op);
        if !packages.iter().any(|p| p == pkg) {
            packages.push(pkg.to_string());
        }
        items.push(Item {
            name: format!("appops {pkg} {op}"),
            ok: wrote.is_ok() && observed.as_deref() == Ok(mode),
            detail: format!(
                "read back: {}",
                observed.unwrap_or_else(|e| format!("error: {e}"))
            ),
        });
    }
    let all_ok = !items.is_empty() && items.iter().all(|i| i.ok);
    if all_ok {
        let _ = std::fs::remove_file(&path);
    }
    Ok(render_with_retention(
        uid, &packages, &path, &items, !all_ok,
    ))
}

/// Read-only view of what the subject currently has.
pub fn status(uid: u32) -> Result<String, String> {
    status_with(&RealPlatformTools, uid)
}

pub fn status_with(tools: &dyn PlatformTools, uid: u32) -> Result<String, String> {
    let packages = tools.packages_for_uid(uid)?;
    let mut ops = String::new();
    for (i, pkg) in packages.iter().enumerate() {
        if i > 0 {
            ops.push(',');
        }
        ops.push_str(&format!("\"{}\":{{", crate::policy::json_escape(pkg)));
        for (j, op) in DENIED_OPS.iter().enumerate() {
            if j > 0 {
                ops.push(',');
            }
            let mode = tools
                .appops_mode(pkg, op)
                .unwrap_or_else(|_| "unreadable".to_string());
            ops.push_str(&format!(
                "\"{op}\":\"{}\"",
                crate::policy::json_escape(&mode)
            ));
        }
        ops.push('}');
    }
    let mut settings = String::new();
    for (i, key) in OBSERVATION_SETTINGS.iter().enumerate() {
        if i > 0 {
            settings.push(',');
        }
        match tools.read_setting(key) {
            Ok(value) => {
                let listed = packages.iter().any(|p| list_contains_package(&value, p));
                settings.push_str(&format!(
                    "\"{key}\":{{\"listed\":{listed},\"value\":\"{}\"}}",
                    crate::policy::json_escape(&value)
                ));
            }
            Err(e) => {
                settings.push_str(&format!(
                    "\"{key}\":{{\"listed\":null,\"value\":null,\"error\":\"{}\"}}",
                    crate::policy::json_escape(&e)
                ));
            }
        }
    }
    let names = packages
        .iter()
        .map(|p| format!("\"{}\"", crate::policy::json_escape(p)))
        .collect::<Vec<_>>()
        .join(",");
    Ok(format!(
        "{{\"uid\":{uid},\"packages\":[{names}],\"appops\":{{{ops}}},\"settings\":{{{settings}}}}}"
    ))
}

fn render_with_retention(
    uid: u32,
    packages: &[String],
    backup: &str,
    items: &[Item],
    snapshot_retained: bool,
) -> String {
    let failed = items.iter().filter(|i| !i.ok).count();
    let list = items
        .iter()
        .map(|i| {
            format!(
                "{{\"item\":\"{}\",\"ok\":{},\"detail\":\"{}\"}}",
                crate::policy::json_escape(&i.name),
                i.ok,
                crate::policy::json_escape(&i.detail)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"uid\":{uid},\"packages\":{},\"backup\":\"{}\",\"snapshot_retained\":{snapshot_retained},\"unconfirmed\":{failed},\"items\":[{list}]}}",
        packages.len(),
        crate::policy::json_escape(backup),
    )
}

/// Pure: the uid encoded in a snapshot file name (`<uid>.state`).
pub fn parse_state_uid(name: &str) -> Option<u32> {
    let stem = name.strip_suffix(".state")?;
    if stem.is_empty() || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stem.parse().ok()
}

/// How many items for this uid are not in the desired state right now.
///
/// Read-only: this is the "was there drift" half of reconciliation, reported before the repair so an
/// operator sees what had been lost instead of only that the repair succeeded.
#[allow(dead_code)]
pub fn drift_count(uid: u32, state_dir: &str) -> Result<usize, String> {
    drift_count_with(&RealPlatformTools, uid, state_dir)
}

pub fn drift_count_with(
    tools: &dyn PlatformTools,
    uid: u32,
    state_dir: &str,
) -> Result<usize, String> {
    let policy = PrivacyPolicy::from_state_dir(state_dir);
    let snap_orig_ops: std::collections::BTreeMap<(String, String), String> =
        std::fs::read_to_string(backup_path(state_dir, uid))
            .ok()
            .and_then(|s| {
                verify_and_extract_snapshot_lines(&s).ok().map(|lines| {
                    let mut m = std::collections::BTreeMap::new();
                    for line in lines {
                        if let Some(rest) = line.strip_prefix("op=") {
                            let mut parts = rest.split_whitespace();
                            if let (Some(p), Some(o), Some(mode)) =
                                (parts.next(), parts.next(), parts.next())
                            {
                                m.insert((p.to_string(), o.to_string()), mode.to_string());
                            }
                        }
                    }
                    m
                })
            })
            .unwrap_or_default();
    let packages = tools.packages_for_uid(uid)?;
    let mut drift = 0usize;
    if policy.appops {
        for pkg in &packages {
            for op in DENIED_OPS {
                let mode = tools.appops_mode(pkg, op)?;
                let legacy_deny = mode == "deny"
                    && snap_orig_ops
                        .get(&(pkg.clone(), op.to_string()))
                        .is_some_and(|orig| orig == "allow");
                if !is_denied(&mode) || legacy_deny {
                    drift += 1;
                }
            }
        }
    }
    if policy.observation_settings {
        for key in OBSERVATION_SETTINGS {
            let value = tools.read_setting(key)?;
            if packages.iter().any(|p| list_contains_package(&value, p)) {
                drift += 1;
            }
        }
    }
    Ok(drift)
}

/// Re-asserts isolation for every subject that has a snapshot, and reports drift.
pub fn reconcile(state_dir: &str) -> Result<String, String> {
    reconcile_with(&RealPlatformTools, state_dir)
}

pub fn reconcile_with(tools: &dyn PlatformTools, state_dir: &str) -> Result<String, String> {
    let policy = PrivacyPolicy::from_state_dir(state_dir);
    let dir = format!("{state_dir}/privacy");
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(String::from(
                "{\"subjects\":0,\"unconfirmed\":0,\"items\":[]}",
            ));
        }
        Err(e) => return Err(format!("{dir}: {e}")),
    };
    let mut uids: Vec<u32> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(uid) = parse_state_uid(&name.to_string_lossy()) {
            uids.push(uid);
        }
    }
    uids.sort_unstable();
    uids.dedup();
    let mut items = Vec::new();
    let mut total = 0usize;
    for uid in &uids {
        if !policy.appops && !policy.observation_settings {
            let (unconfirmed, err) = match revert_with(tools, *uid, state_dir) {
                Ok(report) => (count_unconfirmed(&report), String::new()),
                Err(e) => (1, e),
            };
            total += unconfirmed;
            let mut item = format!("{{\"uid\":{uid},\"drift\":0,\"unconfirmed\":{unconfirmed}");
            if !err.is_empty() {
                item.push_str(&format!(",\"error\":\"{}\"", one_line(&err)));
            }
            item.push('}');
            items.push(item);
            continue;
        }
        let (drift, drift_error) = match drift_count_with(tools, *uid, state_dir) {
            Ok(d) => (d, String::new()),
            Err(e) => (usize::MAX, e),
        };
        let (unconfirmed, apply_error) = if drift == 0 && drift_error.is_empty() {
            (0, String::new())
        } else {
            match apply_with_policy(tools, *uid, state_dir, policy) {
                Ok(report) => (count_unconfirmed(&report), String::new()),
                Err(e) => (1, e),
            }
        };
        total += unconfirmed;
        let error = if drift_error.is_empty() {
            apply_error
        } else {
            drift_error
        };
        let mut item = format!("{{\"uid\":{uid},\"drift\":{drift},\"unconfirmed\":{unconfirmed}");
        if !error.is_empty() {
            item.push_str(&format!(",\"error\":\"{}\"", one_line(&error)));
        }
        item.push('}');
        items.push(item);
    }
    let mut all_confirmed = total == 0;
    if items.iter().any(|i| i.contains("\"error\":")) {
        all_confirmed = false;
    }
    Ok(format!(
        "{{\"subjects\":{},\"confirmed\":{all_confirmed},\"unconfirmed\":{total},\"items\":[{}]}}",
        uids.len(),
        items.join(",")
    ))
}

/// Pure: flatten an error message so it can sit inside a single-line JSON string.
///
/// Quotes and backslashes would end or escape the JSON string and newlines would split the boot log
/// record; the message is a diagnostic, so replacing them with spaces keeps it readable and valid.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '"' | '\\' | '\n' | '\r' | '\t' => ' ',
            other => other,
        })
        .collect()
}

/// Pure: pull the unconfirmed count out of a report produced by `apply` or `revert`.
pub fn count_unconfirmed(report: &str) -> usize {
    report
        .split("\"unconfirmed\":")
        .nth(1)
        .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PM: &str = "package:com.phaseroot.ab.a uid:10319\n\
        package:com.phaseroot.ab.b uid:10320\n\
        package:com.android.shell uid:2000\n\
        package:com.phaseroot.ab.a uid:10319\n";

    #[test]
    fn packages_are_selected_by_uid_and_deduplicated() {
        assert_eq!(parse_pm_packages(PM, 10319), vec!["com.phaseroot.ab.a"]);
        assert_eq!(parse_pm_packages(PM, 2000), vec!["com.android.shell"]);
        assert!(parse_pm_packages(PM, 99999).is_empty());
        // A uid that is only a prefix of another must not match.
        assert!(parse_pm_packages(PM, 1031).is_empty());
    }

    #[test]
    fn component_removal_drops_only_the_named_package() {
        let list = "com.a/.Svc:com.b/.Other:com.a/.Svc2";
        assert_eq!(remove_package_components(list, "com.a"), "com.b/.Other");
        // Removing the last observer leaves the empty string that settings put expects.
        assert_eq!(remove_package_components("com.a/.Svc", "com.a"), "");
        // A package name that is a prefix of another must not be removed.
        assert_eq!(
            remove_package_components("com.a.b/.Svc", "com.a"),
            "com.a.b/.Svc"
        );
        // Empty input stays empty.
        assert_eq!(remove_package_components("", "com.a"), "");
    }

    #[test]
    fn containment_is_per_component_not_substring() {
        let list = "com.a.b/.Svc:com.c/.Svc";
        assert!(list_contains_package(list, "com.a.b"));
        assert!(!list_contains_package(list, "com.a"));
        assert!(!list_contains_package("", "com.a"));
    }

    #[test]
    fn state_file_names_yield_the_uid_or_nothing() {
        assert_eq!(parse_state_uid("10319.state"), Some(10319));
        assert_eq!(parse_state_uid("0.state"), Some(0));
        // Anything that is not a pure numeric stem is ignored, so a stray file cannot be applied.
        assert_eq!(parse_state_uid("10319.state.bak"), None);
        assert_eq!(parse_state_uid("abc.state"), None);
        assert_eq!(parse_state_uid("10319"), None);
        assert_eq!(parse_state_uid(".state"), None);
        assert_eq!(parse_state_uid("10319a.state"), None);
    }

    #[test]
    fn error_text_is_flattened_for_the_single_line_report() {
        assert_eq!(one_line("a\"b\\c\nd"), "a b c d");
    }

    #[test]
    fn reconcile_reports_the_cause_when_the_framework_is_unreachable() {
        // A host has no /system/bin/pm, so the drift probe fails exactly like it does at boot before
        // system_server is up. The report must carry the reason: drift=MAX alone is not actionable.
        let dir = std::env::temp_dir().join(format!("pr-reconcile-{}", std::process::id()));
        let state = dir.join("privacy");
        std::fs::create_dir_all(&state).expect("state dir");
        std::fs::write(state.join("10319.state"), "{}").expect("snapshot");
        let out = reconcile(&dir.to_string_lossy()).expect("reconcile");
        assert!(out.contains("\"uid\":10319"), "{out}");
        assert!(out.contains("\"error\":"), "{out}");
        assert!(!out.contains('\n'), "report must stay one line: {out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unconfirmed_is_read_from_a_report_and_defaults_to_one() {
        let report = "{\"uid\":10319,\"packages\":1,\"unconfirmed\":2,\"items\":[]}";
        assert_eq!(count_unconfirmed(report), 2);
        assert_eq!(count_unconfirmed("{\"unconfirmed\":0}"), 0);
        // A report that cannot be parsed must not read as success.
        assert_eq!(count_unconfirmed("garbage"), 1);
        assert_eq!(count_unconfirmed(""), 1);
    }
    #[test]
    fn appops_mode_is_read_from_the_default_line() {
        let text = "No operations.\nDefault mode: ignore";
        assert_eq!(parse_appops_mode(text).as_deref(), Some("ignore"));
        assert_eq!(
            parse_appops_mode("Default mode: deny").as_deref(),
            Some("deny")
        );
        assert_eq!(
            parse_appops_mode("Uid mode: LEGACY_STORAGE: ignore").as_deref(),
            Some("ignore")
        );
        assert_eq!(parse_appops_mode("garbage"), None);
    }

    #[test]
    fn revert_without_snapshot_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("pr-priv-nosnap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tools = MockTools::new();
        let rep = revert_with(&tools, 10320, &dir.to_string_lossy()).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&rep).unwrap();
        assert_eq!(parsed["snapshot_retained"], false);
        assert_eq!(parsed["unconfirmed"], 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct MockTools {
        fail_get_op: bool,
        fail_read_setting: bool,
        fail_set_op_once: std::cell::Cell<bool>,
        ops: std::cell::RefCell<std::collections::BTreeMap<(&'static str, &'static str), String>>,
        settings: std::cell::RefCell<std::collections::BTreeMap<&'static str, String>>,
        deleted_settings: std::cell::RefCell<Vec<String>>,
        set_op_calls: std::cell::RefCell<Vec<(&'static str, &'static str, String)>>,
    }

    impl MockTools {
        fn new() -> Self {
            let mut ops = std::collections::BTreeMap::new();
            for op in DENIED_OPS {
                ops.insert(("com.test.app", op), "allow".to_string());
            }
            let mut settings = std::collections::BTreeMap::new();
            settings.insert(
                "enabled_accessibility_services",
                "com.test.app/.Svc".to_string(),
            );
            settings.insert("enabled_notification_listeners", String::new());
            Self {
                fail_get_op: false,
                fail_read_setting: false,
                fail_set_op_once: std::cell::Cell::new(false),
                ops: std::cell::RefCell::new(ops),
                settings: std::cell::RefCell::new(settings),
                deleted_settings: std::cell::RefCell::new(Vec::new()),
                set_op_calls: std::cell::RefCell::new(Vec::new()),
            }
        }
    }

    impl PlatformTools for MockTools {
        fn packages_for_uid(&self, _uid: u32) -> Result<Vec<String>, String> {
            Ok(vec!["com.test.app".to_string()])
        }

        fn read_setting(&self, key: &str) -> Result<String, String> {
            if self.fail_read_setting {
                return Err("settings service unavailable".into());
            }
            Ok(self
                .settings
                .borrow()
                .iter()
                .find(|(k, _)| **k == key)
                .map(|(_, v)| v.clone())
                .unwrap_or_default())
        }

        fn write_setting(&self, key: &str, value: &str) -> Result<(), String> {
            if let Some(slot) = self
                .settings
                .borrow_mut()
                .iter_mut()
                .find(|(k, _)| **k == key)
            {
                *slot.1 = value.to_string();
            }
            Ok(())
        }

        fn delete_setting(&self, key: &str) -> Result<(), String> {
            self.deleted_settings.borrow_mut().push(key.to_string());
            if let Some(slot) = self
                .settings
                .borrow_mut()
                .iter_mut()
                .find(|(k, _)| **k == key)
            {
                *slot.1 = String::new();
            }
            Ok(())
        }

        fn appops_mode(&self, pkg: &str, op: &str) -> Result<String, String> {
            if self.fail_get_op {
                return Err("appops service unavailable".into());
            }
            Ok(self
                .ops
                .borrow()
                .iter()
                .find(|((p, o), _)| *p == pkg && *o == op)
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| "default".to_string()))
        }

        fn set_appops(&self, pkg: &str, op: &str, mode: &str) -> Result<(), String> {
            self.set_op_calls.borrow_mut().push((
                Box::leak(pkg.to_string().into_boxed_str()),
                Box::leak(op.to_string().into_boxed_str()),
                mode.to_string(),
            ));
            if self.fail_set_op_once.replace(false) {
                return Err("transient set_appops failure".into());
            }
            if let Some(slot) = self
                .ops
                .borrow_mut()
                .iter_mut()
                .find(|((p, o), _)| *p == pkg && *o == op)
            {
                *slot.1 = mode.to_string();
            }
            Ok(())
        }
    }

    #[test]
    fn apply_skips_native_default_appops_and_deletes_empty_setting() {
        let dir = std::env::temp_dir().join(format!("pr-priv-zero-fp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tools = MockTools::new();
        tools
            .ops
            .borrow_mut()
            .insert(("com.test.app", "PROJECT_MEDIA"), "default".to_string());
        tools
            .ops
            .borrow_mut()
            .insert(("com.test.app", "READ_CLIPBOARD"), "default".to_string());
        apply_with(&tools, 10319, &dir.to_string_lossy()).unwrap();
        let calls = tools.set_op_calls.borrow();
        assert!(
            !calls
                .iter()
                .any(|(_, op, _)| *op == "PROJECT_MEDIA" || *op == "READ_CLIPBOARD"),
            "native default ops must not receive an explicit deny override: {calls:?}"
        );
        assert!(
            calls
                .iter()
                .any(|(_, op, m)| *op == "MANAGE_EXTERNAL_STORAGE" && m == "ignore"),
            "explicitly allowed ops must be set to ignore (MODE_IGNORED)"
        );
        let deleted = tools.deleted_settings.borrow();
        assert!(
            deleted.iter().any(|k| k == "enabled_accessibility_services"),
            "removing the last accessibility component must call settings delete, not put empty string"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_aborts_if_snapshot_appops_get_fails() {
        let dir = std::env::temp_dir().join(format!("pr-priv-abort-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut tools = MockTools::new();
        tools.fail_get_op = true;
        let err = apply_with(&tools, 10319, &dir.to_string_lossy()).unwrap_err();
        assert!(err.contains("appops service unavailable"), "{err}");
        assert!(!dir.join("privacy").join("10319.state").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revert_retains_snapshot_on_partial_failure_and_deletes_after_clean_retry() {
        let dir = std::env::temp_dir().join(format!("pr-priv-ret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tools = MockTools::new();
        apply_with(&tools, 10319, &dir.to_string_lossy()).unwrap();
        let snap_path = dir.join("privacy").join("10319.state");
        assert!(snap_path.exists());

        // Inject a failure during the first revert attempt.
        tools.fail_set_op_once.set(true);
        let first = revert_with(&tools, 10319, &dir.to_string_lossy()).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&first).unwrap();
        assert_eq!(parsed["snapshot_retained"], true);
        assert!(parsed["unconfirmed"].as_u64().unwrap() > 0);
        assert!(
            snap_path.exists(),
            "snapshot must be kept when revert is partial"
        );

        // Retry cleanly: now snapshot is removed.
        let second = revert_with(&tools, 10319, &dir.to_string_lossy()).unwrap();
        let parsed2: serde_json::Value = serde_json::from_str(&second).unwrap();
        assert_eq!(parsed2["snapshot_retained"], false);
        assert_eq!(parsed2["unconfirmed"], 0);
        assert!(
            !snap_path.exists(),
            "snapshot should be removed after full confirmation"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revert_rejects_corrupted_v2_snapshot_checksum() {
        let dir = std::env::temp_dir().join(format!("pr-priv-crc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tools = MockTools::new();
        apply_with(&tools, 10319, &dir.to_string_lossy()).unwrap();
        let snap_path = dir.join("privacy").join("10319.state");
        let tampered = std::fs::read_to_string(&snap_path)
            .unwrap()
            .replace("allow", "ignore");
        std::fs::write(&snap_path, tampered).unwrap();
        let err = revert_with(&tools, 10319, &dir.to_string_lossy()).unwrap_err();
        assert!(err.contains("sha256 mismatch"), "{err}");
        assert!(snap_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_skips_apply_when_drift_is_zero() {
        let dir = std::env::temp_dir().join(format!("pr-priv-nodrift-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tools = MockTools::new();
        apply_with(&tools, 10319, &dir.to_string_lossy()).unwrap();
        // Make set_appops fail if called again: reconcile must not call it when drift == 0.
        tools.fail_set_op_once.set(true);
        let rep = reconcile_with(&tools, &dir.to_string_lossy()).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&rep).unwrap();
        assert_eq!(parsed["unconfirmed"], 0);
        assert_eq!(parsed["items"][0]["drift"], 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_reports_unconfirmed_when_read_setting_fails() {
        let dir = std::env::temp_dir().join(format!("pr-priv-seterr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut tools = MockTools::new();
        apply_with(&tools, 10319, &dir.to_string_lossy()).unwrap();
        tools.fail_read_setting = true;
        let rep = reconcile_with(&tools, &dir.to_string_lossy()).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&rep).unwrap();
        assert_eq!(parsed["confirmed"], false, "rep={rep}");
        assert!(parsed["unconfirmed"].as_u64().unwrap() > 0);
        assert!(!pr_daemon::late::reconcile_stdout_is_clean(true, &rep));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revert_retains_snapshot_when_empty_setting_readback_fails() {
        let dir = std::env::temp_dir().join(format!("pr-priv-empty-rb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut tools = MockTools::new();
        apply_with(&tools, 10319, &dir.to_string_lossy()).unwrap();
        let snap_path = dir.join("privacy").join("10319.state");
        assert!(snap_path.exists());
        tools.fail_read_setting = true;
        let rep = revert_with(&tools, 10319, &dir.to_string_lossy()).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&rep).unwrap();
        assert_eq!(parsed["snapshot_retained"], true);
        assert!(parsed["unconfirmed"].as_u64().unwrap() > 0);
        assert!(snap_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_reports_null_and_error_when_read_setting_fails() {
        let mut tools = MockTools::new();
        tools.fail_read_setting = true;
        let s = status_with(&tools, 10319).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert!(parsed["settings"]["enabled_accessibility_services"]["listed"].is_null());
        assert!(parsed["settings"]["enabled_accessibility_services"]["value"].is_null());
        assert!(
            !parsed["settings"]["enabled_accessibility_services"]["error"]
                .as_str()
                .unwrap_or_default()
                .is_empty()
        );
    }

    #[test]
    fn privacy_v1_snapshot_downgrade_is_rejected() {
        assert!(verify_and_extract_snapshot_lines(
            "#privacy v1\nsetting=enabled_accessibility_services="
        )
        .is_err());
    }

    #[test]
    fn revert_ignores_non_whitelisted_setting_and_appops() {
        let dir = std::env::temp_dir().join(format!("pr-priv-wl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tools = MockTools::new();
        let snap_dir = dir.join("privacy");
        std::fs::create_dir_all(&snap_dir).unwrap();
        let body = "setting=malicious_setting=1\nsetting=enabled_accessibility_services=\nop=com.demo PROJECT_MEDIA allow\nop=com.demo EVIL_OP allow\n";
        let digest = crate::sha256::sha256_hex(body.as_bytes());
        std::fs::write(
            snap_dir.join("10319.state"),
            format!("#privacy v2\n{body}sha256={digest}\n"),
        )
        .unwrap();
        let rep = revert_with(&tools, 10319, &dir.to_string_lossy()).unwrap();
        assert!(!rep.contains("malicious_setting"), "{rep}");
        assert!(!rep.contains("EVIL_OP"), "{rep}");
        assert!(rep.contains("enabled_accessibility_services"), "{rep}");
        assert!(rep.contains("PROJECT_MEDIA"), "{rep}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revert_deletes_empty_secure_setting_instead_of_writing_empty_string() {
        let dir = std::env::temp_dir().join(format!("pr-priv-del-rev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tools = MockTools::new();
        let snap_dir = dir.join("privacy");
        std::fs::create_dir_all(&snap_dir).unwrap();
        let body = "setting=enabled_accessibility_services=\nop=com.test.app PROJECT_MEDIA allow\n";
        let digest = crate::sha256::sha256_hex(body.as_bytes());
        std::fs::write(
            snap_dir.join("10319.state"),
            format!("#privacy v2\n{body}sha256={digest}\n"),
        )
        .unwrap();
        let rep = revert_with(&tools, 10319, &dir.to_string_lossy()).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&rep).unwrap();
        assert_eq!(parsed["unconfirmed"], 0, "rep={rep}");
        assert!(
            tools
                .deleted_settings
                .borrow()
                .iter()
                .any(|k| k == "enabled_accessibility_services"),
            "reverting an empty setting must delete the key to restore native null"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_with_policy_skips_disabled_dimensions_and_creates_no_snapshot_when_both_off() {
        let dir = std::env::temp_dir().join(format!("pr-priv-policy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tools = MockTools::new();
        let rep = apply_with_policy(
            &tools,
            10319,
            &dir.to_string_lossy(),
            PrivacyPolicy {
                appops: false,
                observation_settings: false,
            },
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&rep).unwrap();
        assert_eq!(parsed["snapshot_retained"], false);
        assert!(!dir.join("privacy").join("10319.state").exists());
        assert!(tools.set_op_calls.borrow().is_empty());

        let rep_ops = apply_with_policy(
            &tools,
            10319,
            &dir.to_string_lossy(),
            PrivacyPolicy {
                appops: true,
                observation_settings: false,
            },
        )
        .unwrap();
        assert!(rep_ops.contains("appops "), "{rep_ops}");
        assert!(!rep_ops.contains("setting "), "{rep_ops}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
