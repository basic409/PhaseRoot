// SPDX-License-Identifier: GPL-2.0-only
//! Authenticated loopback JSON-line TCP bridge for PhaseRoot Manager UI.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::sha256::{ct_eq, hmac_sha256};

use crate::client::{current_uid, PhaseRootSession, Secrets};
use crate::modules::{
    list_foreign_modules, list_modules, module_runtime, read_module_logs, run_module,
    set_module_enabled, stop_module, DEFAULT_MODULES_DIR, FOREIGN_MODULES_DIR,
};
use crate::policy::{load_rules, DEFAULT_POLICY_PATH};
use crate::verify::{hex_decode, sha256_file};

pub const BRIDGE_API_VERSION: u32 = 1;

pub fn sign_request(token: &[u8], id: &str, ts: u64, cmd: &str, params_raw: &str) -> [u8; 32] {
    let msg = format!("{id}:{ts}:{cmd}:{params_raw}");
    hmac_sha256(token, &[msg.as_bytes()])
}

pub fn verify_request_sig(
    token: &[u8],
    id: &str,
    ts: u64,
    cmd: &str,
    params_raw: &str,
    sig_hex: &str,
) -> bool {
    let Ok(sig_bytes) = hex_decode(sig_hex) else {
        return false;
    };
    if sig_bytes.len() != 32 {
        return false;
    }
    let expected = sign_request(token, id, ts, cmd, params_raw);
    let mut got = [0u8; 32];
    got.copy_from_slice(&sig_bytes);
    ct_eq(&expected, &got)
}

/// Scans a JSON object string at depth 1 for a top-level key matching `want` and returns its raw
/// value span. String literals and escapes are skipped so keys inside nested objects/arrays or
/// string values cannot spoof a top-level field.
fn find_top_level_raw_value<'a>(line: &'a str, want: &str) -> Option<&'a str> {
    let bytes = line.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < n {
        let b = bytes[i];
        if b == b'"' {
            // Scan one JSON string literal.
            let start = i + 1;
            i += 1;
            let mut esc = false;
            while i < n {
                let c = bytes[i];
                if esc {
                    esc = false;
                } else if c == b'\\' {
                    esc = true;
                } else if c == b'"' {
                    break;
                }
                i += 1;
            }
            if i >= n {
                return None;
            }
            let content = &line[start..i];
            i += 1;
            if depth == 1 {
                // Check whether this string is a key followed by ':'.
                let mut j = i;
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < n && bytes[j] == b':' {
                    let decoded = unescape_json_key(content);
                    if decoded == want {
                        j += 1;
                        while j < n && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        let val_start = j;
                        if j < n && bytes[j] == b'{' {
                            let mut d = 0usize;
                            let mut in_str = false;
                            let mut esc2 = false;
                            while j < n {
                                let c = bytes[j];
                                if in_str {
                                    if esc2 {
                                        esc2 = false;
                                    } else if c == b'\\' {
                                        esc2 = true;
                                    } else if c == b'"' {
                                        in_str = false;
                                    }
                                } else {
                                    match c {
                                        b'"' => in_str = true,
                                        b'{' => d += 1,
                                        b'}' => {
                                            d -= 1;
                                            if d == 0 {
                                                return Some(&line[val_start..=j]);
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                j += 1;
                            }
                            return None;
                        }
                        // Non-object top-level value: scan to next delimiter at depth 1.
                        let mut in_str = false;
                        let mut esc2 = false;
                        while j < n {
                            let c = bytes[j];
                            if in_str {
                                if esc2 {
                                    esc2 = false;
                                } else if c == b'\\' {
                                    esc2 = true;
                                } else if c == b'"' {
                                    in_str = false;
                                }
                            } else if c == b'"' {
                                in_str = true;
                            } else if matches!(c, b',' | b'}' | b']') || c.is_ascii_whitespace() {
                                break;
                            }
                            j += 1;
                        }
                        return Some(&line[val_start..j]);
                    }
                }
            }
            continue;
        }
        match b {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    None
}

/// Minimal JSON string unescape for top-level keys (enough for standard escapes).
fn unescape_json_key(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('b') => out.push('\u{0008}'),
            Some('f') => out.push('\u{000C}'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                if let Ok(v) = u16::from_str_radix(&hex, 16) {
                    if let Some(ch) = char::from_u32(u32::from(v)) {
                        out.push(ch);
                    }
                }
            }
            Some(other) => out.push(other),
            None => break,
        }
    }
    out
}

fn extract_raw_params(line: &str) -> String {
    find_top_level_raw_value(line, "params")
        .filter(|v| v.starts_with('{'))
        .unwrap_or("{}")
        .to_string()
}

fn json_err(id: &str, code: &str, msg: &str) -> String {
    format!(
        "{{\"id\":\"{}\",\"ok\":false,\"code\":\"{}\",\"error\":\"{}\"}}",
        crate::policy::json_escape(id),
        crate::policy::json_escape(code),
        crate::policy::json_escape(msg)
    )
}

#[derive(Default)]
struct ReplayGuard {
    seen: HashMap<String, u64>,
    high_water: u64,
    // Requests accepted by a previous process may carry timestamps 30 s in the future.
    previous_window_end: Option<u64>,
}

impl ReplayGuard {
    fn accept(&mut self, id: &str, ts: u64, now: u64) -> bool {
        if self.previous_window_end.is_some_and(|end| ts <= end)
            || now < self.high_water
            || ts.abs_diff(now) > 30
            || id.is_empty()
            || id.len() > 128
            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        self.high_water = now;
        self.seen.retain(|_, until| *until >= now);
        if self.seen.len() >= 4096 || self.seen.contains_key(id) {
            return false;
        }
        self.seen.insert(id.into(), ts.saturating_add(30));
        true
    }
}

fn handle_line(secrets: &Secrets, token: &[u8], line: &str, guard: &mut ReplayGuard) -> String {
    let id = crate::policy::extract_str(line, "id").unwrap_or_default();
    let ts = crate::policy::extract_u64(line, "ts").unwrap_or(0);
    let cmd = match crate::policy::extract_str(line, "cmd") {
        Some(c) => c,
        None => return json_err(&id, "EINVAL", "missing cmd"),
    };
    let sig = match crate::policy::extract_str(line, "sig") {
        Some(s) => s,
        None => return json_err(&id, "EACCES", "missing sig"),
    };
    let params_raw = extract_raw_params(line);
    if !verify_request_sig(token, &id, ts, &cmd, &params_raw, &sig) {
        return json_err(&id, "EACCES", "invalid signature");
    }

    if !guard.accept(&id, ts, crate::policy::now_unix()) {
        return json_err(&id, "EACCES", "expired or duplicate request");
    }

    let policy_path = Path::new(DEFAULT_POLICY_PATH);
    let mod_dir = Path::new(DEFAULT_MODULES_DIR);

    match cmd.as_str() {
        "status" => {
            let Ok(sess) = PhaseRootSession::open(secrets) else {
                return json_err(&id, "EPERM", "kernel handshake failed");
            };
            if sess.elevate().is_err() {
                return json_err(&id, "EPERM", "elevate failed");
            }
            let slot = crate::boot_flash::detect_active_slot();
            let boot_dev = crate::boot_flash::resolve_partition("boot", &slot);
            let init_boot_dev = crate::boot_flash::resolve_partition("init_boot", &slot);
            let boot_sha = sha256_file(&boot_dev.to_string_lossy()).unwrap_or_default();
            let init_boot_sha = sha256_file(&init_boot_dev.to_string_lossy()).unwrap_or_default();
            let slot_other = if slot == "_a" { "_b" } else { "_a" };
            let boot_other_dev = crate::boot_flash::resolve_partition("boot", slot_other);
            let init_boot_other_dev = crate::boot_flash::resolve_partition("init_boot", slot_other);
            let boot_other_sha = sha256_file(&boot_other_dev.to_string_lossy()).unwrap_or_default();
            let init_boot_other_sha =
                sha256_file(&init_boot_other_dev.to_string_lossy()).unwrap_or_default();
            let enforce = fs::read_to_string("/sys/fs/selinux/enforce")
                .map(|s| {
                    if s.trim() == "1" {
                        "Enforcing"
                    } else {
                        "Permissive"
                    }
                })
                .unwrap_or("Unknown");
            let ksu_active = fs::read_to_string("/proc/modules")
                .map(|m| m.contains("kernelsu"))
                .unwrap_or(false);
            let policy_count = load_rules(policy_path).map(|v| v.len()).unwrap_or(0);
            let module_count = list_modules(mod_dir).map(|v| v.len()).unwrap_or(0);
            let _ = sess.revert();
            format!(
                "{{\"id\":\"{}\",\"ok\":true,\"api_version\":{},\"kernel_active\":true,\"selinux_mode\":\"{}\",\"kernelsu_active\":{},\"entry_id\":{},\"slot_suffix\":\"{}\",\"boot_sha256\":\"{}\",\"init_boot_sha256\":\"{}\",\"boot_b_sha256\":\"{}\",\"init_boot_b_sha256\":\"{}\",\"policy_count\":{},\"module_count\":{}}}",
                crate::policy::json_escape(&id),
                BRIDGE_API_VERSION,
                enforce,
                ksu_active,
                secrets.entry_id,
                crate::policy::json_escape(&slot),
                boot_sha,
                init_boot_sha,
                boot_other_sha,
                init_boot_other_sha,
                policy_count,
                module_count
            )
        }
        "self_test" => {
            let uid_before = current_uid();
            let ctx_before = fs::read_to_string("/proc/self/attr/current")
                .unwrap_or_default()
                .trim_end_matches('\0')
                .trim()
                .to_string();
            let Ok(sess) = PhaseRootSession::open(secrets) else {
                return json_err(&id, "EPERM", "handshake failed");
            };
            if sess.elevate().is_err() {
                return json_err(&id, "EPERM", "elevate failed");
            }
            let uid_elevated = current_uid();
            let ctx_elevated = fs::read_to_string("/proc/self/attr/current")
                .unwrap_or_default()
                .trim_end_matches('\0')
                .trim()
                .to_string();
            let cap_eff = fs::read_to_string("/proc/self/status")
                .unwrap_or_default()
                .lines()
                .find_map(|l| l.strip_prefix("CapEff:").map(|v| v.trim().to_string()))
                .unwrap_or_default();
            let _ = sess.revert();
            let uid_reverted = current_uid();
            let ctx_reverted = fs::read_to_string("/proc/self/attr/current")
                .unwrap_or_default()
                .trim_end_matches('\0')
                .trim()
                .to_string();
            format!(
                "{{\"id\":\"{}\",\"ok\":true,\"uid_before\":{},\"ctx_before\":\"{}\",\"uid_elevated\":{},\"ctx_elevated\":\"{}\",\"cap_eff\":\"{}\",\"uid_reverted\":{},\"ctx_reverted\":\"{}\"}}",
                crate::policy::json_escape(&id),
                uid_before,
                crate::policy::json_escape(&ctx_before),
                uid_elevated,
                crate::policy::json_escape(&ctx_elevated),
                crate::policy::json_escape(&cap_eff),
                uid_reverted,
                crate::policy::json_escape(&ctx_reverted)
            )
        }
        "policy_list" => {
            let Ok(sess) = PhaseRootSession::open(secrets) else {
                return json_err(&id, "EPERM", "handshake failed");
            };
            if sess.elevate().is_err() {
                return json_err(&id, "EPERM", "elevate failed");
            }
            let rules = load_rules(policy_path);
            let _ = sess.revert();
            match rules {
                Ok(list) => {
                    let items: Vec<String> = list.iter().map(|r| r.to_json()).collect();
                    format!(
                        "{{\"id\":\"{}\",\"ok\":true,\"rules\":[{}]}}",
                        crate::policy::json_escape(&id),
                        items.join(",")
                    )
                }
                Err(e) => json_err(&id, "EIO", &e),
            }
        }
        // Bridge write path is disabled: it does not enforce the same policy/ledger
        // transactions and verification invariants as the direct kernel channel.
        "policy_set" | "policy_remove" => json_err(
            &id,
            "ENOTSUP",
            "bridge write path is disabled; use the direct kernel channel",
        ),
        "exec" => json_err(
            &id,
            "EPERM",
            "TCP bridge cannot verify application identity",
        ),
        "mod_list" => {
            let Ok(sess) = PhaseRootSession::open(secrets) else {
                return json_err(&id, "EPERM", "handshake failed");
            };
            if sess.elevate().is_err() {
                return json_err(&id, "EPERM", "elevate failed");
            }
            let mods = list_modules(mod_dir);
            let _ = sess.revert();
            match mods {
                Ok(list) => {
                    let items: Vec<String> = list
                        .iter()
                        .map(|m| m.to_json_with_runtime(&module_runtime(mod_dir, &m.id)))
                        .collect();
                    format!(
                        "{{\"id\":\"{}\",\"ok\":true,\"modules\":[{}]}}",
                        crate::policy::json_escape(&id),
                        items.join(",")
                    )
                }
                Err(e) => json_err(&id, "EIO", &e),
            }
        }
        "mod_foreign_list" => {
            let Ok(sess) = PhaseRootSession::open(secrets) else {
                return json_err(&id, "EPERM", "handshake failed");
            };
            if sess.elevate().is_err() {
                return json_err(&id, "EPERM", "elevate failed");
            }
            let report = list_foreign_modules(&[Path::new(FOREIGN_MODULES_DIR), mod_dir]);
            let _ = sess.revert();
            match report {
                Ok(items) => format!(
                    "{{\"id\":\"{}\",\"ok\":true,\"modules\":[{}]}}",
                    crate::policy::json_escape(&id),
                    items
                        .iter()
                        .map(|item| item.to_json())
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                Err(error) => json_err(&id, "EIO", &error),
            }
        }
        "mod_toggle" => {
            let Some(mod_id) = crate::policy::extract_str(&params_raw, "id") else {
                return json_err(&id, "EINVAL", "missing params.id");
            };
            let enabled = crate::policy::extract_bool(&params_raw, "enabled").unwrap_or(true);
            let Ok(sess) = PhaseRootSession::open(secrets) else {
                return json_err(&id, "EPERM", "handshake failed");
            };
            if sess.elevate().is_err() {
                return json_err(&id, "EPERM", "elevate failed");
            }
            crate::normalize_elevated_selinux_domain();
            let res = set_module_enabled(mod_dir, &mod_id, enabled);
            let _ = sess.revert();
            match res {
                Ok(()) => format!(
                    "{{\"id\":\"{}\",\"ok\":true,\"module_id\":\"{}\",\"enabled\":{}}}",
                    crate::policy::json_escape(&id),
                    crate::policy::json_escape(&mod_id),
                    enabled
                ),
                Err(e) => json_err(&id, "ENOENT", &e),
            }
        }
        "mod_run" | "mod_start" => {
            let Some(mod_id) = crate::policy::extract_str(&params_raw, "id") else {
                return json_err(&id, "EINVAL", "missing params.id");
            };
            let Ok(sess) = PhaseRootSession::open(secrets) else {
                return json_err(&id, "EPERM", "handshake failed");
            };
            if sess.elevate().is_err() {
                return json_err(&id, "EPERM", "elevate failed");
            }
            crate::normalize_elevated_selinux_domain();
            let res = run_module(secrets, mod_dir, &mod_id);
            if crate::sve::is_global_enabled(Path::new(crate::sve::DEFAULT_STATE)) {
                crate::sync_sve_kernel_ext(Path::new(crate::sve::DEFAULT_STATE), &sess);
            }
            let _ = sess.revert();
            match res {
                Ok((exit_code, stdout, stderr)) => format!(
                    "{{\"id\":\"{}\",\"ok\":true,\"module_id\":\"{}\",\"exit_code\":{},\"stdout\":\"{}\",\"stderr\":\"{}\"}}",
                    crate::policy::json_escape(&id),
                    crate::policy::json_escape(&mod_id),
                    exit_code,
                    crate::policy::json_escape(&stdout),
                    crate::policy::json_escape(&stderr)
                ),
                Err(e) => json_err(&id, "EIO", &e),
            }
        }
        "mod_stop" => {
            let Some(mod_id) = crate::policy::extract_str(&params_raw, "id") else {
                return json_err(&id, "EINVAL", "missing params.id");
            };
            let Ok(sess) = PhaseRootSession::open(secrets) else {
                return json_err(&id, "EPERM", "handshake failed");
            };
            if sess.elevate().is_err() {
                return json_err(&id, "EPERM", "elevate failed");
            }
            crate::normalize_elevated_selinux_domain();
            let res = stop_module(mod_dir, &mod_id);
            if crate::sve::is_global_enabled(Path::new(crate::sve::DEFAULT_STATE)) {
                crate::sync_sve_kernel_ext(Path::new(crate::sve::DEFAULT_STATE), &sess);
            }
            let _ = sess.revert();
            match res {
                Ok(stopped) => format!(
                    "{{\"id\":\"{}\",\"ok\":true,\"module_id\":\"{}\",\"stopped\":{}}}",
                    crate::policy::json_escape(&id),
                    crate::policy::json_escape(&mod_id),
                    stopped
                ),
                Err(e) => json_err(&id, "EIO", &e),
            }
        }
        "mod_logs" => {
            let Some(mod_id) = crate::policy::extract_str(&params_raw, "id") else {
                return json_err(&id, "EINVAL", "missing params.id");
            };
            let Ok(sess) = PhaseRootSession::open(secrets) else {
                return json_err(&id, "EPERM", "handshake failed");
            };
            if sess.elevate().is_err() {
                return json_err(&id, "EPERM", "elevate failed");
            }
            let (stdout, stderr) = read_module_logs(mod_dir, &mod_id, 32 * 1024);
            let _ = sess.revert();
            format!(
                "{{\"id\":\"{}\",\"ok\":true,\"module_id\":\"{}\",\"stdout\":\"{}\",\"stderr\":\"{}\"}}",
                crate::policy::json_escape(&id),
                crate::policy::json_escape(&mod_id),
                crate::policy::json_escape(&stdout),
                crate::policy::json_escape(&stderr)
            )
        }
        "boot_hide" => json_err(
            &id,
            "ENOTSUP",
            "boot-hide is disabled to preserve the device-reported boot state",
        ),
        "revoke_all" => {
            let Ok(sess) = PhaseRootSession::open(secrets) else {
                return json_err(&id, "EPERM", "handshake failed");
            };
            match sess.revoke_all() {
                Ok(()) => format!(
                    "{{\"id\":\"{}\",\"ok\":true}}",
                    crate::policy::json_escape(&id)
                ),
                Err(e) => json_err(&id, "EPERM", &format!("RevokeAll failed: {e}")),
            }
        }
        _ => json_err(&id, "ENOSYS", &format!("unknown cmd: {cmd}")),
    }
}

// Manager opens one connection per request. Bound both frame bytes and total read time.
fn handle_client(secrets: &Secrets, token: &[u8], mut stream: TcpStream, guard: &mut ReplayGuard) {
    const LIMIT: usize = 65536;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            return;
        };
        if stream.set_read_timeout(Some(left)).is_err() {
            return;
        }
        let Ok(n) = stream.read(&mut buf) else { return };
        if n == 0 {
            return;
        }
        let end = buf[..n].iter().position(|&b| b == b'\n');
        let count = end.unwrap_or(n);
        if bytes.len() + count > LIMIT {
            return;
        }
        bytes.extend_from_slice(&buf[..count]);
        if end.is_some() {
            break;
        }
    }
    let Ok(line) = std::str::from_utf8(&bytes) else {
        return;
    };
    let resp = handle_line(secrets, token, line.trim(), guard);
    if stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .is_ok()
    {
        let _ = writeln!(stream, "{resp}");
    }
}

/// Only a loopback address may be served: the bridge is a local control channel, not a network service.
fn loopback_socket(host: &str, port: u16) -> Result<std::net::SocketAddr, String> {
    let ip: std::net::IpAddr = host.parse().map_err(|_| "loopback IP required")?;
    if !ip.is_loopback() {
        return Err("loopback IP required".into());
    }
    Ok(std::net::SocketAddr::new(ip, port))
}

pub fn serve_bridge(
    secrets_path: &Path,
    host: &str,
    port: u16,
    token_hex: &str,
) -> Result<(), String> {
    let secrets = Secrets::from_file(secrets_path)?;
    let token = zeroize::Zeroizing::new(hex_decode(token_hex)?);
    if token.len() != 32 {
        return Err("bridge requires a 32-byte token".into());
    }
    let addr = loopback_socket(host, port)?;
    let listener = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
    println!("PR_BRIDGE_LISTENING {addr}");
    let mut guard = ReplayGuard {
        previous_window_end: Some(crate::policy::now_unix().saturating_add(30)),
        ..Default::default()
    };
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => handle_client(&secrets, token.as_slice(), stream, &mut guard),
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::hex_encode;

    #[test]
    fn authenticated_legacy_boot_hide_is_rejected() {
        let token = [0x42; 32];
        let secrets = Secrets {
            entry_id: 0,
            fast_fail_key: 0,
            verify_key: [0; 32],
        };
        let id = "legacy-boot-hide";
        let ts = crate::policy::now_unix();
        let sig = hex_encode(&sign_request(&token, id, ts, "boot_hide", "{}"));
        let request =
            format!(r#"{{"id":"{id}","ts":{ts},"cmd":"boot_hide","params":{{}},"sig":"{sig}"}}"#);

        assert_eq!(
            handle_line(&secrets, &token, &request, &mut ReplayGuard::default()),
            json_err(
                id,
                "ENOTSUP",
                "boot-hide is disabled to preserve the device-reported boot state",
            )
        );
    }

    #[test]
    fn rejects_expired_future_duplicate_and_clock_rollback() {
        let mut g = ReplayGuard::default();
        assert!(!g.accept("old", 69, 100));
        assert!(!g.accept("future", 131, 100));
        assert!(g.accept("first", 130, 100));
        assert!(!g.accept("first", 130, 160));
        assert!(!g.accept("next", 100, 100));
    }

    #[test]
    fn only_loopback_addresses_are_accepted() {
        assert!(super::loopback_socket("127.0.0.1", 47821).is_ok());
        assert!(super::loopback_socket("::1", 47821).is_ok());
        assert!(super::loopback_socket("0.0.0.0", 47821).is_err());
        assert!(super::loopback_socket("192.168.1.5", 47821).is_err());
        assert!(super::loopback_socket("example.com", 47821).is_err());
    }

    #[test]
    fn signature_binds_ts_cmd_and_params() {
        let token = [0x42; 32];
        let secrets = Secrets {
            entry_id: 0,
            fast_fail_key: 0,
            verify_key: [0; 32],
        };
        let id = "bind-fields";
        let ts = crate::policy::now_unix();
        let sig = hex_encode(&sign_request(&token, id, ts, "status", "{}"));
        // Same signature, tampered timestamp / command / params: every one must be rejected.
        for body in [
            format!(
                r#"{{"id":"{id}","ts":{},"cmd":"status","params":{{}},"sig":"{sig}"}}"#,
                ts + 1
            ),
            format!(r#"{{"id":"{id}","ts":{ts},"cmd":"doctor","params":{{}},"sig":"{sig}"}}"#),
            format!(r#"{{"id":"{id}","ts":{ts},"cmd":"status","params":{{"x":1}},"sig":"{sig}"}}"#),
        ] {
            let resp = handle_line(&secrets, &token, &body, &mut ReplayGuard::default());
            assert!(
                resp.contains("invalid signature"),
                "tampered request must be rejected, got {resp}"
            );
        }
    }

    #[test]
    fn new_process_rejects_pre_restart_window() {
        let mut g = ReplayGuard {
            previous_window_end: Some(130),
            ..Default::default()
        };
        assert!(!g.accept("signed-before-restart", 130, 130));
        assert!(g.accept("fresh", 131, 131));
    }
}
