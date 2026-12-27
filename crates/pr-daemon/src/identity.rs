// SPDX-License-Identifier: GPL-2.0-only
//! Live package identity verification for `pr-daemon` authorization decisions.
//!
//! Policy rules bind `(uid, package, user_id, sig_certs)`. Without live verification against
//! Android's package service, uninstalling an authorized app and having the same UID reassigned
//! to another app within the same boot could let the new occupant inherit the old grant until the
//! next reboot.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::rules::RuleView;

const EOCD_SIG: u32 = 0x0605_4b50;
const SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const V2_ID: u32 = 0x7109_871a;
const V3_ID: u32 = 0xf053_68c0;

/// Current identity snapshot of an installed Android package.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PackageIdentity {
    /// Android user ID (`--user`).
    pub user_id: u32,
    /// Current assigned Linux UID.
    pub uid: u32,
    /// All package names currently sharing this UID.
    pub packages: Vec<String>,
    /// Current signature tokens (`signatures:[...]`), sorted.
    pub sig_tokens: Vec<String>,
    /// SHA-256 hex digests of the APK Signing Block certificates, sorted and deduplicated.
    pub sig_certs: Vec<String>,
    /// Historical signature tokens (`past signatures:[...]`).
    pub past_sig_tokens: Vec<String>,
}

impl PackageIdentity {
    /// Comma-joined current signature tokens.
    pub fn sig_key(&self) -> String {
        self.sig_tokens.join(",")
    }

    /// Comma-joined current certificate SHA-256 digests.
    pub fn certs_key(&self) -> String {
        self.sig_certs.join(",")
    }
}

/// Oracle interface for querying the live package identity on device or in unit tests.
pub trait IdentityOracle {
    /// Looks up `(user_id, package)` and returns its current identity or a fail-closed reason.
    fn lookup(&self, user_id: u32, package: &str) -> Result<PackageIdentity, String>;
}

/// On-device implementation backed by `/system/bin/cmd package` and APK Signing Block inspection.
#[derive(Debug, Clone)]
pub struct CmdPackageOracle {
    /// Path or program name of the `cmd` binary.
    pub program: String,
}

impl Default for CmdPackageOracle {
    fn default() -> Self {
        Self {
            program: "/system/bin/cmd".into(),
        }
    }
}

impl CmdPackageOracle {
    fn run(&self, args: &[&str]) -> Result<String, String> {
        let out = Command::new(&self.program)
            .args(args)
            .output()
            .map_err(|e| format!("{} {}: {e}", self.program, args.join(" ")))?;
        if !out.status.success() {
            return Err(format!(
                "{} {} exited with {:?}",
                self.program,
                args.join(" "),
                out.status.code()
            ));
        }
        String::from_utf8(out.stdout).map_err(|e| format!("non-utf8 output: {e}"))
    }
}

impl IdentityOracle for CmdPackageOracle {
    fn lookup(&self, user_id: u32, package: &str) -> Result<PackageIdentity, String> {
        let user = user_id.to_string();
        let listing = self.run(&["package", "list", "packages", "-U", "--user", &user])?;
        let pairs = parse_uid_map(&listing);
        let uid = pairs
            .iter()
            .find(|(p, _)| p == package)
            .map(|(_, u)| *u)
            .ok_or_else(|| "not_installed".to_string())?;
        let mut packages: Vec<String> = pairs
            .iter()
            .filter(|(_, u)| *u == uid)
            .map(|(p, _)| p.clone())
            .collect();
        packages.sort();
        let dump = self.run(&["package", "dump", package])?;
        let (sig_tokens, past_sig_tokens) =
            parse_signatures(&dump).ok_or_else(|| "signatures line not found".to_string())?;
        let path_out = self.run(&["package", "path", package])?;
        let apk =
            parse_package_path(&path_out).ok_or_else(|| "package path not found".to_string())?;
        let sig_certs = cert_digests(Path::new(&apk))?;
        Ok(PackageIdentity {
            user_id,
            uid,
            packages,
            sig_tokens,
            sig_certs,
            past_sig_tokens,
        })
    }
}

/// Verifies a policy rule against live package state; any uncertainty fails closed.
pub fn verify_rule_live(rule: &RuleView, oracle: &dyn IdentityOracle) -> Result<(), String> {
    if !rule.allowed || !rule.identity_bound() {
        return Err("rule not allowed or unbound".into());
    }
    if rule.kind == "system" {
        if rule.uid < 10_000 {
            return Ok(());
        }
        return Err(format!("system kind rejected for app uid {}", rule.uid));
    }
    let recorded_certs = rule
        .sig_certs
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "signature_unrecorded".to_string())?;
    let user_id = rule.user_id.unwrap_or(rule.uid / 100_000);
    let identity = oracle.lookup(user_id, &rule.package)?;
    if identity.uid != rule.uid {
        return Err(format!(
            "uid_mismatch: expected {} got {}",
            rule.uid, identity.uid
        ));
    }
    if identity.packages.len() > 1 {
        return Err(format!("shared_uid: {:?}", identity.packages));
    }
    if !identity.past_sig_tokens.is_empty() {
        return Err("signature_rotated".into());
    }
    if identity.certs_key() != recorded_certs {
        return Err("signature_changed".into());
    }
    if let Some(token) = rule.sig_token.as_deref().filter(|s| !s.is_empty()) {
        if identity.sig_key() != token {
            return Err("sig_token_changed".into());
        }
    }
    Ok(())
}

fn parse_uid_map(listing: &str) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    for line in listing.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("package:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(name) = parts.next() else { continue };
        for p in parts {
            if let Some(v) = p.strip_prefix("uid:") {
                if let Ok(uid) = v.parse::<u32>() {
                    out.push((name.to_string(), uid));
                }
            }
        }
    }
    out
}

fn parse_package_path(out: &str) -> Option<String> {
    out.lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix("package:").map(|p| p.trim().to_string()))
        .filter(|p| !p.is_empty())
}

fn parse_signatures(dump: &str) -> Option<(Vec<String>, Vec<String>)> {
    let line = dump
        .lines()
        .find(|l| l.contains("signatures=PackageSignatures{"))?;
    let current = extract_bracket_list(line, "signatures:[")?;
    let past = extract_bracket_list(line, "past signatures:[").unwrap_or_default();
    Some((current, past))
}

fn extract_bracket_list(line: &str, key: &str) -> Option<Vec<String>> {
    let start = line.find(key)? + key.len();
    let end = line[start..].find(']')? + start;
    let mut items: Vec<String> = line[start..end]
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    items.sort();
    Some(items)
}

fn u16_le(buf: &[u8], at: usize) -> Option<u16> {
    let b = buf.get(at..at + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_le(buf: &[u8], at: usize) -> Option<u32> {
    let b = buf.get(at..at + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_le(buf: &[u8], at: usize) -> Option<u64> {
    let b = buf.get(at..at + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn length_prefixed(buf: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let len = u32_le(buf, at)? as usize;
    let start = at + 4;
    let end = start.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some((&buf[start..end], end))
}

fn certs_from_block(block: &[u8]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let (signers, _) = length_prefixed(block, 0).ok_or("signers slice truncated")?;
    let mut at = 0usize;
    while at < signers.len() {
        let (signer, next) = length_prefixed(signers, at).ok_or("signer slice truncated")?;
        at = next;
        let (signed_data, _) = length_prefixed(signer, 0).ok_or("signed_data truncated")?;
        let (_digests, after_digests) =
            length_prefixed(signed_data, 0).ok_or("digests truncated")?;
        let (certs, _) =
            length_prefixed(signed_data, after_digests).ok_or("certificates truncated")?;
        let mut cat = 0usize;
        while cat < certs.len() {
            let (cert, cnext) = length_prefixed(certs, cat).ok_or("certificate truncated")?;
            cat = cnext;
            let digest = Sha256::digest(cert);
            out.push(digest.iter().map(|b| format!("{b:02x}")).collect());
        }
    }
    out.sort();
    out.dedup();
    if out.is_empty() {
        return Err("no certificates in signing block".into());
    }
    Ok(out)
}

/// Reads the sorted hex SHA-256 digests of an APK's current v2/v3 signing certificate set.
pub fn cert_digests(apk: &Path) -> Result<Vec<String>, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(apk)
        .map_err(|e| format!("open {}: {e}", apk.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", apk.display()))?;
    if !meta.file_type().is_file() {
        return Err("apk is not a regular file".into());
    }
    let len = meta.len();
    if len < 64 {
        return Err("apk too small".into());
    }
    let tail_len = len.min(65_557) as usize;
    let tail_start = len - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))
        .map_err(|e| format!("seek tail: {e}"))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)
        .map_err(|e| format!("read tail: {e}"))?;
    let mut eocd = None;
    let mut i = tail_len.saturating_sub(22);
    loop {
        if u32_le(&tail, i) == Some(EOCD_SIG) {
            // The EOCD comment length must end exactly at the end of the file.
            if let Some(comment_len) = u16_le(&tail, i + 20) {
                if i + 22 + comment_len as usize == tail_len {
                    eocd = Some(i);
                    break;
                }
            }
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
    let eocd_at = eocd.ok_or("EOCD not found")?;
    let cd_offset = u32_le(&tail, eocd_at + 16).ok_or("CD offset missing")? as u64;
    if cd_offset < 32 || cd_offset > len {
        return Err("invalid CD offset".into());
    }
    file.seek(SeekFrom::Start(cd_offset - 24))
        .map_err(|e| format!("seek sig block footer: {e}"))?;
    let mut footer = [0u8; 24];
    file.read_exact(&mut footer)
        .map_err(|e| format!("read footer: {e}"))?;
    if &footer[8..24] != SIG_BLOCK_MAGIC {
        return Err("APK Signing Block v2/v3 not present".into());
    }
    let block_size = u64_le(&footer, 0).ok_or("footer size")?;
    if !(24..=16 * 1024 * 1024).contains(&block_size) {
        return Err(format!("invalid signing block size: {block_size}"));
    }
    let block_start = cd_offset
        .checked_sub(block_size + 8)
        .ok_or("signing block underflow")?;
    file.seek(SeekFrom::Start(block_start))
        .map_err(|e| format!("seek signing block: {e}"))?;
    let total = (block_size + 8) as usize;
    let mut block = vec![0u8; total];
    file.read_exact(&mut block)
        .map_err(|e| format!("read signing block: {e}"))?;
    if u64_le(&block, 0) != Some(block_size) {
        return Err("signing block size mismatch".into());
    }
    let pairs_end = total - 24;
    let mut at = 8usize;
    let mut best: Option<Vec<String>> = None;
    while at + 12 <= pairs_end {
        let pair_len = u64_le(&block, at).ok_or("pair len")? as usize;
        at += 8;
        if pair_len < 4 || at.checked_add(pair_len).is_none_or(|end| end > pairs_end) {
            return Err("invalid signing block pair".into());
        }
        let id = u32_le(&block, at).ok_or("pair id")?;
        let val = &block[at + 4..at + pair_len];
        if id == V3_ID {
            return certs_from_block(val);
        }
        if id == V2_ID && best.is_none() {
            best = Some(certs_from_block(val)?);
        }
        at += pair_len;
    }
    best.ok_or_else(|| "no v2/v3 signature block found".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeOracle(Result<PackageIdentity, String>);

    impl IdentityOracle for FakeOracle {
        fn lookup(&self, _user_id: u32, _package: &str) -> Result<PackageIdentity, String> {
            self.0.clone()
        }
    }

    fn app_rule() -> RuleView {
        RuleView {
            uid: 10315,
            package: "com.example.demo".into(),
            allowed: true,
            sig_certs: Some("ab12".into()),
            sig_token: Some("tok1".into()),
            user_id: Some(0),
            kind: "app".into(),
            txn: None,
        }
    }

    fn matching_identity() -> PackageIdentity {
        PackageIdentity {
            user_id: 0,
            uid: 10315,
            packages: vec!["com.example.demo".into()],
            sig_tokens: vec!["tok1".into()],
            sig_certs: vec!["ab12".into()],
            past_sig_tokens: vec![],
        }
    }

    #[test]
    fn live_verify_accepts_matching_identity_and_rejects_reused_uid_or_changed_certs() {
        let rule = app_rule();
        assert!(verify_rule_live(&rule, &FakeOracle(Ok(matching_identity()))).is_ok());

        let mut reused = matching_identity();
        reused.uid = 10399;
        assert!(verify_rule_live(&rule, &FakeOracle(Ok(reused))).is_err());

        let mut shared = matching_identity();
        shared.packages.push("com.example.other".into());
        assert!(verify_rule_live(&rule, &FakeOracle(Ok(shared))).is_err());

        let mut changed_cert = matching_identity();
        changed_cert.sig_certs = vec!["cd34".into()];
        assert!(verify_rule_live(&rule, &FakeOracle(Ok(changed_cert))).is_err());

        let mut rotated = matching_identity();
        rotated.past_sig_tokens = vec!["old".into()];
        assert!(verify_rule_live(&rule, &FakeOracle(Ok(rotated))).is_err());

        assert!(verify_rule_live(&rule, &FakeOracle(Err("not_installed".into()))).is_err());
    }

    #[test]
    fn system_kind_cannot_bypass_certs_for_app_uid() {
        let mut fake_sys = app_rule();
        fake_sys.kind = "system".into();
        fake_sys.sig_certs = None;
        assert!(!fake_sys.identity_bound());
        assert!(verify_rule_live(&fake_sys, &FakeOracle(Err("unreachable".into()))).is_err());

        fake_sys.uid = 2000;
        assert!(fake_sys.identity_bound());
        assert!(verify_rule_live(&fake_sys, &FakeOracle(Err("unreachable".into()))).is_ok());
    }
}
