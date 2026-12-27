// SPDX-License-Identifier: GPL-2.0-only
//! Challenge-response auth for `ADMIN` requests: the key comes from `PatchConfig` and the MAC covers txn, op and every argument.
//!
//! Wire protocol (client -> daemon):
//!
//! ```text
//! ADMIN <txn> <op> [<arg>...] mac=<hex>
//! ```
//!
//! `mac=` may appear anywhere after `ADMIN` and is not itself part of the MAC input; the remaining fields, in order, form
//! the message `txn|op|arg1|arg2|...` (`|`-separated, no trailing separator). An argument must not contain `|`,
//! or it would be confused with the separator; `txn` is strictly validated here and may not contain `|`.
//!
//! Key derivation (the CLI side must match byte for byte):
//!
//! ```text
//! prk   = HMAC-SHA256(key = "PhaseRoot:AdminAuth:v2",
//!                     msg = verify_key (32 B) || le64(fast_fail_key))
//! key32 = HMAC-SHA256(key = prk, msg = "admin_mac_key" || 0x01)   // first HKDF-Expand block
//! mac   = HMAC-SHA256(key = key32, msg = txn|op|ts|args)
//! ```
//!
//! Identical to `pr-cli`'s `hkdf_sha256_expand(&prk, b"admin_mac_key", &mut key32)`:
//! its first block is exactly `HMAC(prk, info || 0x01)`.
//!
//! No `--secrets`, a missing MAC, a mismatched MAC, or an invalid txn/op are all refused; the daemon always replies
//! `ERR admin_auth` without distinguishing the reason.

use std::path::Path;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use shared_abi::config::PatchConfig;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Domain-separation label for MAC key derivation (the key of the first HMAC layer).
pub const MAC_KEY_LABEL: &[u8] = b"PhaseRoot:AdminAuth:v2";
/// HKDF-Expand info: the message prefix of the second HMAC layer.
pub const MAC_KEY_INFO: &[u8] = b"admin_mac_key";
/// Maximum clock skew allowed between client `ts=` and daemon clock (seconds).
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
/// Maximum length of `txn`.
pub const MAX_TXN_LEN: usize = 64;

/// Key material for `ADMIN` auth (from `PatchConfig` only, never from the command line).
///
/// Fields are zeroed on drop; the struct is not Clone, so key copies do not spread through memory.
pub struct AdminSecrets {
    /// 64-bit fast-fail constant; the MAC key is derived from it.
    pub fast_fail_key: u64,
    /// Handshake HMAC key (unused by `ADMIN` auth; kept for future per-subject binding).
    pub verify_key: [u8; 32],
}

impl Drop for AdminSecrets {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.fast_fail_key.zeroize();
        self.verify_key.zeroize();
    }
}

impl AdminSecrets {
    /// Parses the 512-byte `PatchConfig` block; length, CRC and non-zero keys are all checked.
    pub fn from_patch_config_bytes(raw: &[u8]) -> Result<Self, String> {
        let cfg = PatchConfig::from_bytes(raw).map_err(|e| format!("bad PatchConfig: {e}"))?;
        if cfg.fast_fail_key == 0 {
            return Err("fast_fail_key is 0 (not derived): refusing to enable ADMIN".to_string());
        }
        if cfg.verify_key == [0u8; 32] {
            return Err(
                "verify_key is all zero (not derived): refusing to enable ADMIN".to_string(),
            );
        }
        Ok(Self {
            fast_fail_key: cfg.fast_fail_key,
            verify_key: cfg.verify_key,
        })
    }

    /// Reads the `PatchConfig` file `--secrets <path>` points at (exactly 512 bytes).
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        if raw.len() != shared_abi::config::SIZE {
            return Err(format!(
                "secrets length {} does not equal {}",
                raw.len(),
                shared_abi::config::SIZE
            ));
        }
        Self::from_patch_config_bytes(&raw)
    }

    /// Derives the 32-byte MAC key from `verify_key` and `fast_fail_key`.
    pub fn mac_key(&self) -> Zeroizing<[u8; 32]> {
        derive_mac_key(&self.verify_key, self.fast_fail_key)
    }
}

/// Derives the 32-byte MAC key from `verify_key` and `fast_fail_key` (first HKDF-Expand block).
pub fn derive_mac_key(verify_key: &[u8; 32], fast_fail_key: u64) -> Zeroizing<[u8; 32]> {
    let prk = hmac_sha256(MAC_KEY_LABEL, &[verify_key, &fast_fail_key.to_le_bytes()]);
    Zeroizing::new(hmac_sha256(&prk, &[MAC_KEY_INFO, &[0x01u8]]))
}

/// The message to sign: `txn|op|ts|arg1|arg2|...`.
pub fn canonical_message(txn: &str, op: &str, ts: u64, args: &[&str]) -> String {
    let mut out = String::with_capacity(txn.len() + op.len() + 16 + args.len() * 8);
    out.push_str(txn);
    out.push('|');
    out.push_str(op);
    out.push('|');
    out.push_str(&ts.to_string());
    for a in args {
        out.push('|');
        out.push_str(a);
    }
    out
}

/// Computes the request MAC (32 bytes).
pub fn compute_mac(key: &[u8; 32], message: &str) -> [u8; 32] {
    hmac_sha256(key, &[message.as_bytes()])
}

/// Transaction id validity: 1..=64 bytes of `A-Za-z0-9._:-` only.
///
/// The value is written into the policy document and echoed back, so the charset is restricted to avoid JSON escaping, log injection and separator ambiguity.
pub fn valid_txn(txn: &str) -> bool {
    !txn.is_empty()
        && txn.len() <= MAX_TXN_LEN
        && txn
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// A valid operation name.
pub fn valid_op(op: &str) -> bool {
    matches!(op, "SET" | "DEL" | "QUERY")
}

/// Why auth failed (daemon-internal logging only; never sent to the peer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminAuthError {
    /// No `--secrets` configured, or the key file is unusable.
    NoSecrets,
    /// The request has no `mac=` field.
    MissingMac,
    /// The MAC is not 32 hex bytes, or does not match the expected value.
    BadMac,
    /// `txn` missing or invalid.
    BadTxn,
    /// `op` missing or unknown.
    BadOp,
    /// `ts=` missing or outside `[now - 300s, now + 300s]`.
    StaleTimestamp,
    /// `ts=` is syntactically invalid or duplicated.
    BadTs,
}

impl AdminAuthError {
    /// Short name for logs.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NoSecrets => "admin_no_secrets",
            Self::MissingMac => "admin_missing_mac",
            Self::BadMac => "admin_bad_mac",
            Self::BadTxn => "admin_bad_txn",
            Self::BadOp => "admin_bad_op",
            Self::StaleTimestamp => "admin_stale_ts",
            Self::BadTs => "admin_bad_ts",
        }
    }
}

/// Verifies one `ADMIN` request.
///
/// Order: keys usable -> MAC present -> MAC matches (over txn, op, ts, args) -> clock skew check -> `txn`/`op` valid.
/// Any failing step returns `Err` and the caller replies `ERR admin_auth`.
pub fn verify_request_at(
    secrets: Option<&AdminSecrets>,
    txn: &str,
    op: &str,
    ts: u64,
    now_secs: u64,
    args: &[&str],
    mac_hex: Option<&str>,
) -> Result<(), AdminAuthError> {
    // No key, no ADMIN: never downgrade just because the peer is root.
    let Some(secrets) = secrets else {
        return Err(AdminAuthError::NoSecrets);
    };
    let Some(mac_hex) = mac_hex else {
        return Err(AdminAuthError::MissingMac);
    };
    let key = secrets.mac_key();
    let expected = compute_mac(&key, &canonical_message(txn, op, ts, args));
    let Some(got) = crate::unhex(mac_hex) else {
        return Err(AdminAuthError::BadMac);
    };
    if !ct_eq(&expected, &got) {
        return Err(AdminAuthError::BadMac);
    }
    if now_secs.abs_diff(ts) > MAX_CLOCK_SKEW_SECS {
        return Err(AdminAuthError::StaleTimestamp);
    }
    if !valid_txn(txn) {
        return Err(AdminAuthError::BadTxn);
    }
    if !valid_op(op) {
        return Err(AdminAuthError::BadOp);
    }
    Ok(())
}

/// Extracts `mac=<hex>` and `ts=<u64>` from the fields after `ADMIN`, returning (remaining fields, MAC, ts).
///
/// More than one `mac=` or `ts=` is invalid (`None`), so sign-one-execute-another is impossible.
pub fn split_auth_fields<'a>(
    tail: &'a [&'a str],
) -> Option<(Vec<&'a str>, Option<&'a str>, Option<&'a str>)> {
    let mut mac: Option<&'a str> = None;
    let mut ts: Option<&'a str> = None;
    let mut rest: Vec<&'a str> = Vec::with_capacity(tail.len());
    for f in tail {
        if let Some(v) = f.strip_prefix("mac=") {
            if mac.is_some() {
                return None;
            }
            mac = Some(v);
        } else if let Some(v) = f.strip_prefix("ts=") {
            if ts.is_some() {
                return None;
            }
            ts = Some(v);
        } else {
            rest.push(f);
        }
    }
    Some((rest, mac, ts))
}

/// Extracts `mac=<hex>` from the fields after `ADMIN` and returns (remaining fields, MAC).
///
/// More than one `mac=` is invalid (`None`), so sign-one-execute-another is impossible.
pub fn split_mac<'a>(tail: &'a [&'a str]) -> Option<(Vec<&'a str>, Option<&'a str>)> {
    let mut mac: Option<&'a str> = None;
    let mut rest: Vec<&'a str> = Vec::with_capacity(tail.len());
    for f in tail {
        match f.strip_prefix("mac=") {
            Some(v) => {
                if mac.is_some() {
                    return None;
                }
                mac = Some(v);
            }
            None => rest.push(f),
        }
    }
    Some((rest, mac))
}

/// An authenticated `ADMIN` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRequest {
    /// Transaction id (strictly validated; safe to echo and persist).
    pub txn: String,
    /// Client Unix timestamp in seconds (bound under HMAC).
    pub ts: u64,
    /// Operation and arguments.
    pub op: AdminOp,
}

/// Operations `ADMIN` supports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminOp {
    /// `SET <uid> <allowed:0|1> <kind> <certs|-> <package>`
    Set {
        /// Subject UID.
        uid: u32,
        /// Whether allowed.
        allowed: bool,
        /// `app` or `system`.
        kind: String,
        /// Certificate digest; `-` means not provided.
        certs: Option<String>,
        /// Package name.
        package: String,
    },
    /// `DEL <uid>`: write a rule with `allowed=false`.
    Del {
        /// Subject UID.
        uid: u32,
    },
    /// `QUERY`: query whether `<txn>` has been committed.
    Query,
}

impl AdminOp {
    /// The UID this operation targets (0 for `Query`).
    pub fn uid(&self) -> u32 {
        match self {
            Self::Set { uid, .. } | Self::Del { uid } => *uid,
            Self::Query => 0,
        }
    }
}

/// Why parsing an `ADMIN` request failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminError {
    /// Auth failed: always answered with `ERR admin_auth`.
    Auth(AdminAuthError),
    /// Auth passed but arguments are missing or invalid: reply with the reason (leaks nothing about auth).
    Args(&'static str),
}

/// Current Unix timestamp in seconds.
pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Parses and authenticates one `ADMIN` request (input: the fields after `ADMIN`).
///
/// Fixed order: extract `mac=`/`ts=`, authenticate, then parse arguments. An unauthenticated request can never
/// learn which argument was wrong.
pub fn parse_admin_request_at(
    secrets: Option<&AdminSecrets>,
    tail: &[&str],
    now_secs: u64,
) -> Result<AdminRequest, AdminError> {
    let (rest, mac, ts_raw) =
        split_auth_fields(tail).ok_or(AdminError::Auth(AdminAuthError::BadTs))?;
    let Some(&txn) = rest.first() else {
        return Err(AdminError::Auth(AdminAuthError::BadTxn));
    };
    let Some(&op) = rest.get(1) else {
        return Err(AdminError::Auth(AdminAuthError::BadTxn));
    };
    let ts = ts_raw
        .ok_or(AdminError::Auth(AdminAuthError::BadTs))?
        .parse::<u64>()
        .map_err(|_| AdminError::Auth(AdminAuthError::BadTs))?;
    let args = &rest[2..];
    verify_request_at(secrets, txn, op, ts, now_secs, args, mac).map_err(AdminError::Auth)?;
    let op = match op {
        "SET" => {
            let uid: u32 = args
                .first()
                .ok_or(AdminError::Args("bad uid"))?
                .parse()
                .map_err(|_| AdminError::Args("bad uid"))?;
            let allowed = match *args.get(1).ok_or(AdminError::Args("missing allowed"))? {
                "1" => true,
                "0" => false,
                _ => return Err(AdminError::Args("bad allowed")),
            };
            let kind = *args.get(2).ok_or(AdminError::Args("missing kind"))?;
            let certs = args.get(3).copied().filter(|c| *c != "-");
            let package = *args.get(4).ok_or(AdminError::Args("missing package"))?;
            AdminOp::Set {
                uid,
                allowed,
                kind: kind.to_string(),
                certs: certs.map(str::to_string),
                package: package.to_string(),
            }
        }
        "DEL" => {
            let uid: u32 = args
                .first()
                .ok_or(AdminError::Args("bad uid"))?
                .parse()
                .map_err(|_| AdminError::Args("bad uid"))?;
            AdminOp::Del { uid }
        }
        "QUERY" => AdminOp::Query,
        // verify_request_at already rejects unknown ops; stay fail-closed anyway.
        _ => return Err(AdminError::Auth(AdminAuthError::BadOp)),
    };
    Ok(AdminRequest {
        txn: txn.to_string(),
        ts,
        op,
    })
}

/// Parses and authenticates one `ADMIN` request using the current wall clock.
pub fn parse_admin_request(
    secrets: Option<&AdminSecrets>,
    tail: &[&str],
) -> Result<AdminRequest, AdminError> {
    parse_admin_request_at(secrets, tail, now_unix_secs())
}

/// The only reply on auth failure: no distinction between no key, no MAC, MAC mismatch and invalid txn.
pub const ADMIN_AUTH_ERR: &str = "ERR admin_auth";

/// Success reply: `OK <uid> gen=<n> txn=<txn>` (no newline).
///
/// `gen` is the commit generation inside the daemon, `txn` the client-provided business transaction id:
/// together they locate a receipt to which transaction and which commit.
pub fn ok_receipt(uid: u32, generation: u64, txn: &str) -> String {
    format!("OK {uid} gen={generation} txn={txn}")
}

/// Trust check for the key file: must be owned by root with no group/other bits.
#[cfg(unix)]
pub fn check_secrets_trust(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.uid() != 0 {
        return Err(format!("secrets owner uid={} is not 0", meta.uid()));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(format!(
            "secrets mode {:o} allows group/other access",
            meta.mode() & 0o777
        ));
    }
    Ok(())
}

/// Non-Unix hosts have no uid/mode: skip the check (the daemon only runs on aarch64).
#[cfg(not(unix))]
pub fn check_secrets_trust(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts a key of any length");
    for p in parts {
        mac.update(p);
    }
    let out = mac.finalize().into_bytes();
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&out);
    buf
}

/// Constant-time compare; a length mismatch is rejected outright (length is not a secret).
fn ct_eq(expected: &[u8; 32], got: &[u8]) -> bool {
    got.len() == expected.len() && bool::from(expected.ct_eq(got))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FFK: u64 = 0x1122_3344_5566_7788;
    const NOW: u64 = 1_700_000_000;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    const VK: [u8; 32] = [7u8; 32];

    fn secrets() -> AdminSecrets {
        let mut cfg = PatchConfig::placeholder();
        cfg.entry_id = 10;
        cfg.fast_fail_key = FFK;
        cfg.verify_key = VK;
        cfg.seal();
        AdminSecrets::from_patch_config_bytes(&cfg.to_bytes()).expect("secrets parse")
    }

    fn full_set_fields<'a>(mac: Option<&'a str>, ts: Option<&'a str>) -> Vec<&'a str> {
        let mut v = vec!["t1", "SET", "10315", "1", "app", "ab12", "com.example.demo"];
        if let Some(t) = ts {
            v.push(t);
        }
        if let Some(m) = mac {
            v.push(m);
        }
        v
    }

    fn mac_of(txn: &str, op: &str, ts: u64, args: &[&str]) -> String {
        let s = secrets();
        hex(&compute_mac(
            &s.mac_key(),
            &canonical_message(txn, op, ts, args),
        ))
    }

    const SET_ARGS: [&str; 5] = ["10315", "1", "app", "ab12", "com.example.demo"];

    #[test]
    fn derivation_and_mac_match_reference_vectors() {
        let s = secrets();
        let derived = derive_mac_key(&VK, FFK);
        let derived_hex = hex(derived.as_ref());
        assert_eq!(derived_hex, hex(s.mac_key().as_ref()));
        assert_eq!(
            derived_hex,
            "1fd2e2ba18f2dd75ac4076ba5915b607e139c05e194aab5d7752474aed97940e"
        );
        let mac = hex(&compute_mac(
            &s.mac_key(),
            &canonical_message("t1", "SET", NOW, &SET_ARGS),
        ));
        assert_eq!(
            mac,
            "357ffac21f9d3da8a4e594c8172301e4011aaa855e78c9a09fb1382a665af63a"
        );
        let del_mac = hex(&compute_mac(
            &s.mac_key(),
            &canonical_message("t1", "DEL", NOW, &["10315"]),
        ));
        assert_ne!(del_mac, mac);
    }

    #[test]
    fn canonical_message_has_no_trailing_separator() {
        assert_eq!(
            canonical_message("t", "DEL", NOW, &["7"]),
            format!("t|DEL|{NOW}|7")
        );
        assert_eq!(
            canonical_message("t", "SET", NOW, &[]),
            format!("t|SET|{NOW}")
        );
    }

    #[test]
    fn correct_mac_is_accepted() {
        let s = secrets();
        let mac = mac_of("t1", "SET", NOW, &SET_ARGS);
        assert_eq!(
            verify_request_at(Some(&s), "t1", "SET", NOW, NOW, &SET_ARGS, Some(&mac)),
            Ok(())
        );
        let del = mac_of("t2", "DEL", NOW, &["10315"]);
        assert_eq!(
            verify_request_at(Some(&s), "t2", "DEL", NOW, NOW, &["10315"], Some(&del)),
            Ok(())
        );
    }

    #[test]
    fn stale_or_future_timestamps_deny() {
        let s = secrets();
        let old_mac = mac_of("t1", "SET", 100, &SET_ARGS);
        assert_eq!(
            verify_request_at(Some(&s), "t1", "SET", 100, NOW, &SET_ARGS, Some(&old_mac)),
            Err(AdminAuthError::StaleTimestamp)
        );
        let future_mac = mac_of("t1", "SET", NOW + 1000, &SET_ARGS);
        assert_eq!(
            verify_request_at(
                Some(&s),
                "t1",
                "SET",
                NOW + 1000,
                NOW,
                &SET_ARGS,
                Some(&future_mac)
            ),
            Err(AdminAuthError::StaleTimestamp)
        );
    }

    #[test]
    fn parse_admin_request_at_requires_ts_and_valid_allowed() {
        let s = secrets();
        let mac = mac_of("t1", "SET", NOW, &SET_ARGS);
        let macf = format!("mac={mac}");
        let tsf = format!("ts={NOW}");
        let mut fields = vec!["t1", "SET"];
        fields.extend_from_slice(&SET_ARGS);
        fields.push(&tsf);
        fields.push(&macf);
        let req = parse_admin_request_at(Some(&s), &fields, NOW).expect("SET must pass");
        assert_eq!(req.ts, NOW);
        assert_eq!(req.txn, "t1");

        // Missing ts= is rejected.
        assert_eq!(
            parse_admin_request_at(Some(&s), &full_set_fields(Some(&macf), None), NOW),
            Err(AdminError::Auth(AdminAuthError::BadTs))
        );
        // Invalid allowed field (not "0" or "1") is rejected.
        let bad_args = ["10315", "true", "app", "ab12", "com.example.demo"];
        let mac_bad = mac_of("t2", "SET", NOW, &bad_args);
        let macbf = format!("mac={mac_bad}");
        let tsf = format!("ts={NOW}");
        let fields = [
            "t2",
            "SET",
            "10315",
            "true",
            "app",
            "ab12",
            "com.example.demo",
            &tsf,
            &macbf,
        ];
        assert_eq!(
            parse_admin_request_at(Some(&s), &fields, NOW),
            Err(AdminError::Args("bad allowed"))
        );
    }

    #[test]
    fn missing_secrets_always_denies() {
        let mac = mac_of("t1", "SET", NOW, &SET_ARGS);
        assert_eq!(
            verify_request_at(None, "t1", "SET", NOW, NOW, &SET_ARGS, Some(&mac)),
            Err(AdminAuthError::NoSecrets)
        );
        assert_eq!(
            verify_request_at(None, "t1", "SET", NOW, NOW, &SET_ARGS, None),
            Err(AdminAuthError::NoSecrets)
        );
    }

    #[test]
    fn missing_or_malformed_mac_denies() {
        let s = secrets();
        assert_eq!(
            verify_request_at(Some(&s), "t1", "SET", NOW, NOW, &SET_ARGS, None),
            Err(AdminAuthError::MissingMac)
        );
        for bad in ["", "zz", "0011", &"00".repeat(31), &"00".repeat(33)] {
            assert_eq!(
                verify_request_at(Some(&s), "t1", "SET", NOW, NOW, &SET_ARGS, Some(bad)),
                Err(AdminAuthError::BadMac),
                "must reject MAC: {bad}"
            );
        }
    }

    #[test]
    fn tampered_arguments_deny() {
        let s = secrets();
        let mac = mac_of("t1", "SET", NOW, &SET_ARGS);
        let other = ["10316", "1", "app", "ab12", "com.example.demo"];
        assert_eq!(
            verify_request_at(Some(&s), "t1", "SET", NOW, NOW, &other, Some(&mac)),
            Err(AdminAuthError::BadMac)
        );
        let flip = ["10315", "0", "app", "ab12", "com.example.demo"];
        assert_eq!(
            verify_request_at(Some(&s), "t1", "SET", NOW, NOW, &flip, Some(&mac)),
            Err(AdminAuthError::BadMac)
        );
        assert_eq!(
            verify_request_at(Some(&s), "t1", "DEL", NOW, NOW, &SET_ARGS, Some(&mac)),
            Err(AdminAuthError::BadMac)
        );
        assert_eq!(
            verify_request_at(Some(&s), "t9", "SET", NOW, NOW, &SET_ARGS, Some(&mac)),
            Err(AdminAuthError::BadMac)
        );
    }

    #[test]
    fn single_flipped_hex_digit_denies() {
        let s = secrets();
        let mac = mac_of("t1", "SET", NOW, &SET_ARGS);
        for i in 0..mac.len() {
            let mut bytes: Vec<u8> = mac.as_bytes().to_vec();
            bytes[i] = if bytes[i] == b'0' { b'1' } else { b'0' };
            let bad = String::from_utf8(bytes).unwrap();
            assert_eq!(
                verify_request_at(Some(&s), "t1", "SET", NOW, NOW, &SET_ARGS, Some(&bad)),
                Err(AdminAuthError::BadMac),
                "flipping bit {i} must be rejected"
            );
        }
    }

    #[test]
    fn foreign_fast_fail_key_cannot_sign() {
        let s = secrets();
        let mut cfg = PatchConfig::placeholder();
        cfg.fast_fail_key = FFK ^ 1;
        cfg.verify_key = VK;
        cfg.seal();
        let other = AdminSecrets::from_patch_config_bytes(&cfg.to_bytes()).unwrap();
        let mac = hex(&compute_mac(
            &other.mac_key(),
            &canonical_message("t1", "SET", NOW, &SET_ARGS),
        ));
        assert_eq!(
            verify_request_at(Some(&s), "t1", "SET", NOW, NOW, &SET_ARGS, Some(&mac)),
            Err(AdminAuthError::BadMac)
        );
    }

    #[test]
    fn foreign_verify_key_cannot_sign() {
        let s = secrets();
        let mut cfg = PatchConfig::placeholder();
        cfg.fast_fail_key = FFK;
        cfg.verify_key = [8u8; 32];
        cfg.seal();
        let other = AdminSecrets::from_patch_config_bytes(&cfg.to_bytes()).unwrap();
        let mac = hex(&compute_mac(
            &other.mac_key(),
            &canonical_message("t1", "SET", NOW, &SET_ARGS),
        ));
        assert_eq!(
            verify_request_at(Some(&s), "t1", "SET", NOW, NOW, &SET_ARGS, Some(&mac)),
            Err(AdminAuthError::BadMac)
        );
    }

    #[test]
    fn invalid_txn_and_op_deny_even_with_valid_mac() {
        let s = secrets();
        for bad in ["", "a|b", &"x".repeat(MAX_TXN_LEN + 1), "space txn", "a\"b"] {
            let mac = mac_of(bad, "SET", NOW, &SET_ARGS);
            assert_eq!(
                verify_request_at(Some(&s), bad, "SET", NOW, NOW, &SET_ARGS, Some(&mac)),
                Err(AdminAuthError::BadTxn),
                "must reject txn: {bad:?}"
            );
        }
        let mac = mac_of("t1", "WIPE", NOW, &[]);
        assert_eq!(
            verify_request_at(Some(&s), "t1", "WIPE", NOW, NOW, &[], Some(&mac)),
            Err(AdminAuthError::BadOp)
        );
    }

    #[test]
    fn valid_txn_accepts_expected_shapes() {
        for ok in [
            "t1",
            "20261210-161500",
            "txn_7f.a:b",
            &"x".repeat(MAX_TXN_LEN),
        ] {
            assert!(valid_txn(ok), "should accept txn: {ok:?}");
        }
    }

    #[test]
    fn auth_fields_are_extracted_and_duplicated_rejected() {
        let (rest, mac, ts) = split_auth_fields(&["t1", "ts=100", "SET", "mac=aa"]).unwrap();
        assert_eq!(rest, vec!["t1", "SET"]);
        assert_eq!(mac, Some("aa"));
        assert_eq!(ts, Some("100"));
        assert!(split_auth_fields(&["t1", "mac=aa", "mac=bb"]).is_none());
        assert!(split_auth_fields(&["t1", "ts=1", "ts=2"]).is_none());
    }

    #[test]
    fn receipts_have_the_agreed_shape() {
        assert_eq!(
            ok_receipt(10315, 3, "t-1"),
            "OK 10315 gen=3 txn=t-1".to_string()
        );
        assert_eq!(ADMIN_AUTH_ERR, "ERR admin_auth");
    }

    #[cfg(unix)]
    #[test]
    fn secrets_trust_rejects_missing_and_group_readable_files() {
        let missing = std::env::temp_dir().join("pr-secrets-missing-does-not-exist");
        let _ = std::fs::remove_file(&missing);
        assert!(super::check_secrets_trust(&missing).is_err());

        use std::os::unix::fs::PermissionsExt;
        let f = std::env::temp_dir().join(format!("pr-secrets-{}", std::process::id()));
        if let Some(parent) = f.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(super::check_secrets_trust(&f).is_err());
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn secrets_blob_validation_is_fail_closed() {
        let mut cfg = PatchConfig::placeholder();
        cfg.fast_fail_key = FFK;
        cfg.verify_key = [7u8; 32];
        cfg.seal();
        let good = cfg.to_bytes();
        assert!(AdminSecrets::from_patch_config_bytes(&good).is_ok());
        assert!(AdminSecrets::from_patch_config_bytes(&good[..511]).is_err());
        let mut tampered = good;
        tampered[0x20] ^= 0xff;
        assert!(AdminSecrets::from_patch_config_bytes(&tampered).is_err());
        let mut zero = PatchConfig::placeholder();
        zero.fast_fail_key = 0;
        zero.verify_key = [7u8; 32];
        zero.seal();
        assert!(AdminSecrets::from_patch_config_bytes(&zero.to_bytes()).is_err());
        let mut novk = PatchConfig::placeholder();
        novk.fast_fail_key = FFK;
        novk.seal();
        assert!(AdminSecrets::from_patch_config_bytes(&novk.to_bytes()).is_err());
    }
}
