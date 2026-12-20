// SPDX-License-Identifier: GPL-2.0-only
//! Core protocol for the authorization daemon: one-time challenge -> private-key signature -> entry-side verification.
//!
//! The private key lives only in daemon memory; the entry side needs only the embedded public
//! key to verify authorization, so obtaining the entry binary does not grant root.

#![deny(missing_docs)]

use pr_keys::{verify_signature, KeyMaterial};
use sha2::{Digest, Sha256};

/// Structured parsing and evaluation of the policy document.
pub mod identity;
pub mod late;
pub mod rules;
pub use rules::policy_allows;

/// Conservative read of the CLI ledgers (pending / journal / subject intents) before the derived
/// kernel allowlist is republished.
pub mod ledger;

/// Challenge-response authentication for `ADMIN` requests (key derived from `PatchConfig`).
pub mod admin_auth;

/// Protocol version.
pub const PROTOCOL_VERSION: u8 = 1;
/// AArch64 Linux `__NR_getsockopt` syscall number (`55` on AArch64 is `fchownat`).
pub const AARCH64_SYS_GETSOCKOPT: usize = 209;
/// Maximum allowed clock skew in milliseconds.
pub const MAX_SKEW_MS: u128 = 5_000;
/// Replay-window capacity.
pub const REPLAY_WINDOW: usize = 1024;

/// Authorization decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Allow execution.
    Allow,
    /// Deny execution (indistinguishable to the caller from having no root).
    Deny,
}

impl Decision {
    /// Wire-protocol string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
        }
    }
}

/// Challenge initiated by the entry binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// Requesting UID.
    pub uid: u32,
    /// Request timestamp (Unix milliseconds).
    pub ts_ms: u128,
    /// Caller nonce (16 bytes, hex-encoded).
    pub nonce_c: String,
    /// Argument digest (hex-encoded).
    pub argv_digest: String,
}

/// Canonical byte sequence to be signed: fixed field ordering avoids ambiguity.
pub fn canonical_bytes(c: &Challenge, nonce_s: &str, decision: Decision) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.push(PROTOCOL_VERSION);
    out.extend_from_slice(c.uid.to_be_bytes().as_slice());
    out.extend_from_slice(c.ts_ms.to_string().as_bytes());
    out.push(b'|');
    out.extend_from_slice(c.nonce_c.as_bytes());
    out.push(b'|');
    out.extend_from_slice(nonce_s.as_bytes());
    out.push(b'|');
    out.extend_from_slice(c.argv_digest.as_bytes());
    out.push(b'|');
    out.extend_from_slice(decision.as_str().as_bytes());
    out
}

/// Argument digest: hashes NUL-delimited argv with SHA-256 so only the digest is exposed.
pub fn argv_digest(args: &[String]) -> String {
    let mut hasher = Sha256::new();
    for a in args {
        hasher.update(a.as_bytes());
        hasher.update([0u8]);
    }
    let d = hasher.finalize();
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Daemon-side state: private key plus replay window.
pub struct Authorizer {
    key: KeyMaterial,
    seen: std::collections::VecDeque<String>,
}

impl Authorizer {
    /// Construct from derived key material.
    pub fn new(key: KeyMaterial) -> Self {
        Self {
            key,
            seen: std::collections::VecDeque::with_capacity(REPLAY_WINDOW),
        }
    }

    /// Public key (distributed to the entry binary / image).
    pub fn public_key(&self) -> Vec<u8> {
        self.key.public_key_bytes()
    }

    /// Handle a challenge: returns `(decision, server_nonce, signature)`.
    ///
    /// `now_ms` is passed in by the caller for deterministic offline testing; `allow` is the
    /// policy evaluation result.
    pub fn respond(
        &mut self,
        challenge: &Challenge,
        nonce_s: &str,
        now_ms: u128,
        allow: bool,
    ) -> (Decision, String, Vec<u8>) {
        // Time window -> replay table -> policy. Any failure denies the request, yet we still
        // sign the response so the entry side cannot distinguish denial reasons by signature presence.
        let skew_ok = now_ms.abs_diff(challenge.ts_ms) <= MAX_SKEW_MS;
        let replay = self.seen.iter().any(|n| n == &challenge.nonce_c);
        if !replay {
            if self.seen.len() == REPLAY_WINDOW {
                self.seen.pop_front();
            }
            self.seen.push_back(challenge.nonce_c.clone());
        }
        let decision = if skew_ok && !replay && allow {
            Decision::Allow
        } else {
            Decision::Deny
        };
        let sig = self
            .key
            .sign(&canonical_bytes(challenge, nonce_s, decision));
        (decision, nonce_s.to_string(), sig)
    }
}

/// Entry-side verification: public key + expected challenge + server response.
pub fn verify_response(
    public_key: &[u8],
    challenge: &Challenge,
    nonce_s: &str,
    decision: Decision,
    signature: &[u8],
) -> bool {
    verify_signature(
        public_key,
        &canonical_bytes(challenge, nonce_s, decision),
        signature,
    )
}

/// Generate a 16-byte random nonce (hex-encoded).
pub fn fresh_nonce() -> Result<String, String> {
    let mut buf = [0u8; 16];
    getrandom::getrandom(&mut buf).map_err(|e| format!("getrandom: {e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Entry-side client: sends a challenge to the daemon and verifies its signature.
///
/// Returns `Decision::Deny` on denial; any I/O or framing error is likewise treated as denial
/// so callers cannot distinguish failure causes or leak probing signals.
#[cfg(unix)]
pub fn request_authorization(
    socket: &std::path::Path,
    uid: u32,
    argv: &[String],
    public_key: &[u8],
) -> Decision {
    use std::io::{BufRead, BufReader, Read, Write};
    let Ok(mut stream) = std::os::unix::net::UnixStream::connect(socket) else {
        return Decision::Deny;
    };
    let Ok(nonce_c) = fresh_nonce() else {
        return Decision::Deny;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let digest = argv_digest(argv);
    let hello = format!(
        "HELLO {} {now} {nonce_c} {uid} {digest}\n",
        PROTOCOL_VERSION
    );
    if stream.write_all(hello.as_bytes()).is_err() {
        return Decision::Deny;
    }
    // End-to-end budget: the client must not wait forever on a wedged service, and a
    // hostile/broken peer must not be able to grow the reply without bound.
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(3)));
    let mut reader = BufReader::new(stream).take(4096);
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return Decision::Deny;
    }
    let fields: Vec<&str> = line.trim().split(' ').collect();
    if fields.len() != 5 || fields[0] != "AUTH" {
        return Decision::Deny;
    }
    let Ok(ts_ms) = fields[1].parse::<u128>() else {
        return Decision::Deny;
    };
    // Response timestamp must also fall within the skew window to prevent replaying stale replies.
    if now.abs_diff(ts_ms) > MAX_SKEW_MS {
        return Decision::Deny;
    }
    let decision = match fields[3] {
        "allow" => Decision::Allow,
        _ => Decision::Deny,
    };
    let Some(sig) = unhex(fields[4]) else {
        return Decision::Deny;
    };
    let challenge = Challenge {
        uid,
        ts_ms: now,
        nonce_c,
        argv_digest: digest,
    };
    if !verify_response(public_key, &challenge, fields[2], decision, &sig) {
        return Decision::Deny;
    }
    decision
}

#[cfg(not(unix))]
/// Non-Unix hosts have no Unix domain sockets: always deny.
pub fn request_authorization(
    _socket: &std::path::Path,
    _uid: u32,
    _argv: &[String],
    _public_key: &[u8],
) -> Decision {
    Decision::Deny
}

/// Debugging helper: returns the raw daemon response line (for device diagnostics only, not decisions).
#[cfg(unix)]
pub fn request_raw(socket: &std::path::Path, uid: u32, argv: &[String]) -> Option<String> {
    use std::io::{BufRead, BufReader, Write};
    let mut stream = std::os::unix::net::UnixStream::connect(socket).ok()?;
    let nonce_c = fresh_nonce().ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_millis();
    let digest = argv_digest(argv);
    let hello = format!(
        "HELLO {} {now} {nonce_c} {uid} {digest}\n",
        PROTOCOL_VERSION
    );
    stream.write_all(hello.as_bytes()).ok()?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    Some(line)
}

#[cfg(not(unix))]
/// Non-Unix host: no socket available, always returns `None`.
pub fn request_raw(_socket: &std::path::Path, _uid: u32, _argv: &[String]) -> Option<String> {
    None
}

/// Hex decoder (internal client helper).
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}
#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> KeyMaterial {
        let mut salt = [0u8; 32];
        for (i, b) in salt.iter_mut().enumerate() {
            *b = i as u8;
        }
        KeyMaterial::derive(b"owner", &salt).unwrap()
    }

    fn challenge(ts: u128, nonce: &str) -> Challenge {
        Challenge {
            uid: 10315,
            ts_ms: ts,
            nonce_c: nonce.to_string(),
            argv_digest: argv_digest(&["-c".into(), "id".into()]),
        }
    }

    #[test]
    fn allow_path_verifies() {
        let mut auth = Authorizer::new(key());
        let pk = auth.public_key();
        let c = challenge(1_000, "aaaa");
        let (d, ns, sig) = auth.respond(&c, "bbbb", 1_100, true);
        assert_eq!(d, Decision::Allow);
        assert!(verify_response(&pk, &c, &ns, d, &sig));
    }

    #[test]
    fn replay_is_denied_and_still_signed() {
        let mut auth = Authorizer::new(key());
        let pk = auth.public_key();
        let c = challenge(2_000, "cccc");
        let (d1, _, _) = auth.respond(&c, "n1", 2_000, true);
        assert_eq!(d1, Decision::Allow);
        let (d2, ns2, sig2) = auth.respond(&c, "n2", 2_000, true);
        assert_eq!(d2, Decision::Deny);
        assert!(verify_response(&pk, &c, &ns2, d2, &sig2));
    }

    #[test]
    fn stale_timestamp_is_denied() {
        let mut auth = Authorizer::new(key());
        let pk = auth.public_key();
        let c = challenge(1_000, "dddd");
        let (d, ns, sig) = auth.respond(&c, "n", 1_000 + MAX_SKEW_MS + 1, true);
        assert_eq!(d, Decision::Deny);
        assert!(verify_response(&pk, &c, &ns, d, &sig));
    }

    #[test]
    fn policy_deny_is_signed_but_not_allow() {
        let mut auth = Authorizer::new(key());
        let pk = auth.public_key();
        let c = challenge(5_000, "eeee");
        let (d, ns, sig) = auth.respond(&c, "n", 5_000, false);
        assert_eq!(d, Decision::Deny);
        assert!(verify_response(&pk, &c, &ns, d, &sig));
    }

    #[test]
    fn foreign_key_cannot_forge() {
        let mut auth = Authorizer::new(key());
        let mut salt = [7u8; 32];
        salt[0] = 9;
        let other = KeyMaterial::derive(b"attacker", &salt).unwrap();
        let c = challenge(7_000, "ffff");
        let (d, ns, sig) = auth.respond(&c, "n", 7_000, true);
        assert!(!verify_response(
            &other.public_key_bytes(),
            &c,
            &ns,
            d,
            &sig
        ));
    }

    #[test]
    fn tampered_decision_breaks_signature() {
        let mut auth = Authorizer::new(key());
        let pk = auth.public_key();
        let c = challenge(9_000, "1111");
        let (d, ns, sig) = auth.respond(&c, "n", 9_000, false);
        // Flipping deny to allow must fail signature verification.
        assert!(!verify_response(&pk, &c, &ns, Decision::Allow, &sig));
        assert!(verify_response(&pk, &c, &ns, d, &sig));
    }
}

// `policy_allows` is now provided by the `rules` module: structured parsing, formatting-independent.

#[cfg(test)]
mod policy_tests {
    use super::policy_allows;

    #[test]
    fn allows_exact_uid_only() {
        let raw = r#"[{"uid":1031,"package":"a","allowed":true,"sig_certs":"ab12"}]"#;
        assert!(policy_allows(raw, 1031));
        // Same prefix but different UID: must deny (legacy parser erroneously allowed this).
        assert!(!policy_allows(raw, 103));
        assert!(!policy_allows(raw, 10310));
    }

    #[test]
    fn requires_identity_binding() {
        // Has signing certificate set: allow.
        let bound = r#"[{"uid":10315,"package":"a","allowed":true,"sig_certs":"ab12"}]"#;
        assert!(policy_allows(bound, 10315));
        // Only `allowed` with no identity field: deny (legacy parser allowed this).
        let bare = r#"[{"uid":10315,"package":"a","allowed":true}]"#;
        assert!(!policy_allows(bare, 10315));
        // Empty signing certificate string does not count as bound.
        let empty = r#"[{"uid":10315,"package":"a","allowed":true,"sig_certs":""}]"#;
        assert!(!policy_allows(empty, 10315));
        // Explicitly registered platform subject: allow.
        let sys = r#"[{"uid":2000,"package":"s","allowed":true,"kind":"system"}]"#;
        assert!(policy_allows(sys, 2000));
    }

    #[test]
    fn denies_when_allowed_false_or_missing() {
        let denied = r#"[{"uid":2000,"package":"s","allowed":false,"sig_certs":"ab"}]"#;
        assert!(!policy_allows(denied, 2000));
        let empty = "[]";
        assert!(!policy_allows(empty, 2000));
    }

    #[test]
    fn allowed_must_be_in_same_object() {
        let raw = r#"[{"uid":5,"package":"x","allowed":false,"sig_certs":"ab"},{"uid":6,"package":"x","allowed":true,"sig_certs":"ab"}]"#;
        assert!(!policy_allows(raw, 5));
        assert!(policy_allows(raw, 6));
    }

    #[test]
    fn aarch64_getsockopt_syscall_number_is_209() {
        assert_eq!(super::AARCH64_SYS_GETSOCKOPT, 209);
    }
}
