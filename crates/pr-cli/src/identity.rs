// SPDX-License-Identifier: GPL-2.0-only
//! App identity verification: confirms that `(user, package, current UID, full signing certificate set)`
//! match the authorization snapshot before replaying a grant.
//
//! Background: `policy.json` records the package name and UID at authorization time. Uninstall/reinstall,
//! UID reuse, shared UIDs, or signature rotation can cause a historical rule to apply to a different app
//! currently occupying that UID. Replay must therefore verify identity first, **failing closed whenever
//! identity cannot be confirmed**, and let the caller prompt the user to re-authorize.
//
//! Unified criteria across both sides:
//! - User (`--user`), package name, and current UID;
//! - Shared UIDs are always rejected (grant granularity is per-UID and cannot be restricted to one package);
//! - Full signing certificate set (SHA-256 of each certificate, sorted and comma-joined);
//! - Any prior signature rotation is always rejected.

use std::process::Command;

/// Snapshot of a package's current identity on the system.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PackageIdentity {
    pub user_id: u32,
    pub uid: u32,
    /// All package names sharing this UID (used to detect shared UIDs).
    pub packages: Vec<String>,
    /// Current signature tokens (`signatures:[...]` from `cmd package dump`), sorted with empties removed.
    pub sig_tokens: Vec<String>,
    /// SHA-256 digests of the current full signing certificate set (sorted and deduplicated).
    pub sig_certs: Vec<String>,
    /// Historical signature tokens; non-empty indicates a signature rotation has occurred.
    pub past_sig_tokens: Vec<String>,
}

impl PackageIdentity {
    pub fn sig_key(&self) -> String {
        self.sig_tokens.join(",")
    }

    pub fn certs_key(&self) -> String {
        self.sig_certs.join(",")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    /// Package is not installed for this user.
    NotInstalled,
    /// Package exists, but its current UID differs from the authorized UID (reinstall or UID reuse).
    UidMismatch { expected: u32, actual: u32 },
    /// Multiple packages share this UID; grant granularity is per-UID and cannot be restricted to one package.
    SharedUid { packages: Vec<String> },
    /// The rule does not record a signing certificate set, so identity cannot be confirmed.
    SignatureUnrecorded,
    /// Current signature differs from the authorized signature.
    SignatureChanged { expected: String, actual: String },
    /// Signature rotation occurred; re-authorization is required.
    Rotated,
    /// Unable to obtain the current certificate set.
    CertsUnavailable(String),
    /// The probe itself failed (command unavailable, unparseable output, etc.).
    Probe(String),
}

impl IdentityError {
    pub fn reason(&self) -> &'static str {
        match self {
            IdentityError::NotInstalled => "not_installed",
            IdentityError::UidMismatch { .. } => "uid_mismatch",
            IdentityError::SharedUid { .. } => "shared_uid",
            IdentityError::SignatureUnrecorded => "signature_unrecorded",
            IdentityError::SignatureChanged { .. } => "signature_changed",
            IdentityError::Rotated => "signature_rotated",
            IdentityError::CertsUnavailable(_) => "certs_unavailable",
            IdentityError::Probe(_) => "probe_failed",
        }
    }
}

/// Identity lookup backend; extracted as a trait so host-side unit tests can cover failure modes with a fake.
pub trait IdentityOracle {
    fn lookup(&self, user_id: u32, package: &str) -> Result<PackageIdentity, IdentityError>;
}

/// On-device implementation: invokes Android's `cmd package` CLI and reads the certificate set from the APK Signing Block.
#[derive(Debug, Clone)]
pub struct CmdPackageOracle {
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
    fn run_program(program: &str, args: &[&str]) -> Result<String, IdentityError> {
        let out = Command::new(program)
            .args(args)
            .output()
            .map_err(|e| IdentityError::Probe(format!("{program} {}: {e}", args.join(" "))))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let detail = if stderr.is_empty() {
                format!(
                    "{program} {} exited with {:?}",
                    args.join(" "),
                    out.status.code()
                )
            } else {
                format!(
                    "{program} {} exited with {:?}: {stderr}",
                    args.join(" "),
                    out.status.code()
                )
            };
            return Err(IdentityError::Probe(detail));
        }
        String::from_utf8(out.stdout)
            .map_err(|e| IdentityError::Probe(format!("non-utf8 output: {e}")))
    }

    fn run(&self, args: &[&str]) -> Result<String, IdentityError> {
        match Self::run_program(&self.program, args) {
            Ok(out) => Ok(out),
            Err(e) => {
                if self.program == "/system/bin/cmd" {
                    if let IdentityError::Probe(msg) = &e {
                        if msg.contains("No such file") || msg.contains("not found") {
                            return Self::run_program("cmd", args);
                        }
                    }
                }
                Err(e)
            }
        }
    }
}

impl IdentityOracle for CmdPackageOracle {
    fn lookup(&self, user_id: u32, package: &str) -> Result<PackageIdentity, IdentityError> {
        let user = user_id.to_string();
        let listing = self
            .run(&["package", "list", "packages", "-U", "--user", &user])
            .or_else(|_| {
                Self::run_program(
                    "/system/bin/pm",
                    &["list", "packages", "-U", "--user", &user],
                )
            })?;
        let pairs = parse_uid_map(&listing);
        let uid = pairs
            .iter()
            .find(|(p, _)| p == package)
            .map(|(_, u)| *u)
            .ok_or(IdentityError::NotInstalled)?;
        let mut packages: Vec<String> = pairs
            .iter()
            .filter(|(_, u)| *u == uid)
            .map(|(p, _)| p.clone())
            .collect();
        packages.sort();
        let dump = self.run(&["package", "dump", package])?;
        let (sig_tokens, past_sig_tokens) = parse_signatures(&dump)
            .ok_or_else(|| IdentityError::Probe("signatures line not found".into()))?;
        // Certificate set comes from the APK Signing Block; fail explicitly without fallback if unavailable.
        let path_out = self
            .run(&["package", "path", package])
            .or_else(|_| Self::run_program("/system/bin/pm", &["path", package]))?;
        let apk = parse_package_path(&path_out)
            .ok_or_else(|| IdentityError::CertsUnavailable("package path not found".into()))?;
        let sig_certs = crate::apk_sig::cert_digests(std::path::Path::new(&apk))
            .map_err(IdentityError::CertsUnavailable)?;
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

/// Parses a `package:<pkg> uid:<n>` listing and returns all `(package_name, uid)` pairs.
pub fn parse_uid_map(listing: &str) -> Vec<(String, u32)> {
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

#[cfg(test)]
pub fn parse_uid(listing: &str, package: &str) -> Option<u32> {
    parse_uid_map(listing)
        .into_iter()
        .find(|(p, _)| p == package)
        .map(|(_, u)| u)
}

/// Parses `package:/path/to/base.apk` output and returns the first path.
pub fn parse_package_path(out: &str) -> Option<String> {
    out.lines()
        .map(|l| l.trim())
        .find_map(|l| l.strip_prefix("package:").map(|p| p.trim().to_string()))
        .filter(|p| !p.is_empty())
}

/// Parses `signatures=PackageSignatures{... signatures:[a,b], past signatures:[c]}`.
pub fn parse_signatures(dump: &str) -> Option<(Vec<String>, Vec<String>)> {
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

/// Verifies a policy rule against the current identity; returns an error on any uncertainty (caller must fail closed).
pub fn verify(
    oracle: &dyn IdentityOracle,
    user_id: u32,
    package: &str,
    expected_uid: u32,
    recorded_sig_token: Option<&str>,
    recorded_sig_certs: Option<&str>,
) -> Result<PackageIdentity, IdentityError> {
    let identity = oracle.lookup(user_id, package)?;
    if identity.uid != expected_uid {
        return Err(IdentityError::UidMismatch {
            expected: expected_uid,
            actual: identity.uid,
        });
    }
    if identity.packages.len() > 1 {
        return Err(IdentityError::SharedUid {
            packages: identity.packages.clone(),
        });
    }
    if !identity.past_sig_tokens.is_empty() {
        return Err(IdentityError::Rotated);
    }
    let Some(recorded) = recorded_sig_certs else {
        return Err(IdentityError::SignatureUnrecorded);
    };
    if identity.certs_key() != recorded {
        return Err(IdentityError::SignatureChanged {
            expected: recorded.to_string(),
            actual: identity.certs_key(),
        });
    }
    // When certificate sets match, tokens should also match; if the rule recorded a token, perform a defensive check.
    if let Some(token) = recorded_sig_token {
        if identity.sig_key() != token {
            return Err(IdentityError::SignatureChanged {
                expected: token.to_string(),
                actual: identity.sig_key(),
            });
        }
    }
    Ok(identity)
}

/// Fake backend for host-side unit tests.
#[cfg(test)]
#[derive(Debug, Default, Clone)]
pub struct FakeOracle {
    pub entries: Vec<(u32, String, PackageIdentity)>,
    pub fail: Option<IdentityError>,
}

#[cfg(test)]
impl IdentityOracle for FakeOracle {
    fn lookup(&self, user_id: u32, package: &str) -> Result<PackageIdentity, IdentityError> {
        if let Some(err) = &self.fail {
            return Err(err.clone());
        }
        self.entries
            .iter()
            .find(|(u, p, _)| *u == user_id && p == package)
            .map(|(_, _, id)| id.clone())
            .ok_or(IdentityError::NotInstalled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ident(uid: u32, pkg: &str, token: &str, certs: &str) -> PackageIdentity {
        PackageIdentity {
            user_id: 0,
            uid,
            packages: vec![pkg.into()],
            sig_tokens: vec![token.into()],
            sig_certs: certs.split(',').map(|s| s.to_string()).collect(),
            past_sig_tokens: vec![],
        }
    }

    fn oracle(identity: PackageIdentity, pkg: &str) -> FakeOracle {
        FakeOracle {
            entries: vec![(0, pkg.into(), identity)],
            fail: None,
        }
    }

    #[test]
    fn parse_uid_map_collects_all_packages() {
        let listing = "package:com.a uid:10001\npackage:com.b uid:10001\npackage:com.c uid:10002\n";
        let map = parse_uid_map(listing);
        assert_eq!(map.len(), 3);
        assert_eq!(parse_uid(listing, "com.c"), Some(10002));
        assert_eq!(parse_uid(listing, "com.z"), None);
    }

    #[test]
    fn parse_signatures_reads_current_and_past() {
        let dump = "  signatures=PackageSignatures{e32fb67 version:2, signatures:[20d3b56b], past signatures:[]}";
        let (cur, past) = parse_signatures(dump).unwrap();
        assert_eq!(cur, vec!["20d3b56b".to_string()]);
        assert!(past.is_empty());
    }

    #[test]
    fn parse_package_path_takes_first() {
        assert_eq!(
            parse_package_path("package:/data/app/base.apk\npackage:/data/app/split.apk\n"),
            Some("/data/app/base.apk".to_string())
        );
        assert_eq!(parse_package_path("nothing"), None);
    }

    #[test]
    fn verify_accepts_matching_identity() {
        let o = oracle(ident(10001, "com.a", "aa", "c1,c2"), "com.a");
        assert!(verify(&o, 0, "com.a", 10001, Some("aa"), Some("c1,c2")).is_ok());
    }

    #[test]
    fn verify_rejects_uid_reuse() {
        let o = oracle(ident(10099, "com.a", "aa", "c1"), "com.a");
        assert_eq!(
            verify(&o, 0, "com.a", 10001, Some("aa"), Some("c1"))
                .unwrap_err()
                .reason(),
            "uid_mismatch"
        );
    }

    #[test]
    fn verify_rejects_shared_uid() {
        let mut id = ident(10001, "com.a", "aa", "c1");
        id.packages = vec!["com.a".into(), "com.b".into()];
        let o = oracle(id, "com.a");
        assert_eq!(
            verify(&o, 0, "com.a", 10001, Some("aa"), Some("c1"))
                .unwrap_err()
                .reason(),
            "shared_uid"
        );
    }

    #[test]
    fn verify_rejects_missing_package() {
        let o = FakeOracle::default();
        assert_eq!(
            verify(&o, 0, "com.a", 10001, None, Some("c1")).unwrap_err(),
            IdentityError::NotInstalled
        );
    }

    #[test]
    fn verify_rejects_unrecorded_signature() {
        let o = oracle(ident(10001, "com.a", "aa", "c1"), "com.a");
        assert_eq!(
            verify(&o, 0, "com.a", 10001, None, None).unwrap_err(),
            IdentityError::SignatureUnrecorded
        );
    }

    #[test]
    fn verify_rejects_changed_certificate_set() {
        let o = oracle(ident(10001, "com.a", "aa", "c1,c2"), "com.a");
        assert_eq!(
            verify(&o, 0, "com.a", 10001, Some("aa"), Some("c1"))
                .unwrap_err()
                .reason(),
            "signature_changed"
        );
    }

    #[test]
    fn verify_rejects_rotated_signature() {
        let mut id = ident(10001, "com.a", "aa", "c1");
        id.past_sig_tokens = vec!["cc".into()];
        let o = oracle(id, "com.a");
        assert_eq!(
            verify(&o, 0, "com.a", 10001, Some("aa"), Some("c1")).unwrap_err(),
            IdentityError::Rotated
        );
    }

    #[test]
    fn verify_rejects_token_mismatch_even_with_same_certs() {
        let o = oracle(ident(10001, "com.a", "bb", "c1"), "com.a");
        assert_eq!(
            verify(&o, 0, "com.a", 10001, Some("aa"), Some("c1"))
                .unwrap_err()
                .reason(),
            "signature_changed"
        );
    }
}
