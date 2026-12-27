// SPDX-License-Identifier: GPL-2.0-only
//! Decode policy documents with `serde_json`, then validate the wire contract.
//!
//! Manager writes indented JSON. Structural decoding makes indentation and
//! field order irrelevant, unlike the old substring-based matching.
//! Successful decoding does not establish a caller's identity or approval.
//!
//! Coordinate changes to this contract with CLI and Manager:
//! - The top-level value is an array of rule objects.
//! - Each rule requires a nonzero `u32` UID, a nonempty package without control characters, and a boolean decision.
//! - Identity fields are optional; unknown extension fields are ignored.
//! - `txn` is an optional, strictly validated transaction id (1..=64 bytes of `A-Za-z0-9._:-`)
//!   written by `ADMIN`; it never influences the verdict.
//! - Duplicate UIDs invalidate the entire document, even if the decisions agree.
//! - The parser admits at most 256 KiB and 4,096 rules.

use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Maximum encoded document size accepted by the parser.
pub const MAX_DOC_BYTES: usize = 256 * 1024;
/// Maximum number of rules accepted in one document.
pub const MAX_RULES: usize = 4096;

/// Recognized wire fields. Unknown fields are ignored.
#[derive(Debug, Deserialize)]
struct RuleWire {
    uid: u64,
    package: String,
    allowed: bool,
    #[serde(default)]
    sig_certs: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    sig_sha256: Option<String>,
    #[serde(default)]
    sig_token: Option<String>,
    #[serde(default)]
    user_id: Option<u32>,
    #[serde(default)]
    txn: Option<String>,
}

/// The part of a decoded rule used by the daemon's policy lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleView {
    /// Subject UID, matched exactly.
    pub uid: u32,
    /// Package name recorded at authorization time.
    pub package: String,
    /// Whether the stored rule permits the subject.
    pub allowed: bool,
    /// Recorded certificate set, if provided by the writer.
    pub sig_certs: Option<String>,
    /// Recorded legacy signature token, if provided by the writer.
    pub sig_token: Option<String>,
    /// Android user ID recorded at authorization time, if provided.
    pub user_id: Option<u32>,
    /// Subject category: `app` or `system`.
    pub kind: String,
    /// Transaction id recorded by the `ADMIN` mutation that produced this rule, if any.
    ///
    /// Observability only: it is echoed back to `ADMIN` callers and kept as the cache's
    /// `last_txn`, but it never affects whether the subject is allowed.
    pub txn: Option<String>,
}

impl RuleView {
    /// Tests for an identity field or a platform label; live package verification runs in `identity`.
    pub fn identity_bound(&self) -> bool {
        match &self.sig_certs {
            Some(c) => !c.is_empty(),
            None => self.kind == "system" && self.uid < 10_000,
        }
    }
}

/// Decodes the document and validates fields and UID uniqueness.
pub fn parse_policy(raw: &str) -> Result<Vec<RuleView>, String> {
    if raw.len() > MAX_DOC_BYTES {
        return Err(format!("policy document too large: {} bytes", raw.len()));
    }
    let wire: Vec<RuleWire> =
        serde_json::from_str(raw).map_err(|e| format!("policy json invalid: {e}"))?;
    if wire.len() > MAX_RULES {
        return Err(format!("too many rules: {}", wire.len()));
    }
    let mut seen: Vec<(u32, bool)> = Vec::with_capacity(wire.len());
    let mut out = Vec::with_capacity(wire.len());
    for w in wire {
        let uid = u32::try_from(w.uid).map_err(|_| format!("uid out of range: {}", w.uid))?;
        if uid == 0 {
            return Err("uid 0 cannot be authorized".into());
        }
        if w.package.is_empty() || w.package.chars().any(|c| c.is_control()) {
            return Err(format!("invalid package for uid {uid}"));
        }
        let kind = w.kind.unwrap_or_else(|| "app".to_string());
        if kind != "app" && kind != "system" {
            return Err(format!("unknown subject kind '{kind}' for uid {uid}"));
        }
        // Do not pick one spelling when current and legacy fields disagree.
        let legacy = w.sig_sha256.clone();
        if let (Some(a), Some(b)) = (&w.sig_certs, &legacy) {
            if a != b {
                return Err(format!("conflicting signature fields for uid {uid}"));
            }
        }
        // A malformed transaction id is a document defect: reject rather than silently drop it,
        // so a writer cannot believe a commit was recorded when it was not.
        if let Some(txn) = &w.txn {
            if !crate::admin_auth::valid_txn(txn) {
                return Err(format!("invalid txn for uid {uid}"));
            }
        }
        if let Some((_, prev_allowed)) = seen.iter().find(|(u, _)| *u == uid) {
            return Err(if *prev_allowed == w.allowed {
                format!("duplicate rule for uid {uid}")
            } else {
                format!("conflicting rules for uid {uid}")
            });
        }
        seen.push((uid, w.allowed));
        out.push(RuleView {
            uid,
            package: w.package,
            allowed: w.allowed,
            sig_certs: w.sig_certs.or(legacy),
            sig_token: w.sig_token,
            user_id: w.user_id,
            kind,
            txn: w.txn,
        });
    }
    Ok(out)
}

/// Checks the stored decision for an exact UID and the required identity marker.
///
/// Invalid documents, duplicate rules and conflicts do not permit a request.
pub fn policy_allows(raw: &str, uid: u32) -> bool {
    match parse_policy(raw) {
        Ok(rules) => rules
            .iter()
            .any(|r| r.uid == uid && r.allowed && r.identity_bound()),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_policy, policy_allows, MAX_DOC_BYTES};

    const COMPACT: &str = r#"[{"uid":10315,"package":"a","allowed":true,"sig_certs":"ab12"}]"#;
    /// Handwritten fixture matching Manager's indented JSON layout.
    const MANAGER_STYLE: &str = "[\n  {\n    \"uid\": 10315,\n    \"package\": \"com.example.demo\",\n    \"allowed\": true,\n    \"caps_mask\": 2199023255551,\n    \"updated_at\": 1796800000,\n    \"user_id\": 0,\n    \"sig_token\": \"tok\",\n    \"sig_certs\": \"ab12\"\n  }\n]";
    const REORDERED: &str = r#"[{"allowed":true,"sig_certs":"ab12","uid":10315,"package":"a"}]"#;

    #[test]
    fn layout_does_not_change_the_verdict() {
        assert!(policy_allows(COMPACT, 10315));
        assert!(
            policy_allows(MANAGER_STYLE, 10315),
            "Manager-indented format must be accepted too"
        );
        assert!(policy_allows(REORDERED, 10315));
    }

    #[test]
    fn exact_uid_only() {
        assert!(!policy_allows(COMPACT, 103));
        assert!(!policy_allows(COMPACT, 10310));
        assert!(!policy_allows(COMPACT, 103150));
    }

    #[test]
    fn identity_binding_required() {
        let bare = r#"[{"uid":10315,"package":"a","allowed":true}]"#;
        assert!(!policy_allows(bare, 10315));
        let empty = r#"[{"uid":10315,"package":"a","allowed":true,"sig_certs":""}]"#;
        assert!(!policy_allows(empty, 10315));
        let sys = r#"[{"uid":2000,"package":"s","allowed":true,"kind":"system"}]"#;
        assert!(policy_allows(sys, 2000));
    }

    #[test]
    fn corrupt_documents_are_denied() {
        for bad in [
            "",
            "[",
            "[{\"uid\":10315,\"package\":\"a\",\"allowed\":true}] trailing",
            r#"[{"uid":10315,"package":"a","allowed":"yes"}]"#,
            r#"[{"uid":"10315","package":"a","allowed":true}]"#,
            r#"[{"uid":10315,"allowed":true}]"#,
            r#"[{"uid":0,"package":"a","allowed":true,"sig_certs":"ab"}]"#,
            r#"[{"uid":10315,"package":"","allowed":true,"sig_certs":"ab"}]"#,
            r#"[{"uid":10315,"package":"a","allowed":true,"kind":"admin"}]"#,
            r#"[{"uid":10315,"uid":10316,"package":"a","allowed":true,"sig_certs":"ab"}]"#,
        ] {
            assert!(!policy_allows(bad, 10315), "must deny: {bad}");
        }
    }

    #[test]
    fn duplicate_and_conflicting_rules_are_denied() {
        let dup = r#"[{"uid":10315,"package":"a","allowed":true,"sig_certs":"ab"},
                     {"uid":10315,"package":"a","allowed":true,"sig_certs":"ab"}]"#;
        assert!(parse_policy(dup).is_err());
        let conflict = r#"[{"uid":10315,"package":"a","allowed":true,"sig_certs":"ab"},
                           {"uid":10315,"package":"a","allowed":false}]"#;
        assert!(parse_policy(conflict).is_err());
        assert!(!policy_allows(conflict, 10315));
    }

    #[test]
    fn oversized_document_is_denied() {
        let mut big = String::from("[");
        while big.len() <= MAX_DOC_BYTES {
            big.push_str(r#"{"uid":1,"package":"a","allowed":false},"#);
        }
        big.push(']');
        assert!(parse_policy(&big).is_err());
    }

    #[test]
    fn conflicting_legacy_signature_fields_are_denied() {
        let bad =
            r#"[{"uid":10315,"package":"a","allowed":true,"sig_certs":"aa","sig_sha256":"bb"}]"#;
        assert!(parse_policy(bad).is_err());
        let same =
            r#"[{"uid":10315,"package":"a","allowed":true,"sig_certs":"aa","sig_sha256":"aa"}]"#;
        assert!(policy_allows(same, 10315));
    }

    #[test]
    fn unknown_extension_fields_are_ignored() {
        let extra = r#"[{"uid":10315,"package":"a","allowed":true,"sig_certs":"ab","replay_state":"applied","meta":{"a":[1,2]}}]"#;
        assert!(policy_allows(extra, 10315));
    }

    #[test]
    fn txn_is_carried_but_never_changes_the_verdict() {
        let with_txn =
            r#"[{"uid":10315,"package":"a","allowed":true,"sig_certs":"ab12","txn":"t-1.a:b"}]"#;
        let rules = parse_policy(with_txn).expect("a document with txn must parse");
        assert_eq!(rules[0].txn.as_deref(), Some("t-1.a:b"));
        assert!(policy_allows(with_txn, 10315));
        // Receipt fields do not change the rejection verdict.
        let denied =
            r#"[{"uid":10315,"package":"a","allowed":false,"sig_certs":"ab12","txn":"t2"}]"#;
        assert!(!policy_allows(denied, 10315));
        // An older document without txn is still valid.
        let legacy = parse_policy(COMPACT).unwrap();
        assert_eq!(legacy[0].txn, None);
    }

    #[test]
    fn malformed_txn_invalidates_the_document() {
        for bad in [
            r#"[{"uid":10315,"package":"a","allowed":true,"sig_certs":"ab","txn":""}]"#,
            r#"[{"uid":10315,"package":"a","allowed":true,"sig_certs":"ab","txn":"a|b"}]"#,
            r#"[{"uid":10315,"package":"a","allowed":true,"sig_certs":"ab","txn":"a b"}]"#,
            r#"[{"uid":10315,"package":"a","allowed":true,"sig_certs":"ab","txn":5}]"#,
        ] {
            assert!(parse_policy(bad).is_err(), "must reject: {bad}");
        }
        let too_long = format!(
            r#"[{{"uid":10315,"package":"a","allowed":true,"sig_certs":"ab","txn":"{}"}}]"#,
            "x".repeat(crate::admin_auth::MAX_TXN_LEN + 1)
        );
        assert!(parse_policy(&too_long).is_err());
    }
}

/// File name of the derived kernel allowlist that lives beside the policy document.
///
/// The kernel boot replay reads this file, and it is a pure function of the policy document, so
/// the daemon must rewrite it as part of every commit.
pub const ALLOW_UIDS_FILE: &str = "allow.uids";

/// Path of the derived kernel replay allowlist belonging to `policy_path`.
pub fn allow_uids_path(policy_path: &Path) -> PathBuf {
    policy_path.with_file_name(ALLOW_UIDS_FILE)
}

/// Header every derived table carries: `#pr-table v1 gen=<n>`.
///
/// The kernel refuses to replay a table without it, which is what keeps a file written by an older
/// build, by hand, or by a half-finished migration from restoring an authorization. Same string as
/// `pr-cli::subject_txn::TABLE_HEADER`.
pub const ALLOW_UIDS_HEADER: &str = "#pr-table v1";

/// Renders the boot-replay allowlist body, header included.
///
/// Same contract as the CLI renderer: only `allowed` rules survive, `uid 0` is dropped (the kernel
/// rejects it anyway), and the result is sorted plus deduplicated so identical policy state always
/// renders identical bytes. The first line names the generation the set belongs to.
pub fn render_allow_uids(gen: u64, rules: &[RuleView]) -> String {
    render_allow_uids_excluding(gen, rules, &BTreeSet::new())
}

/// Renders the allowlist with a set of UIDs subtracted.
///
/// `excluded` carries the conservative side of an unresolved CLI ledger record: a UID the writer has
/// not confirmed must not appear in a table the kernel replays at boot.
pub fn render_allow_uids_excluding(
    gen: u64,
    rules: &[RuleView],
    excluded: &BTreeSet<u32>,
) -> String {
    let mut uids: Vec<u32> = rules
        .iter()
        .filter(|r| r.allowed && r.uid != 0 && !excluded.contains(&r.uid))
        .map(|r| r.uid)
        .collect();
    uids.sort_unstable();
    uids.dedup();
    let mut out = format!("{ALLOW_UIDS_HEADER} gen={gen}\n");
    for uid in uids {
        out.push_str(&uid.to_string());
        out.push('\n');
    }
    out
}

/// Parses the generation out of a rendered table's header.
///
/// `None` means the text carries no well-formed `#pr-table v1 gen=<n>` first line: an older writer,
/// a hand edit, or an empty file.
pub fn allow_uids_header_gen(text: &str) -> Option<u64> {
    let first = text.lines().next()?.trim();
    let rest = first.strip_prefix(ALLOW_UIDS_HEADER)?;
    if !rest.is_empty() && !rest.starts_with(' ') {
        return None;
    }
    let mut gen = None;
    for field in rest.split_whitespace() {
        // The header is fixed: an unknown field means this is not a v1 header this build wrote.
        let value = field.strip_prefix("gen=")?;
        gen = Some(value.parse::<u64>().ok()?);
    }
    gen
}

/// Publishes the derived allowlist atomically (same-directory temp file + fsync + rename + dir
/// fsync, 0600), then reads the bytes back to prove the table matches the document.
///
/// Failure is always returned: a stale or torn table would make the next boot replay grants the
/// policy document no longer authorizes, so the write and its read-back both gate success.
pub fn save_allow_uids(policy_path: &Path, gen: u64, rules: &[RuleView]) -> Result<(), String> {
    save_allow_uids_excluding(policy_path, gen, rules, &BTreeSet::new())
}

/// Publishes the allowlist with `excluded` subtracted (see [`render_allow_uids_excluding`]).
pub fn save_allow_uids_excluding(
    policy_path: &Path,
    gen: u64,
    rules: &[RuleView],
    excluded: &BTreeSet<u32>,
) -> Result<(), String> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let path = allow_uids_path(policy_path);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| format!("allowlist directory: {e}"))?;
    let body = render_allow_uids_excluding(gen, rules, excluded);
    let (tmp, mut file) = loop {
        let seq = SERIAL.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".pr-allow-{}-{seq}.tmp", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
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
        std::fs::rename(&tmp, &path)?;
        // Persist the rename, not just the file contents: after a crash the directory entry must
        // name the new table, otherwise the kernel replays an older grant set. This is the same
        // discipline as `pr-cli`'s allowlist writer and the daemon's own `policy.json` commit; a
        // rename that cannot be made durable is reported rather than silently trusted.
        #[cfg(unix)]
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return result.map_err(|e| format!("publish allowlist: {e}"));
    }
    // "Renamed" does not prove the bytes the kernel will read, so read back and compare - the same
    // contract `pr-cli` enforces. A short read (ENOSPC, torn write, foreign writer) must fail the
    // publish, not publish a table that silently differs from the document that authorized it.
    let read_back =
        std::fs::read_to_string(&path).map_err(|e| format!("read back {}: {e}", path.display()))?;
    if read_back != body {
        return Err(format!(
            "read back {}: content mismatch ({} B written)",
            path.display(),
            body.len()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod allow_uids_tests {
    use super::{
        allow_uids_header_gen, allow_uids_path, parse_policy, render_allow_uids,
        render_allow_uids_excluding, save_allow_uids, save_allow_uids_excluding, RuleView,
        ALLOW_UIDS_HEADER,
    };
    use std::collections::BTreeSet;

    fn view(uid: u32, allowed: bool) -> RuleView {
        RuleView {
            uid,
            package: format!("pkg.{uid}"),
            allowed,
            sig_certs: None,
            sig_token: None,
            user_id: None,
            kind: "app".to_string(),
            txn: None,
        }
    }

    /// The kernel replay table must be a pure function of the policy document: only allowed,
    /// non-zero UIDs survive, sorted and deduplicated, so identical state renders identical bytes.
    #[test]
    fn render_drops_denied_and_zero_then_sorts_and_dedups() {
        let rules = vec![
            view(10316, true),
            view(2000, true),
            view(11000, false),
            view(0, true),
            view(10318, true),
            view(2000, true),
        ];
        assert_eq!(
            render_allow_uids(4, &rules),
            "#pr-table v1 gen=4\n2000\n10316\n10318\n"
        );
        assert_eq!(
            render_allow_uids(0, &[view(10316, false)]),
            "#pr-table v1 gen=0\n"
        );
        assert_eq!(render_allow_uids(0, &[]), "#pr-table v1 gen=0\n");
    }

    /// Pending UIDs from the ledgers must be removed from the published set; everything else
    /// (order, dedup, dropping uid 0, dropping denials) stays unchanged.
    #[test]
    fn render_subtracts_the_excluded_uids() {
        let rules = vec![
            view(10316, true),
            view(2000, true),
            view(11000, false),
            view(10318, true),
        ];
        let excluded: BTreeSet<u32> = [10316u32, 11000].into_iter().collect();
        assert_eq!(
            render_allow_uids_excluding(9, &rules, &excluded),
            "#pr-table v1 gen=9\n2000\n10318\n"
        );
        // Removing a UID that is not in the set is a no-op.
        let absent: BTreeSet<u32> = [424242u32].into_iter().collect();
        assert_eq!(
            render_allow_uids_excluding(9, &rules, &absent),
            "#pr-table v1 gen=9\n2000\n10316\n10318\n"
        );
    }

    /// The header must exist, have a fixed format and yield the generation; a missing or
    /// rewritten header is untrusted.
    #[test]
    fn header_line_is_present_and_round_trips() {
        let rules = vec![view(10316, true), view(2000, true)];
        let text = render_allow_uids(7, &rules);
        assert!(text.starts_with(&format!("{ALLOW_UIDS_HEADER} gen=7\n")));
        assert_eq!(
            text.lines().next(),
            Some("#pr-table v1 gen=7"),
            "the first line must be a fixed-format header"
        );
        assert_eq!(allow_uids_header_gen(&text), Some(7));
        // A legacy file the kernel would reject: no header line.
        assert_eq!(allow_uids_header_gen("2000\n10316\n"), None);
        assert_eq!(allow_uids_header_gen(""), None);
        // A header with a rewritten version or field does not count either.
        assert_eq!(allow_uids_header_gen("#pr-table v2 gen=7\n2000\n"), None);
        assert_eq!(allow_uids_header_gen("#pr-table v1\n2000\n"), None);
        assert_eq!(allow_uids_header_gen("#pr-table v1 gen=x\n"), None);
        assert_eq!(allow_uids_header_gen("#pr-table v1 gen=7 extra=1\n"), None);
    }

    #[test]
    fn render_matches_the_document_it_was_parsed_from() {
        let doc = r#"[
            {"uid":10316,"package":"bin.mt.plus","allowed":true},
            {"uid":2000,"package":"com.android.shell","allowed":true,"kind":"system"},
            {"uid":11000,"package":"com.test.fake","allowed":false},
            {"uid":10318,"package":"com.phaseroot.manager.debug","allowed":true}
        ]"#;
        let rules = parse_policy(doc).expect("valid document");
        assert_eq!(
            render_allow_uids(1, &rules),
            "#pr-table v1 gen=1\n2000\n10316\n10318\n"
        );
    }

    #[test]
    fn publishing_lands_beside_the_policy_document_with_owner_only_mode() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-tmp")
            .join(format!("pr-allow-uids-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let policy = dir.join("policy.json");
        let rules = parse_policy(r#"[{"uid":10315,"package":"a","allowed":true}]"#).expect("rules");
        save_allow_uids(&policy, 0, &rules).expect("publish");
        let path = allow_uids_path(&policy);
        assert_eq!(path, dir.join("allow.uids"));
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            "#pr-table v1 gen=0\n10315\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "derived table is root-only");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Publishing must create a missing parent directory, persist it, and read the exact rendered
    /// bytes back. The read-back is the daemon-side parity with `pr-cli`'s writer: a table that
    /// differs from the document that authorized it must fail the publish, not be trusted.
    #[test]
    fn publish_creates_missing_parent_and_regenerates_identical_bytes() {
        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-tmp")
            .join(format!("pr-allow-uids-nested-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // The parent directory does not exist yet; publish must create it.
        let policy = base.join("nested").join("policy.json");
        let rules = parse_policy(
            r#"[{"uid":10315,"package":"a","allowed":true},{"uid":2000,"package":"s","allowed":true,"kind":"system"}]"#,
        )
        .expect("rules");
        let excluded: BTreeSet<u32> = [10315u32].into_iter().collect();
        save_allow_uids_excluding(&policy, 9, &rules, &excluded).expect("publish");
        let path = allow_uids_path(&policy);
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            render_allow_uids_excluding(9, &rules, &excluded),
            "the on-disk content must match the rendered bytes exactly"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
