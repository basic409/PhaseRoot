// SPDX-License-Identifier: GPL-2.0-only
//! Conservative read of the CLI ledgers before the derived allowlist is published.
//!
//! `policy.json` alone is not a commit: the CLI keeps three side records beside it, and a UID that
//! appears in any of them has an *unresolved* state change. Publishing the derived kernel table from
//! the rules alone would then replay a grant the writer has not confirmed yet.
//!
//! This module therefore binds the publish step to those records:
//!
//! - `pending-runtime` — one decimal UID per line (written by `pr-cli::policy::save_pending`);
//! - `policy-journal` — `uid|package|desired|stage|at` or `...|txn` per line
//!   (`pr-cli::policy::journal_upsert_txn`);
//! - `subject.txn` — `gen=N table=T uid=U on=0|1 phase=... before=... at=... [txn=...]` per line
//!   (`pr-cli::subject_txn`, the two-phase-commit intent record).
//!
//! The contract is deliberately one-sided: **any** ledger that exists but cannot be read or parsed
//! makes the whole set untrusted, and the publish is refused (the previous derived table stays). A
//! ledger that is absent means "the writer never wrote one" and is treated as empty; a ledger that
//! is present and empty is the same thing after parsing.
//!
//! Ownership and permission checks are *not* repeated here: the ledger directory is the same
//! root-only directory as `policy.json`, whose trust gate already governs the commit, and this
//! module only ever reads (it never writes a ledger).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::rules::{self, RuleView};

/// Pending-state ledger (same name as `pr-cli::policy::pending_path`).
pub const PENDING_FILE: &str = "pending-runtime";
/// Mutation journal (same name as `pr-cli::policy::journal_path`).
pub const JOURNAL_FILE: &str = "policy-journal";
/// Subject two-phase-commit intents (same name as `pr-cli::subject_txn::TXN_FILE`).
pub const SUBJECT_TXN_FILE: &str = "subject.txn";
/// Kernel id of the su allowlist, i.e. the only table a `subject.txn` record can subtract from
/// (`pr-cli::subject_txn::TABLE_ALLOW`). The view and tree-deny tables are not replayed from
/// `allow.uids`, so their intents do not change this set.
pub const TABLE_ALLOW: u32 = 1;

/// Largest ledger accepted. Bounded for the same reason the policy document is: a publish must not
/// read an unbounded file, and a truncated read would be indistinguishable from a corrupt one.
pub const MAX_LEDGER_BYTES: u64 = 256 * 1024;
/// Largest number of non-empty lines accepted per ledger.
pub const MAX_LEDGER_LINES: usize = 4096;

/// Journal stages shared with the CLI and Manager; anything else marks the journal corrupt.
const JOURNAL_STAGES: [&str; 4] = ["intent", "remove-intent", "runtime-pending", "recovered"];
/// Largest timestamp representable exactly in Kotlin/JS integers (same bound as the CLI).
const MAX_AT: i64 = 9_007_199_254_740_991;
/// Smallest UID the journal admits (Android app UIDs start at 10000; the CLI accepts 1000+).
const MIN_JOURNAL_UID: i64 = 1_000;

/// Path of one ledger belonging to `policy_path` (same directory, fixed name).
pub fn ledger_path(policy_path: &Path, name: &str) -> PathBuf {
    policy_path.with_file_name(name)
}

/// Reads one ledger file.
///
/// `Ok(None)` means the file is absent (confirmed empty). Any other condition — not a regular file,
/// untrusted owner/permissions (on Unix), oversized, unreadable, or too many lines — is an error,
/// never an empty result.
fn read_ledger_text(policy_path: &Path, name: &str) -> Result<Option<String>, String> {
    use std::io::Read;
    let path = ledger_path(policy_path, name);
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match opts.open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: open: {e}", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("{}: stat: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Production daemon runs as root (expected_uid = 0); unit tests on non-root CI runners
        // validate owner/permission gates against the test process euid.
        let expected_uid = if cfg!(test) {
            unsafe { libc::geteuid() }
        } else {
            0
        };
        if meta.uid() != expected_uid || (meta.mode() & 0o077) != 0 {
            return Err(format!(
                "{}: untrusted owner/mode (uid={} mode={:o})",
                path.display(),
                meta.uid(),
                meta.mode() & 0o777
            ));
        }
    }
    if meta.len() > MAX_LEDGER_BYTES {
        return Err(format!(
            "{}: too large ({} bytes > {MAX_LEDGER_BYTES})",
            path.display(),
            meta.len()
        ));
    }
    // Read through one handle with an explicit ceiling: the metadata length can move between the
    // stat and the read, and an unbounded read is exactly what a hostile writer would aim for.
    let mut raw = String::new();
    if let Err(e) = std::io::Read::by_ref(&mut file)
        .take(MAX_LEDGER_BYTES + 1)
        .read_to_string(&mut raw)
    {
        return Err(format!("{}: read: {e}", path.display()));
    }
    if raw.len() as u64 > MAX_LEDGER_BYTES {
        return Err(format!(
            "{}: too large (> {MAX_LEDGER_BYTES} bytes)",
            path.display()
        ));
    }
    let lines = raw.lines().filter(|l| !l.trim().is_empty()).count();
    if lines > MAX_LEDGER_LINES {
        return Err(format!(
            "{}: too many records ({lines} > {MAX_LEDGER_LINES})",
            path.display()
        ));
    }
    Ok(Some(raw))
}

/// Parses `pending-runtime`: one nonzero decimal UID per line, nothing else.
fn parse_pending(raw: &str, out: &mut BTreeSet<u32>) -> Result<(), String> {
    for line in raw.lines() {
        let text = line.trim();
        if text.is_empty() {
            continue;
        }
        match text.parse::<u32>() {
            Ok(uid) if uid != 0 => {
                out.insert(uid);
            }
            _ => return Err(format!("invalid entry '{text}'")),
        }
    }
    Ok(())
}

/// Parses `policy-journal` with the CLI's own field contract (5 or 6 fields, validated domain).
///
/// Every record counts, whatever its stage or `desired` flag: an outstanding record means the
/// subject's runtime state is not confirmed, which is the conservative side for an allowlist.
fn parse_journal(raw: &str, out: &mut BTreeSet<u32>) -> Result<(), String> {
    let mut seen: Vec<(u32, Option<String>)> = Vec::new();
    for line in raw.lines() {
        let text = line.trim();
        if text.is_empty() {
            continue;
        }
        let parts: Vec<&str> = text.split('|').collect();
        if parts.len() != 5 && parts.len() != 6 {
            return Err(format!("bad entry '{text}'"));
        }
        let uid = match parts[0].parse::<i64>() {
            Ok(uid) if (MIN_JOURNAL_UID..=i32::MAX as i64).contains(&uid) => uid as u32,
            _ => return Err(format!("bad uid in '{text}'")),
        };
        if parts[2] != "0" && parts[2] != "1" {
            return Err(format!("bad desired in '{text}'"));
        }
        if !JOURNAL_STAGES.contains(&parts[3]) {
            return Err(format!("bad stage in '{text}'"));
        }
        match parts[4].parse::<i64>() {
            Ok(at) if (0..=MAX_AT).contains(&at) => {}
            _ => return Err(format!("bad time in '{text}'")),
        }
        let txn = match parts.get(5) {
            Some(raw_txn) => {
                let txn = raw_txn.trim();
                if !crate::admin_auth::valid_txn(txn) {
                    return Err(format!("bad txn in '{text}'"));
                }
                Some(txn.to_string())
            }
            None => None,
        };
        // A repeated (uid, txn) pair is corruption; the same UID under different transactions is
        // legitimate (two writers may touch one subject, each keeping an addressable record).
        if seen.iter().any(|(u, t)| *u == uid && *t == txn) {
            return Err(format!("duplicate entry for uid {uid}"));
        }
        seen.push((uid, txn));
        out.insert(uid);
    }
    Ok(())
}

/// Parses `subject.txn` intent records.
///
/// The line format is `gen=N table=T uid=U on=0|1 phase=... before=... at=...` with an optional
/// trailing `txn=...`; every field except `txn` is required, unknown keys are ignored (forward
/// compatibility, as in the CLI parser), and a field without `=` is corruption.
fn parse_subject_txn(raw: &str, out: &mut BTreeSet<u32>) -> Result<(), String> {
    for line in raw.lines() {
        let text = line.trim();
        if text.is_empty() {
            continue;
        }
        let mut gen = None;
        let mut table = None;
        let mut uid = None;
        let mut on = None;
        let mut phase = None;
        let mut before = None;
        let mut at = None;
        let mut txn = None;
        for field in text.split_whitespace() {
            let Some((key, value)) = field.split_once('=') else {
                return Err(format!("bad field '{field}' in '{text}'"));
            };
            match key {
                "gen" => gen = value.parse::<u64>().ok(),
                "table" => table = value.parse::<u32>().ok(),
                "uid" => uid = value.parse::<u32>().ok(),
                "on" => on = value.parse::<u8>().ok(),
                "phase" => phase = Some(value),
                "before" => before = Some(value),
                "at" => at = value.parse::<u64>().ok(),
                "txn" => txn = Some(value),
                _ => {}
            }
        }
        let (Some(_gen), Some(table), Some(uid), Some(on), Some(phase), Some(before), Some(_at)) =
            (gen, table, uid, on, phase, before, at)
        else {
            return Err(format!("incomplete record '{text}'"));
        };
        if on > 1 {
            return Err(format!("bad on flag in '{text}'"));
        }
        if uid == 0 {
            return Err(format!("uid 0 in '{text}'"));
        }
        if phase.is_empty() || before.is_empty() {
            return Err(format!("empty phase/before in '{text}'"));
        }
        if let Some(txn) = txn {
            if !crate::admin_auth::valid_txn(txn) {
                return Err(format!("bad txn in '{text}'"));
            }
        }
        if table == TABLE_ALLOW {
            out.insert(uid);
        }
    }
    Ok(())
}

/// Reads all three ledgers and returns the UIDs the derived table must not contain.
///
/// An absent ledger contributes nothing; a present but unreadable, oversized, or unparsable one
/// fails the whole read so the caller refuses to publish instead of guessing.
pub fn read_ledger(policy_path: &Path) -> Result<BTreeSet<u32>, String> {
    let mut out = BTreeSet::new();
    if let Some(raw) = read_ledger_text(policy_path, PENDING_FILE)? {
        parse_pending(&raw, &mut out).map_err(|e| format!("{PENDING_FILE}: {e}"))?;
    }
    if let Some(raw) = read_ledger_text(policy_path, JOURNAL_FILE)? {
        parse_journal(&raw, &mut out).map_err(|e| format!("{JOURNAL_FILE}: {e}"))?;
    }
    if let Some(raw) = read_ledger_text(policy_path, SUBJECT_TXN_FILE)? {
        parse_subject_txn(&raw, &mut out).map_err(|e| format!("{SUBJECT_TXN_FILE}: {e}"))?;
    }
    Ok(out)
}

/// Publishes the derived allowlist as `allowed rules - ledger UIDs`.
///
/// Two failure classes are reported separately so an operator can tell them apart: the ledger being
/// untrusted (nothing was written, the previous table is still the last confirmed one) and the write
/// itself failing (the table could not be replaced).
/// Reads the subject generation recorded next to the policy file, if any.
fn subject_gen(policy_path: &Path) -> Option<u64> {
    let dir = policy_path.parent()?;
    let text = std::fs::read_to_string(dir.join("subject.gen")).ok()?;
    text.lines().find_map(|l| {
        l.trim()
            .strip_prefix("GEN=")
            .and_then(|v| v.trim().parse::<u64>().ok())
    })
}

/// Publishes the derived table with no exemptions (the boot-time and first-generation path).
pub fn publish_allow_uids(policy_path: &Path, gen: u64, rules: &[RuleView]) -> Result<(), String> {
    publish_allow_uids_exempt(policy_path, gen, rules, &[])
}

/// Publishes the derived table, exempting subjects whose decision is this very commit.
///
/// The CLI writes an intent before it calls the daemon, so the ledger legitimately still contains
/// the subject being decided right now. Treating it as an unconfirmed revocation would make every
/// grant publish itself away; an explicit new decision for a subject supersedes an earlier record
/// for the same subject, so the current one is exempt.
pub fn publish_allow_uids_exempt(
    policy_path: &Path,
    gen: u64,
    rules: &[RuleView],
    exempt: &[u32],
) -> Result<(), String> {
    let mut excluded = read_ledger(policy_path).map_err(|e| {
        format!("ledger unreadable (ledger_unreadable): refusing to publish the kernel allow table, keeping the last confirmed content: {e}")
    })?;
    for uid in exempt {
        excluded.remove(uid);
    }
    // One generation, one meaning: the header carries the subject generation recorded next to the
    // policy file, so both writers (daemon and CLI) stamp the same counter instead of two private
    // sequences that only look alike.
    let gen = subject_gen(policy_path).unwrap_or(gen);
    rules::save_allow_uids_excluding(policy_path, gen, rules, &excluded)
        .map_err(|e| format!("write failed (publish_write_failed): the kernel allow table could not be persisted: {e}"))
}

#[cfg(test)]
mod tests {
    use super::{publish_allow_uids, read_ledger, JOURNAL_FILE, PENDING_FILE, SUBJECT_TXN_FILE};
    use crate::rules::{allow_uids_header_gen, allow_uids_path, parse_policy, RuleView};
    use std::path::{Path, PathBuf};

    const DOC: &str = r#"[
        {"uid":10316,"package":"bin.mt.plus","allowed":true,"sig_certs":"ab"},
        {"uid":2000,"package":"com.android.shell","allowed":true,"kind":"system"},
        {"uid":10318,"package":"com.phaseroot.manager.debug","allowed":true,"sig_certs":"cd"},
        {"uid":11000,"package":"com.test.fake","allowed":false}
    ]"#;

    fn temp_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-tmp")
            .join(format!(
                "pr-daemon-ledger-{}-{seq}-{tag}",
                std::process::id()
            ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        dir
    }

    /// Policy document plus the rules parsed from it; the ledger files are written by each test.
    fn fixture(tag: &str) -> (PathBuf, PathBuf, Vec<RuleView>) {
        let dir = temp_dir(tag);
        let policy = dir.join("policy.json");
        std::fs::write(&policy, DOC).expect("write policy");
        let rules = parse_policy(DOC).expect("valid document");
        (dir, policy, rules)
    }

    fn write_ledger_file(path: &Path, body: &str) {
        std::fs::write(path, body).expect("write ledger");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod ledger 0600");
        }
    }

    fn publish(dir: &Path, gen: u64, rules: &[RuleView]) -> Result<(), String> {
        publish_allow_uids(&dir.join("policy.json"), gen, rules)
    }

    fn table(dir: &Path) -> String {
        std::fs::read_to_string(allow_uids_path(&dir.join("policy.json"))).expect("read table")
    }

    /// A missing ledger means the writer never recorded anything: publish as usual, with this
    /// generation in the header.
    #[test]
    fn missing_ledgers_publish_the_full_allow_set() {
        let (dir, policy, rules) = fixture("missing");
        assert!(read_ledger(&policy).expect("ledger readable").is_empty());
        publish(&dir, 3, &rules).expect("publish");
        assert_eq!(table(&dir), "#pr-table v1 gen=3\n2000\n10316\n10318\n");
        assert_eq!(allow_uids_header_gen(&table(&dir)), Some(3));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A UID pending in the pending ledger is unconfirmed: it must be removed from the published
    /// set (conservative side).
    #[test]
    fn pending_uid_is_subtracted_from_the_published_set() {
        let (dir, policy, rules) = fixture("pending");
        write_ledger_file(&dir.join(PENDING_FILE), "10316\n");
        let excluded = read_ledger(&policy).expect("ledger readable");
        assert!(excluded.contains(&10316));
        assert_eq!(excluded.len(), 1);
        publish(&dir, 4, &rules).expect("publish");
        assert_eq!(table(&dir), "#pr-table v1 gen=4\n2000\n10318\n");
        // A ledger UID that is not in the allow set is a no-op: no error, no extra entry.
        write_ledger_file(&dir.join(PENDING_FILE), "10316\n424242\n");
        publish(&dir, 5, &rules).expect("publish");
        assert_eq!(table(&dir), "#pr-table v1 gen=5\n2000\n10318\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn group_readable_ledger_is_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, policy, _rules) = fixture("group-readable");
        let path = dir.join(PENDING_FILE);
        std::fs::write(&path, "10316\n").expect("write pending");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        let err = read_ledger(&policy).expect_err("group-readable ledger must be rejected");
        assert!(
            err.contains("untrusted owner/mode"),
            "expected owner/mode rejection, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A corrupt ledger is untrusted: refuse to publish and keep the last confirmed derived table
    /// exactly as it was.
    #[test]
    fn corrupt_ledger_refuses_publish_and_leaves_the_old_table() {
        let (dir, _policy, rules) = fixture("corrupt-journal");
        publish(&dir, 1, &rules).expect("first publish");
        let before = table(&dir);
        write_ledger_file(
            &dir.join(JOURNAL_FILE),
            "10316|pkg|1|intent|1700000000000|t-1\nnot-a-record\n",
        );
        let err = publish(&dir, 2, &rules).expect_err("a corrupt ledger must refuse the publish");
        assert!(
            err.contains("ledger unreadable"),
            "the error must say the ledger is unreadable: {err}"
        );
        assert!(
            err.contains(JOURNAL_FILE),
            "the error must name the broken ledger: {err}"
        );
        assert_eq!(
            table(&dir),
            before,
            "the previous derived table must stay unchanged"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// UIDs in the journal and in subject.txn (table=1) both go into the conservative set.
    #[test]
    fn journal_and_subject_txn_records_are_subtracted() {
        let (dir, policy, rules) = fixture("journal-subject");
        write_ledger_file(
            &dir.join(JOURNAL_FILE),
            "10316|bin.mt.plus|1|runtime-pending|1700000000000|txn-7\n",
        );
        write_ledger_file(
            &dir.join(SUBJECT_TXN_FILE),
            "gen=8 table=1 uid=2000 on=1 phase=disk before=0011aabb at=1700000001 txn=txn-8\n",
        );
        let excluded = read_ledger(&policy).expect("ledger readable");
        assert_eq!(
            excluded.iter().copied().collect::<Vec<_>>(),
            vec![2000, 10316]
        );
        publish(&dir, 8, &rules).expect("publish");
        assert_eq!(table(&dir), "#pr-table v1 gen=8\n10318\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only table=1 intents are removed: view/tree-deny tables are not replayed from allow.uids.
    #[test]
    fn subject_txn_records_for_other_tables_are_ignored() {
        let (dir, policy, rules) = fixture("other-tables");
        write_ledger_file(
            &dir.join(SUBJECT_TXN_FILE),
            "gen=2 table=2 uid=10316 on=1 phase=prepared before=dead at=1 txn=t2\n             gen=2 table=3 uid=2000 on=0 phase=conservative before=beef at=2 txn=t3\n",
        );
        assert!(read_ledger(&policy).expect("ledger readable").is_empty());
        publish(&dir, 2, &rules).expect("publish");
        assert_eq!(table(&dir), "#pr-table v1 gen=2\n2000\n10316\n10318\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every corruption shape of each of the three ledgers must fail the whole read (never confuse
    /// "empty" with "unreadable").
    #[test]
    fn each_corrupt_ledger_shape_is_rejected() {
        let cases: [(&str, &str); 9] = [
            (PENDING_FILE, "10316\nnot-a-uid\n"),
            (PENDING_FILE, "0\n"),
            (PENDING_FILE, "-1\n"),
            (JOURNAL_FILE, "10316|pkg|2|intent|1700000000000\n"),
            (JOURNAL_FILE, "10316|pkg|1|bogus|1700000000000\n"),
            (JOURNAL_FILE, "10316|pkg|1|intent|not-a-time\n"),
            (SUBJECT_TXN_FILE, "garbage\n"),
            (
                SUBJECT_TXN_FILE,
                "gen=1 table=1 uid=x on=1 phase=p before=b at=1\n",
            ),
            (
                SUBJECT_TXN_FILE,
                "gen=1 table=1 uid=10316 on=1 phase=p before=b at=1 txn=a|b\n",
            ),
        ];
        for (name, body) in cases {
            let (dir, policy, rules) = fixture(name);
            write_ledger_file(&dir.join(name), body);
            assert!(
                read_ledger(&policy).is_err(),
                "a bad record in {name} must be reported unreadable: {body:?}"
            );
            let err =
                publish(&dir, 1, &rules).expect_err("must not publish when a ledger is unreadable");
            assert!(
                err.contains("ledger unreadable"),
                "the error class must be stated: {err}"
            );
            assert!(
                !allow_uids_path(&policy).exists(),
                "a refused publish must not leave a derived table"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
