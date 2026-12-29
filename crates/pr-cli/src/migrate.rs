// SPDX-License-Identifier: GPL-2.0-only
//! First-connection migration: what an earlier root manager left behind in /data/adb.
//!
//! Users arrive here from KernelSU, APatch or Magisk. Each keeps a private tree and also claims the
//! same shared directories (`modules`, `post-fs-data.d`, `service.d`). Two managers writing the same
//! tree means double execution and half-broken modules, so the first connection reports what the
//! previous owner left and asks whether to remove it. Nothing is deleted without an explicit
//! `--yes`, and nothing outside the scanned root can be touched.

use std::fs;
use std::path::{Path, PathBuf};

/// Where the other managers keep their state.
pub const DEFAULT_ROOT: &str = "/data/adb";
/// Our own state directory. Never a migration target, whatever the scan says.
pub const OUR_DIR: &str = "phaseroot";
/// Records that the question was already answered, so the manager asks once and not every launch.
pub const MARKER: &str = "migrate.state";

/// `(name, owner, shared)`. Shared trees are used by more than one manager: removing them is still
/// allowed, but the caller is told, because a module the user wants may live there.
pub const CANDIDATES: [(&str, &str, bool); 25] = [
    ("ksu", "kernelsu", false),
    ("ksud", "kernelsu", false),
    ("ksu-modules", "kernelsu", false),
    ("sukisu", "kernelsu", false),
    ("ksun", "kernelsu", false),
    ("rksu", "kernelsu", false),
    ("wildksu", "kernelsu", false),
    ("ap", "apatch", false),
    ("apd", "apatch", false),
    ("folkpatch", "apatch", false),
    ("magisk", "magisk", false),
    ("magisk.db", "magisk", false),
    ("kitsune", "magisk", false),
    ("zygisksu", "zygisk", false),
    ("rezygisk", "zygisk", false),
    ("neozygisk", "zygisk", false),
    ("nyazygisk", "zygisk", false),
    ("shamiko", "zygisk", false),
    ("tricky_store", "foreign", false),
    ("lspd", "foreign", false),
    ("susfs4ksu", "foreign", false),
    ("modules", "shared", true),
    ("modules_update", "shared", true),
    ("post-fs-data.d", "shared", true),
    ("service.d", "shared", true),
];

/// System-level working directories left outside `/data/adb` by Zygisk/HMA/LSPosed/Riru forks.
/// Each entry is `(parent_dir, name, owner, shared)`.
pub const EXTRA_SYSTEM_CANDIDATES: [(&str, &str, &str, bool); 13] = [
    ("/data/system", "nyazygisk", "zygisk", false),
    ("/data/system", "neozygisk", "zygisk", false),
    ("/data/system", "rezygisk", "zygisk", false),
    ("/data/system", "hma", "foreign", false),
    ("/data/system", "hide_my_applist", "foreign", false),
    ("/data/misc", "lspd", "foreign", false),
    ("/data/misc", "riru", "zygisk", false),
    ("/data", "magisk", "magisk", false),
    ("/data/local/tmp", "ksud", "kernelsu", false),
    ("/data/local/tmp", "magisk", "magisk", false),
    ("/data/local/tmp", "magiskboot", "magisk", false),
    ("/data/local/tmp", "kptools", "apatch", false),
    ("/data/local/tmp", "apd", "apatch", false),
];

/// A detection as reported to the manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub name: String,
    pub path: String,
    pub owner: String,
    pub kind: String,
    pub bytes: u64,
    pub entries: usize,
    pub shared: bool,
}

impl Detection {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"name\":\"{}\",\"path\":\"{}\",\"owner\":\"{}\",\"kind\":\"{}\",\"bytes\":{},\"entries\":{},\"shared\":{}}}",
            crate::policy::json_escape(&self.name),
            crate::policy::json_escape(&self.path),
            crate::policy::json_escape(&self.owner),
            crate::policy::json_escape(&self.kind),
            self.bytes,
            self.entries,
            self.shared
        )
    }
}

/// The exact JSON the manager parses for a scan.
///
/// Extracted so the CLI/manager contract is covered by a test: the Kotlin side reads these five keys
/// and every detection field by name, and a silent rename here would break the migration dialog
/// without breaking any command.
pub fn scan_json(
    root: &Path,
    found: &[Detection],
    self_present: bool,
    asked_before: bool,
) -> String {
    let list = found
        .iter()
        .map(Detection::to_json)
        .collect::<Vec<_>>()
        .join(",");
    let root_s = root.display().to_string();
    format!(
        "{{\"root\":\"{}\",\"self_present\":{self_present},\"asked_before\":{asked_before},\"detections\":[{list}]}}",
        crate::policy::json_escape(&root_s)
    )
}

/// Whether a scanned path may still be removed.
///
/// Pure so the safety rules can be tested without a device: the scanner runs as root, and a wrong
/// path here deletes user data or our own state.
pub fn removable(root: &Path, path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name == OUR_DIR || name == "." || name == ".." {
        return false;
    }
    if path == root || !path.starts_with(root) {
        return false;
    }
    // A symlink is not a tree: following it would delete whatever it points at.
    match fs::symlink_metadata(path) {
        Ok(meta) => !meta.file_type().is_symlink(),
        Err(_) => false,
    }
}

fn measure(path: &Path) -> (u64, usize) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (0, 0);
    };
    if !meta.is_dir() {
        return (meta.len(), 1);
    }
    let mut bytes = 0u64;
    let mut entries = 0usize;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(read) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in read.flatten() {
            entries += 1;
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                bytes += meta.len();
            }
        }
    }
    (bytes, entries)
}

/// Everything the previous owner left under `root` (and allowlisted system dirs when `root == DEFAULT_ROOT`).
pub fn scan(root: &Path) -> Result<Vec<Detection>, String> {
    let extras: &[(&str, &str, &str, bool)] = if root == Path::new(DEFAULT_ROOT) {
        &EXTRA_SYSTEM_CANDIDATES
    } else {
        &[]
    };
    scan_with_extras(root, extras)
}

/// Scans `root` plus explicit allowlisted `(parent_dir, name, owner, shared)` locations.
pub fn scan_with_extras(
    root: &Path,
    extras: &[(&str, &str, &str, bool)],
) -> Result<Vec<Detection>, String> {
    let mut out = Vec::new();
    for (name, owner, shared) in CANDIDATES {
        let path = root.join(name);
        push_detection(&mut out, &path, name, owner, shared);
    }
    for &(parent_str, name, owner, shared) in extras {
        let path = Path::new(parent_str).join(name);
        push_detection(&mut out, &path, name, owner, shared);
    }
    Ok(out)
}

fn push_detection(out: &mut Vec<Detection>, path: &Path, name: &str, owner: &str, shared: bool) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    let kind = if meta.file_type().is_symlink() {
        "symlink"
    } else if meta.is_dir() {
        "dir"
    } else {
        "file"
    };
    let (bytes, entries) = if kind == "symlink" {
        (0, 1)
    } else {
        measure(path)
    };
    out.push(Detection {
        name: name.to_string(),
        path: path.display().to_string(),
        owner: owner.to_string(),
        kind: kind.to_string(),
        bytes,
        entries,
        shared,
    });
}

/// What `clean` did, per path.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CleanOutcome {
    pub removed: Vec<String>,
    pub refused: Vec<(String, String)>,
    pub failed: Vec<(String, String)>,
}

impl CleanOutcome {
    pub fn to_json(&self, asked_before: bool) -> String {
        let quote = |list: &[(String, String)]| -> String {
            list.iter()
                .map(|(p, why)| {
                    format!(
                        "{{\"path\":\"{}\",\"reason\":\"{}\"}}",
                        crate::policy::json_escape(p),
                        crate::policy::json_escape(why)
                    )
                })
                .collect::<Vec<_>>()
                .join(",")
        };
        let removed = self
            .removed
            .iter()
            .map(|p| format!("\"{}\"", crate::policy::json_escape(p)))
            .collect::<Vec<_>>()
            .join(",");
        let state = if self.failed.is_empty() && self.refused.is_empty() {
            "cleaned"
        } else {
            "partial"
        };
        format!(
            "{{\"removed\":[{removed}],\"refused\":[{}],\"failed\":[{}],\"state\":\"{state}\",\"asked_before\":{asked_before}}}",
            quote(&self.refused),
            quote(&self.failed)
        )
    }
}

#[derive(Debug, Default, Clone)]
pub struct CleanOptions {
    pub yes: bool,
    pub skip_shared: bool,
}

/// Removes the scanned trees. `yes` must be set: the question belongs to the operator, not to us.
#[cfg_attr(not(test), allow(dead_code))]
pub fn clean(root: &Path, yes: bool) -> Result<CleanOutcome, String> {
    clean_with(
        root,
        CleanOptions {
            yes,
            skip_shared: false,
        },
    )
}

pub fn clean_with(root: &Path, opts: CleanOptions) -> Result<CleanOutcome, String> {
    let extras: &[(&str, &str, &str, bool)] = if root == Path::new(DEFAULT_ROOT) {
        &EXTRA_SYSTEM_CANDIDATES
    } else {
        &[]
    };
    clean_with_extras(root, opts, extras)
}

pub fn clean_with_extras(
    root: &Path,
    opts: CleanOptions,
    extras: &[(&str, &str, &str, bool)],
) -> Result<CleanOutcome, String> {
    if !opts.yes {
        return Err("migrate clean needs --yes: the previous owner's files are removed only after the question is answered".into());
    }
    let mut outcome = CleanOutcome::default();
    for detection in scan_with_extras(root, extras)? {
        if opts.skip_shared && detection.shared {
            continue;
        }
        let path = PathBuf::from(&detection.path);
        let parent = extras
            .iter()
            .find(|&&(p, name, _, _)| name == detection.name && Path::new(p).join(name) == path)
            .map(|&(p, _, _, _)| Path::new(p))
            .unwrap_or(root);
        if !removable(parent, &path) {
            outcome.refused.push((
                detection.path.clone(),
                "outside the scanned root, our own state, or a symlink".into(),
            ));
            continue;
        }
        match crate::safe_fs::remove_entry_beneath_dirfd(parent, &detection.name) {
            Ok(()) => outcome.removed.push(detection.path),
            Err(e) => outcome.failed.push((detection.path, e)),
        }
    }
    Ok(outcome)
}

/// Whether the migration question was already answered for this install and current detections.
pub fn asked_before(root: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(root.join(OUR_DIR).join(MARKER)) else {
        return false;
    };
    !matches!(raw.trim(), "" | "partial")
}

/// Checks whether the migration prompt was already answered for the currently detected trees.
///
/// If a prior run recorded `"cleaned"` yet residue is still (or again) present, or if new
/// non-shared manager trees appeared that were not in `"kept:<names>"`, returns `false` so the
/// operator is prompted again.
pub fn asked_before_for(root: &Path, found: &[Detection]) -> bool {
    let Ok(raw) = fs::read_to_string(root.join(OUR_DIR).join(MARKER)) else {
        return false;
    };
    let trimmed = raw.trim();
    if matches!(trimmed, "" | "partial") {
        return false;
    }
    if trimmed == "cleaned" {
        return found.is_empty();
    }
    if let Some(rest) = trimmed.strip_prefix("kept:") {
        let acked: std::collections::BTreeSet<&str> = rest
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        return found
            .iter()
            .filter(|d| !d.shared)
            .all(|d| acked.contains(d.name.as_str()));
    }
    false
}

/// Formats the `kept:<names>` marker value for the current non-shared manager detections.
pub fn format_kept_answer(found: &[Detection]) -> String {
    let names: std::collections::BTreeSet<&str> = found
        .iter()
        .filter(|d| !d.shared)
        .map(|d| d.name.as_str())
        .collect();
    let ordered: Vec<&str> = names.into_iter().collect();
    format!("kept:{}", ordered.join(","))
}

/// Records the answer. A missing state directory is not an error: the question is asked again.
pub fn record_answer(root: &Path, answer: &str) {
    let dir = root.join(OUR_DIR);
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let _ = fs::write(dir.join(MARKER), format!("{answer}\n"));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pr-migrate-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    #[test]
    fn scan_reports_the_previous_owner_and_skips_absent_paths() {
        let root = scratch("scan");
        fs::create_dir_all(root.join("ksu")).unwrap();
        fs::write(root.join("ksu").join("policy"), "x").unwrap();
        fs::write(root.join("magisk.db"), "db").unwrap();
        fs::create_dir_all(root.join("modules").join("m1")).unwrap();
        fs::create_dir_all(root.join("phaseroot")).unwrap();
        let found = scan(&root).expect("scan");
        let names: Vec<&str> = found.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, vec!["ksu", "magisk.db", "modules"], "{found:?}");
        // modules_update is a pending-install tree of the same managers: absent here, so absent in the report.
        assert!(!names.contains(&"modules_update"));
        let ksu = found.iter().find(|d| d.name == "ksu").unwrap();
        assert_eq!(ksu.owner, "kernelsu");
        assert_eq!(ksu.kind, "dir");
        assert_eq!(ksu.entries, 1);
        assert!(found.iter().any(|d| d.name == "modules" && d.shared));
        assert!(!names.contains(&OUR_DIR));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn clean_requires_an_answer_and_stays_inside_the_root() {
        let root = scratch("clean");
        fs::create_dir_all(root.join("ksu")).unwrap();
        fs::create_dir_all(root.join("phaseroot")).unwrap();
        fs::write(root.join("phaseroot").join("policy.json"), "{}").unwrap();
        let outside = root
            .parent()
            .unwrap()
            .join(format!("pr-migrate-outside-{}", std::process::id()));
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep"), "keep").unwrap();

        assert!(clean(&root, false).is_err(), "no answer, no deletion");

        let outcome = clean(&root, true).expect("clean");
        assert_eq!(
            outcome.removed,
            vec![root.join("ksu").display().to_string()]
        );
        assert!(!root.join("ksu").exists());
        assert!(
            root.join("phaseroot").join("policy.json").exists(),
            "our state survives"
        );
        assert!(
            outside.join("keep").exists(),
            "nothing outside the root is touched"
        );

        let again = clean(&root, true).expect("clean again");
        assert!(again.removed.is_empty(), "{again:?}");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn removable_rejects_symlinks_and_our_own_directory() {
        let root = scratch("guard");
        fs::create_dir_all(root.join("phaseroot")).unwrap();
        fs::create_dir_all(root.join("ksu")).unwrap();
        assert!(!removable(&root, &root.join("phaseroot")));
        assert!(removable(&root, &root.join("ksu")));
        let target = root.join("real");
        fs::create_dir_all(&target).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, root.join("ap")).unwrap();
            assert!(
                !removable(&root, &root.join("ap")),
                "a symlink must not be followed"
            );
        }
        assert!(!removable(&root, Path::new("/data/adb/ksu")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_scan_json_carries_every_key_the_manager_reads() {
        // The manager parses root/self_present/asked_before and, per detection, name/path/owner/
        // kind/bytes/entries/shared. A rename here is silent: the dialog simply stops appearing.
        let det = Detection {
            name: "ksu".into(),
            path: "/data/adb/ksu".into(),
            owner: "kernelsu".into(),
            kind: "dir".into(),
            bytes: 42,
            entries: 3,
            shared: false,
        };
        let json = scan_json(Path::new("/data/adb"), &[det], true, false);
        for key in [
            "root",
            "self_present",
            "asked_before",
            "detections",
            "name",
            "path",
            "owner",
            "kind",
            "bytes",
            "entries",
            "shared",
        ] {
            let quoted = format!("{q}{key}{q}", q = '"');
            assert!(json.contains(&quoted), "missing {key}: {json}");
        }
        assert!(json.contains("asked_before"), "{json}");
    }

    #[test]
    fn the_answer_is_recorded_once() {
        let root = scratch("marker");
        assert!(!asked_before(&root));
        record_answer(&root, "kept");
        assert!(asked_before(&root));
        record_answer(&root, "partial");
        assert!(!asked_before(&root), "partial cleanup must stay actionable");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn asked_before_for_reprompts_on_bare_kept_or_new_residue() {
        let root = scratch("kept-names");
        let ksu = Detection {
            name: "ksu".into(),
            path: "/data/adb/ksu".into(),
            owner: "kernelsu".into(),
            kind: "dir".into(),
            bytes: 1,
            entries: 1,
            shared: false,
        };
        let magisk = Detection {
            name: "magisk".into(),
            path: "/data/adb/magisk".into(),
            owner: "magisk".into(),
            kind: "dir".into(),
            bytes: 1,
            entries: 1,
            shared: false,
        };

        record_answer(&root, "kept");
        assert!(!asked_before_for(&root, std::slice::from_ref(&ksu)));

        let answer = format_kept_answer(std::slice::from_ref(&ksu));
        assert_eq!(answer, "kept:ksu");
        record_answer(&root, &answer);
        assert!(asked_before_for(&root, std::slice::from_ref(&ksu)));
        assert!(!asked_before_for(&root, &[ksu, magisk]));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn json_outputs_escape_adversarial_characters() {
        let det = Detection {
            name: "bad\"name\\x".into(),
            path: "/data/adb/a\"b\\c\nd".into(),
            owner: "own\"er".into(),
            kind: "dir".into(),
            bytes: 1,
            entries: 1,
            shared: true,
        };
        let scan_s = scan_json(Path::new("/data/\"adb\"\\root"), &[det], true, false);
        let parsed: serde_json::Value = serde_json::from_str(&scan_s).expect("valid scan json");
        assert_eq!(parsed["detections"][0]["name"], "bad\"name\\x");

        let out = CleanOutcome {
            removed: vec!["/data/\"a\"\\b".into()],
            refused: vec![("/data/c".into(), "reason\"with\\quote\n".into())],
            failed: vec![],
        };
        let clean_s = out.to_json(false);
        let parsed_clean: serde_json::Value =
            serde_json::from_str(&clean_s).expect("valid clean json");
        assert_eq!(parsed_clean["state"], "partial");
        assert_eq!(
            parsed_clean["refused"][0]["reason"],
            "reason\"with\\quote\n"
        );
    }

    #[test]
    fn scans_and_cleans_extra_system_leftovers_safely() {
        let base = scratch("extras");
        let adb_root = base.join("adb");
        let sys_root = base.join("system");
        fs::create_dir_all(&adb_root).unwrap();
        let nya = sys_root.join("nyazygisk");
        fs::create_dir_all(&nya).unwrap();
        fs::write(nya.join("state"), b"1").unwrap();

        let sys_str = sys_root.to_string_lossy().into_owned();
        let extras = [(sys_str.as_str(), "nyazygisk", "zygisk", true)];

        let found = scan_with_extras(&adb_root, &extras).expect("scan extras");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "nyazygisk");
        assert_eq!(found[0].owner, "zygisk");
        assert_eq!(PathBuf::from(&found[0].path), nya);

        let outcome = clean_with_extras(
            &adb_root,
            CleanOptions {
                yes: true,
                skip_shared: false,
            },
            &extras,
        )
        .expect("clean extras");
        assert_eq!(outcome.removed, vec![nya.display().to_string()]);
        assert!(outcome.refused.is_empty());
        assert!(outcome.failed.is_empty());
        assert!(!nya.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn kept_marker_reprompts_when_foreign_non_shared_residue_appears() {
        let root = scratch("reprompt-nya");
        record_answer(&root, "kept:ksu");
        let ksu = Detection {
            name: "ksu".into(),
            path: "/data/adb/ksu".into(),
            owner: "kernelsu".into(),
            kind: "dir".into(),
            bytes: 1,
            entries: 1,
            shared: false,
        };
        let nya = Detection {
            name: "nyazygisk".into(),
            path: "/data/system/nyazygisk".into(),
            owner: "zygisk".into(),
            kind: "dir".into(),
            bytes: 1,
            entries: 1,
            shared: false,
        };
        assert!(asked_before_for(&root, std::slice::from_ref(&ksu)));
        assert!(!asked_before_for(&root, &[ksu, nya]));
        let _ = fs::remove_dir_all(&root);
    }
}
