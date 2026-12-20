// SPDX-License-Identifier: GPL-2.0-only
//! The deferred framework phase: what the daemon launches once the package service answers.
//!
//! The boot hook runs inside a oneshot init service, and init tears that service's process group down
//! as soon as it exits, so a phase that needs the package service (which appears minutes later on this
//! platform) cannot live there. The daemon runs in its own session and escaped cgroup, so it spawns
//! the CLI instead and the child inherits both.
//!
//! This module is compiled for every target: the argv builder is pure, so the host test suite keeps it
//! honest, while the daemon itself stays aarch64-only.

/// The argv that runs the deferred framework phase for one state directory.
///
/// Every path comes from the state directory the daemon was started for: a second install, or a
/// manager on another socket, must never inherit the first one's paths.
pub fn argv(dir: &str, secrets: &str) -> Vec<String> {
    let mods_dir = format!("{dir}/modules");
    vec![
        format!("{dir}/bin/prctl"),
        "boot".to_string(),
        "late-phase".to_string(),
        "--state".to_string(),
        dir.to_string(),
        "--modules-dir".to_string(),
        mods_dir,
        "--secrets".to_string(),
        secrets.to_string(),
    ]
}

/// Pure: whether a `privacy reconcile` invocation succeeded cleanly.
///
/// Requires `exit_ok == true`, valid JSON, top-level `unconfirmed == 0`, and every per-UID item
/// having `unconfirmed == 0` with no non-empty `error`. Never matches substrings.
pub fn reconcile_stdout_is_clean(exit_ok: bool, stdout: &str) -> bool {
    if !exit_ok {
        return false;
    }
    let Some(line) = stdout
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| l.starts_with('{'))
    else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
        return false;
    };
    if v.get("unconfirmed").and_then(|x| x.as_u64()) != Some(0) {
        return false;
    }
    if let Some(items) = v.get("items").and_then(|x| x.as_array()) {
        for item in items {
            if item.get("unconfirmed").and_then(|x| x.as_u64()) != Some(0) {
                return false;
            }
            if item
                .get("error")
                .and_then(|x| x.as_str())
                .is_some_and(|e| !e.trim().is_empty())
            {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::{argv, reconcile_stdout_is_clean};

    #[test]
    fn every_path_comes_from_the_state_directory() {
        let out = argv("/data/local/tmp/pd", "/data/local/tmp/pd/secrets");
        assert_eq!(out[0], "/data/local/tmp/pd/bin/prctl");
        assert_eq!(out[1], "boot");
        assert_eq!(out[2], "late-phase");
        assert_eq!(out[3], "--state");
        assert_eq!(out[4], "/data/local/tmp/pd");
        assert_eq!(out[5], "--modules-dir");
        assert_eq!(out[6], "/data/local/tmp/pd/modules");
        assert_eq!(out[7], "--secrets");
        assert_eq!(out[8], "/data/local/tmp/pd/secrets");
    }

    #[test]
    fn reconcile_clean_rejects_partial_subject_zero_when_total_is_nonzero() {
        let partial = r#"{"subjects":2,"unconfirmed":1,"items":[{"uid":10319,"drift":0,"unconfirmed":0},{"uid":10320,"drift":1,"unconfirmed":1,"error":"boom"}]}"#;
        assert!(!reconcile_stdout_is_clean(true, partial));
        let clean = r#"{"subjects":2,"unconfirmed":0,"items":[{"uid":10319,"drift":0,"unconfirmed":0},{"uid":10320,"drift":0,"unconfirmed":0}]}"#;
        assert!(reconcile_stdout_is_clean(true, clean));
        assert!(!reconcile_stdout_is_clean(false, clean));
    }
}
