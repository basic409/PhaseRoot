// SPDX-License-Identifier: GPL-2.0-only
//! What this device actually provides.
//!
//! PhaseRoot ships to many Android builds, so nothing here may assume one vendor image: the su entry
//! name, the location of the platform tools, the writable executable directory and the init rc that
//! carries the boot stanza all differ between builds and Android versions. Everything is probed at
//! install time and reported by the device-profile command, so a new device is a profile change, not
//! a code change.
//!
//! The kernel payload keeps a compiled-in list of *names* it redirects (that list is what a lookup
//! compares against); this module decides which of those names this device actually uses and where
//! the backing files live.

use std::path::{Path, PathBuf};

/// Directories a device may keep a platform tool in. Order is preference: the first hit wins.
pub const BIN_DIRS: [&str; 6] = [
    "system/bin",
    "system_ext/bin",
    "product/bin",
    "vendor/bin",
    "odm/bin",
    "apex/com.android.runtime/bin",
];

/// Names that a su entry may have on a given build. The kernel payload redirects every one of these,
/// so the installer only has to know which exists.
pub const SU_ENTRIES: [&str; 8] = [
    "product/bin/su",
    "system/bin/su",
    "system/xbin/su",
    "system/sbin/su",
    "vendor/bin/su",
    "odm/bin/su",
    "su/bin/su",
    "debug_ramdisk/su",
];

/// Writable directories that can hold the backing entry. Only /data/local/tmp is universally
/// executable on Android, but a build that mounts it noexec needs the next candidate.
pub const TMP_DIRS: [&str; 3] = ["data/local/tmp", "data/misc/phase-tmp", "dev/shm"];

/// Init rc files that init parses before the boot completes. The stanza has to ride on one of them;
/// which one exists is a property of the build, so it is probed, never assumed.
pub const INIT_RC_SOURCES: [&str; 3] = [
    "system/etc/init/vold.rc",
    "vendor/etc/init/vendor.rc",
    "system/etc/init/hw/init.rc",
];

/// One probed device description. Every path field points at something that exists on this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub su_entry: Option<PathBuf>,
    pub tmp_dir: Option<PathBuf>,
    pub init_rc: Option<PathBuf>,
    pub bin_dir: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub has_pm: bool,
    pub has_appops: bool,
    pub has_settings: bool,
}

impl Profile {
    pub fn profile_digest(&self) -> String {
        let opt = |p: &Option<PathBuf>| match p {
            Some(path) => path.display().to_string(),
            None => String::new(),
        };
        let canonical = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            opt(&self.su_entry),
            opt(&self.tmp_dir),
            opt(&self.init_rc),
            opt(&self.bin_dir),
            self.state_dir.display(),
            self.has_pm,
            self.has_appops,
            self.has_settings
        );
        crate::sha256::sha256_hex(canonical.as_bytes())
    }

    pub fn to_json(&self) -> String {
        let opt = |p: &Option<PathBuf>| match p {
            Some(path) => format!(
                "\"{}\"",
                crate::policy::json_escape(&path.display().to_string())
            ),
            None => "null".to_string(),
        };
        let state_s = self.state_dir.display().to_string();
        let digest = self.profile_digest();
        format!(
            "{{\"su_entry\":{},\"tmp_dir\":{},\"init_rc\":{},\"bin_dir\":{},\"backing\":{},\"backing_emulation\":{},\"state_dir\":\"{}\",\"profile_digest\":\"{digest}\",\"tools\":{{\"pm\":{},\"appops\":{},\"settings\":{}}}}}",
            opt(&self.su_entry),
            opt(&self.tmp_dir),
            opt(&self.init_rc),
            opt(&self.bin_dir),
            opt(&self.backing_entry()),
            opt(&self.backing_emulation()),
            crate::policy::json_escape(&state_s),
            self.has_pm,
            self.has_appops,
            self.has_settings
        )
    }

    /// The backing entry this profile would use for the real su.
    pub fn backing_entry(&self) -> Option<PathBuf> {
        self.tmp_dir.as_ref().map(|dir| dir.join(".pr_su"))
    }

    /// The backing entry for the emulation (view) su.
    pub fn backing_emulation(&self) -> Option<PathBuf> {
        self.tmp_dir.as_ref().map(|dir| dir.join(".pr_sve"))
    }
}

/// Whether a path exists, treating a shell-side permission denial as present.
///
/// Most of /system is not stat-able from an app or shell domain (SELinux), so a plain exists() check
/// reports false for files that init reads fine. Reporting them as absent would make the installer
/// choose a worse target on exactly the builds that are locked down.
fn present(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(_) => true,
        Err(e) => e.kind() == std::io::ErrorKind::PermissionDenied,
    }
}

fn first_existing(root: &Path, candidates: &[&str]) -> Option<PathBuf> {
    candidates
        .iter()
        .map(|rel| root.join(rel))
        .find(|path| present(path))
}

/// Resolves one platform tool under root, preferring the standard bin directories.
///
/// Pure over a filesystem root so the rule is testable without a device: the first directory that
/// carries the tool wins, and "no tool found" is a reportable answer, not a silent fallback.
pub fn find_tool(root: &Path, name: &str) -> Option<PathBuf> {
    BIN_DIRS
        .iter()
        .map(|dir| root.join(dir).join(name))
        .find(|path| present(path) && !path.is_dir())
}

pub fn detect(root: &Path, state_dir: &Path) -> Profile {
    Profile {
        su_entry: first_existing(root, &SU_ENTRIES),
        tmp_dir: first_existing(root, &TMP_DIRS),
        init_rc: first_existing(root, &INIT_RC_SOURCES),
        bin_dir: BIN_DIRS
            .iter()
            .map(|dir| root.join(dir))
            .find(|path| path.is_dir()),
        state_dir: state_dir.to_path_buf(),
        has_pm: find_tool(root, "pm").is_some(),
        has_appops: find_tool(root, "appops").is_some(),
        has_settings: find_tool(root, "settings").is_some(),
    }
}

/// The command and arguments that run a platform tool, falling back to the cmd multiplexer.
///
/// Some builds ship only cmd and no per-tool wrapper (or the reverse). Returning the argv keeps the
/// caller free of probe logic and makes the fallback testable.
pub fn tool_argv(root: &Path, name: &str) -> Vec<String> {
    // `cmd` IS the multiplexer: prefixing it with itself would produce `cmd cmd package ...`, which
    // fails everywhere. It is also the one tool that must work in a context where stat() on /system
    // may be denied, so it never goes through the lookup below.
    if name == "cmd" {
        return vec![root.join("system/bin/cmd").display().to_string()];
    }
    if let Some(path) = find_tool(root, name) {
        return vec![path.display().to_string()];
    }
    let cmd = find_tool(root, "cmd")
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "/system/bin/cmd".to_string());
    vec![cmd, name.to_string()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pr-device-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    #[test]
    fn detection_prefers_the_names_the_build_actually_has() {
        let root = scratch("detect");
        std::fs::create_dir_all(root.join("system/bin")).unwrap();
        std::fs::create_dir_all(root.join("data/local/tmp")).unwrap();
        std::fs::create_dir_all(root.join("system/etc/init")).unwrap();
        std::fs::write(root.join("system/bin/su"), "x").unwrap();
        std::fs::write(root.join("system/bin/pm"), "x").unwrap();
        std::fs::write(root.join("system/etc/init/vold.rc"), "x").unwrap();

        let profile = detect(&root, Path::new("/data/adb/phaseroot"));
        assert_eq!(profile.su_entry, Some(root.join("system/bin/su")));
        assert_eq!(profile.tmp_dir, Some(root.join("data/local/tmp")));
        assert_eq!(profile.init_rc, Some(root.join("system/etc/init/vold.rc")));
        assert!(profile.has_pm);
        assert!(!profile.has_appops, "absent tool must report false");
        assert_eq!(
            profile.backing_entry(),
            Some(root.join("data/local/tmp/.pr_su"))
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_build_without_the_wrappers_falls_back_to_cmd() {
        let root = scratch("cmd");
        std::fs::create_dir_all(root.join("system").join("bin")).unwrap();
        std::fs::write(root.join("system").join("bin").join("cmd"), "x").unwrap();
        let cmd_display = root.join("system/bin").join("cmd").display().to_string();
        assert_eq!(
            tool_argv(&root, "appops"),
            vec![cmd_display.clone(), "appops".to_string()]
        );
        std::fs::write(root.join("system").join("bin").join("appops"), "x").unwrap();
        let appops_display = root.join("system/bin").join("appops").display().to_string();
        assert_eq!(tool_argv(&root, "appops"), vec![appops_display]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_device_with_no_su_entry_is_reported_not_guessed() {
        let root = scratch("empty");
        std::fs::create_dir_all(root.join("system/bin")).unwrap();
        let profile = detect(&root, Path::new("/data/adb/phaseroot"));
        assert_eq!(profile.su_entry, None);
        assert_eq!(profile.backing_entry(), None);
        assert!(profile.to_json().contains("\"su_entry\":null"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
