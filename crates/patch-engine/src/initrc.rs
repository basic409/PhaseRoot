// SPDX-License-Identifier: GPL-2.0-only
//! Host-side artifacts for the kernel-side `init.rc` redirect.
//!
//! The device has no rc import point in its ramdisk, so the kernel serves
//! `/data/adb/phaseroot/init.rc` in place of `/system/etc/init/hw/init.rc` for init (pid 1).
//! This module builds the two files that redirect expects:
//!
//! | file | role |
//! | --- | --- |
//! | `init.rc` | byte copy of the stock boot script plus one `import` line at the tail |
//! | `phaseroot.rc` | the imported file: one `oneshot` service running `boot.sh` |
//!
//! Everything here is **host-side generation**: no image is touched, nothing is flashed, and the
//! paths under `/data/adb` are only strings written into text files.
//!
//! The redirect is fail-open on the device (see `kernel-stub::initrc`): if the staged file is
//! absent, init silently keeps parsing the stock `init.rc`. That makes "delete the staged file"
//! a complete rollback.

use std::fmt;
use std::path::{Path, PathBuf};

/// Directory the kernel redirect points at (must match `kernel_stub::initrc::BACKING_PATH`).
pub const PHASE_ROOT_DIR: &str = "/data/adb/phaseroot";

/// Path init asks for; the kernel rewrites exactly this name.
pub const TARGET_PATH: &str = "/system/etc/init/vold.rc";

/// Staged copy that replaces TARGET_PATH.
pub const STAGED_INIT_RC: &str = "/metadata/vendor-helper/vold.rc";

/// Extra rc file imported at the tail of the staged `init.rc`.
pub const PHASE_RC_PATH: &str = "/data/adb/phaseroot/phaseroot.rc";

/// Boot script the generated service runs.
pub const BOOT_SH_PATH: &str = "/data/adb/phaseroot/boot.sh";
/// State directory the generated service lines point at (binaries, secrets, hook script).
pub const STATE_DIR: &str = "/data/adb/phaseroot";
/// The framework phase service: runs the late phase directly as root, no daemon key needed.
pub const SERVICE_LATE_NAME: &str = "vendor-helper-late";
/// Kernel-served su entry used to elevate the boot script.
///
/// It is only ever named *inside a command string*: the redirect that serves it is stateless and
/// UID-gated, so the path does not have to exist on disk when init parses the rc file.
pub const SU_ENTRY_PATH: &str = "/product/bin/su";

/// Interpreter used as the service executable.
///
/// init resolves a service executable while parsing the rc file (t~1.9 s), before /data is mounted,
/// and silently drops any service whose path does not exist yet - a script under /data/adb never
/// qualifies. /system/bin/sh always exists, and the staged script is only named inside the command
/// string, where it is read by the elevated (trusted-credential) child at late_start time.
pub const SERVICE_EXEC: &str = "/system/bin/sh";

/// Service name used in the generated `phaseroot.rc`.
/// Service name and staging path are deliberately neutral: both are visible from userspace
/// (`init.svc.<name>` and `ls /metadata`), and a product name there is a one-line detection hit.
pub const SERVICE_NAME: &str = "vendor-helper";

/// The exact line appended to the staged `init.rc`.
pub const IMPORT_LINE: &str = "import /data/adb/phaseroot/phaseroot.rc";

/// Marker that identifies our own tail block, so re-runs do not stack imports.
const BLOCK_MARKER: &str = "# PhaseRoot initrc-apply: staged init.rc";

/// Errors from `plan` / `write`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitRcError {
    /// The source file is empty, so there is nothing to copy.
    EmptySource,
    /// A filesystem operation failed.
    Io {
        /// Path the operation touched.
        path: String,
        /// Underlying error text.
        error: String,
    },
}

impl fmt::Display for InitRcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InitRcError::EmptySource => {
                write!(f, "source init.rc is empty: refusing to generate artifacts")
            }
            InitRcError::Io { path, error } => write!(f, "{path}: {error}"),
        }
    }
}

impl std::error::Error for InitRcError {}

/// Result of planning the two artifacts, before anything is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitRcPlan {
    /// Contents of the staged `init.rc`.
    pub init_rc: Vec<u8>,
    /// Contents of the generated `phaseroot.rc`.
    pub phaseroot_rc: Vec<u8>,
    /// Whether the `import` line was appended (false when the source already carried it).
    pub appended_import: bool,
}

/// Trims ASCII whitespace from both ends of a byte slice (no allocation).
fn trim_ascii(mut line: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = line {
        if first.is_ascii_whitespace() {
            line = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = line {
        if last.is_ascii_whitespace() {
            line = rest;
        } else {
            break;
        }
    }
    line
}

/// Whether a `--source` file is the one the redirect replaces.
///
/// The staged copy is served *in place of* `TARGET_PATH`, so its content must be that file plus the
/// stanza. Passing a different source (the main init.rc, for example) puts a second copy of init.rc at
/// the vold.rc slot: init then parses a duplicate of every import and service and refuses to boot. This
/// guard exists because that exact mistake cost a device brick.
pub fn is_redirect_source(name: &str) -> bool {
    name == "vold.rc"
}

/// Whether any line of `source` is already exactly IMPORT_LINE.
///
/// Checking line-by-line (rather than a substring search) keeps a commented-out
/// `# import ...` from being mistaken for a real one.
#[must_use]
pub fn has_import_line(source: &[u8]) -> bool {
    source
        .split(|b| *b == b'\n')
        .any(|line| trim_ascii(line) == IMPORT_LINE.as_bytes())
}

/// Renders the generated `phaseroot.rc`.
///
/// The fingerprint is a short hex digest of the injected config block; it is written as a comment
/// so a staged artifact on the device can be matched to the payload it belongs to. It carries no
/// key material.
#[must_use]
pub fn render_phaseroot_rc(fingerprint: &str) -> Vec<u8> {
    [
        "# PhaseRoot initrc-apply: generated by patch-engine initrc-apply.\n".to_string(),
        format!("# Loaded only through the kernel-side single-file redirect\n#   {TARGET_PATH} -> {STAGED_INIT_RC}\n"),
        "# for init (pid 1). Nothing else can reach this file through that name.\n".to_string(),
        format!("# config fingerprint: {fingerprint}\n#\n"),
        format!("# Rollback: delete {STAGED_INIT_RC} (and this file). The kernel then\n"),
        format!("# falls back to the stock {TARGET_PATH}; no boot-time state is left behind.\n#\n"),
        format!("service {SERVICE_NAME} {SERVICE_EXEC} -c \"{SU_ENTRY_PATH} -c {BOOT_SH_PATH}\"\n"),
        "    class late_start\n".to_string(),
        "    user shell\n".to_string(),
        "    oneshot\n".to_string(),
        "\n".to_string(),

    ]
    .concat()
    .into_bytes()
}

/// Builds both artifacts from a stock `init.rc`.
///
/// The copy is byte-exact: only a trailing newline (if missing) and the appended block are added,
/// so every existing directive, comment and blank line survives untouched.
///
/// # Errors
///
/// Returns InitRcError::EmptySource for an empty source.
pub fn plan(source: &[u8], fingerprint: &str) -> Result<InitRcPlan, InitRcError> {
    if source.is_empty() {
        return Err(InitRcError::EmptySource);
    }
    let mut init_rc = Vec::with_capacity(source.len() + 512);
    init_rc.extend_from_slice(source);
    if !init_rc.ends_with(b"\n") {
        init_rc.push(b'\n');
    }
    // Inline the services instead of importing phaseroot.rc: an import would be a *second* lookup
    // that does not go through the redirect and is still subject to the adb_data_file label.
    let marker = format!("service {SERVICE_NAME} {SERVICE_EXEC} -c");
    let appended_import = !String::from_utf8_lossy(source).contains(&marker);
    if appended_import {
        let block = [
            format!("\n{BLOCK_MARKER} (kernel redirect: {TARGET_PATH} -> {STAGED_INIT_RC})\n"),
            format!(
                "service {SERVICE_NAME} {SERVICE_EXEC} -c \"{SU_ENTRY_PATH} -c {BOOT_SH_PATH}\"\n"
            ),
            "    class late_start\n".to_string(),
            "    user shell\n".to_string(),
            "    group shell\n".to_string(),
            // The boot service must run in a domain that can reach servicemanager: the vendor shell
            // domain (oppo_shell) cannot, which made every child report "Can't find service: package".
            "    seclabel u:r:shell:s0\n".to_string(),
            "    oneshot\n".to_string(),
            "    disabled\n".to_string(),
            "\n".to_string(),
            // A second service that would run the framework phase was attempted and abandoned: init
            // never registered it (getprop init.svc.<name> empty, its probe file never created, four
            // reboots in a row), while the daemon-owned path is verified end to end. The finding is
            // recorded in the review material instead of shipping an unverified stanza.
            "on property:sys.boot_completed=1\n".to_string(),
            format!("    start {SERVICE_NAME}\n"),
        ]
        .concat();
        init_rc.extend_from_slice(block.as_bytes());
    }
    Ok(InitRcPlan {
        init_rc,
        phaseroot_rc: render_phaseroot_rc(fingerprint),
        appended_import,
    })
}
/// Writes `init.rc` and `phaseroot.rc` into `dir` (created if missing).
///
/// Returns the two written paths in that order.
///
/// # Errors
///
/// Returns InitRcError::Io when the directory cannot be created or a file cannot be written.
pub fn write(dir: &Path, plan: &InitRcPlan) -> Result<(PathBuf, PathBuf), InitRcError> {
    std::fs::create_dir_all(dir).map_err(|e| InitRcError::Io {
        path: dir.display().to_string(),
        error: e.to_string(),
    })?;
    let init_rc = dir.join("init.rc");
    let phaseroot_rc = dir.join("phaseroot.rc");
    for (path, bytes) in [
        (&init_rc, &plan.init_rc),
        (&phaseroot_rc, &plan.phaseroot_rc),
    ] {
        std::fs::write(path, bytes).map_err(|e| InitRcError::Io {
            path: path.display().to_string(),
            error: e.to_string(),
        })?;
    }
    Ok((init_rc, phaseroot_rc))
}

/// Lowercase hex SHA-256 of `bytes` (full 64 characters).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Short config fingerprint written into `phaseroot.rc`: first 16 hex chars of SHA-256.
#[must_use]
pub fn config_fingerprint(config_bytes: &[u8]) -> String {
    let full = sha256_hex(config_bytes);
    full.get(..16).unwrap_or(&full).to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_the_redirected_file_is_accepted_as_source() {
        assert!(super::is_redirect_source("vold.rc"));
        // The main init.rc is the mistake that bricked a device: it duplicates every import and
        // service at the vold.rc slot.
        assert!(!super::is_redirect_source("init.rc"));
        assert!(!super::is_redirect_source(""));
        assert!(!super::is_redirect_source("Vold.rc"));
    }

    use super::*;

    const STOCK: &[u8] = b"# stock init.rc\non init\n    write /proc/1/oom_score_adj -1000\n";

    /// The exact service line the injected block must carry. /system/bin/sh exists before /data is
    /// mounted (init resolves service executables while parsing), and the real script is reached
    /// through the kernel-served su entry, which elevates an allowlisted uid (shell).
    fn service_line() -> String {
        format!(
            "service {SERVICE_NAME} /system/bin/sh -c \"/product/bin/su -c /data/adb/phaseroot/boot.sh\""
        )
    }

    #[test]
    fn appends_one_import_line_and_keeps_every_byte() {
        let p = plan(STOCK, "0123456789abcdef").expect("plan");
        assert!(p.appended_import);
        let text = String::from_utf8(p.init_rc.clone()).expect("utf8");
        assert!(text.starts_with(std::str::from_utf8(STOCK).expect("utf8")));
        // Stock bytes survive verbatim; the injected block defines exactly one boot service.
        assert_eq!(text.matches(&service_line()).count(), 1);
        assert!(text
            .trim_end()
            .ends_with(&format!("    start {SERVICE_NAME}")));
        // Exactly one blank line separates the stock tail from the injected block.
        assert!(text.contains("\n\n# PhaseRoot initrc-apply: staged init.rc"));
    }

    #[test]
    fn adds_missing_trailing_newline_only() {
        let p = plan(b"on init\n    setprop a b", "f").expect("plan");
        let text = String::from_utf8(p.init_rc).expect("utf8");
        assert!(text.starts_with("on init\n    setprop a b\n"));
        assert!(text.contains(&service_line()));
        // Exactly one blank line before the injected block, even though a newline was added.
        assert_eq!(text.matches("\n\n# PhaseRoot").count(), 1);
        assert!(!text.contains("b\n\n\n"));
    }

    #[test]
    fn rerun_is_idempotent() {
        let first = plan(STOCK, "f").expect("plan");
        let second = plan(&first.init_rc, "f").expect("plan");
        assert!(!second.appended_import);
        assert_eq!(first.init_rc, second.init_rc);
        let text = String::from_utf8(second.init_rc).expect("utf8");
        assert_eq!(text.matches(&service_line()).count(), 1);
    }

    #[test]
    fn commented_import_does_not_count_as_present() {
        let src = b"# import /data/adb/phaseroot/phaseroot.rc\non init\n";
        assert!(!has_import_line(src));
        assert!(plan(src, "f").expect("plan").appended_import);
    }

    #[test]
    fn empty_source_is_rejected() {
        assert_eq!(plan(b"", "f"), Err(InitRcError::EmptySource));
    }

    #[test]
    fn phaseroot_rc_declares_the_expected_service() {
        let rc = String::from_utf8(render_phaseroot_rc("deadbeefdeadbeef")).expect("utf8");
        assert!(rc.contains(&format!("{}\n", service_line())));
        assert!(rc.contains("    class late_start\n"));
        assert!(rc.contains("    oneshot\n"));
        assert!(rc.contains("config fingerprint: deadbeefdeadbeef"));
        // Every service block line must be indented exactly four spaces.
        for line in rc.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
            assert!(
                line.starts_with("service ") || line.starts_with("    "),
                "bad rc line: {line:?}"
            );
        }
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(config_fingerprint(b"abc"), "ba7816bf8f01cfea");
    }

    #[test]
    fn write_creates_both_files() {
        let dir = std::env::temp_dir().join(format!(
            "pr-initrc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let p = plan(STOCK, "0011223344556677").expect("plan");
        let (a, b) = write(&dir, &p).expect("write");
        assert_eq!(std::fs::read(&a).expect("read init.rc"), p.init_rc);
        assert_eq!(
            std::fs::read(&b).expect("read phaseroot.rc"),
            p.phaseroot_rc
        );
        assert!(a.ends_with("init.rc"));
        assert!(b.ends_with("phaseroot.rc"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
