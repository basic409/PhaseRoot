// SPDX-License-Identifier: GPL-2.0-only
//! `prctl`: command-line interface for PhaseRoot.
//!
//! Subcommand groups:
//!
//! | Group | Purpose |
//! | --- | --- |
//! | `key` / `keygen` | Passphrase key derivation, public-key sealing, signing & verification |
//! | `auth` | Handshake with the authorization daemon (`classify` offline, `request` online) |
//! | `daemon` | Daemon lifecycle (`start` / `stop` / `status`) |
//! | `policy` | App authorization rules |
//! | `mod` / `boot` | Module runtime and boot stages |
//! | `exec` / `su` / `verify` | Privileged execution and kernel-side selftest |
//! | `doctor` | End-to-end health check (entry / pubkey / daemon / policy) |
//!
//! High-risk operations (installing the su entry binary) are only available under the `dev-entry` feature.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use zeroize::Zeroizing;

mod apk_sig;
mod authorization;
pub(crate) mod boot_flash;
mod bridge;
#[allow(dead_code)]
mod client;
mod device;
mod identity;
mod migrate;
mod module_manifest;
mod modules;
#[allow(dead_code)]
mod policy;
mod privacy;
mod prop;
mod safe_fs;
mod selftest;
mod sha1;
mod sha256;
mod subject_txn;
mod sve;
mod verify;

use client::Secrets;

type CmdResult = Result<(), String>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(sub) = args.first().map(|s| s.as_str()) else {
        print_usage();
        return ExitCode::from(2);
    };
    let rest = &args[1..];
    let result = match sub {
        "keygen" => cmd_keygen(rest),
        "verify" => cmd_verify(rest),
        "exec" => cmd_exec(rest),
        "su" => cmd_su(rest),
        "policy" => cmd_policy(rest),
        "sve" => cmd_sve(rest),
        "tree" => cmd_tree(rest),
        "privacy" => cmd_privacy(rest),
        "mod" => cmd_mod(rest),
        "boot" => cmd_boot(rest),
        // Elevated for the same reason as daemon: the manager runs prctl as an app uid, and the
        // management tree (where the leftovers live) is only visible through the session.
        "migrate" => with_elevation(&args, || cmd_migrate(rest)),
        "device" => cmd_device(rest),
        "bridge" => cmd_bridge(rest),
        "auth" => cmd_auth(rest),
        "key" => cmd_key(rest),
        // Elevated: the manager starts the daemon as an app uid, and the daemon writes its pid and
        // socket under the root-owned state directory. Without the session this failed inside the app
        // with ENOENT while the identical command from a shell succeeded.
        "daemon" => with_elevation(&args, || cmd_daemon(rest)),
        "doctor" => cmd_doctor(rest),
        "prop" => cmd_prop(rest),
        "apps" => with_elevation(&args, || cmd_apps(rest)),
        "service" => with_elevation(&args, || cmd_service(rest)),
        "entry" => cmd_entry(rest),
        "version" | "--version" | "-V" => {
            println!(
                "{{\"name\":\"prctl\",\"version\":\"{}\",\"arch\":\"{}\",\"os\":\"{}\"}}",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::ARCH,
                std::env::consts::OS
            );
            Ok(())
        }
        "help" | "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("unknown subcommand: {other}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ERR: {e}");
            // `exec`/`su` record the child status here; every other failure keeps 1.
            ExitCode::from(CHILD_EXIT.load(std::sync::atomic::Ordering::Relaxed))
        }
    }
}

/// The usage text, also read by a test that keeps the command list in sync with the dispatcher.
fn usage_text() -> String {
    String::from(
        "prctl <command>\n\
         \n\
         key      init|pub|fingerprint|seal|open|sign|verify\n\
         auth     classify|request\n\
         daemon   start|stop|status\n\
         policy   list|allow|deny|revoke|check|flush\n\
         mod      list|install|remove|run|stop|status|logs|boot-stage|selftest|inspect|foreign-list|runtime-version|sync-avc\n\
         boot     install-hooks|status|slot-info|dump|flash|restore|find-ksu-backup|find-magisk-backup|find-apatch-backup|repair-keystore|prepare-stock|uninstall|reboot
         migrate  scan|clean --yes|keep [--root DIR]
device   profile [--root DIR] [--state DIR]\n\
         sve      install|status|verify|tables|feed|clean|reconcile\n\
         tree     deny|allow --uid N|sync\n\
         privacy  apply|revert|status --uid N\n\
         prop     set|unset|apply|harden|status|disable\n\
         service  restart <name>\n\
         exec     [--secrets P] -- <cmd...>\n\
         su       [--secrets P] -- <cmd...>\n\
         verify   [--secrets P] [--mod-proc]\n\
         bridge   serve --socket P [--token-hex H | --token-stdin | --token-file P]\n\
         keygen   --out P\n\
         entry    install --secrets P --entry PATH\n\
         doctor\n\
         version"
    )
}

fn print_usage() {
    eprintln!("{}", usage_text());
}

fn take_opt(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == "--" {
            break;
        }
        if args[i] == name {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == name)
}

/// Raw arguments after `--`.
fn tail_args(args: &[String]) -> Vec<String> {
    args.iter()
        .skip_while(|a| a.as_str() != "--")
        .skip(1)
        .cloned()
        .collect()
}

/// Loads credentials from `--secrets` file or `--key64-stdin` (cached per process so
/// `with_elevation` + subcommand handlers do not drain stdin twice).
fn load_secrets(args: &[String]) -> Result<Secrets, String> {
    if let Some(path) = take_opt(args, "--secrets") {
        return Secrets::from_file(Path::new(&path));
    }
    if has_flag(args, "--key64-stdin") {
        static STDIN_KEY64_CACHE: std::sync::OnceLock<Result<Secrets, String>> =
            std::sync::OnceLock::new();
        return STDIN_KEY64_CACHE
            .get_or_init(|| {
                let raw = read_stdin_line()?;
                Secrets::from_key64_hex(&raw)
            })
            .clone();
    }
    Err("missing --secrets <path> or --key64-stdin".to_string())
}

fn modules_dir(args: &[String]) -> PathBuf {
    take_opt(args, "--dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(modules::DEFAULT_MODULES_DIR))
}

#[cfg(unix)]
fn libc_getuid() -> u32 {
    client::current_uid()
}

#[cfg(not(unix))]
fn libc_getuid() -> u32 {
    0
}

/// `prctl entry install --secrets S [--entry PATH]`: installs the entry binary with current credentials (internally calls its `--install-su`).
///
/// Entry installation must embed the public key into the binary itself, so it delegates to the entry binary; here we only pass `sys_nr`/`fast_fail_key`.
/// Restores the executable bit on the served entry if it was cleared.
///
/// The kernel cannot do this itself: opening the served entry from kernel context is intercepted by
/// the su hook. A root userspace process can, so boot.sh calls this every boot. Runs without secrets
/// (chmod needs none); chmod goes through an fd so only the open is subject to the su hook.
fn cmd_entry_repair(args: &[String]) -> CmdResult {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let entry =
            take_opt(args, "--entry").unwrap_or_else(|| "/data/local/tmp/.pr_su".to_string());
        let path = std::path::Path::new(&entry);
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) => return Err(format!("stat {entry}: {e}")),
        };
        if !meta.is_file() {
            return Err(format!("{entry}: not a regular file"));
        }
        let mode = meta.permissions().mode();
        if entry_not_executable(mode) {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .open(path)
                .map_err(|e| format!("open {entry}: {e}"))?;
            f.set_permissions(std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod {entry}: {e}"))?;
            eprintln!("entry repair: {entry} restored from {mode:o} to 755");
            println!("{{\"repaired\":true,\"entry\":\"{entry}\",\"from\":\"{mode:o}\"}}");
        } else {
            println!("{{\"repaired\":false,\"entry\":\"{entry}\",\"mode\":\"{mode:o}\"}}");
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = args;
        Err("entry repair is unix-only".into())
    }
}

/// Patches the `SuConfig` slot inside a `pr-su` binary in place.
///
/// The magic is compared via XOR mask so the literal bytes `PRSU0001` do not appear in `prctl`.
#[allow(dead_code)]
fn patch_su_entry_bytes(
    bin: &mut [u8],
    sys_nr: u64,
    fast_fail_key: u64,
    pubkey: &[u8],
) -> Result<(), String> {
    if sys_nr == 0 || fast_fail_key == 0 {
        return Err("invalid sys_nr or fast_fail_key".into());
    }
    if !matches!(pubkey.len(), 64 | 65) {
        return Err(format!(
            "invalid pubkey length {} (expected 64 or 65)",
            pubkey.len()
        ));
    }
    const MASKED: [u8; 8] = [
        b'P' ^ 0x5A,
        b'R' ^ 0x5A,
        b'S' ^ 0x5A,
        b'U' ^ 0x5A,
        b'0' ^ 0x5A,
        b'0' ^ 0x5A,
        b'0' ^ 0x5A,
        b'1' ^ 0x5A,
    ];
    let mut hit: Option<usize> = None;
    let mut i = 0usize;
    while i + 8 <= bin.len() {
        let mut ok = true;
        for (j, &m) in MASKED.iter().enumerate() {
            if (bin[i + j] ^ 0x5A) != m {
                ok = false;
                break;
            }
        }
        if ok {
            if hit.is_some() {
                return Err("su config slot missing or ambiguous".into());
            }
            hit = Some(i);
            i += 8;
        } else {
            i += 1;
        }
    }
    let off = hit.ok_or_else(|| "su config slot missing or ambiguous".to_string())?;
    if !off.checked_add(96).is_some_and(|end| end <= bin.len()) {
        return Err(format!(
            "su config slot at {off} does not fit in the binary ({} bytes)",
            bin.len()
        ));
    }
    bin[off + 8..off + 16].copy_from_slice(&sys_nr.to_le_bytes());
    bin[off + 16..off + 24].copy_from_slice(&fast_fail_key.to_le_bytes());
    for b in &mut bin[off + 24..off + 89] {
        *b = 0;
    }
    bin[off + 24..off + 24 + pubkey.len()].copy_from_slice(pubkey);
    bin[off + 92..off + 96].copy_from_slice(&(pubkey.len() as u32).to_le_bytes());
    Ok(())
}

#[cfg(all(unix, target_arch = "aarch64"))]
fn pr_entry_fsetxattr(fd: i32, name: &[u8], value: &[u8]) -> isize {
    unsafe {
        client::raw_syscall6(
            7, /* SYS_FSETXATTR */
            fd as usize,
            name.as_ptr() as usize,
            value.as_ptr() as usize,
            value.len(),
            0,
            0,
        )
    }
}

#[cfg(all(unix, target_arch = "aarch64"))]
fn pr_entry_setxattr(path: &str, name: &[u8], value: &[u8]) -> isize {
    let mut p = path.as_bytes().to_vec();
    p.push(0);
    unsafe {
        client::raw_syscall6(
            5, /* SYS_SETXATTR */
            p.as_ptr() as usize,
            name.as_ptr() as usize,
            value.as_ptr() as usize,
            value.len(),
            0,
            0,
        )
    }
}

#[cfg(all(unix, target_arch = "aarch64"))]
fn pr_entry_fgetxattr(fd: i32, name: &[u8], buf: &mut [u8]) -> isize {
    unsafe {
        client::raw_syscall6(
            10, /* SYS_FGETXATTR */
            fd as usize,
            name.as_ptr() as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
            0,
            0,
        )
    }
}

#[cfg(all(unix, target_arch = "aarch64"))]
const PR_ENTRY_SELINUX_LABEL: &[u8] = b"u:object_r:system_file:s0\0";
#[cfg(unix)]
const PR_ENTRY_RUNTIME: &str = "/data/local/tmp/.pr_su";
#[cfg(unix)]
const PR_ENTRY_SIDECAR: &str = "/data/local/tmp/.pr_su.fingerprint";

#[cfg(unix)]
fn pr_entry_enter_mount_master() -> bool {
    use std::os::unix::io::AsRawFd;
    if let Ok(f) = std::fs::File::open("/proc/1/ns/mnt") {
        let rc = unsafe {
            client::raw_syscall6(
                268, /* SYS_SETNS */
                f.as_raw_fd() as usize,
                client::CLONE_NEWNS,
                0,
                0,
                0,
                0,
            )
        };
        rc == 0
    } else {
        false
    }
}

#[cfg(unix)]
fn pr_entry_cleanup_legacy_overlay() {
    let Ok(mi) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return;
    };
    for line in mi.lines() {
        let mut cols = line.split_whitespace();
        let mp = cols.nth(4).unwrap_or("");
        if mp == "/product/bin" || mp == "/dev/.pr_su_stage" {
            let mut t = mp.as_bytes().to_vec();
            t.push(0);
            let _ = unsafe {
                client::raw_syscall6(
                    client::SYS_UMOUNT2,
                    t.as_ptr() as usize,
                    2, /* MNT_DETACH */
                    0,
                    0,
                    0,
                    0,
                )
            };
        }
    }
}

#[cfg(unix)]
fn pr_entry_verify_file(path: &str, expected: &[u8]) -> Result<(), String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    #[cfg(target_arch = "aarch64")]
    use std::os::unix::io::AsRawFd;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open {path}: {e}"))?;
    let meta = f.metadata().map_err(|e| format!("fstat {path}: {e}"))?;
    if !meta.file_type().is_file() || meta.uid() != 0 {
        return Err(format!("{path}: untrusted owner/type"));
    }
    if meta.mode() & 0o777 != 0o755 {
        return Err(format!(
            "{path}: mode={:o} (expected 755)",
            meta.mode() & 0o777
        ));
    }
    let mut actual = Vec::new();
    f.read_to_end(&mut actual)
        .map_err(|e| format!("read {path}: {e}"))?;
    if actual != expected {
        return Err(format!("{path}: content mismatch"));
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut buf = [0u8; 64];
        let n = pr_entry_fgetxattr(f.as_raw_fd(), b"security.selinux\0", &mut buf);
        if n <= 0 {
            return Err(format!("{path}: fgetxattr rc={n}"));
        }
        let raw = &buf[..n as usize];
        let label = raw.strip_suffix(&[0]).unwrap_or(raw);
        let want = PR_ENTRY_SELINUX_LABEL
            .strip_suffix(&[0])
            .unwrap_or(PR_ENTRY_SELINUX_LABEL);
        if label != want {
            return Err(format!(
                "{path}: label mismatch: {}",
                String::from_utf8_lossy(label)
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn pr_entry_write_atomic(
    target: &str,
    bytes: &[u8],
    mode: u32,
    set_label: bool,
) -> Result<(), String> {
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    let mut rnd = [0u8; 8];
    let suffix = if getrandom::getrandom(&mut rnd).is_ok() {
        rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
    } else {
        format!("{:x}", std::process::id())
    };
    let tmp = format!("{target}.{suffix}.tmp");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true)
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = opts
            .open(&tmp)
            .map_err(|e| format!("create_new {tmp}: {e}"))?;
        if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("write {tmp}: {e}"));
        }
        if unsafe { libc::fchmod(f.as_raw_fd(), mode as libc::mode_t) } != 0 {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("fchmod {tmp}: {}", std::io::Error::last_os_error()));
        }
        #[cfg(target_arch = "aarch64")]
        if set_label {
            let rc =
                pr_entry_fsetxattr(f.as_raw_fd(), b"security.selinux\0", PR_ENTRY_SELINUX_LABEL);
            if rc != 0 {
                drop(f);
                let _ = std::fs::remove_file(&tmp);
                return Err(format!("fsetxattr {tmp}: rc={rc}"));
            }
        }
        let _ = set_label;
        if f.seek(SeekFrom::Start(0)).is_err() {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("seek {tmp}"));
        }
        let meta = f.metadata().map_err(|e| format!("fstat {tmp}: {e}"))?;
        if !meta.file_type().is_file() || meta.uid() != 0 || (meta.mode() & 0o777) != mode {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("untrusted staged file {tmp}"));
        }
        let mut readback = Vec::new();
        f.read_to_end(&mut readback)
            .map_err(|e| format!("readback {tmp}: {e}"))?;
        if readback != bytes {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("{tmp}: content verification failed"));
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("refusing to replace symlink: {target}"));
        }
    }
    if let Err(e) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("rename -> {target}: {e}"));
    }
    let _ = std::fs::set_permissions(target, std::fs::Permissions::from_mode(mode));
    #[cfg(target_arch = "aarch64")]
    if set_label {
        let _ = pr_entry_setxattr(target, b"security.selinux\0", PR_ENTRY_SELINUX_LABEL);
    }
    Ok(())
}

#[cfg(unix)]
fn pr_entry_repair_existing(
    target: &str,
    expected: &[u8],
    set_label: bool,
) -> Result<bool, String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let Ok(meta) = std::fs::symlink_metadata(target) else {
        return Ok(false);
    };
    if !meta.file_type().is_file() || meta.uid() != 0 {
        return Ok(false);
    }
    let mut f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(target)
    {
        Ok(f) => f,
        Err(_) => return Ok(false),
    };
    let mut actual = Vec::new();
    if f.read_to_end(&mut actual).is_err() || actual != expected {
        return Ok(false);
    }
    if meta.mode() & 0o777 != 0o755 {
        let _ = std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o755));
    }
    #[cfg(target_arch = "aarch64")]
    if set_label {
        let _ = pr_entry_setxattr(target, b"security.selinux\0", PR_ENTRY_SELINUX_LABEL);
    }
    let _ = (set_label, pr_entry_verify_file);
    Ok(true)
}

#[cfg(unix)]
fn pr_entry_sidecar_ok(expected_fp: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::symlink_metadata(PR_ENTRY_SIDECAR) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.uid() != 0 || (meta.mode() & 0o777) != 0o600 {
        return false;
    }
    std::fs::read_to_string(PR_ENTRY_SIDECAR)
        .map(|s| s.trim() == expected_fp)
        .unwrap_or(false)
}

#[cfg(unix)]
fn install_entry_inner(args: &[String]) -> Result<(), String> {
    let secrets = load_secrets(args)?;
    let state = state_dir(args);
    let src = take_opt(args, "--src")
        .or_else(|| take_opt(args, "--entry"))
        .unwrap_or_else(|| "/data/local/tmp/pr-mtfix/pr-su".to_string());

    let mut bin = std::fs::read(&src).map_err(|e| format!("read {src}: {e}"))?;
    if bin.is_empty() {
        return Err(format!("{src}: empty"));
    }

    let session = client::PhaseRootSession::open(&secrets)?;
    let sys_nr = session.sys_nr() as u64;
    let need_elevate = client::current_euid() != 0;
    if need_elevate {
        session.elevate().map_err(|e| format!("elevate: {e}"))?;
        normalize_elevated_selinux_domain();
    }
    let res = (|| -> Result<(), String> {
        // Read the public key after elevation: `/data/adb/phaseroot/keys/pub.hex` is root-only (0600).
        let pub_hex_path = state.join("keys").join("pub.hex");
        let pub_raw = std::fs::read_to_string(&pub_hex_path).map_err(|e| {
            format!(
                "refusing to install unbound entry: read {}: {e}",
                pub_hex_path.display()
            )
        })?;
        let pubkey = verify::hex_decode(pub_raw.trim())
            .map_err(|e| format!("invalid pubkey hex in {}: {e}", pub_hex_path.display()))?;
        if !matches!(pubkey.len(), 64 | 65) {
            return Err(format!(
                "invalid pubkey length {} in {} (expected 64 or 65)",
                pubkey.len(),
                pub_hex_path.display()
            ));
        }
        patch_su_entry_bytes(&mut bin, sys_nr, secrets.fast_fail_key, &pubkey)?;

        let _ = pr_entry_enter_mount_master();
        pr_entry_cleanup_legacy_overlay();

        let backup = state.join("bin").join("su");
        let backup_str = backup.display().to_string();
        if let Some(parent) = backup.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
            }
        }
        if !pr_entry_repair_existing(&backup_str, &bin, true)? {
            pr_entry_write_atomic(&backup_str, &bin, 0o755, true)?;
        }

        let fp = format!("len={} sha256={}", bin.len(), sha256::sha256_hex(&bin));
        if pr_entry_sidecar_ok(&fp) && pr_entry_repair_existing(PR_ENTRY_RUNTIME, &bin, true)? {
            pr_entry_verify_file(PR_ENTRY_RUNTIME, &bin)?;
        } else {
            pr_entry_write_atomic(PR_ENTRY_RUNTIME, &bin, 0o755, true)?;
            pr_entry_verify_file(PR_ENTRY_RUNTIME, &bin)?;
            write_private_file(Path::new(PR_ENTRY_SIDECAR), fp.as_bytes())?;
        }
        Ok(())
    })();
    if need_elevate {
        let _ = session.revert();
    }
    res
}

fn cmd_entry(args: &[String]) -> CmdResult {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    if sub == "repair" {
        return cmd_entry_repair(args);
    }
    if sub != "install" {
        return Err("expected: entry install|repair --secrets S [--src PATH] [--state DIR]".into());
    }
    #[cfg(unix)]
    {
        match install_entry_inner(args) {
            Ok(()) => {
                println!("ENTRY_STATE=confirmed");
                Ok(())
            }
            Err(e) => {
                println!("ENTRY_STATE=failed reason={e}");
                Err(e)
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = args;
        Err("entry install is unix-only".into())
    }
}
// ---------------------------------------------------------------- keygen / verify

/// `prctl keygen --out <path>`: generates local credentials (chmod 0600 after write).
fn cmd_keygen(args: &[String]) -> CmdResult {
    let out = take_opt(args, "--out").ok_or("expected: keygen --out <path>")?;
    let mut secret = [0u8; 32];
    getrandom::getrandom(&mut secret).map_err(|e| format!("getrandom: {e}"))?;
    let raw: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let secrets = Secrets::from_key64_hex(&raw)?;
    let bytes = Secrets::to_patch_config_bytes(&raw)?;
    write_private_file(Path::new(&out), &bytes)?;
    println!(
        "{{\"out\":\"{}\",\"syscall_nr\":{},\"bytes\":{}}}",
        out,
        secrets.syscall_nr(),
        bytes.len()
    );
    Ok(())
}

fn cmd_verify(args: &[String]) -> CmdResult {
    let secrets = load_secrets(args)?;
    let check_mod_proc = has_flag(args, "--mod-proc");
    let expected = take_opt(args, "--expect");
    verify::run_verify(secrets, check_mod_proc, expected.as_deref())
}

// ---------------------------------------------------------------- exec / su

/// Normalizes an elevated App caller's SELinux context (`u:r:untrusted_app:s0:cXXX,cYYY` / MCS)
/// to a clean, category-free `u:r:shell:s0` domain before any filesystem mutation.
///
/// Prevents PhaseRoot privileged writes from stamping random MCS categories onto `/data/misc/keystore`,
/// `/metadata`, or `/data/system`, which would cause stock `keystore2`/`vold` to fail on stock boot.
#[cfg(unix)]
pub(crate) fn normalize_elevated_selinux_domain() {
    if client::current_euid() != 0 {
        return;
    }
    let Ok(cur) = std::fs::read_to_string("/proc/self/attr/current") else {
        return;
    };
    let cur = cur.trim_end_matches('\0').trim();
    let dirty = cur.starts_with("u:r:untrusted_app")
        || cur.starts_with("u:r:priv_app")
        || cur.starts_with("u:r:isolated_app")
        || cur.contains(":s0:c");
    if dirty {
        let _ = std::fs::write("/proc/self/attr/current", b"u:r:shell:s0\0");
    }
}

#[cfg(not(unix))]
pub(crate) fn normalize_elevated_selinux_domain() {}

fn cmd_exec(args: &[String]) -> CmdResult {
    let secrets = load_secrets(args)?;
    let cmd = tail_args(args);
    if cmd.is_empty() {
        return Err("expected: exec [--secrets P] -- <cmd...>".into());
    }
    let session = client::PhaseRootSession::open(&secrets)?;
    session.elevate().map_err(|e| format!("elevate: {e}"))?;
    normalize_elevated_selinux_domain();
    let status = std::process::Command::new(&cmd[0])
        .args(&cmd[1..])
        .status()
        .map_err(|e| format!("spawn {}: {e}", cmd[0]))?;
    if !status.success() {
        let code = child_failure_code(&status);
        CHILD_EXIT.store(code, std::sync::atomic::Ordering::Relaxed);
        return Err(format!("command exited with {code}"));
    }
    Ok(())
}

/// `su`: same path as `exec`, preserving the exit-127-on-failure semantics.
fn cmd_su(args: &[String]) -> CmdResult {
    let secrets = load_secrets(args)?;
    let cmd = tail_args(args);
    let cmd = if cmd.is_empty() {
        vec!["/system/bin/sh".to_string()]
    } else {
        cmd
    };
    let session = client::PhaseRootSession::open(&secrets)?;
    session.elevate().map_err(|e| format!("elevate: {e}"))?;
    normalize_elevated_selinux_domain();
    let status = std::process::Command::new(&cmd[0])
        .args(&cmd[1..])
        .status()
        .map_err(|e| format!("spawn {}: {e}", cmd[0]))?;
    if !status.success() {
        // Same contract as exec: the caller sees the command status, not a flat 1.
        let code = child_failure_code(&status);
        CHILD_EXIT.store(code, std::sync::atomic::Ordering::Relaxed);
        return Err(format!("command exited with {code}"));
    }
    Ok(())
}

// ---------------------------------------------------------------- policy

fn policy_path(args: &[String]) -> PathBuf {
    take_opt(args, "--policy")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(policy::DEFAULT_POLICY_PATH))
}

/// Whether the caller named credentials, and therefore asked for the elevated path.
fn names_credentials(args: &[String]) -> bool {
    has_flag(args, "--secrets") || has_flag(args, "--key64-stdin")
}

/// Credentials for commands where they are optional.
///
/// Absent means "run the unprivileged path", but a credential file the caller *did* name must load:
/// swallowing that error turns "the key file is wrong" into a confusing permission failure from
/// whatever the command touches next, and on the install path it would run with the wrong keys.
fn optional_secrets(args: &[String]) -> Result<Option<Secrets>, String> {
    if names_credentials(args) {
        return Ok(Some(load_secrets(args)?));
    }
    // The manager cannot name credential files (it never learns the path), and its plain invocations
    // such as `migrate scan` still have to read the root-owned management tree. Every build stores the
    // config at a fixed place, so a caller without credentials falls back to it instead of running
    // unelevated and seeing an empty tree.
    let fallback = Path::new(sve::DEFAULT_STATE).join("secrets");
    if fallback.is_file() && client::current_euid() != 0 {
        // Unreadable to an app uid: fall through unelevated and let the command decide. Refusing
        // here would turn a readable-scan case into an error the manager cannot act on.
        if let Ok(secrets) = Secrets::from_file(&fallback) {
            return Ok(Some(secrets));
        }
    }
    Ok(None)
}

/// Elevates first if credentials are provided (`/data/adb` is root-writable only); otherwise runs directly.
fn with_elevation<F>(args: &[String], f: F) -> CmdResult
where
    F: FnOnce() -> CmdResult,
{
    // Loaded once: `--key64-stdin` consumes stdin, so a second load would read an empty key.
    let Some(secrets) = optional_secrets(args)? else {
        return f();
    };
    // Already root: the elevation exists to hand a non-root caller root. Applying it on top of root
    // swaps in the payload's trusted credential, and every child inherits that SID - measured on
    // device as "cmd: Can't find service: package" from all children of an elevated root process,
    // which is why the daemon's framework phase could never see the package service.
    if client::current_euid() == 0 {
        normalize_elevated_selinux_domain();
        return f();
    }
    let session = client::PhaseRootSession::open(&secrets)?;
    session.elevate().map_err(|e| format!("elevate: {e}"))?;
    normalize_elevated_selinux_domain();
    let out = f();
    // A failed revert leaves the process elevated for the rest of the run: report it instead of
    // dropping the only evidence that runtime state may still be dirty.
    if let Err(e) = session.revert() {
        eprintln!("warn: kernel session revert failed ({e}): runtime state may not be cleaned up");
    }
    out
}

/// prctl sve install: installs the emulation entry (content + mode + label). Legacy shim wrappers are retired.
///
/// Deliberately not wrapped in elevation: the emulation entry grants nothing, and the install only needs the
/// privileges of whoever runs it (root in practice, because it relabels the file).
/// Controls who may read the real management tree: prctl tree deny|allow --uid N.
///
/// Deliberately separate from the su allowlist: an identity that is convenient for running su (a
/// shell) should not also hand every process of that uid the module list, and the kernel keeps the
/// two decisions apart so a detector running there reads nothing.
/// Pushes the on-disk view/tree tables into the kernel.
///
/// The kernel establishes a table from its derived file only on first use, and a subject that never
/// touches the su path never triggers that replay - which is how an isolated application kept seeing
/// /proc after a reboot while the file already listed it. This makes the establishment explicit at boot.
fn tree_sync_tables(sve_enabled: bool, decoy_su: bool) -> &'static [(u32, &'static str)] {
    match (sve_enabled, decoy_su) {
        (false, _) => &[],
        (true, false) => &[(subject_txn::TABLE_TREE, "tree_deny")],
        (true, true) => &[
            (subject_txn::TABLE_TREE, "tree_deny"),
            (subject_txn::TABLE_VIEW, "view"),
        ],
    }
}

pub(crate) fn sync_sve_kernel_ext(dir: &Path, session: &client::PhaseRootSession) {
    let cfg = sve::load_config(dir);
    let enabled = sve::is_global_enabled(dir);
    let flags = cfg.kernel_feature_flags(enabled);
    if let Err(e) = sve::publish_sve_ext(dir, flags) {
        eprintln!("warn: publish_sve_ext({flags}) failed: {e}");
    }
    let synced_path = dir.join("run").join("sve.synced.pids");
    let feature_result = if enabled && cfg.pid_clock_isolation {
        let prev: Vec<u32> = std::fs::read_to_string(&synced_path)
            .ok()
            .map(|s| {
                s.lines()
                    .filter_map(|l| l.trim().parse::<u32>().ok())
                    .filter(|&p| p > 1)
                    .collect()
            })
            .unwrap_or_default();
        let next = sve::collect_protected_pids(dir);
        // Add-before-remove differential sync avoids leaving an unprotected window.
        for &pid in &next {
            let _ = session.set_hide_pid(pid, true);
        }
        for pid in prev {
            if !next.contains(&pid) {
                let _ = session.set_hide_pid(pid, false);
            }
        }
        if let Some(parent) = synced_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let body: String = next.iter().map(|p| format!("{p}\n")).collect();
        let _ = safe_fs::write_private_atomic(&synced_path, body.as_bytes());
        // Enable the feature bits only after the protected-PID table is fully populated.
        // On the first enable this removes the visible window in which the hooks were live
        // while the table was still empty; later syncs already keep the old PIDs hidden
        // until their replacements have been added (add-before-remove above).
        session.set_sve_features(flags)
    } else {
        // Disable the hooks first, then tear the table down, so no probe can observe
        // feature-on/table-empty or a partially cleared table.
        let result = session.set_sve_features(flags);
        if result.is_ok() {
            let _ = session.clear_hidden_pids();
            let _ = std::fs::remove_file(&synced_path);
        }
        result
    };
    if let Err(rc) = feature_result {
        if rc != -38 {
            eprintln!("warn: set_sve_features(0x{flags:x}) rc={rc}");
        }
    }
}

fn cmd_tree_sync(args: &[String]) -> CmdResult {
    use subject_txn::RuntimeOutcome;
    let dir = state_dir(args);
    let secrets = load_secrets(args)?;
    let session = client::PhaseRootSession::open(&secrets)?;
    sync_sve_kernel_ext(&dir, &session);
    let mut pushed: Vec<String> = Vec::new();
    let mut refused: Vec<String> = Vec::new();
    let cfg = sve::load_config(&dir);
    let tables = tree_sync_tables(sve::is_global_enabled(&dir), cfg.decoy_su);
    for &(table, label) in tables {
        let spec = subject_txn::Spec::new(&dir, table)?;
        let Ok(list) = spec.list() else {
            continue;
        };
        for uid in list {
            match runtime_subject_table(&session, table, uid, true) {
                RuntimeOutcome::Confirmed => {
                    pushed.push(format!("{{\"table\":\"{label}\",\"uid\":{uid}}}"));
                }
                other => {
                    refused.push(format!(
                        "{{\"table\":\"{label}\",\"uid\":{uid},\"why\":\"{other:?}\"}}"
                    ));
                }
            }
        }
    }
    println!(
        "{{\"pushed\":[{}],\"refused\":[{}]}}",
        pushed.join(","),
        refused.join(",")
    );
    Ok(())
}

/// `prctl privacy apply|revert|status --uid N [--state <dir>]`
///
/// The framework channels that hand one application another application data are closed here, on the
/// root channel: capture operations are denied through `appops` and the subject own components are
/// dropped from the accessibility and notification-listener lists. Every step is read back; a step
/// that cannot be verified is reported as unconfirmed and its prior value stays in the backup.
fn cmd_privacy(args: &[String]) -> CmdResult {
    let mode = args.first().map(String::as_str).unwrap_or_default();
    if !matches!(mode, "apply" | "revert" | "status" | "reconcile") {
        return Err(
            "expected: privacy apply|revert|status --uid N | privacy reconcile [--state <dir>]"
                .into(),
        );
    }
    let dir = state_dir(args).display().to_string();
    // reconcile works on every subject that has a snapshot, so it takes no --uid.
    if mode == "reconcile" {
        println!("{}", privacy::reconcile(&dir)?);
        return Ok(());
    }
    let uid =
        parse_uid_flag(args).map_err(|e| format!("{e}（expected: privacy {mode} --uid N）"))?;
    let out = match mode {
        "apply" => privacy::apply(uid, &dir)?,
        "revert" => privacy::revert(uid, &dir)?,
        _ => privacy::status(uid)?,
    };
    println!("{out}");
    Ok(())
}
fn cmd_tree(args: &[String]) -> CmdResult {
    let mode = args.first().map(String::as_str).unwrap_or_default();
    if mode == "sync" {
        return cmd_tree_sync(args);
    }
    if mode != "deny" && mode != "allow" {
        return Err("expected: tree deny|allow --uid N | tree sync".into());
    }
    let uid =
        parse_uid_flag(args).map_err(|e| format!("{e}（expected: tree deny|allow --uid N）"))?;
    let denied = mode == "deny";
    let spec = subject_txn::Spec::new(&state_dir(args), subject_txn::TABLE_TREE)?;
    let secrets = load_secrets(args)?;
    let session = client::PhaseRootSession::open(&secrets)?;
    // Durable first, kernel second, receipt last: the operator sees which half landed, and an
    // unconfirmed change keeps the subject on the restrictive side instead of guessing.
    let out = subject_txn::commit(&spec, uid, denied, || {
        runtime_subject_table(&session, subject_txn::TABLE_TREE, uid, denied)
    })
    .map_err(|e| e.message())?;
    println!(
        "{{\"uid\":{uid},\"tree_denied\":{denied},\"gen\":{},\"disk\":\"{}\",\"runtime\":\"{}\"}}",
        out.gen, out.disk, out.runtime
    );
    Ok(())
}

/// The subjects this boot should have granted: allowed, non-root, and not awaiting a revocation.
///
/// Pure so it can be tested without a kernel: this set is what the reconciliation compares the
/// kernel table against, and an off-by-one here would silently re-grant a revoked subject.
/// What the boot reconciliation should do, given what the policy wants, what the previous boot
/// believed the kernel held, and what the kernel actually answers now.
struct BootPlan {
    grant: Vec<u32>,
    revoke: Vec<u32>,
    unsupported: usize,
}

/// Pure planner for the disk-vs-kernel reconciliation.
///
/// - a desired subject the kernel does not hold is (re-)granted;
/// - a subject the previous boot believed in but the policy no longer wants is revoked if the
///   kernel does hold it;
/// - a kernel that cannot answer is counted as unsupported, never treated as a match.
fn plan_reconciliation(
    desired: &[u32],
    shadow: &[u32],
    kernel: &dyn Fn(u32) -> Result<bool, ()>,
) -> BootPlan {
    let mut plan = BootPlan {
        grant: Vec::new(),
        revoke: Vec::new(),
        unsupported: 0,
    };
    let want: std::collections::BTreeSet<u32> = desired.iter().copied().collect();
    for uid in desired {
        match kernel(*uid) {
            Ok(true) => {}
            Ok(false) => plan.grant.push(*uid),
            Err(()) => plan.unsupported += 1,
        }
    }
    for uid in shadow {
        if want.contains(uid) {
            continue;
        }
        if let Ok(true) = kernel(*uid) {
            plan.revoke.push(*uid);
        }
    }
    plan
}

fn desired_allow_set(rules: &[policy::AppRule], recover: &[u32]) -> Vec<u32> {
    // Sets, not nested scans: this runs once per boot over every rule, and a linear membership
    // test inside the filter made it O(rules x pending).
    let recover: std::collections::HashSet<u32> = recover.iter().copied().collect();
    let mut out: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    for rule in rules {
        if rule.allowed && rule.uid != 0 && !recover.contains(&rule.uid) {
            out.insert(rule.uid);
        }
    }
    out.into_iter().collect()
}

/// Applies unclosed subject intents to a table snapshot on the conservative side (pure).
///
/// The conservative side is the restrictive one for every table, so an intent that could not be
/// closed never leaves the subject in the permissive state the attempt was aiming for. Kept pure so
/// the rewrite can be checked without a kernel.
fn conservative_table(list: &[u32], table: u32, pending: &[&subject_txn::Intent]) -> Vec<u32> {
    let mut out: std::collections::BTreeSet<u32> = list.iter().copied().collect();
    for intent in pending {
        out.remove(&intent.uid);
        if subject_txn::conservative_membership(table, intent.on) {
            out.insert(intent.uid);
        }
    }
    out.into_iter().collect()
}

/// Subjects whose recorded identity no longer matches the installed app.
///
/// Pure so the decision can be tested without a package manager: this is the check that stops a
/// reinstall (or a changed signing certificate) from inheriting an authorization granted to the
/// previous occupant of a UID. A verdict of "cannot be re-verified" is returned as a revocation -
/// "we could not check" is never a pass.
///
/// The one exception is the oracle itself not answering (`IdentityError::Probe`): that means the
/// package service is not up yet, which says nothing about the app. Treating it as a revocation is
/// what made every authorized app lose its grant for the whole boot and, because the revocation was
/// persisted as pending, for every boot after it. An unreachable oracle therefore aborts the pass
/// with `Err` and the caller runs it again once the framework answers.
/// Whether a reconcile report says nothing is unconfirmed.
///
/// Pure so the retry decision is testable: the only success is a report whose unconfirmed count is
/// zero, not a report that merely mentions the word somewhere.
/// Whether an existing late-phase lock is old enough to be considered abandoned.
///
/// Pure so the retry rule is testable: a crash must not leave the phase disabled for the rest of the
/// boot, and two live runs must not both reconcile at once.
#[cfg_attr(not(test), allow(dead_code))]
fn late_phase_lock_is_stale(
    modified: Option<std::time::SystemTime>,
    now: std::time::SystemTime,
    uptime: std::time::Duration,
) -> bool {
    const STALE: std::time::Duration = std::time::Duration::from_secs(15 * 60);
    let Some(at) = modified else {
        return true;
    };
    // A lock written before this boot was left by a process the reboot killed. Judging that only by
    // the 15-minute age is what silently disabled the whole phase on a device that reboots faster
    // than that: the file survived, the owner did not, and every later attempt printed "already
    // running" without spawning anything.
    let boot_instant = now.checked_sub(uptime).unwrap_or(std::time::UNIX_EPOCH);
    at < boot_instant || now.duration_since(at).unwrap_or_default() > STALE
}
/// Appends one timestamped line to the boot log.
///
/// A log write never fails the caller: this runs at boot, and losing a line must not abort the work
/// the line describes.
fn log_line(log: &Path, text: &str) {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
    {
        use std::io::Write;
        let _ = writeln!(file, "[{stamp}] {text}");
    }
}

fn run_child_capture_status(exe: &Path, args: &[String]) -> Result<(i32, String, String), String> {
    let out = std::process::Command::new(exe)
        .args(args)
        .output()
        .map_err(|e| format!("launching the child failed: {e}"))?;
    let rc = out.status.code().unwrap_or(1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    Ok((rc, stdout, stderr))
}

fn identity_revocations(
    rules: &[policy::AppRule],
    oracle: &dyn identity::IdentityOracle,
) -> Result<Vec<(u32, String)>, String> {
    let mut out = Vec::new();
    for rule in rules.iter().filter(|r| r.allowed && r.uid != 0) {
        if rule.identity.kind == policy::KIND_SYSTEM {
            continue;
        }
        let verdict = match rule.identity.sig_certs.as_deref() {
            Some(certs) => match identity::verify(
                oracle,
                rule.identity.user_id,
                &rule.package,
                rule.uid,
                rule.identity.sig_token.as_deref(),
                Some(certs),
            ) {
                Ok(_) => Ok(()),
                Err(identity::IdentityError::Probe(e)) => return Err(e),
                Err(e) => Err(e.reason().to_string()),
            },
            None => Err("signature_unrecorded".to_string()),
        };
        if let Err(reason) = verdict {
            out.push((rule.uid, reason));
        }
    }
    Ok(out)
}

/// Pending entries that a successful identity recheck makes obsolete.
///
/// An identity recheck writes the subject to the pending ledger so the next boot does not grant it
/// again. Nothing else clears that entry, so once the same recheck succeeds the entry has to go: while
/// it is there every grant for the subject is withheld for the whole boot, which is the "su only works
/// after the manager was opened once" symptom. A subject with an unclosed transaction keeps its entry,
/// because boot reconciliation still owes it a revoke.
fn pending_entries_cleared_by_identity(
    rules: &[policy::AppRule],
    revoked: &[u32],
    open_intents: &[u32],
    pending: &[u32],
) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::new();
    for rule in rules.iter().filter(|r| r.allowed && r.uid != 0) {
        if rule.identity.kind == policy::KIND_SYSTEM {
            continue;
        }
        if revoked.contains(&rule.uid) || open_intents.contains(&rule.uid) {
            continue;
        }
        if pending.contains(&rule.uid) && !out.contains(&rule.uid) {
            out.push(rule.uid);
        }
    }
    out
}
/// Parses the mandatory --uid flag shared by the subject-table commands.
fn parse_uid_flag(args: &[String]) -> Result<u32, String> {
    let mut uid = 0u32;
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--uid" {
            if let Some(v) = args.get(i + 1) {
                uid = v
                    .parse()
                    .map_err(|_| "--uid must be a number".to_string())?;
            }
        }
        i += 1;
    }
    if uid == 0 {
        return Err("expected --uid N".into());
    }
    Ok(uid)
}

/// Parses `--caps`, refusing an unparseable value instead of widening it.
///
/// The default is the full capability mask, so a typo used to grant every capability the rule
/// records: the operator asked for a specific mask, and either it is honoured or the command fails.
fn parse_caps_arg(args: &[String]) -> Result<u64, String> {
    let Some(raw) = take_opt(args, "--caps") else {
        return Ok(policy::FULL_CAPS_MASK);
    };
    let caps = modules::parse_u64_hex_or_dec(&raw).map_err(|e| format!("--caps: {e}"))?;
    if caps & policy::FULL_CAPS_MASK != caps {
        return Err(format!(
            "--caps {raw}: exceeds the grantable capability bits (max {:#x})",
            policy::FULL_CAPS_MASK
        ));
    }
    Ok(caps)
}

/// Three-state label and rule count for a policy read.
///
/// A status command must not report "the file could not be read" as "0 rules": those are
/// different device states, and only one of them means the device is unconfigured.
fn policy_state_of(read: &Result<Option<Vec<policy::AppRule>>, String>) -> (&'static str, usize) {
    match read {
        Ok(Some(rules)) => ("ok", rules.len()),
        Ok(None) => ("missing", 0),
        Err(_) => ("corrupt", 0),
    }
}

/// Exit status a wrapper command reports when its child failed.
///
/// `exec`/`su` are documented as preserving the child outcome, so a script that checks `$?` sees
/// the command status instead of a flat 1. A child killed by a signal has no exit code; the shell
/// convention is 128 + signal.
fn child_failure_code(status: &std::process::ExitStatus) -> u8 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128u8.saturating_add(signal as u8);
        }
    }
    match status.code() {
        Some(0) | None => 1,
        Some(code) => u8::try_from(code).unwrap_or(1),
    }
}

/// Exit status the process reports when a wrapper child failed (1 when no child ran).
static CHILD_EXIT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(1);

/// Writes a file that only its owner can read, from the moment it exists.
///
/// `fs::write` creates with the process umask (typically 0644) and a later `chmod` leaves that
/// window open - and is silently skipped when it fails. Key material must never exist readable.
#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    safe_fs::write_private_atomic(path, bytes)
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    safe_fs::write_private_atomic(path, bytes)
}

/// Overwrites a file with zeros before unlinking it so plaintext secrets do not survive on disk.
fn wipe_and_remove(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::{Seek, SeekFrom, Write};
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            let meta = f.metadata().ok();
            if meta.as_ref().is_some_and(|m| m.is_file()) {
                let len = meta.map(|m| m.len()).unwrap_or(0);
                let _ = f.seek(SeekFrom::Start(0));
                let zeros = [0u8; 4096];
                let mut rem = len;
                while rem > 0 {
                    let n = rem.min(zeros.len() as u64) as usize;
                    if f.write_all(&zeros[..n]).is_err() {
                        break;
                    }
                    rem -= n as u64;
                }
                let _ = f.sync_all();
            }
        }
    }
    std::fs::remove_file(path).map_err(|e| format!("remove {}: {e}", path.display()))
}

/// State directory holding the subject tables, the generation, the intents and the receipts.
fn state_dir(args: &[String]) -> PathBuf {
    take_opt(args, "--state")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(sve::DEFAULT_STATE))
}

/// Kernel half of a subject commit: write the table, then read the membership back.
///
/// Returns Confirmed only when the kernel answers the membership query with the intended value; a
/// write that merely returns 0 says nothing about what the table holds.
fn runtime_subject_table(
    session: &client::PhaseRootSession,
    table: u32,
    uid: u32,
    on: bool,
) -> subject_txn::RuntimeOutcome {
    use subject_txn::RuntimeOutcome;
    let written = match table {
        subject_txn::TABLE_VIEW => session.set_view_uid(uid, on),
        subject_txn::TABLE_TREE => session.set_tree_denied(uid, on),
        _ => session.set_policy_uid(uid, on),
    };
    if let Err(rc) = written {
        return RuntimeOutcome::Refused(format!("kernel rejected the table update: rc={rc}"));
    }
    match session.query_table(table, uid) {
        Ok(v) if v == on => RuntimeOutcome::Confirmed,
        // The write was accepted and the table now reads the opposite way: that is a mismatch, not
        // a refusal, and the caller must not report "nothing changed".
        Ok(v) => RuntimeOutcome::Mismatch { observed: v },
        Err(rc) => RuntimeOutcome::Unverified(format!("kernel read-back rc={rc}")),
    }
}
fn sve_list_json(dir: &Path, session: Option<&client::PhaseRootSession>) -> Result<String, String> {
    let enabled = sve::is_global_enabled(dir);
    let cfg = sve::load_config(dir);
    let entry_ready = Path::new(sve::DEFAULT_SVE).is_file();
    let view_ready = Path::new(sve::DEFAULT_ROOT_TREE).is_dir();
    let installed = entry_ready && view_ready;
    let mode = if cfg.decoy_su {
        "decoy_view"
    } else {
        "privacy_confine"
    };
    let stale_count = sve::stale_artifacts(cfg.decoy_su).len();
    let (kernel_features, hidden_pid_count, table_capacity) = match session {
        Some(sess) => (
            sess.query_sve_features().unwrap_or(0),
            sess.query_hidden_pid_count().unwrap_or(0),
            sess.query_sve_table_capacity().unwrap_or(16),
        ),
        None => (0, 0, 16),
    };
    let uids = subject_txn::Spec::new(dir, subject_txn::TABLE_TREE)?.list()?;
    let mut runtime_uids = Vec::new();
    if let Some(sess) = session {
        for &uid in &uids {
            if sess.query_table(subject_txn::TABLE_TREE, uid) == Ok(true) {
                runtime_uids.push(uid);
            }
        }
    }
    let fmt_u = |v: &[u32]| -> String {
        v.iter()
            .map(|u| u.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    Ok(format!(
        "{{\"enabled\":{enabled},\"installed\":{installed},\"entry_ready\":{entry_ready},\"view_ready\":{view_ready},\"mode\":\"{mode}\",\"appops_confinement\":{},\"observation_settings\":{},\"decoy_su\":{},\"kgsl_isolation\":{},\"pid_clock_isolation\":{},\"oem_binder_guard\":{},\"kernel_features\":{kernel_features},\"hidden_pid_count\":{hidden_pid_count},\"table_capacity\":{table_capacity},\"stale_artifacts\":{stale_count},\"uids\":[{}],\"runtime_uids\":[{}]}}",
        cfg.appops_confinement,
        cfg.observation_settings,
        cfg.decoy_su,
        cfg.kgsl_isolation,
        cfg.pid_clock_isolation,
        cfg.oem_binder_guard,
        fmt_u(&uids),
        fmt_u(&runtime_uids)
    ))
}

fn parse_on_off_flag(args: &[String], name: &str) -> Result<Option<bool>, String> {
    let Some(raw) = take_opt(args, name) else {
        return Ok(None);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Ok(Some(true)),
        "0" | "false" | "off" | "no" => Ok(Some(false)),
        other => Err(format!(
            "invalid value for {name}: {other} (expected on|off)"
        )),
    }
}

fn with_sve_session<F>(args: &[String], require_secrets: bool, f: F) -> CmdResult
where
    F: FnOnce(Option<&client::PhaseRootSession>) -> CmdResult,
{
    // Load secrets ONCE: `--key64-stdin` drains stdin, so a second load fails.
    let secrets = if require_secrets {
        Some(load_secrets(args)?)
    } else {
        optional_secrets(args)?
    };
    let Some(secrets) = secrets else {
        return f(None);
    };
    let session = client::PhaseRootSession::open(&secrets)?;
    let elevated = if client::current_euid() != 0 {
        session.elevate().map_err(|e| format!("elevate: {e}"))?;
        true
    } else {
        false
    };
    let out = f(Some(&session));
    if elevated {
        if let Err(e) = session.revert() {
            eprintln!(
                "warn: kernel session revert failed ({e}): runtime state may not be cleaned up"
            );
        }
    }
    out
}

fn cmd_sve(args: &[String]) -> CmdResult {
    match args.first().map(String::as_str) {
        Some("install") => with_elevation(args, || sve::install(&args[1..])),
        Some("status") => with_elevation(args, || sve::status(&args[1..])),
        Some("verify") => with_elevation(args, || sve::verify(&args[1..])),
        Some("list") => with_sve_session(args, false, |sess| {
            let dir = state_dir(args);
            println!("{}", sve_list_json(&dir, sess)?);
            Ok(())
        }),
        Some("enable") => with_sve_session(args, true, |sess| {
            let session = sess.ok_or_else(|| "missing kernel session".to_string())?;
            let dir = state_dir(args);
            let cfg = sve::load_config(&dir);
            let decoy_su = has_flag(args, "--decoy-su") || cfg.decoy_su;
            let priv_policy = privacy::PrivacyPolicy {
                appops: cfg.appops_confinement,
                observation_settings: cfg.observation_settings,
            };
            if decoy_su {
                let entry_ready = Path::new(sve::DEFAULT_SVE).is_file();
                let view_ready = Path::new(sve::DEFAULT_ROOT_TREE).is_dir();
                if !entry_ready || !view_ready {
                    let src = take_opt(args, "--bin")
                        .or_else(|| take_opt(args, "--src"))
                        .unwrap_or_else(|| dir.join("bin").join("pr-sve").display().to_string());
                    if !Path::new(&src).is_file() {
                        return Err(format!("SVE 入口程序不存在: {src}"));
                    }
                    sve::install(&[
                        "--bin".to_string(),
                        src,
                        "--state".to_string(),
                        dir.display().to_string(),
                    ])?;
                }
            }
            sve::set_global_enabled(&dir, true)?;
            sync_sve_kernel_ext(&dir, session);
            // Revoke legacy decoy `TABLE_VIEW` entries when decoy mode is off and prune stale
            // public artifacts under `/data/local/tmp`.
            let view_spec = subject_txn::Spec::new(&dir, subject_txn::TABLE_VIEW)?;
            if !decoy_su {
                for &legacy_uid in &view_spec.list()? {
                    let _ = subject_txn::commit(&view_spec, legacy_uid, false, || {
                        runtime_subject_table(session, subject_txn::TABLE_VIEW, legacy_uid, false)
                    });
                }
                let _ = sve::prune_stale_artifacts(false);
            }
            let tree_spec = subject_txn::Spec::new(&dir, subject_txn::TABLE_TREE)?;
            let paused_path = dir.join("sve.paused.uids");
            let mut desired_uids = tree_spec.list()?;
            if let Ok(raw) = std::fs::read_to_string(&paused_path) {
                for line in raw.lines() {
                    if let Ok(uid) = line.trim().parse::<u32>() {
                        if uid != 0 && !desired_uids.contains(&uid) {
                            desired_uids.push(uid);
                        }
                    }
                }
            }
            desired_uids.sort_unstable();
            desired_uids.dedup();
            let mut privacy_ok = true;
            let mut privacy_error: Option<String> = None;
            for &uid in &desired_uids {
                let _ = subject_txn::commit(&tree_spec, uid, true, || {
                    runtime_subject_table(session, subject_txn::TABLE_TREE, uid, true)
                });
                if uid >= 10000 {
                    if let Err(e) = privacy::apply_policy(uid, &dir.to_string_lossy(), priv_policy)
                    {
                        privacy_ok = false;
                        privacy_error = Some(format!("uid {uid}: {e}"));
                        eprintln!("warn: sve enable privacy apply failed for uid {uid}: {e}");
                    }
                }
            }
            let _ = std::fs::remove_file(&paused_path);
            let base = sve_list_json(&dir, Some(session))?;
            let full = if let Some(prefix) = base.strip_suffix('}') {
                match &privacy_error {
                    Some(err) => format!(
                        "{prefix},\"privacy_ok\":{privacy_ok},\"privacy_error\":\"{}\"}}",
                        crate::policy::json_escape(err)
                    ),
                    None => format!("{prefix},\"privacy_ok\":{privacy_ok}}}"),
                }
            } else {
                base
            };
            println!("{full}");
            Ok(())
        }),
        Some("disable") => with_sve_session(args, true, |sess| {
            let session = sess.ok_or_else(|| "missing kernel session".to_string())?;
            let dir = state_dir(args);
            let tree_spec = subject_txn::Spec::new(&dir, subject_txn::TABLE_TREE)?;
            let view_spec = subject_txn::Spec::new(&dir, subject_txn::TABLE_VIEW)?;
            let tree_uids = tree_spec.list()?;
            if !tree_uids.is_empty() {
                let paused_body: String = tree_uids.iter().map(|u| format!("{u}\n")).collect();
                safe_fs::write_private_atomic(&dir.join("sve.paused.uids"), paused_body.as_bytes())?;
            } else {
                let _ = std::fs::remove_file(dir.join("sve.paused.uids"));
            }
            sve::set_global_enabled(&dir, false)?;
            sync_sve_kernel_ext(&dir, session);
            let mut revoked_runtime = 0usize;
            let mut unconfirmed: Vec<String> = Vec::new();
            let mut privacy_ok = true;
            let mut privacy_error: Option<String> = None;
            for &uid in &tree_uids {
                match subject_txn::commit(&tree_spec, uid, false, || {
                    runtime_subject_table(session, subject_txn::TABLE_TREE, uid, false)
                }) {
                    Ok(out) if out.runtime == "confirmed" => revoked_runtime += 1,
                    Ok(out) => unconfirmed.push(format!("tree_deny:{uid}:{}", out.runtime)),
                    Err(e) => unconfirmed.push(format!("tree_deny:{uid}:{}", e.message())),
                }
                if uid >= 10000 {
                    if let Err(e) = privacy::revert(uid, &dir.to_string_lossy()) {
                        privacy_ok = false;
                        privacy_error = Some(format!("uid {uid}: {e}"));
                        eprintln!("warn: sve disable privacy revert failed for uid {uid}: {e}");
                    }
                }
            }
            for &uid in &view_spec.list()? {
                match subject_txn::commit(&view_spec, uid, false, || {
                    runtime_subject_table(session, subject_txn::TABLE_VIEW, uid, false)
                }) {
                    Ok(out) if out.runtime == "confirmed" => revoked_runtime += 1,
                    Ok(out) => unconfirmed.push(format!("view:{uid}:{}", out.runtime)),
                    Err(e) => unconfirmed.push(format!("view:{uid}:{}", e.message())),
                }
            }
            let base = sve_list_json(&dir, Some(session))?;
            let full = if let Some(prefix) = base.strip_suffix('}') {
                match &privacy_error {
                    Some(err) => format!(
                        "{prefix},\"revoked_runtime\":{revoked_runtime},\"privacy_ok\":{privacy_ok},\"privacy_error\":\"{}\"}}",
                        crate::policy::json_escape(err)
                    ),
                    None => format!(
                        "{prefix},\"revoked_runtime\":{revoked_runtime},\"privacy_ok\":{privacy_ok}}}"
                    ),
                }
            } else {
                base
            };
            println!("{full}");
            if !unconfirmed.is_empty() {
                return Err(format!(
                    "sve disable incomplete; unconfirmed revocations: {}",
                    unconfirmed.join(", ")
                ));
            }
            Ok(())
        }),
        Some(mode @ ("feed" | "clean")) => with_sve_session(args, true, |sess| {
            let session = sess.ok_or_else(|| "missing kernel session".to_string())?;
            let dir = state_dir(args);
            let on = mode == "feed";
            if on && !sve::is_global_enabled(&dir) && !has_flag(args, "--auto-enable") {
                return Err("Subject View Emulation is disabled; enable it first via 'prctl sve enable'".into());
            }
            let uid = parse_uid_flag(args)
                .map_err(|e| format!("{e}（expected: sve feed|clean --uid N）"))?;
            let cfg = sve::load_config(&dir);
            let decoy_su = has_flag(args, "--decoy-su") || cfg.decoy_su;
            let priv_policy = privacy::PrivacyPolicy {
                appops: cfg.appops_confinement,
                observation_settings: cfg.observation_settings,
            };
            let view_spec = subject_txn::Spec::new(&dir, subject_txn::TABLE_VIEW)?;
            let tree_spec = subject_txn::Spec::new(&dir, subject_txn::TABLE_TREE)?;
            let out = if decoy_su {
                subject_txn::commit(&view_spec, uid, on, || {
                    runtime_subject_table(session, subject_txn::TABLE_VIEW, uid, on)
                })
                .map_err(|e| e.message())?
            } else {
                // Ensure legacy decoy view is cleared so no su/magisk/ksu artifacts leak.
                if view_spec.list()?.contains(&uid) {
                    let _ = subject_txn::commit(&view_spec, uid, false, || {
                        runtime_subject_table(session, subject_txn::TABLE_VIEW, uid, false)
                    });
                }
                subject_txn::commit(&tree_spec, uid, on, || {
                    runtime_subject_table(session, subject_txn::TABLE_TREE, uid, on)
                })
                .map_err(|e| e.message())?
            };
            if sve::is_global_enabled(&dir) {
                sync_sve_kernel_ext(&dir, session);
            }
            let mut privacy_ok = true;
            let mut privacy_error: Option<String> = None;
            if uid >= 10000 {
                let res = if on {
                    privacy::apply_policy(uid, &dir.to_string_lossy(), priv_policy)
                } else {
                    privacy::revert(uid, &dir.to_string_lossy())
                };
                if let Err(e) = res {
                    privacy_ok = false;
                    privacy_error = Some(format!("uid {uid}: {e}"));
                    eprintln!("warn: sve {mode} privacy update failed for uid {uid}: {e}");
                }
            }
            match &privacy_error {
                Some(err) => println!(
                    "{{\"uid\":{uid},\"view\":{on},\"gen\":{},\"disk\":\"{}\",\"runtime\":\"{}\",\"privacy_ok\":{privacy_ok},\"privacy_error\":\"{}\"}}",
                    out.gen,
                    out.disk,
                    out.runtime,
                    crate::policy::json_escape(err)
                ),
                None => println!(
                    "{{\"uid\":{uid},\"view\":{on},\"gen\":{},\"disk\":\"{}\",\"runtime\":\"{}\",\"privacy_ok\":{privacy_ok}}}",
                    out.gen, out.disk, out.runtime
                ),
            }
            Ok(())
        }),
        Some("config") => match args.get(1).map(String::as_str) {
            Some("get") | None => with_sve_session(args, false, |sess| {
                println!("{}", sve_list_json(&state_dir(args), sess)?);
                Ok(())
            }),
            Some("set") => with_sve_session(args, true, |sess| {
                let session = sess.ok_or_else(|| "missing kernel session".to_string())?;
                let dir = state_dir(args);
                let prev = sve::load_config(&dir);
                let mut next = prev;
                if let Some(v) = parse_on_off_flag(args, "--appops-confinement")? {
                    next.appops_confinement = v;
                }
                if let Some(v) = parse_on_off_flag(args, "--observation-settings")? {
                    next.observation_settings = v;
                }
                if let Some(v) = parse_on_off_flag(args, "--decoy-su")? {
                    next.decoy_su = v;
                }
                if let Some(v) = parse_on_off_flag(args, "--kgsl-isolation")? {
                    next.kgsl_isolation = v;
                }
                if let Some(v) = parse_on_off_flag(args, "--pid-clock-isolation")? {
                    next.pid_clock_isolation = v;
                }
                if let Some(v) = parse_on_off_flag(args, "--oem-binder-guard")? {
                    next.oem_binder_guard = v;
                }
                sve::save_config(&dir, &next)?;
                sync_sve_kernel_ext(&dir, session);
                let view_spec = subject_txn::Spec::new(&dir, subject_txn::TABLE_VIEW)?;
                if !next.decoy_su {
                    for &legacy_uid in &view_spec.list()? {
                        let _ = subject_txn::commit(&view_spec, legacy_uid, false, || {
                            runtime_subject_table(
                                session,
                                subject_txn::TABLE_VIEW,
                                legacy_uid,
                                false,
                            )
                        });
                    }
                    let _ = sve::prune_stale_artifacts(false);
                } else if sve::is_global_enabled(&dir) {
                    let entry_ready = Path::new(sve::DEFAULT_SVE).is_file();
                    let view_ready = Path::new(sve::DEFAULT_ROOT_TREE).is_dir();
                    if !entry_ready || !view_ready {
                        let src = take_opt(args, "--bin")
                            .or_else(|| take_opt(args, "--src"))
                            .unwrap_or_else(|| dir.join("bin").join("pr-sve").display().to_string());
                        if Path::new(&src).is_file() {
                            sve::install(&[
                                "--bin".to_string(),
                                src,
                                "--state".to_string(),
                                dir.display().to_string(),
                            ])?;
                        }
                    }
                }
                if sve::is_global_enabled(&dir) {
                    let turned_off_priv = (prev.appops_confinement && !next.appops_confinement)
                        || (prev.observation_settings && !next.observation_settings);
                    let priv_policy = privacy::PrivacyPolicy {
                        appops: next.appops_confinement,
                        observation_settings: next.observation_settings,
                    };
                    let tree_spec = subject_txn::Spec::new(&dir, subject_txn::TABLE_TREE)?;
                    for &uid in &tree_spec.list()? {
                        if uid >= 10000 {
                            if turned_off_priv {
                                let _ = privacy::revert(uid, &dir.to_string_lossy());
                            }
                            if priv_policy.appops || priv_policy.observation_settings {
                                let _ = privacy::apply_policy(
                                    uid,
                                    &dir.to_string_lossy(),
                                    priv_policy,
                                );
                            }
                        }
                    }
                }
                println!("{}", sve_list_json(&dir, Some(session))?);
                Ok(())
            }),
            _ => Err(
                "expected: sve config get|set [--appops-confinement on|off] [--observation-settings on|off] [--decoy-su on|off]"
                    .into(),
            ),
        },
        Some("hide-pid") => match args.get(1).map(String::as_str) {
            Some("list") | None => with_sve_session(args, false, |sess| {
                let dir = state_dir(args);
                let pids = sve::load_manual_hide_pids(&dir);
                let count = sess
                    .and_then(|s| s.query_hidden_pid_count().ok())
                    .unwrap_or(pids.len());
                let list = pids
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                println!("{{\"manual_pids\":[{list}],\"kernel_count\":{count}}}");
                Ok(())
            }),
            Some("add") | Some("del") => with_sve_session(args, true, |sess| {
                let session = sess.ok_or_else(|| "missing kernel session".to_string())?;
                let dir = state_dir(args);
                let pid = take_opt(args, "--pid")
                    .and_then(|s| s.parse::<u32>().ok())
                    .filter(|&p| p > 1)
                    .ok_or_else(|| "expected: sve hide-pid add|del --pid N".to_string())?;
                let add = args.get(1).map(String::as_str) == Some("add");
                let mut pids = sve::load_manual_hide_pids(&dir);
                if add {
                    if !pids.contains(&pid) {
                        pids.push(pid);
                    }
                } else {
                    pids.retain(|&p| p != pid);
                }
                sve::save_manual_hide_pids(&dir, &pids)?;
                sync_sve_kernel_ext(&dir, session);
                println!("{}", sve_list_json(&dir, Some(session))?);
                Ok(())
            }),
            Some("clear") => with_sve_session(args, true, |sess| {
                let session = sess.ok_or_else(|| "missing kernel session".to_string())?;
                let dir = state_dir(args);
                sve::save_manual_hide_pids(&dir, &[])?;
                sync_sve_kernel_ext(&dir, session);
                println!("{}", sve_list_json(&dir, Some(session))?);
                Ok(())
            }),
            _ => Err("expected: sve hide-pid list|add|del|clear [--pid N]".into()),
        },
        Some("prune") => with_sve_session(args, true, |sess| {
            let session = sess.ok_or_else(|| "missing kernel session".to_string())?;
            let dir = state_dir(args);
            let cfg = sve::load_config(&dir);
            if !cfg.decoy_su {
                let view_spec = subject_txn::Spec::new(&dir, subject_txn::TABLE_VIEW)?;
                for &legacy_uid in &view_spec.list()? {
                    let _ = subject_txn::commit(&view_spec, legacy_uid, false, || {
                        runtime_subject_table(session, subject_txn::TABLE_VIEW, legacy_uid, false)
                    });
                }
            }
            let pruned = sve::prune_stale_artifacts(cfg.decoy_su);
            let base = sve_list_json(&dir, Some(session))?;
            let full = match base.strip_suffix('}') {
                Some(prefix) => format!("{prefix},\"pruned\":{pruned}}}"),
                None => base,
            };
            println!("{full}");
            Ok(())
        }),
        Some("reconcile") => with_sve_session(args, true, |sess| {
            let session = sess.ok_or_else(|| "missing kernel session".to_string())?;
            let dir = state_dir(args);
            if take_opt(args, "--uid").is_none() {
                sync_sve_kernel_ext(&dir, session);
                let cfg = sve::load_config(&dir);
                let enabled = sve::is_global_enabled(&dir);
                let tree_spec = subject_txn::Spec::new(&dir, subject_txn::TABLE_TREE)?;
                let view_spec = subject_txn::Spec::new(&dir, subject_txn::TABLE_VIEW)?;
                if !cfg.decoy_su {
                    for &legacy_uid in &view_spec.list()? {
                        let _ = subject_txn::commit(&view_spec, legacy_uid, false, || {
                            runtime_subject_table(
                                session,
                                subject_txn::TABLE_VIEW,
                                legacy_uid,
                                false,
                            )
                        });
                    }
                    let _ = sve::prune_stale_artifacts(false);
                }
                let priv_policy = privacy::PrivacyPolicy {
                    appops: cfg.appops_confinement,
                    observation_settings: cfg.observation_settings,
                };
                for &uid in &tree_spec.list()? {
                    let _ = runtime_subject_table(session, subject_txn::TABLE_TREE, uid, enabled);
                    if enabled && uid >= 10000 {
                        let _ = privacy::apply_policy(uid, &dir.to_string_lossy(), priv_policy);
                    }
                }
                println!("{}", sve_list_json(&dir, Some(session))?);
                return Ok(());
            }
            let uid = parse_uid_flag(args)
                .map_err(|e| format!("{e}（expected: sve reconcile --uid N [--on|--off]）"))?;
            let table = if has_flag(args, "--decoy-su") {
                subject_txn::TABLE_VIEW
            } else {
                subject_txn::TABLE_TREE
            };
            // Without an explicit direction the recorded intent is re-driven; with one, the operator
            // says which side the device should end on.
            let recorded = subject_txn::pending_intent(&dir, table, uid)?;
            let on = if args.iter().any(|a| a == "--on") {
                true
            } else if args.iter().any(|a| a == "--off") {
                false
            } else {
                match recorded {
                    Some(i) => i.on,
                    None => return Err(format!("view subject {uid} has no unclosed commit record")),
                }
            };
            let spec = subject_txn::Spec::new(&dir, table)?;
            let out = subject_txn::reconcile(&spec, uid, on, || {
                runtime_subject_table(session, table, uid, on)
            })
            .map_err(|e| e.message())?;
            println!(
                "{{\"uid\":{uid},\"view\":{on},\"gen\":{},\"disk\":\"{}\",\"runtime\":\"{}\"}}",
                out.gen, out.disk, out.runtime
            );
            Ok(())
        }),
        Some("tables") => with_elevation(args, || {
            let dir = state_dir(args);
            for table in [
                subject_txn::TABLE_ALLOW,
                subject_txn::TABLE_VIEW,
                subject_txn::TABLE_TREE,
            ] {
                println!("{}", subject_txn::describe(&dir, table)?);
            }
            Ok(())
        }),
        _ => Err(
            "expected: sve list|enable|disable|config|prune | sve install [--bin PATH] [--entry-path PATH] [--root-tree DIR] [--view-src DIR] [--state DIR] (deprecated no-op: --shim-dir/--no-shim) | sve status [--state DIR] [--entry-path PATH] [--root-tree DIR] | sve verify [--state DIR] [--entry-path PATH] [--root-tree DIR] [--declare-unprobed UID,UID] | sve tables | sve feed|clean --uid N | sve reconcile [--uid N [--on|--off]]"
                .into(),
        ),
    }
}

fn cmd_policy(args: &[String]) -> CmdResult {
    with_elevation(args, || policy_inner(args))
}

/// Daemon socket used for ADMIN mutations (`--socket` overrides the default).
fn daemon_socket(args: &[String]) -> PathBuf {
    take_opt(args, "--socket")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(client::DEFAULT_DAEMON_SOCKET))
}

/// Fields the ADMIN request line does not carry.
///
/// The protocol identifies a subject by (uid, package, kind, certs) only, and the daemon fills in
/// `user_id`/`caps_mask` itself. A rule that needs a different value must not be sent through it:
/// the daemon would silently store a different rule than the one verified here.
fn admin_unrepresentable(rule: &policy::AppRule) -> Option<String> {
    if rule.identity.user_id != 0 {
        return Some(format!(
            "the ADMIN request does not carry user_id (this one is {}), so this rule cannot be expressed",
            rule.identity.user_id
        ));
    }
    if rule.caps_mask != policy::FULL_CAPS_MASK {
        return Some(format!(
            "the ADMIN request does not carry caps_mask (this one is {:#x}), so this rule cannot be expressed",
            rule.caps_mask
        ));
    }
    None
}

/// Direct-write commit path: persist, push to the kernel, read back, then clear pending.
///
/// Used only when the daemon socket is unreachable; the daemon remains the preferred writer.
fn policy_commit_direct(
    path: &Path,
    rule: &policy::AppRule,
    before: &[policy::AppRule],
    pending: &[u32],
    original_pending: &[u32],
    session: &client::PhaseRootSession,
) -> CmdResult {
    // Single-writer guard: a direct write must not interleave with a daemon commit in another
    // process. The lock covers the file write and the publish, never a call into the daemon.
    let _guard = policy::lock_policy(path)?;
    // Read-modify-write under the lock: the caller's snapshot may predate another writer's commit,
    // so the base for this change is re-read here. A read failure aborts instead of writing from a
    // guess.
    let base = policy::load_rules(path)?;
    // 4. Persist to disk -> push runtime update
    let mut rules = base.clone();
    rules.retain(|r| r.uid != rule.uid);
    rules.push(rule.clone());
    if let Err(e) = policy::commit_rules_ex(path, &rules, &[rule.uid]) {
        // Commit may error on read-back after writing: the file may already contain new content,
        // so clearing pending would erase the only clue. Keep the intent so next boot only reconciles toward revoke.
        let kept = policy::save_pending(path, pending);
        return Err(format!(
            "policy commit failed: {e} (pending intent kept{})",
            if kept.is_ok() { "" } else { "failed" }
        ));
    }
    let arg = ((rule.allowed as u64) << 32) | rule.uid as u64;
    let rc = session.dispatch_raw(0x4B08, arg);
    if rc != 0 {
        let mut msg = format!("kernel dispatch failed: rc={rc}");
        // Restore original pending only if rollback succeeded; if rollback failed, keep the revoke intent
        // so next boot only enforces revocation and never re-allows this entry.
        match policy::restore_rules(path, &base) {
            Ok(()) => {
                if let Err(e) = policy::save_pending(path, original_pending) {
                    msg.push_str(&format!("; clearing pending failed: {e}"));
                }
            }
            Err(e) => {
                let mut pend = original_pending.to_vec();
                if !pend.contains(&rule.uid) {
                    pend.push(rule.uid);
                }
                let kept = policy::save_pending(path, &pend);
                msg.push_str(&format!(
                    "; policy rollback failed: {e} (runtime and durable layer may disagree; revoke intent kept{})",
                    if kept.is_ok() {
                        ""
                    } else {
                        ", the write failed too"
                    }
                ));
            }
        }
        return Err(msg);
    }

    // 5. Read back: verify on-disk content matches what was committed (commit_rules already verified; re-check the rule itself).
    // Treat read failure identically to content mismatch: runtime was already updated, confirmation failed, report each item separately.
    let after = match policy::load_rules(path) {
        Ok(r) => r,
        Err(e) => {
            let file_note = match policy::restore_rules(path, before) {
                Ok(()) => "the durable file was restored to its pre-change content".to_string(),
                Err(er) => format!("durable file restore failed: {er}"),
            };
            let pending_note = match policy::save_pending(path, pending) {
                Ok(()) => "pending intent kept".to_string(),
                Err(er) => format!("writing the pending record failed: {er}"),
            };
            return Err(format!(
                "policy readback failed: {e}; the runtime already received this change and no compensation ran, so the state is unconfirmed; {file_note}; {pending_note}"
            ));
        }
    };
    let readback_ok = after
        .iter()
        .find(|r| r.uid == rule.uid)
        .map(|r| r.to_json())
        == Some(rule.to_json());
    if !readback_ok {
        // Runtime has **already** been updated with this change; handle persistence here:
        // report all three outcomes (persistent rollback / runtime compensation / recovery ledger) separately
        // instead of claiming full rollback merely because file rollback succeeded.
        let file_restore = policy::restore_rules(path, before);
        let kept = policy::save_pending(path, pending);
        let mut msg = String::from(
            "policy readback mismatch: the runtime already received this change, so the durable layer and the runtime may have diverged",
        );
        match &file_restore {
            Ok(()) => msg.push_str("；the durable file was restored to its pre-change content"),
            Err(e) => msg.push_str(&format!("; durable file restore failed: {e}")),
        }
        msg.push_str("; no runtime compensation ran, state unconfirmed");
        if kept.is_err() {
            msg.push_str("; writing the pending record failed");
        }
        return Err(msg);
    }

    // 6. Clear pending for this UID only after both layers are confirmed.
    let cleared_pending: Vec<u32> = original_pending
        .iter()
        .copied()
        .filter(|&u| u != rule.uid)
        .collect();
    policy::save_pending(path, &cleared_pending)?;
    println!("{}", rule.to_json());
    Ok(())
}

/// ADMIN commit path: the daemon already persisted the rule, so only the runtime push and the
/// confirmation of what landed on disk remain.
#[allow(clippy::too_many_arguments)]
fn policy_commit_admin(
    path: &Path,
    socket: &Path,
    secrets: &client::Secrets,
    rule: &policy::AppRule,
    before: &[policy::AppRule],
    receipt: &client::AdminReceipt,
    pending: &[u32],
    original_pending: &[u32],
    session: &client::PhaseRootSession,
) -> CmdResult {
    let arg = ((rule.allowed as u64) << 32) | rule.uid as u64;
    let rc = session.dispatch_raw(0x4B08, arg);
    if rc != 0 {
        // The daemon owns the file: compensation is another ADMIN mutation restoring the previous
        // state, never a local write behind the daemon's back.
        let prior = before.iter().find(|r| r.uid == rule.uid);
        let comp = match prior {
            Some(p) => client::AdminRequest::set(
                client::new_txn_id(),
                p.uid,
                p.allowed,
                p.identity.kind.clone(),
                p.identity.sig_certs.clone(),
                p.package.clone(),
            ),
            None => client::AdminRequest::del(client::new_txn_id(), rule.uid),
        };
        let mut msg = format!(
            "kernel dispatch failed: rc={rc} (ADMIN already persisted txn={} gen={})",
            receipt.txn, receipt.generation
        );
        match client::admin_send(socket, secrets, &comp) {
            Ok(r) => msg.push_str(&format!(
                "; rolled back via ADMIN to the pre-change state (txn={} gen={})",
                r.txn, r.generation
            )),
            Err(e) => msg.push_str(&format!("; ADMIN rollback failed: {e}")),
        }
        // Keep the intent: boot reconciliation must only ever reconcile this subject toward revoke.
        let kept = policy::save_pending(path, pending);
        msg.push_str(&format!(
            "；pending intent kept{}",
            if kept.is_ok() { "" } else { "failed" }
        ));
        return Err(msg);
    }

    // Take the writer lock *before* reading the snapshot this commit will publish: a read taken
    // outside the lock can be stale by the time the publish happens, and would then overwrite a
    // newer table written in between.
    let _publish_guard = policy::lock_policy(path)?;
    // Confirm what the daemon persisted before clearing any ledger. The daemon normalizes
    // user_id/caps_mask, so only the protocol-carried fields are compared.
    let readback = match policy::load_rules(path) {
        Ok(rules) => rules,
        Err(e) => {
            let kept = policy::save_pending(path, pending);
            return Err(format!(
                "ADMIN confirmed txn={} gen={} but the durable file re-check failed: {e}; the runtime already received this change, state unconfirmed; pending intent{}",
                receipt.txn,
                receipt.generation,
                if kept.is_ok() { "kept" } else { "write failed" }
            ));
        }
    };
    let persisted = readback.iter().find(|r| r.uid == rule.uid);
    let persisted_ok = persisted.as_ref().is_some_and(|p| {
        p.allowed == rule.allowed
            && p.package == rule.package
            && p.identity.kind == rule.identity.kind
            && p.identity.sig_certs == rule.identity.sig_certs
    });
    if !persisted_ok {
        let kept = policy::save_pending(path, pending);
        return Err(format!(
            "ADMIN receipt txn={} gen={} does not match the durable file (the runtime already received this change, state unconfirmed); pending intent{}",
            receipt.txn,
            receipt.generation,
            if kept.is_ok() { "kept" } else { "write failed" }
        ));
    }
    // The daemon owns policy.json on this path, so commit_rules never runs here: republish the
    // kernel-replay table from what the daemon actually persisted, or boot replay goes stale.
    //
    // This is still a writer of the derived table, so it applies the same conservative filter as
    // every other writer: a subject with an unconfirmed revocation is not published as a grant.
    // Single publish path: ledger filter + generation stamp, with this commit's subject exempt.
    // The daemon already wrote the document; the republish is this process's write to the derived
    // table. The lock is already held from before the snapshot read above.
    if let Err(e) = policy::publish_allow_table(path, &readback, &[rule.uid]) {
        let kept = policy::save_pending(path, pending);
        return Err(format!(
            "ADMIN persisted txn={} gen={} and pushed to the runtime, but writing the kernel allow table failed: {e}; pending intent{}",
            receipt.txn,
            receipt.generation,
            if kept.is_ok() {
                "kept"
            } else {
                "write failed"
            }
        ));
    }

    let cleared_pending: Vec<u32> = original_pending
        .iter()
        .copied()
        .filter(|&u| u != rule.uid)
        .collect();
    policy::save_pending(path, &cleared_pending)?;
    // The derived table was just published from a confirmed document, so the guard comes down.
    if let Some(dir) = path.parent() {
        if let Err(e) = subject_txn::remove_replay_block(dir) {
            eprintln!("ADMIN: clearing the replay gate failed ({e})");
        }
    }
    // Receipt goes to stderr so stdout keeps the single JSON rule object the callers parse.
    eprintln!(
        "ADMIN txn={} gen={} uid={}",
        receipt.txn, receipt.generation, receipt.uid
    );
    println!("{}", rule.to_json());
    Ok(())
}

fn policy_inner(args: &[String]) -> CmdResult {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    let path = policy_path(args);
    match sub {
        "list" => {
            let rules = policy::load_rules(&path)?;
            let json: Vec<String> = rules.iter().map(|r| r.to_json()).collect();
            println!("[{}]", json.join(","));
            Ok(())
        }
        "check" => {
            let uid = take_opt(args, "--uid")
                .ok_or("missing --uid")?
                .parse::<u32>()
                .map_err(|e| format!("--uid: {e}"))?;
            let pkg = take_opt(args, "--pkg").unwrap_or_default();
            match policy::check_rule(&path, uid, &pkg)? {
                Some(rule) => {
                    // Identity re-check: a changed certificate set means a different app now owns the UID; reject.
                    // Platform/synthetic subjects have no APK signature to verify and are allowed by their registered kind.
                    let mut identity_ok = rule.identity.kind == policy::KIND_SYSTEM;
                    if let Some(certs) = rule.identity.sig_certs.as_deref() {
                        let oracle = identity::CmdPackageOracle::default();
                        match identity::verify(
                            &oracle,
                            rule.identity.user_id,
                            &rule.package,
                            rule.uid,
                            rule.identity.sig_token.as_deref(),
                            Some(certs),
                        ) {
                            Ok(_) => identity_ok = true,
                            Err(e) => {
                                identity_ok = false;
                                eprintln!("identity: {}", e.reason());
                            }
                        }
                    }
                    let allowed = rule.allowed && identity_ok;
                    println!("{{\"uid\":{},\"allowed\":{allowed}}}", rule.uid);
                    if allowed {
                        Ok(())
                    } else {
                        Err("denied".into())
                    }
                }
                None => {
                    println!("{{\"uid\":{uid},\"allowed\":false}}");
                    Err("no rule".into())
                }
            }
        }
        "allow" | "deny" | "revoke" => {
            let uid = take_opt(args, "--uid")
                .ok_or("missing --uid")?
                .parse::<u32>()
                .map_err(|e| format!("--uid: {e}"))?;
            if uid == 0 {
                return Err("uid 0 cannot be authorized".into());
            }
            let pkg = take_opt(args, "--pkg").ok_or("missing --pkg")?;
            let allowed = sub == "allow";
            // Do not fall back to user 0 on parse failure: that would authorize a work-profile app as primary user.
            let user_id = match take_opt(args, "--user") {
                Some(v) => v.parse::<u32>().map_err(|e| format!("--user: {e}"))?,
                None => 0,
            };
            let mut sig_token = take_opt(args, "--sig-token");
            let mut sig_certs = take_opt(args, "--sig-certs");
            // Platform components (system packages without an APK signing block) must be explicitly flagged; unknown identity is denied by default.
            // Self-declaring as a platform component is not a trust root: only packages in the built-in registry are accepted,
            // and test fixtures require an explicit env switch to prevent declarative bypass.
            let system_package = args.iter().any(|a| a == "--system");
            if system_package && !PLATFORM_SUBJECTS.contains(&pkg.as_str()) {
                let test_ok = std::env::var(TEST_SUBJECT_ENV).ok().as_deref() == Some("1");
                if !test_ok {
                    return Err(format!(
                        "{pkg} is not in the platform-subject registry: refusing to authorise it as a platform component (test fixtures must set {TEST_SUBJECT_ENV}=1)"
                    ));
                }
                eprintln!("warn: {pkg} registered as a platform component via the test switch (fixtures only)");
            }

            // 1. Prepare: finish any operation that might fail after write (reading passphrase, opening session) up front.
            let secrets = load_secrets(args)?;
            let session = client::PhaseRootSession::open(&secrets)?;

            // 2. Identity: fail closed if lookup fails without writing any allow state; no UID-only fallback branch.
            if allowed && !system_package {
                // Caller-supplied certs are only a candidate claim and must match the trusted lookup; reject on mismatch.
                let declared_certs = sig_certs.clone();
                let oracle = identity::CmdPackageOracle::default();
                let looked_up = identity::IdentityOracle::lookup(&oracle, user_id, &pkg);
                let (t, c) = decide_identity_for_allow(uid, looked_up, false)
                    .map_err(|e| format!("{pkg}: {e}"))?;
                if let Some(declared) = declared_certs.as_deref() {
                    if c.as_deref() != Some(declared) {
                        return Err(format!(
                            "{pkg}: the supplied certificate does not match the package manager's, refusing to authorise (a declaration is not a trust source)"
                        ));
                    }
                }
                sig_token = t;
                sig_certs = c;
            } else if allowed {
                eprintln!("warn: {pkg} registered as a platform component (--system) with no signature binding");
            }
            let identity = policy::RuleIdentity {
                user_id,
                sig_token,
                sig_certs,
                // Platform/synthetic subjects must be explicitly registered and persisted in the rule so replay does not treat them as unverified apps.
                kind: if system_package {
                    policy::KIND_SYSTEM.to_string()
                } else {
                    policy::KIND_APP.to_string()
                },
            };
            let rule = policy::AppRule {
                uid,
                package: pkg,
                allowed,
                caps_mask: parse_caps_arg(args)?,
                updated_at: policy::now_unix(),
                identity,
            };
            let before = policy::load_rules(&path)?;

            // 3. Record pending first: runtime state may become uncertain next, so boot reconciliation must re-verify this entry.
            let original_pending = match policy::read_pending(&path) {
                policy::PendingState::Ok(v) => v,
                policy::PendingState::Missing => Vec::new(),
                policy::PendingState::Corrupt(e) => {
                    return Err(format!(
                        "pending record is corrupt, refusing to continue: {e}"
                    ))
                }
            };
            let mut pending = original_pending.clone();
            if !pending.contains(&uid) {
                pending.push(uid);
            }
            policy::save_pending(&path, &pending)?;

            // 3b. Record the transaction intent before any mutation: if this process dies mid-flight,
            // boot reconciliation sees the record and only ever reconciles toward revoke.
            let txn = match take_opt(args, "--txn") {
                Some(t) => {
                    if !policy::valid_txn(&t) {
                        return Err(format!("invalid --txn: {t}"));
                    }
                    t
                }
                None => client::new_txn_id(),
            };
            if let Err(e) =
                policy::journal_upsert_txn(&path, &txn, uid, &rule.package, rule.allowed, "intent")
            {
                return Err(format!(
                    "writing the journal failed, refusing to continue (pending intent kept): {e}"
                ));
            }

            // 4. Prefer the daemon as the single writer whenever its socket is reachable; only an
            // unreachable socket falls back to writing policy.json directly.
            let socket = daemon_socket(args);
            let mut admin_receipt: Option<client::AdminReceipt> = None;
            match admin_unrepresentable(&rule) {
                Some(why) => eprintln!("warn: {why}; falling back to a direct policy.json write"),
                None => {
                    let req = client::AdminRequest::set(
                        txn.clone(),
                        uid,
                        rule.allowed,
                        rule.identity.kind.clone(),
                        rule.identity.sig_certs.clone(),
                        rule.package.clone(),
                    );
                    match client::admin_send(&socket, &secrets, &req) {
                        Ok(r) => admin_receipt = Some(r),
                        Err(e @ client::AdminError::NotApplied(_)) => {
                            eprintln!("warn: {e}; falling back to a direct policy.json write");
                        }
                        Err(e) => {
                            // The daemon may already have applied it: never write the file behind its back.
                            return Err(format!(
                                "{e}; policy.json was not written directly (txn={txn} and the pending intent are kept, so the boot reconciliation can only revoke that UID)"
                            ));
                        }
                    }
                }
            }

            let outcome = match &admin_receipt {
                Some(receipt) => policy_commit_admin(
                    &path,
                    &socket,
                    &secrets,
                    &rule,
                    &before,
                    receipt,
                    &pending,
                    &original_pending,
                    &session,
                ),
                None => policy_commit_direct(
                    &path,
                    &rule,
                    &before,
                    &pending,
                    &original_pending,
                    &session,
                ),
            };
            // Clear all pending journal records for this UID once both layers are confirmed.
            if outcome.is_ok() {
                if let Err(e) = policy::journal_clear_uid_all(&path, uid) {
                    return Err(format!(
                        "the policy took effect but clearing the journal failed (the next boot reconciliation will revoke that UID): {e}"
                    ));
                }
            }
            outcome
        }
        "flush" => {
            // Revoke runtime first, then clear persistence: clearing the file without revoking runtime leaves active grants behind.
            let rules = policy::load_rules(&path)?;
            let secrets = load_secrets(args)?;
            let session = client::PhaseRootSession::open(&secrets)?;
            // Record batch intent first: persist which UIDs this batch will revoke before revoking anything.
            let mut batch_intent = match policy::read_pending(&path) {
                policy::PendingState::Ok(v) => v,
                policy::PendingState::Missing => Vec::new(),
                policy::PendingState::Corrupt(e) => {
                    return Err(format!("flush: pending record is corrupt ({e}), refusing to start the batch revoke"));
                }
            };
            // Explicitly track entries added by this batch: only remove those on cleanup,
            // never intersect with rule UIDs as a proxy for ownership (that would drop older unconfirmed intents).
            let mut added_uids: Vec<u32> = Vec::new();
            for r in &rules {
                if !batch_intent.contains(&r.uid) {
                    batch_intent.push(r.uid);
                    added_uids.push(r.uid);
                }
            }
            policy::save_pending(&path, &batch_intent)?;

            // Record the same batch intent in the transaction journal under one transaction id.
            // Cleanup matches on that id, so it can never delete another writer's record for one of
            // these UIDs (the pending ledger can only be matched by UID).
            let batch_txn = client::new_txn_id();
            let subjects: Vec<(u32, &str)> =
                rules.iter().map(|r| (r.uid, r.package.as_str())).collect();
            if !subjects.is_empty() {
                policy::journal_record_batch(&path, &batch_txn, &subjects, false, "remove-intent")?;
            }

            let mut failed: Vec<(u32, isize)> = Vec::new();
            let mut revoked_uids: Vec<u32> = Vec::new();
            for r in &rules {
                let rc = session.dispatch_raw(0x4B08, r.uid as u64);
                if rc == 0 {
                    revoked_uids.push(r.uid);
                } else {
                    failed.push((r.uid, rc));
                }
            }
            if !failed.is_empty() {
                // Partial success: batch intent is already recorded; ensure revoked entries are included too.
                return Err(format!(
                    "flush incomplete: {} revokes failed, {} succeeded (the batch intent is kept, the policy file is unchanged): {:?}",
                    failed.len(),
                    revoked_uids.len(),
                    failed
                ));
            }
            policy::commit_rules(&path, &[])?;
            // Clear only intents **added by this batch**; re-read before clearing so newer records are not overwritten by a stale snapshot.
            if !added_uids.is_empty() {
                let mut current = match policy::read_pending(&path) {
                    policy::PendingState::Ok(v) => v,
                    policy::PendingState::Missing => Vec::new(),
                    policy::PendingState::Corrupt(e) => {
                        return Err(format!(
                            "flush: pending record is corrupt ({e}); the runtime was revoked but the receipt cannot be recorded, check manually"
                        ));
                    }
                };
                current.retain(|u| !added_uids.contains(u));
                policy::save_pending(&path, &current)?;
            }
            // Clear this batch's own journal records, matched by transaction id rather than by UID.
            policy::journal_clear_txn(&path, &batch_txn)?;
            // Whether runtime is completely empty cannot be observed from here; we can only confirm each entry received a revoke ack.
            println!(
                "{{\"flushed\":true,\"revoked\":{},\"runtime\":\"per_uid_receipts\"}}",
                revoked_uids.len()
            );
            Ok(())
        }
        "query" => {
            let txn = take_opt(args, "--txn").ok_or("missing --txn")?;
            if !policy::valid_txn(&txn) {
                return Err(format!("invalid --txn: {txn}"));
            }
            let secrets = load_secrets(args)?;
            let socket = daemon_socket(args);
            let mut found = false;
            let mut q_uid: Option<u32> = None;
            let mut q_allowed: Option<bool> = None;
            let mut q_gen: Option<u64> = None;
            let mut source = "daemon";
            match client::admin_query(&socket, &secrets, &txn) {
                Ok(Some(receipt)) => {
                    found = true;
                    q_uid = Some(receipt.uid);
                    q_allowed = Some(receipt.allowed);
                    q_gen = Some(receipt.generation);
                }
                Ok(None) => {
                    found = false;
                }
                Err(client::AdminError::NotApplied(_)) => {
                    source = "receipt_log";
                    let receipts_path = path.with_file_name("admin-receipts.log");
                    if let Ok(raw) = std::fs::read_to_string(&receipts_path) {
                        if let Some((u, a, g)) = raw.lines().rev().find_map(|line| {
                            let parts: Vec<&str> = line.trim().split('|').collect();
                            if parts.len() >= 4 && parts[0] == txn {
                                Some((
                                    parts[1].parse::<u32>().ok()?,
                                    parts[2] == "1",
                                    parts[3].parse::<u64>().ok()?,
                                ))
                            } else {
                                None
                            }
                        }) {
                            found = true;
                            q_uid = Some(u);
                            q_allowed = Some(a);
                            q_gen = Some(g);
                        }
                    }
                }
                Err(client::AdminError::Unconfirmed(e)) => {
                    return Err(e);
                }
            }
            let uid_json = q_uid.map_or_else(|| "null".to_string(), |u| u.to_string());
            let allowed_json = q_allowed.map_or_else(|| "null".to_string(), |a| a.to_string());
            let gen_json = q_gen.map_or_else(|| "null".to_string(), |g| g.to_string());
            println!(
                "{{\"txn\":\"{}\",\"found\":{found},\"uid\":{uid_json},\"allowed\":{allowed_json},\"gen\":{gen_json},\"source\":\"{source}\"}}",
                policy::json_escape(&txn)
            );
            Ok(())
        }
        other => Err(format!("unknown policy subcommand: {other}")),
    }
}

// ---------------------------------------------------------------- prop

/// `prctl prop set <name> <value>`: corrects a boot property in place (updates `prop_info` only, leaving trie/area untouched).
/// `prctl prop apply [--file <path>]`: batch-applies `name=value` lines, defaulting to `/data/adb/phaseroot/boot-props.conf`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct InstalledAppEntry {
    uid: u32,
    package: String,
    system: bool,
}

fn is_system_apk_path(path: &str) -> bool {
    const PREFIXES: [&str; 9] = [
        "/system/",
        "/system_ext/",
        "/product/",
        "/vendor/",
        "/odm/",
        "/apex/",
        "/my_system/",
        "/my_product/",
        "/my_heytap/",
    ];
    PREFIXES.iter().any(|p| path.starts_with(p))
}

/// Parses `cmd package list packages -U -f --user <u>` / `pm list packages -U -f` lines:
/// `package:/data/app/.../base.apk=com.foo uid:10234`.
fn parse_cmd_package_list_f(stdout: &str) -> Vec<InstalledAppEntry> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("package:") else {
            continue;
        };
        let Some((apk_path, tail)) = rest.rsplit_once('=') else {
            continue;
        };
        let mut parts = tail.split_whitespace();
        let Some(pkg) = parts.next() else {
            continue;
        };
        let mut uid_opt: Option<u32> = None;
        for p in parts {
            if let Some(v) = p.strip_prefix("uid:") {
                if let Ok(u) = v.parse::<u32>() {
                    uid_opt = Some(u);
                }
            }
        }
        if let Some(uid) = uid_opt {
            let system = uid < 10_000 || is_system_apk_path(apk_path);
            out.push(InstalledAppEntry {
                uid,
                package: pkg.to_string(),
                system,
            });
        }
    }
    out
}

/// Parses `/data/system/packages.list` as a zero-binder fallback when `cmd`/`pm` is blocked.
fn parse_packages_list(content: &str, user_id: u32) -> Vec<InstalledAppEntry> {
    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(pkg) = parts.next() else {
            continue;
        };
        let Some(app_id_str) = parts.next() else {
            continue;
        };
        let Ok(app_id) = app_id_str.parse::<u32>() else {
            continue;
        };
        let _debuggable = parts.next();
        let data_dir = parts.next().unwrap_or("");
        let seinfo = parts.next().unwrap_or("");
        let uid = if app_id >= 10_000 {
            user_id * 100_000 + (app_id % 100_000)
        } else {
            app_id
        };
        let system = app_id < 10_000
            || seinfo.contains("platform")
            || seinfo.contains("privapp")
            || seinfo.contains("system")
            || data_dir.starts_with("/system/")
            || data_dir.starts_with("/system_ext/")
            || data_dir.starts_with("/product/");
        out.push(InstalledAppEntry {
            uid,
            package: pkg.to_string(),
            system,
        });
    }
    out
}

fn cmd_apps(args: &[String]) -> CmdResult {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("list");
    if sub != "list" {
        return Err("expected: apps list [--user <u32>]".into());
    }
    let user: u32 = take_opt(args, "--user")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let user_s = user.to_string();
    let mut entries: Vec<InstalledAppEntry> = Vec::new();
    let attempts: [(&str, &[&str]); 2] = [
        (
            "/system/bin/cmd",
            &["package", "list", "packages", "-U", "-f", "--user"],
        ),
        (
            "/system/bin/pm",
            &["list", "packages", "-U", "-f", "--user"],
        ),
    ];
    for (program, prefix) in attempts {
        let mut args: Vec<&str> = prefix.to_vec();
        args.push(&user_s);
        if let Ok(out) = std::process::Command::new(program).args(&args).output() {
            if out.status.success() {
                let parsed = parse_cmd_package_list_f(&String::from_utf8_lossy(&out.stdout));
                if !parsed.is_empty() {
                    entries = parsed;
                    break;
                }
            }
        }
    }
    if entries.is_empty() {
        if let Ok(content) = std::fs::read_to_string("/data/system/packages.list") {
            entries = parse_packages_list(&content, user);
        }
    }
    entries.sort_by(|a, b| a.package.cmp(&b.package));
    entries.dedup_by(|a, b| a.uid == b.uid && a.package == b.package);
    let json: Vec<String> = entries
        .iter()
        .map(|e| {
            format!(
                "{{\"uid\":{},\"package\":\"{}\",\"system\":{}}}",
                e.uid,
                policy::json_escape(&e.package),
                e.system
            )
        })
        .collect();
    println!("[{}]", json.join(","));
    Ok(())
}

fn cmd_prop(args: &[String]) -> CmdResult {
    with_elevation(args, || {
        let sub = args.first().map(|s| s.as_str()).unwrap_or("");
        let area = std::path::Path::new("/dev/__properties__");
        match sub {
            "set" => {
                let name = args.get(1).ok_or("expected: prop set <name> <value>")?;
                let value = args.get(2).ok_or("expected: prop set <name> <value>")?;
                let n = prop::set_prop(area, name, value)?;
                println!("{{\"name\":\"{name}\",\"value\":\"{value}\",\"hits\":{n}}}");
                Ok(())
            }
            "unset" => {
                let name = args.get(1).ok_or("expected: prop unset <name>")?;
                let n = prop::unset_prop(area, name)?;
                println!("{{\"name\":\"{name}\",\"unset\":true,\"hits\":{n}}}");
                Ok(())
            }
            "apply" => {
                let path = take_opt(args, "--file").unwrap_or_else(|| {
                    state_dir(args)
                        .join("boot-props.conf")
                        .to_string_lossy()
                        .into_owned()
                });
                let conf = std::path::Path::new(&path);
                if !conf.is_file() {
                    eprintln!("prop: {path} does not exist, skipping the batch apply");
                    return Ok(());
                }
                let n = prop::apply_conf(area, conf)?;
                let st = prop::evaluate_bootloader_status(area);
                println!(
                    "{{\"applied\":{n},\"file\":\"{}\",\"persisted\":{},\"hardened\":{},\"flash_locked\":\"{}\",\"verifiedbootstate\":\"{}\",\"vbmeta_state\":\"{}\",\"veritymode\":\"{}\"}}",
                    policy::json_escape(&path),
                    state_dir(args).join("boot-props.conf").is_file(),
                    st.hardened,
                    policy::json_escape(&st.flash_locked),
                    policy::json_escape(&st.verifiedbootstate),
                    policy::json_escape(&st.vbmeta_state),
                    policy::json_escape(&st.veritymode)
                );
                Ok(())
            }
            "harden" => {
                let dir = state_dir(args);
                let persist = has_flag(args, "--persist");
                let conf = dir.join("boot-props.conf");
                let (applied, skipped) = prop::harden_bootloader(
                    area,
                    if persist { Some(conf.as_path()) } else { None },
                )?;
                let st = prop::evaluate_bootloader_status(area);
                println!(
                    "{{\"applied\":{applied},\"skipped\":{skipped},\"persisted\":{},\"hardened\":{},\"flash_locked\":\"{}\",\"verifiedbootstate\":\"{}\",\"vbmeta_state\":\"{}\",\"veritymode\":\"{}\"}}",
                    conf.is_file(),
                    st.hardened,
                    policy::json_escape(&st.flash_locked),
                    policy::json_escape(&st.verifiedbootstate),
                    policy::json_escape(&st.vbmeta_state),
                    policy::json_escape(&st.veritymode)
                );
                Ok(())
            }
            "status" => {
                let dir = state_dir(args);
                let persisted = dir.join("boot-props.conf").is_file();
                let st = prop::evaluate_bootloader_status(area);
                println!(
                    "{{\"persisted\":{persisted},\"hardened\":{},\"flash_locked\":\"{}\",\"verifiedbootstate\":\"{}\",\"vbmeta_state\":\"{}\",\"veritymode\":\"{}\"}}",
                    st.hardened,
                    policy::json_escape(&st.flash_locked),
                    policy::json_escape(&st.verifiedbootstate),
                    policy::json_escape(&st.vbmeta_state),
                    policy::json_escape(&st.veritymode)
                );
                Ok(())
            }
            "disable" => {
                let dir = state_dir(args);
                let conf = dir.join("boot-props.conf");
                if conf.exists() {
                    std::fs::remove_file(&conf)
                        .map_err(|e| format!("remove {}: {e}", conf.display()))?;
                }
                let st = prop::evaluate_bootloader_status(area);
                println!(
                    "{{\"persisted\":false,\"hardened\":{},\"flash_locked\":\"{}\",\"verifiedbootstate\":\"{}\",\"vbmeta_state\":\"{}\",\"veritymode\":\"{}\"}}",
                    st.hardened,
                    policy::json_escape(&st.flash_locked),
                    policy::json_escape(&st.verifiedbootstate),
                    policy::json_escape(&st.vbmeta_state),
                    policy::json_escape(&st.veritymode)
                );
                Ok(())
            }
            other => Err(format!("unknown prop subcommand: {other}")),
        }
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ServiceProc {
    pid: i32,
    start_time: Option<u64>,
}

fn parse_proc_stat_starttime(stat: &str) -> Option<u64> {
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 1..)?.trim_start();
    // Field 3 (`state`) is at index 0 after `(<comm>)`; field 22 (`starttime`) is at index 19.
    after.split_whitespace().nth(19)?.parse::<u64>().ok()
}

fn read_proc_start_time(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_starttime(&stat)
}

fn proc_matches_service(pid: i32, name: &str) -> bool {
    let dir = Path::new("/proc").join(pid.to_string());
    let comm = std::fs::read_to_string(dir.join("comm"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let cmd0 = std::fs::read(dir.join("cmdline"))
        .ok()
        .and_then(|b| {
            let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            std::str::from_utf8(&b[..end]).ok().map(str::to_string)
        })
        .unwrap_or_default();
    let base = cmd0.rsplit('/').next().unwrap_or(&cmd0);
    comm == name || base == name
}

#[allow(dead_code)]
fn should_sigkill_process(
    target: &ServiceProc,
    current_start_time: Option<u64>,
    current_matches_name: bool,
) -> bool {
    current_matches_name && target.start_time.is_some() && current_start_time == target.start_time
}

fn find_service_procs(name: &str) -> Vec<ServiceProc> {
    let mut procs = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return procs;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Ok(pid) = fname.to_string_lossy().parse::<i32>() else {
            continue;
        };
        if pid <= 1 {
            continue;
        }
        if proc_matches_service(pid, name) {
            procs.push(ServiceProc {
                pid,
                start_time: read_proc_start_time(pid),
            });
        }
    }
    procs.sort_by_key(|p| p.pid);
    procs
}

fn cmd_service(args: &[String]) -> CmdResult {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    if sub != "restart" {
        return Err("expected: service restart <name>".into());
    }
    let name = args.get(1).ok_or("expected: service restart <name>")?;
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!("invalid service name: {name}"));
    }
    if name == "keystore2" || name == "keystore" {
        let _ = boot_flash::repair_keystore_dir();
    }
    let old_procs = find_service_procs(name);
    let old_pids: Vec<i32> = old_procs.iter().map(|p| p.pid).collect();
    let setprop_ok = std::process::Command::new("/system/bin/setprop")
        .args(["ctl.restart", name])
        .status()
        .is_ok_and(|s| s.success());
    if setprop_ok {
        for _ in 0..5 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            let cur = find_service_procs(name);
            if !cur.is_empty() && cur != old_procs {
                let new_pids: Vec<i32> = cur.iter().map(|p| p.pid).collect();
                println!(
                    "{{\"service\":\"{name}\",\"method\":\"ctl.restart\",\"old_pids\":{old_pids:?},\"new_pids\":{new_pids:?}}}"
                );
                return Ok(());
            }
        }
    }
    #[cfg(unix)]
    for p in &old_procs {
        if proc_matches_service(p.pid, name)
            && p.start_time.is_some()
            && read_proc_start_time(p.pid) == p.start_time
        {
            unsafe {
                libc::kill(p.pid, libc::SIGTERM);
            }
        }
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    #[cfg(unix)]
    for p in &old_procs {
        let cur_start = read_proc_start_time(p.pid);
        let cur_match = proc_matches_service(p.pid, name);
        if should_sigkill_process(p, cur_start, cur_match) {
            unsafe {
                libc::kill(p.pid, libc::SIGKILL);
            }
        }
    }
    let mut new_pids = Vec::new();
    for _ in 0..25 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        let cur = find_service_procs(name);
        if !cur.is_empty() && cur != old_procs {
            new_pids = cur.iter().map(|p| p.pid).collect();
            break;
        }
    }
    println!(
        "{{\"service\":\"{name}\",\"method\":\"signal\",\"old_pids\":{old_pids:?},\"new_pids\":{new_pids:?}}}"
    );
    if new_pids.is_empty() {
        return Err(format!(
            "service '{name}' failed to restart within timeout (old_pids={old_pids:?})"
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------- mod

fn cmd_mod(args: &[String]) -> CmdResult {
    with_elevation(args, || mod_inner(args))
}

fn mod_inner(args: &[String]) -> CmdResult {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    let dir = modules_dir(args);
    match sub {
        "runtime-version" => {
            println!("{}", modules::MODULE_RUNTIME_VERSION);
            Ok(())
        }
        "capabilities" => {
            println!("{}", modules::capabilities_json(&dir)?);
            Ok(())
        }
        "registry" => {
            let state = state_dir(args);
            println!("{}", modules::registry_json(&dir, &state)?);
            Ok(())
        }
        "list" => {
            let mods = modules::list_modules(&dir)?;
            let state = state_dir(args);
            let boot_id = modules::current_boot_id().ok();
            let resolved =
                modules::resolve_capabilities_live(&mods, &dir, &state, boot_id.as_deref());
            let provided_caps: Vec<&str> = resolved
                .iter()
                .filter(|(_, st, _)| *st == "provided")
                .map(|(n, _, _)| *n)
                .collect();
            let json: Vec<String> = mods
                .iter()
                .map(|m| {
                    let rt = modules::module_runtime(&dir, &m.id);
                    m.to_json_with_runtime_and_providers(&rt, &provided_caps)
                })
                .collect();
            println!("[{}]", json.join(","));
            Ok(())
        }
        "foreign-list" => {
            let dirs = [Path::new(modules::FOREIGN_MODULES_DIR)];
            let list = modules::list_foreign_modules(&dirs)?;
            let json: Vec<String> = list.iter().map(|m| m.to_json()).collect();
            println!("[{}]", json.join(","));
            Ok(())
        }
        "install" => {
            let src = args
                .get(1)
                .ok_or("expected: mod install <dir> [--dir <base>] [--l0-only] [--replace]")?;
            let replace = has_flag(args, "--replace");
            let meta = if has_flag(args, "--l0-only") {
                modules::install_module_with_replace(&dir, Path::new(src), true, replace)?
            } else {
                modules::install_module_with_replace(&dir, Path::new(src), false, replace)?
            };
            if let Some(sec) = optional_secrets(args)? {
                let state = state_dir(args);
                if let Err(e) = modules::sync_avc_allow_rules(&sec, &dir, &state) {
                    eprintln!("mod install: avc_allow sync failed: {e}");
                }
            }
            println!("{}", meta.to_json());
            Ok(())
        }
        "remove" => {
            let id = args
                .get(1)
                .ok_or("expected: mod remove <id> [--dir <base>]")?;
            let secrets = optional_secrets(args)?;
            modules::remove_module(secrets.as_ref(), &dir, id)?;
            let state = state_dir(args);
            if let Some(ref sec) = secrets {
                if let Err(e) = modules::sync_avc_allow_rules(sec, &dir, &state) {
                    eprintln!("mod remove: avc_allow sync failed: {e}");
                }
            }
            println!("{{\"removed\":\"{}\"}}", id);
            Ok(())
        }
        "run" => {
            let id = args.get(1).ok_or("expected: mod run <id> [--dir <base>]")?;
            let secrets = load_secrets(args)?;
            let (exit_code, out, err) = modules::run_module(&secrets, &dir, id)?;
            let st_dir = state_dir(args);
            if sve::is_global_enabled(&st_dir) {
                if let Ok(sess) = client::PhaseRootSession::open(&secrets) {
                    sync_sve_kernel_ext(&st_dir, &sess);
                }
            }
            if has_flag(args, "--json") {
                println!(
                    "{{\"id\":\"{}\",\"exit_code\":{},\"pid\":{},\"stdout\":\"{}\",\"stderr\":\"{}\"}}",
                    id,
                    exit_code,
                    exit_code,
                    policy::json_escape(&out),
                    policy::json_escape(&err)
                );
            } else {
                print!("{out}{err}");
            }
            Ok(())
        }
        "stop" => {
            let id = args
                .get(1)
                .ok_or("expected: mod stop <id> [--dir <base>]")?;
            let stopped = modules::stop_module(&dir, id)?;
            let st_dir = state_dir(args);
            if sve::is_global_enabled(&st_dir) {
                if let Ok(secrets) = load_secrets(args) {
                    if let Ok(sess) = client::PhaseRootSession::open(&secrets) {
                        sync_sve_kernel_ext(&st_dir, &sess);
                    }
                }
            }
            println!("{{\"stopped\":{},\"id\":\"{id}\"}}", stopped);
            Ok(())
        }
        "stage-webroot" => {
            let id = args
                .get(1)
                .ok_or("expected: mod stage-webroot <id> <dest_dir> --uid <uid> [--dir <base>]")?;
            let dest = args
                .get(2)
                .ok_or("expected: mod stage-webroot <id> <dest_dir> --uid <uid> [--dir <base>]")?;
            let uid_val: Option<&String> = args
                .windows(2)
                .find(|w| w[0] == "--uid")
                .and_then(|w| w.get(1));
            let uid: u32 = uid_val
                .ok_or("expected --uid <uid>")?
                .parse()
                .map_err(|_| "invalid --uid".to_string())?;
            modules::stage_module_webroot(&dir, id, Path::new(dest), uid)?;
            println!("{{\"staged\":true,\"id\":\"{id}\"}}");
            Ok(())
        }
        "status" => {
            let id = args
                .get(1)
                .ok_or("expected: mod status <id> [--dir <base>]")?;
            let rt = modules::module_runtime(&dir, id);
            println!(
                "{{\"id\":\"{}\",\"running\":{},\"pid\":{}}}",
                id,
                rt.running,
                rt.pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "null".into())
            );
            Ok(())
        }
        "logs" => {
            let id = args
                .get(1)
                .ok_or("expected: mod logs <id> [--dir <base>]")?;
            let (out, err) = modules::read_module_logs(&dir, id, 64 * 1024);
            println!(
                "{{\"id\":\"{}\",\"stdout\":\"{}\",\"stderr\":\"{}\"}}",
                id,
                policy::json_escape(&out),
                policy::json_escape(&err)
            );
            Ok(())
        }
        "inspect" => {
            if args
                .iter()
                .skip(1)
                .any(|a| a.starts_with("--") && a != "--dir")
            {
                return Err("expected: mod inspect --dir <dir>".into());
            }
            let path = take_opt(args, "--dir")
                .or_else(|| args.get(1).cloned())
                .ok_or("expected: mod inspect --dir <dir>")?;
            println!("{}", module_manifest::inspect(Path::new(&path))?);
            Ok(())
        }
        "enable" | "disable" => {
            let id = args.get(1).ok_or("expected: mod enable|disable <id>")?;
            modules::set_module_enabled(&dir, id, sub == "enable")?;
            let state = state_dir(args);
            if let Ok(Some(sec)) = optional_secrets(args) {
                if let Err(e) = modules::sync_avc_allow_rules(&sec, &dir, &state) {
                    eprintln!("mod {sub}: avc_allow sync failed: {e}");
                }
            }
            println!("{{\"id\":\"{id}\",\"enabled\":{}}}", sub == "enable");
            Ok(())
        }
        "sync-avc" => {
            let secrets = load_secrets(args)?;
            let state = state_dir(args);
            let count = modules::sync_avc_allow_rules(&secrets, &dir, &state)?;
            println!("{{\"rules\":{count}}}");
            Ok(())
        }
        "boot-stage" => {
            // Support both forms: `boot-stage service` and `boot-stage --stage service`.
            let stage_raw = take_opt(args, "--stage")
                .or_else(|| args.get(1).cloned())
                .ok_or("missing stage (post-fs-data|service|boot-completed)")?;
            let stage = modules::parse_boot_stage(&stage_raw)?;
            let state_dir_buf = state_dir(args);
            let state_dir = state_dir_buf.as_path();
            let path = take_opt(args, "--policy")
                .map(PathBuf::from)
                .unwrap_or_else(|| state_dir.join("policy.json"));
            // Single-writer lock covers preflight read -> replay gate -> allow.uids publish -> gate update (P1-1).
            let policy_lock = policy::lock_policy(&path)?;
            if let Err(e) = subject_txn::write_replay_block(state_dir, "boot_updating") {
                eprintln!("boot-stage: writing the replay gate failed ({e}): no grant is pushed this boot");
                return Err(format!("boot-stage: replay gate: {e}"));
            }
            let secrets = load_secrets(args)?;
            let session = client::PhaseRootSession::open(&secrets)?;
            session.elevate().map_err(|e| format!("elevate: {e}"))?;
            // 1. Read-only preflight: inspect rules, pending, and journal cleanly before deciding whether to apply any grants.
            //
            // Ordering matters: applying grants before reading pending would reconcile unconfirmed revocations too late,
            // after runtime mutations have already taken effect.
            let rules_state = policy::read_rules(&path);
            let pending_state = policy::read_pending(&path);
            let journal_state = policy::read_journal(&path);
            let shadow_state = policy::read_shadow(&path);

            let ledger_label = journal_state.label().to_string();
            // All three recovery ledgers must be verifiable: pending (unconfirmed mutations), journal (in-flight ops),
            // and shadow (last runtime snapshot). Never push grants if any ledger is unreadable.
            let pending_uids = match &pending_state {
                policy::PendingState::Ok(v) => Some(v.clone()),
                policy::PendingState::Missing => Some(Vec::new()),
                policy::PendingState::Corrupt(e) => {
                    eprintln!("boot-stage: pending record is corrupt ({e}): no grant is pushed");
                    None
                }
            };
            let journal_uids = match &journal_state {
                policy::JournalState::Ok(v) => Some(v.clone()),
                policy::JournalState::Missing => Some(Vec::new()),
                policy::JournalState::Corrupt(e) => {
                    eprintln!("boot-stage: journal is corrupt ({e}): no grant is pushed");
                    None
                }
            };
            let shadow_ok = !matches!(shadow_state, policy::ShadowState::Corrupt(_));
            let shadow_saved =
                matches!(shadow_state, policy::ShadowState::Ok(ref v) if !v.is_empty());
            let rules_known = rules_state.as_ref().ok().cloned();
            if let Err(e) = &rules_state {
                eprintln!("boot-stage: policy cannot be verified ({e}): no grant is pushed");
            }

            // Unclosed subject transactions: an unreadable record is a blocking state, not a log
            // line. "We could not check" must never authorize a grant.
            let mut subject_blocked = false;
            // Built as a set: the union of pending and journal subjects is scanned per record, and a
            // linear membership test made the union O(n^2) on a device with many unconfirmed rules.
            let mut recover_set: std::collections::BTreeSet<u32> = pending_uids
                .clone()
                .unwrap_or_default()
                .into_iter()
                .collect();
            recover_set.extend(journal_uids.clone().unwrap_or_default());
            match subject_txn::read_intents(state_dir) {
                Ok(intents) => {
                    for i in intents.iter() {
                        eprintln!(
                            "boot-stage: unclosed subject commit {} uid={} phase={} gen={}: treated conservatively this boot",
                            i.table, i.uid, i.phase, i.gen
                        );
                        if i.table == subject_txn::TABLE_ALLOW {
                            recover_set.insert(i.uid);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("boot-stage: subject ledger unreadable ({e}): blocking every grant this boot");
                    subject_blocked = true;
                }
            }
            let recover_uids: Vec<u32> = recover_set.into_iter().collect();
            // The guard goes up before anything touches the tables. A concurrent lookup on another
            // CPU can trigger the lazy replay at any point in this window, and the tables are about
            // to be rewritten; a replay must not read them half-updated.
            if let Err(e) = subject_txn::write_replay_block(state_dir, "boot_updating") {
                eprintln!("boot-stage: writing the replay gate failed ({e}): blocking every grant this boot");
                subject_blocked = true;
            }
            // One-time migration: a table written before the header format is no longer a replay
            // source, so it is rewritten with the same content and the current generation.
            match subject_txn::normalize_tables(state_dir) {
                Ok(v) if !v.is_empty() => {
                    eprintln!(
                        "boot-stage: migrated headerless derived tables: {}",
                        v.join(",")
                    )
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("boot-stage: derived-table migration failed ({e}): blocking every grant this boot");
                    subject_blocked = true;
                }
            }
            // Unclosed view/tree transactions: put those tables on the conservative side on disk
            // before anything can replay them. A crash between "intent written" and "kernel
            // confirmed" leaves the file holding the intended state, and the next boot would serve
            // it without anyone having confirmed it.
            match subject_txn::read_intents(state_dir) {
                Ok(intents) => {
                    for table in [subject_txn::TABLE_VIEW, subject_txn::TABLE_TREE] {
                        let pending: Vec<&subject_txn::Intent> =
                            intents.iter().filter(|i| i.table == table).collect();
                        if pending.is_empty() {
                            continue;
                        }
                        let spec = subject_txn::Spec::new(state_dir, table)?;
                        let gen = match subject_txn::read_gen(state_dir) {
                            Ok(gen) => gen,
                            Err(e) => {
                                eprintln!("boot-stage: generation unreadable ({e}): blocking every grant this boot");
                                subject_blocked = true;
                                continue;
                            }
                        };
                        // A table that cannot be read is not an empty table: rewriting it from an
                        // assumed-empty snapshot would erase every subject it still holds.
                        let list = match spec.list() {
                            Ok(list) => list,
                            Err(e) => {
                                eprintln!(
                                    "boot-stage: {} table unreadable ({e}): blocking every grant this boot",
                                    spec.label
                                );
                                subject_blocked = true;
                                continue;
                            }
                        };
                        let next = conservative_table(&list, table, &pending);
                        subject_txn::write_uids(&spec.file, gen, &next)?;
                        eprintln!(
                            "boot-stage: unclosed {} records rewritten conservatively",
                            spec.label
                        );
                    }
                }
                Err(e) => {
                    eprintln!("boot-stage: subject ledger unreadable ({e}): blocking every grant this boot");
                    subject_blocked = true;
                }
            }
            // Computed after every check that can block: the migration and the view/tree rewrite
            // above can each fail, and a failure there must block the dispatch, not just be logged.
            let mut blocked = pending_uids.is_none()
                || journal_uids.is_none()
                || !shadow_ok
                || rules_known.is_none()
                || subject_blocked;
            // Publish the kernel-replay table BEFORE any dispatch.
            //
            // Ordering, not tidiness: a dispatch may itself trigger the kernel's lazy replay, and
            // that replay reads this file. Publishing afterwards would let the replay apply the
            // previous content - exactly the path on which a revocation the owner just made comes
            // back for one more boot. The published set is the confirmed policy only: a subject with
            // an unconfirmed revocation is not published as a grant.
            // One snapshot for the whole stage: the rule list is cloned once instead of once per
            // use, and the pending subjects become a set instead of a scan per rule.
            let rules_snapshot: Vec<policy::AppRule> =
                rules_known.clone().flatten().unwrap_or_default();
            let recover_filter: std::collections::HashSet<u32> =
                recover_uids.iter().copied().collect();
            let allowlist_state = if blocked {
                "skipped"
            } else {
                let snapshot: Vec<policy::AppRule> = rules_snapshot
                    .iter()
                    .map(|rule| {
                        let mut rule = rule.clone();
                        if recover_filter.contains(&rule.uid) {
                            rule.allowed = false;
                        }
                        rule
                    })
                    .collect();
                match policy::publish_allow_table(&path, &snapshot, &[]) {
                    Ok(()) => "ok",
                    Err(e) => {
                        eprintln!(
                            "boot-stage: writing the kernel allow table failed ({e}): this boot may replay the old table"
                        );
                        "failed"
                    }
                }
            };
            // A derived table that could not be published blocks the dispatch as well: replaying
            // from a table this boot did not write is exactly the stale-grant path.
            if allowlist_state != "ok" {
                blocked = true;
            }
            // The guard comes down only after a table this boot can vouch for was published. If the
            // publish failed it stays up (and keeps the "boot_updating" reason it already has).
            let guard = if allowlist_state == "ok" && !blocked {
                subject_txn::remove_replay_block(state_dir)
            } else {
                subject_txn::write_replay_block(state_dir, "publish_failed")
            };
            if let Err(e) = &guard {
                eprintln!("boot-stage: updating the replay gate failed ({e}): blocking every grant this boot");
                blocked = true;
            }
            let snapshot_gen = match subject_txn::read_gen_state(state_dir) {
                subject_txn::GenState::Missing => 0,
                subject_txn::GenState::Valid(g) => g,
                subject_txn::GenState::Corrupt(e) => {
                    eprintln!("boot-stage: subject generation corrupt ({e}): blocking grants");
                    blocked = true;
                    0
                }
            };
            let stage_result = if blocked {
                PolicyStage {
                    read_label: if rules_known.is_none() {
                        "unknown_or_corrupt"
                    } else if rules_state.as_ref().ok().and_then(|r| r.as_ref()).is_some() {
                        "ok"
                    } else {
                        "missing"
                    },
                    input: "unknown",
                    ..Default::default()
                }
            } else if !recover_uids.is_empty() {
                // Only reconcile toward revoke in this stage; the grants come from the published
                // confirmed policy, never from the rule file that is still carrying the revoked one.
                let mut revoked = 0usize;

                let mut revoke_failed = 0usize;
                for uid in &recover_uids {
                    if session.dispatch_raw(0x4B08, *uid as u64) == 0 {
                        revoked += 1;
                    } else {
                        revoke_failed += 1;
                    }
                }
                PolicyStage {
                    read_label: "ok",
                    input: "recovering",
                    total: recover_uids.len(),
                    revoked,
                    revoke_failed,
                    ..Default::default()
                }
            } else {
                // 3. Ledgers are clean: apply the rule snapshot obtained during preflight without re-reading the file.
                let rules = rules_snapshot.clone();
                let (applied, rejected, failed, revoked, revoke_failed) =
                    apply_rules(&rules, |arg| session.dispatch_raw(0x4B08, arg));
                PolicyStage {
                    read_label: if matches!(rules_state, Ok(Some(_))) {
                        "ok"
                    } else {
                        "missing"
                    },
                    input: "known_good",
                    total: rules.len(),
                    applied,
                    rejected,
                    failed,
                    revoked,
                    revoke_failed,
                }
            };
            // Disk-vs-kernel reconciliation.
            //
            // The derived table says what the policy is; the kernel table says what this boot will
            // actually enforce. They are written by different steps and can disagree after a crash,
            // a partial replay or a writer that published without dispatching. Compare them per
            // subject and correct the difference instead of assuming the dispatch landed.
            let mut reconcile_dispatch_failed = 0usize;
            let reconcile_query_errors = std::cell::Cell::new(0usize);
            let mut shadow_write_ok = true;
            if !blocked {
                let desired = desired_allow_set(&rules_snapshot, &recover_uids);
                let plan = plan_reconciliation(&desired, &policy::load_shadow(&path), &|uid| {
                    session.query_table(1, uid).map_err(|_| {
                        reconcile_query_errors.set(reconcile_query_errors.get() + 1);
                    })
                });
                let mut corrected = 0usize;
                for uid in &plan.grant {
                    let arg = (1u64 << 32) | *uid as u64;
                    if session.dispatch_raw(0x4B08, arg) == 0 {
                        corrected += 1;
                    } else {
                        reconcile_dispatch_failed += 1;
                    }
                }
                let mut revoked_extra = 0usize;
                for uid in &plan.revoke {
                    if session.dispatch_raw(0x4B08, *uid as u64) == 0 {
                        revoked_extra += 1;
                    } else {
                        reconcile_dispatch_failed += 1;
                    }
                }
                let unsupported = plan.unsupported;
                if let Err(e) = policy::save_shadow(&path, &desired) {
                    shadow_write_ok = false;
                    eprintln!("boot-stage: writing the runtime snapshot failed ({e})");
                }
                eprintln!(
                    "boot-stage: kernel reconciliation corrected={corrected} revoked={revoked_extra} unsupported={unsupported}"
                );
            }
            drop(policy_lock);
            // Identity re-verification, at boot-completed only: a reinstall or a changed signing
            // certificate must not inherit an authorization that was granted to the previous occupant
            // of the UID. A real verdict of "cannot be re-verified" is revoked for this boot and
            // recorded as pending so the next boot does not grant it again either.
            //
            // A package service that does not answer is not a verdict: it aborts the pass and nothing is
            // revoked or persisted, because the boot hook runs the same stage again once the framework
            // is up. Revoking on an unreachable oracle used to strip every authorized app of its grant
            // for the whole boot and, through the pending record, for every boot after it.
            let mut identity_revoked = 0usize;
            let mut identity_failed = 0usize;
            let mut identity_status = "skipped";
            if stage == modules::BootStage::BootCompleted && !blocked {
                let oracle = identity::CmdPackageOracle::default();
                // A corrupt ledger must not be overwritten with a fresh list: it may hold revocations
                // that are still unconfirmed.
                let (mut pending_now, pending_writable) = match policy::read_pending(&path) {
                    policy::PendingState::Ok(v) => (v, true),
                    policy::PendingState::Missing => (Vec::new(), true),
                    policy::PendingState::Corrupt(_) => (Vec::new(), false),
                };
                let mut changed = false;
                match identity_revocations(&rules_snapshot, &oracle) {
                    Err(e) => {
                        identity_status = "deferred";
                        eprintln!(
                            "boot-stage: identity recheck deferred ({e}): the package service did not answer, so nothing is revoked by this pass"
                        );
                    }
                    Ok(revocations) => {
                        let _id_lock = policy::lock_policy(&path)?;
                        let live_gen = match subject_txn::read_gen_state(state_dir) {
                            subject_txn::GenState::Missing => Some(0),
                            subject_txn::GenState::Valid(g) => Some(g),
                            subject_txn::GenState::Corrupt(e) => {
                                eprintln!("boot-stage: generation corrupt during identity recheck ({e}); deferring");
                                None
                            }
                        };
                        if live_gen != Some(snapshot_gen) {
                            identity_status = "deferred";
                            if let Some(lg) = live_gen {
                                eprintln!(
                                    "boot-stage: policy generation changed ({snapshot_gen} -> {lg}) during identity recheck; deferring"
                                );
                            }
                        } else {
                            let revoked_uids: Vec<u32> =
                                revocations.iter().map(|(u, _)| *u).collect();
                            for (uid, reason) in revocations {
                                eprintln!("boot-stage: identity recheck failed for uid {uid} ({reason}): revoking the runtime grant");
                                if session.dispatch_raw(0x4B08, uid as u64) == 0 {
                                    identity_revoked += 1;
                                } else {
                                    identity_failed += 1;
                                }
                                if !pending_now.contains(&uid) {
                                    pending_now.push(uid);
                                    changed = true;
                                }
                            }
                            // A recheck that now passes makes its own pending entry obsolete. Without this
                            // the entry from the boot where the package service was not up yet outlives the
                            // recheck forever and keeps withholding every grant for that subject.
                            let open_intents: Vec<u32> = subject_txn::read_intents(state_dir)
                                .map(|v| v.into_iter().map(|i| i.uid).collect())
                                .unwrap_or_default();
                            let stale = pending_entries_cleared_by_identity(
                                &rules_snapshot,
                                &revoked_uids,
                                &open_intents,
                                &pending_now,
                            );
                            if !stale.is_empty() {
                                pending_now.retain(|u| !stale.contains(u));
                                changed = true;
                                eprintln!(
                                "boot-stage: identity recheck cleared {} pending entries that no longer apply",
                                stale.len()
                            );
                            }
                        }
                    }
                }
                let mut pending_persist_ok = true;
                if changed && pending_writable {
                    if let Err(e) = policy::save_pending(&path, &pending_now) {
                        pending_persist_ok = false;
                        eprintln!("boot-stage: writing the identity-recheck result to pending failed ({e})");
                    }
                } else if changed {
                    pending_persist_ok = false;
                    eprintln!(
                        "boot-stage: pending record unreadable: the identity-recheck revocation was not persisted, the next boot rechecks"
                    );
                }
                if identity_revoked + identity_failed > 0 {
                    eprintln!(
                        "boot-stage: identity recheck revoked {identity_revoked}, failed {identity_failed}"
                    );
                }
                if identity_status != "deferred" {
                    identity_status = if identity_failed > 0 || !pending_persist_ok {
                        "failed"
                    } else {
                        "verified"
                    };
                }
            }
            // Boot property correction: run within the same elevation window to avoid opening a second session.
            // Updates `prop_info` only (sequence bits stay 0), leaving trie and area serial untouched.
            let props_conf = state_dir.join("boot-props.conf");
            let props_state =
                match prop::apply_conf(std::path::Path::new("/dev/__properties__"), &props_conf) {
                    Ok(0) => "ok",
                    Ok(n) => {
                        eprintln!("boot-stage: corrected {n} boot properties");
                        "ok"
                    }
                    Err(e) => {
                        eprintln!("boot-stage: boot property correction failed ({e})");
                        "failed"
                    }
                };
            let aborted = matches!(pending_state, policy::PendingState::Ok(ref u) if !u.is_empty());
            // Module stage is also three-state: read/enumeration failure must not be treated as "no modules".
            let boot_id = modules::current_boot_id()?;
            let mod_dir = if dir == state_dir
                && !dir.join("module.prop").exists()
                && dir.join("modules").is_dir()
            {
                dir.join("modules")
            } else {
                dir.clone()
            };
            let modules_result =
                modules::run_boot_stage_once(&secrets, &mod_dir, state_dir, stage, &boot_id);
            let modules_read = if modules_result.is_ok() {
                "ok"
            } else {
                "unknown"
            };
            let started = modules_result.unwrap_or_default();
            if matches!(
                stage,
                modules::BootStage::Service | modules::BootStage::BootCompleted
            ) && sve::is_global_enabled(state_dir)
            {
                sync_sve_kernel_ext(state_dir, &session);
            }
            let revert_ok = session.revert().is_ok();
            if !revert_ok {
                eprintln!("boot-stage: kernel session revert failed (runtime state may not be cleaned up)");
            }
            let (modules_total, modules_ok, modules_failed) = (
                started.len(),
                started.iter().filter(|(_, rc)| *rc == 0).count(),
                started.iter().filter(|(_, rc)| *rc != 0).count(),
            );
            // Report ok only when inputs are verified, runtime is updated, modules are observed, and session is reverted.
            // A property-correction failure must also affect the status: never report the stage ok while the properties did not apply.
            let verified = stage_result.input != "unknown"
                && modules_read == "ok"
                && props_state == "ok"
                && allowlist_state != "failed"
                && shadow_write_ok
                && revert_ok;
            let clean = stage_result.failed == 0
                && stage_result.revoke_failed == 0
                && reconcile_dispatch_failed == 0
                && reconcile_query_errors.get() == 0
                && modules_failed == 0;
            let status = if stage_result.input == "recovering" {
                // Only revocations were reconciled while grant replay remains paused: do not report success or mark complete.
                "recovering"
            } else if identity_status == "failed" {
                "failed"
            } else if identity_status == "deferred" {
                if verified && clean {
                    "deferred"
                } else {
                    "failed"
                }
            } else if verified && clean {
                if stage_result.total == 0 && modules_total == 0 {
                    "empty"
                } else {
                    "ok"
                }
            } else {
                "failed"
            };
            println!(
                "{}",
                boot_stage_json(
                    &stage_raw,
                    stage_result.read_label,
                    stage_result.input,
                    &ledger_label,
                    aborted,
                    shadow_saved,
                    stage_result.total,
                    stage_result.applied,
                    stage_result.rejected,
                    stage_result.failed,
                    stage_result.revoked,
                    stage_result.revoke_failed,
                    modules_total,
                    modules_ok,
                    modules_failed,
                    modules_read,
                    props_state,
                    identity_status,
                    status,
                )
            );
            match status {
                "ok" | "empty" => Ok(()),
                "deferred" => Err("boot stage deferred: package service unreachable".into()),
                "recovering" => {
                    Err("boot stage recovering (only revocations are honoured; grants replay after the next verification)".into())
                }
                _ => Err("boot stage had failures".into()),
            }
        }
        "selftest" => {
            let id = args
                .get(1)
                .ok_or("expected: mod selftest <id> [--dir <base>]")?;
            let secrets = optional_secrets(args)?;
            let mod_dir = dir.join(id);
            let report = selftest::run_selftest(secrets.as_ref(), &mod_dir)?;
            println!("{report}");
            Ok(())
        }
        other => Err(format!("unknown mod subcommand: {other}")),
    }
}

/// Dispatches rules to the kernel allowlist (decoupled from the kernel channel for unit testing).
///
/// Returns `(applied, rejected, failed, revoked, revoke_failed)`:
/// - `uid == 0` is always rejected (the kernel also rejects uid 0 grants);
/// - `allowed=false` rules are revocations, counted separately from failures.
fn apply_rules<F>(rules: &[policy::AppRule], mut dispatch: F) -> (usize, usize, usize, usize, usize)
where
    F: FnMut(u64) -> isize,
{
    let mut applied = 0usize;
    let mut rejected = 0usize;
    let mut failed = 0usize;
    let mut revoked = 0usize;
    let mut revoke_failed = 0usize;
    for rule in rules {
        if rule.uid == 0 {
            rejected += 1;
            continue;
        }
        let arg = ((rule.allowed as u64) << 32) | rule.uid as u64;
        let rc = dispatch(arg);
        if rule.allowed {
            if rc == 0 {
                applied += 1;
            } else {
                failed += 1;
            }
        } else if rc == 0 {
            revoked += 1;
        } else {
            revoke_failed += 1;
        }
    }
    (applied, rejected, failed, revoked, revoke_failed)
}

/// Built-in platform subject registry: only these packages may be authorized under the `system` kind.
///
/// Self-declaring as a platform component is not a trust root; this registry is maintained by the release process and additions require review.
const PLATFORM_SUBJECTS: &[&str] = &[
    "com.android.shell",
    "com.android.settings",
    "com.android.bluetooth",
];

/// Test fixture toggle: allows registering arbitrary packages as platform subjects for offline/device regressions only.
const TEST_SUBJECT_ENV: &str = "PHASEROOT_ALLOW_TEST_SUBJECTS";

/// Pre-authorization identity decision (pure function for unit testing).
///
/// Returns `(sig_token, sig_certs)`; any unmet requirement returns `Err`, and callers must **never** write an allow state.
/// Platform components (system packages without an APK signing block) must explicitly pass `--system` as an intentional exception.
fn decide_identity_for_allow(
    uid: u32,
    lookup: Result<identity::PackageIdentity, identity::IdentityError>,
    system_package: bool,
) -> Result<(Option<String>, Option<String>), String> {
    match lookup {
        Ok(id) => {
            if id.uid != uid {
                return Err(format!("uid mismatch: rule={uid} pm={}", id.uid));
            }
            if id.sig_certs.is_empty() {
                if !system_package {
                    return Err("no verifiable signature: refusing to authorise (platform components must pass --system explicitly)".into());
                }
                Ok((None, None))
            } else {
                Ok((Some(id.sig_tokens.join(",")), Some(id.sig_certs.join(","))))
            }
        }
        Err(e) => Err(format!(
            "identity lookup failed: {} (refusing to authorise)",
            e.reason()
        )),
    }
}

/// Result of "policy input -> runtime dispatch" in a boot stage, preserving the three-state input status.
///
/// `input` can only be `known_good` / `known_empty` / `unknown`:
/// unreadable or corrupt is **not** "no rules"; in that case push no grants and mark state as unknown.
#[derive(Default)]
struct PolicyStage {
    read_label: &'static str,
    input: &'static str,
    total: usize,
    applied: usize,
    rejected: usize,
    failed: usize,
    revoked: usize,
    revoke_failed: usize,
}

// Rule dispatch always uses the snapshot captured during preflight (`apply_rules`) without re-reading the file.

#[allow(clippy::too_many_arguments)]
fn boot_stage_json(
    stage: &str,
    read: &str,
    input: &str,
    ledger: &str,
    aborted: bool,
    shadow_saved: bool,
    total: usize,
    applied: usize,
    rejected: usize,
    failed: usize,
    revoked: usize,
    revoke_failed: usize,
    modules_total: usize,
    modules_ok: usize,
    modules_failed: usize,
    modules_read: &str,
    props: &str,
    identity_status: &str,
    status: &str,
) -> String {
    format!(
        concat!(
            "{{\"stage\":\"{}\",",
            "\"policy\":{{\"read\":\"{}\",\"total\":{},\"applied\":{},\"rejected\":{},",
            "\"failed\":{},\"revoked\":{},\"revoke_failed\":{},\"aborted\":{},\"ledger\":\"{}\",",
            "\"shadow_saved\":{},\"input\":\"{}\"}},",
            "\"modules\":{{\"total\":{},\"ok\":{},\"failed\":{}}},\"modules_read\":\"{}\",",
            "\"props\":\"{}\",\"identity_status\":\"{}\",",
            "\"status\":\"{}\"}}"
        ),
        stage,
        read,
        total,
        applied,
        rejected,
        failed,
        revoked,
        revoke_failed,
        aborted,
        ledger,
        shadow_saved,
        input,
        modules_total,
        modules_ok,
        modules_failed,
        modules_read,
        props,
        identity_status,
        status
    )
}

// ---------------------------------------------------------------- boot

fn cmd_boot(args: &[String]) -> CmdResult {
    // When invoked under external root (KernelSU / Magisk / APatch `su`), we are already euid 0
    // and must execute directly without requiring PhaseRoot secrets; otherwise elevate through
    // the PhaseRoot kernel handshake when credentials are available.
    if libc_getuid() == 0 {
        normalize_elevated_selinux_domain();
        boot_inner(args)
    } else {
        with_elevation(args, || boot_inner(args))
    }
}

fn boot_inner(args: &[String]) -> CmdResult {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    let dir = modules_dir(args);
    match sub {
        "late-phase" => {
            // Validate secrets BEFORE acquiring the lock so a bad invocation never leaves a lock behind.
            let secrets = take_opt(args, "--secrets").ok_or("late-phase needs --secrets <path>")?;
            let state_dir_buf = take_opt(args, "--state")
                .or_else(|| take_opt(args, "--dir"))
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(sve::DEFAULT_STATE));
            let mods_dir_buf = take_opt(args, "--modules-dir")
                .map(PathBuf::from)
                .unwrap_or_else(|| state_dir_buf.join("modules"));
            let state_str = state_dir_buf.display().to_string();
            let mods_str = mods_dir_buf.display().to_string();
            let log = state_dir_buf.join("boot-ran.log");
            let lock = state_dir_buf.join("late-phase.lock");
            let _ = &lock;
            #[cfg(unix)]
            let _lock_guard = {
                use std::io::Write as _;
                use std::os::unix::fs::OpenOptionsExt as _;
                use std::os::unix::io::AsRawFd as _;
                let mut f = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .mode(0o600)
                    .open(&lock)
                    .map_err(|e| format!("open {}: {e}", lock.display()))?;
                if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                    println!("{{\"late_phase\":false,\"reason\":\"already running\"}}");
                    return Ok(());
                }
                let _ = f.set_len(0);
                let _ = writeln!(
                    f,
                    "boot_id={} pid={}",
                    modules::current_boot_id().unwrap_or_else(|_| "unavailable".to_string()),
                    std::process::id()
                );
                f
            };
            let boot_id = modules::current_boot_id().unwrap_or_else(|_| "unavailable".to_string());
            let fsm_path = state_dir_buf.join("boot-fsm.json");
            let write_fsm = |phase: &str,
                             id_st: &str,
                             pol_st: &str,
                             priv_st: &str,
                             attempt: u32,
                             err: Option<&str>| {
                let err_json = err.map_or_else(
                    || "null".to_string(),
                    |s| format!("\"{}\"", policy::json_escape(s)),
                );
                let body = format!(
                    "{{\"schema_version\":1,\"boot_id\":\"{}\",\"phase\":\"{phase}\",\"identity_status\":\"{id_st}\",\"policy_status\":\"{pol_st}\",\"privacy_status\":\"{priv_st}\",\"attempts\":{attempt},\"last_error\":{err_json},\"updated_at\":{}}}\n",
                    policy::json_escape(&boot_id),
                    policy::now_unix()
                );
                safe_fs::write_private_atomic(&fsm_path, body.as_bytes())
            };
            write_fsm("FrameworkReady", "pending", "pending", "pending", 0, None)?;
            let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
            let mut clean = false;
            let mut stage_rc = -1;
            let mut attempt = 0u32;
            while attempt < 180 {
                attempt += 1;
                let stage_out = run_child_capture_status(
                    &exe,
                    &[
                        "mod".into(),
                        "boot-stage".into(),
                        "boot-completed".into(),
                        "--state".into(),
                        state_str.clone(),
                        "--dir".into(),
                        mods_str.clone(),
                        "--secrets".into(),
                        secrets.clone(),
                    ],
                );
                let (stage_ok, id_status) = match &stage_out {
                    Ok((rc, stdout, stderr)) => {
                        log_line(&log, stdout.trim());
                        if !stderr.trim().is_empty() {
                            log_line(&log, stderr.trim());
                        }
                        stage_rc = *rc;
                        let id_ok = stdout.contains("\"identity_status\":\"verified\"");
                        let st_ok = stdout.contains("\"status\":\"ok\"")
                            || stdout.contains("\"status\":\"empty\"");
                        (
                            *rc == 0 && id_ok && st_ok,
                            if id_ok { "verified" } else { "deferred" },
                        )
                    }
                    Err(e) => {
                        log_line(&log, e);
                        stage_rc = 1;
                        (false, "deferred")
                    }
                };
                let priv_out = run_child_capture_status(
                    &exe,
                    &[
                        "privacy".into(),
                        "reconcile".into(),
                        "--state".into(),
                        state_str.clone(),
                    ],
                );
                let priv_ok = match &priv_out {
                    Ok((prc, stdout, stderr)) => {
                        log_line(&log, stdout.trim());
                        if !stderr.trim().is_empty() {
                            log_line(&log, stderr.trim());
                        }
                        pr_daemon::late::reconcile_stdout_is_clean(*prc == 0, stdout)
                    }
                    Err(e) => {
                        log_line(&log, e);
                        false
                    }
                };
                if stage_ok && priv_ok {
                    let _ = boot_flash::repair_keystore_dir();
                    clean = true;
                    write_fsm("Complete", id_status, "reconciled", "clean", attempt, None)?;
                    break;
                }
                write_fsm(
                    if stage_ok {
                        "IdentityVerified"
                    } else {
                        "FrameworkReady"
                    },
                    id_status,
                    if stage_ok { "reconciled" } else { "pending" },
                    if priv_ok { "clean" } else { "pending" },
                    attempt,
                    None,
                )?;
                if attempt.is_multiple_of(15) {
                    log_line(
                        &log,
                        &format!(
                            "late phase attempt {attempt}: waiting for framework/identity/privacy"
                        ),
                    );
                }
                std::thread::sleep(std::time::Duration::from_secs(10));
            }
            if !clean {
                write_fsm(
                    "Deferred",
                    "deferred",
                    "pending",
                    "pending",
                    attempt,
                    Some("budget_exhausted"),
                )?;
            }
            println!(
                "{{\"late_phase\":{clean},\"attempts\":{attempt},\"boot_stage_rc\":{stage_rc},\"privacy_clean\":{clean},\"status\":\"{}\"}}",
                if clean { "complete" } else { "deferred" }
            );
            Ok(())
        }
        "install-hooks" => {
            // Actual interception lives in the kernel; here we install an idempotent boot script that only invokes the stage command.
            let path = policy_path(args);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
            }
            if !path.exists() {
                policy::commit_rules(&path, &[])?;
            }
            // Upgrade path: a policy file written by a build that had no derived table still needs
            // one before the next kernel replay, so regenerate it when it is missing.
            if !policy::allow_uids_path(&path).exists() {
                let rules = policy::load_rules(&path)?;
                policy::publish_allow_table(&path, &rules, &[])
                    .map_err(|e| format!("generating the kernel allow table failed: {e}"))?;
            }
            let state = state_dir(args);
            std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir modules: {e}"))?;
            // The path inside the hook must be stable: tmp gets cleaned, so default to `<state>/bin/prctl`
            // and keep that copy identical to the current binary (otherwise the hook runs an older version with drifted semantics).
            let exe = match take_opt(args, "--prctl") {
                Some(p) => PathBuf::from(p),
                None => {
                    let stable = state.join("bin").join("prctl");
                    let current =
                        std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
                    let cur = std::fs::read(&current).ok();
                    let need_copy = match (std::fs::read(&stable).ok(), cur.as_ref()) {
                        (Some(a), Some(b)) => a != *b,
                        _ => true,
                    };
                    if need_copy {
                        if let Some(bytes) = cur.as_ref() {
                            if let Some(parent) = stable.parent() {
                                let _ = std::fs::create_dir_all(parent);
                            }
                            let tmp = stable.with_extension("tmp");
                            std::fs::write(&tmp, bytes)
                                .map_err(|e| format!("write {}: {e}", tmp.display()))?;
                            std::fs::rename(&tmp, &stable)
                                .map_err(|e| format!("rename -> {}: {e}", stable.display()))?;
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                let _ = std::fs::set_permissions(
                                    &stable,
                                    std::fs::Permissions::from_mode(0o755),
                                );
                            }
                        }
                    }
                    stable
                }
            };
            // The boot script must also lift the daemon: the kernel allowlist is replayed by the
            // kernel itself, but the ADMIN channel (grant/revoke without opening the Manager) only
            // exists while the daemon runs. The daemon detaches itself (own session + root cgroup),
            // so it survives the oneshot service that starts it.
            let script = render_boot_sh(&exe, &state);
            let script_path_buf = state.join("boot.sh");
            let script_path = script_path_buf.as_path();
            let existing = std::fs::read(script_path).ok();
            if existing.as_deref() != Some(script.as_bytes()) {
                let tmp_path = state.join("boot.sh.tmp");
                std::fs::write(&tmp_path, script)
                    .map_err(|e| format!("write {}: {e}", tmp_path.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o700));
                }
                std::fs::rename(&tmp_path, script_path).map_err(|e| {
                    format!(
                        "rename {} -> {}: {e}",
                        tmp_path.display(),
                        script_path.display()
                    )
                })?;
            }
            println!(
                "{{\"policy\":\"{}\",\"modules\":\"{}\",\"hook\":\"{}\"}}",
                path.display(),
                dir.display(),
                script_path.display()
            );
            Ok(())
        }
        "status" => {
            let path = policy_path(args);
            // Three-state, not two: "0 rules" and "the policy file cannot be read" are different
            // device states, and only one of them means the device is unconfigured.
            let rules_read = policy::read_rules(&path);
            if let Err(e) = &rules_read {
                eprintln!("boot status: policy unreadable ({e})");
            }
            let (policy_state, rules) = policy_state_of(&rules_read);
            let (modules_state, modules) = match modules::list_modules(&dir) {
                Ok(mods) => ("ok", mods.len()),
                Err(e) => {
                    eprintln!("boot status: module list unreadable ({e})");
                    ("unreadable", 0)
                }
            };
            println!(
                "{{\"policy_rules\":{},\"modules\":{},\"policy_path\":\"{}\",\"policy_state\":\"{policy_state}\",\"modules_state\":\"{modules_state}\"}}",
                rules,
                modules,
                policy::json_escape(&path.display().to_string())
            );
            Ok(())
        }
        "slot-info" => boot_flash::cmd_slot_info(args),
        "dump" => boot_flash::cmd_dump(args),
        "flash" => boot_flash::cmd_flash(args),
        "restore" => boot_flash::cmd_restore(args),
        "find-ksu-backup" => boot_flash::cmd_find_ksu_backup(args),
        "find-magisk-backup" => boot_flash::cmd_find_magisk_backup(args),
        "find-apatch-backup" => boot_flash::cmd_find_apatch_backup(args),
        "repair-keystore" => boot_flash::cmd_repair_keystore(args),
        "prepare-stock" => boot_flash::cmd_prepare_stock(args),
        "uninstall" => boot_flash::cmd_uninstall(args),
        "reboot" => boot_flash::cmd_reboot(args),
        other => Err(format!("unknown boot subcommand: {other}")),
    }
}

// ---------------------------------------------------------------- bridge

fn cmd_bridge(args: &[String]) -> CmdResult {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    if sub != "serve" {
        return Err(
            "expected: bridge serve --secrets <path> [--host H] [--port P] [--token-hex HEX | --token-stdin | --token-file P]"
                .into(),
        );
    }
    let secrets_path = take_opt(args, "--secrets").ok_or("missing --secrets")?;
    let host = take_opt(args, "--host").unwrap_or_else(|| "127.0.0.1".to_string());
    let port = take_opt(args, "--port")
        .map(|v| v.parse::<u16>().map_err(|e| format!("--port: {e}")))
        .transpose()?
        .unwrap_or(47821);
    let token = if has_flag(args, "--token-stdin") {
        read_stdin_line()?
    } else if let Some(path) = take_opt(args, "--token-file") {
        let raw = Zeroizing::new(
            std::fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?,
        );
        Zeroizing::new(raw.trim().to_string())
    } else {
        Zeroizing::new(take_opt(args, "--token-hex").unwrap_or_default())
    };
    bridge::serve_bridge(Path::new(&secrets_path), &host, port, &token)
}

// ---------------------------------------------------------------- auth

fn cmd_auth(args: &[String]) -> CmdResult {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    match sub {
        "classify" => {
            // Offline classification follows authorization's least-privilege contract: report exactly which piece of evidence is missing instead of a bare deny.
            let path = policy_path(args);
            let uid = take_opt(args, "--uid")
                .map(|v| v.parse::<u32>())
                .transpose()
                .map_err(|e| format!("--uid: {e}"))?
                .unwrap_or_else(libc_getuid);
            let pkg = take_opt(args, "--pkg").unwrap_or_default();
            let rule = policy::check_rule(&path, uid, &pkg)?;
            let owner_approved = rule.as_ref().map(|r| r.allowed);
            let evidence = authorization::Evidence {
                identity_ok: rule.as_ref().map(|r| r.identity.sig_certs.is_some()),
                owner_approved,
                signature_ok: None,
                scope_ok: None,
                current: None,
                not_revoked: owner_approved,
            };
            let decision =
                authorization::classify_request(false, owner_approved.unwrap_or(false), evidence);
            let label = match decision {
                authorization::Decision::Ordinary => "ordinary",
                authorization::Decision::Denied => "deny",
                authorization::Decision::ReviewComplete => "allow",
            };
            println!("{{\"uid\":{uid},\"decision\":\"{label}\"}}");
            if matches!(decision, authorization::Decision::Denied) {
                Err("denied".into())
            } else {
                Ok(())
            }
        }
        "request" => {
            let socket = take_opt(args, "--socket").ok_or("missing --socket")?;
            let uid = take_opt(args, "--uid")
                .map(|v| v.parse::<u32>())
                .transpose()
                .map_err(|e| format!("--uid: {e}"))?
                .unwrap_or_else(libc_getuid);
            let argv = {
                let tail = tail_args(args);
                if tail.is_empty() {
                    vec!["ls".to_string()]
                } else {
                    tail
                }
            };
            if has_flag(args, "--raw") {
                match pr_daemon::request_raw(Path::new(&socket), uid, &argv) {
                    Some(line) => {
                        println!("{{\"raw\":\"{}\"}}", line.trim().replace('"', "'"));
                    }
                    None => println!("{{\"raw\":null}}"),
                }
                return Ok(());
            }
            let pub_hex = take_opt(args, "--pub").ok_or("missing --pub <hex>")?;
            let pubkey = verify::hex_decode(&pub_hex)?;
            let decision =
                pr_daemon::request_authorization(Path::new(&socket), uid, &argv, &pubkey);
            println!("{{\"uid\":{},\"decision\":\"{}\"}}", uid, decision.as_str());
            match decision {
                pr_daemon::Decision::Allow => Ok(()),
                pr_daemon::Decision::Deny => Err("denied".into()),
            }
        }
        other => Err(format!("unknown auth subcommand: {other}")),
    }
}

// ---------------------------------------------------------------- key

fn read_stdin_line() -> Result<Zeroizing<String>, String> {
    use std::io::BufRead;
    let mut line = Zeroizing::new(String::new());
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("stdin: {e}"))?;
    let trimmed = line.trim_end_matches(['\n', '\r']).to_string();
    Ok(Zeroizing::new(trimmed))
}

fn read_input_bytes(args: &[String], opt_name: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    if has_flag(args, "--in-stdin") {
        let line = read_stdin_line()?;
        return Ok(Zeroizing::new(line.as_bytes().to_vec()));
    }
    let input = take_opt(args, opt_name).ok_or_else(|| format!("missing {opt_name}"))?;
    let bytes = std::fs::read(&input).map_err(|e| format!("read {input}: {e}"))?;
    Ok(Zeroizing::new(bytes))
}

fn read_salt(path: &str) -> Result<Vec<u8>, String> {
    let raw = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    if raw.len() < 16 {
        return Err(format!("salt too short: {} bytes", raw.len()));
    }
    Ok(raw)
}

fn cmd_key(args: &[String]) -> CmdResult {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    match sub {
        "init" => with_elevation(args, || {
            let out = take_opt(args, "--salt-out").ok_or("missing --salt-out")?;
            let out_path = Path::new(&out);
            if has_flag(args, "--if-missing") && out_path.is_file() {
                let salt = read_salt(&out)?;
                let hex: String = salt.iter().map(|b| format!("{b:02x}")).collect();
                println!(
                    "{{\"salt\":\"{hex}\",\"bytes\":{},\"reused\":true}}",
                    salt.len()
                );
                return Ok(());
            }
            let mut salt = [0u8; pr_keys::SALT_LEN];
            getrandom::getrandom(&mut salt).map_err(|e| format!("getrandom: {e}"))?;
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
            }
            write_private_file(out_path, &salt)?;
            let hex: String = salt.iter().map(|b| format!("{b:02x}")).collect();
            println!("{{\"salt\":\"{hex}\",\"bytes\":{}}}", salt.len());
            Ok(())
        }),
        "pub" => {
            let salt_path = take_opt(args, "--salt").ok_or("missing --salt")?;
            let salt = read_salt(&salt_path)?;
            let pass = read_stdin_line()?;
            if pass.is_empty() {
                return Err("empty passphrase".into());
            }
            let key = pr_keys::KeyMaterial::derive(pass.as_bytes(), &salt)
                .map_err(|e| format!("derive: {e}"))?;
            let pubkey = key.public_key_bytes();
            let hex: String = pubkey.iter().map(|b| format!("{b:02x}")).collect();
            println!(
                "{{\"public_key\":\"{hex}\",\"fingerprint\":\"{}\"}}",
                key.fingerprint()
            );
            Ok(())
        }
        "fingerprint" => {
            let pub_hex = take_opt(args, "--pub").ok_or("missing --pub")?;
            let pubkey = verify::hex_decode(&pub_hex)?;
            println!(
                "{{\"fingerprint\":\"{}\"}}",
                pr_keys::fingerprint_of(&pubkey)
            );
            Ok(())
        }
        "seal" => {
            let pub_hex = take_opt(args, "--pub").ok_or("missing --pub")?;
            let input = take_opt(args, "--in").ok_or("missing --in")?;
            let output = take_opt(args, "--out").ok_or("missing --out")?;
            let aad = take_opt(args, "--aad").unwrap_or_default();
            let pubkey = verify::hex_decode(&pub_hex)?;
            let plain = std::fs::read(&input).map_err(|e| format!("read {input}: {e}"))?;
            let sealed =
                pr_keys::seal(&pubkey, &plain, aad.as_bytes()).map_err(|e| format!("seal: {e}"))?;
            write_private_file(Path::new(&output), &sealed)?;
            println!(
                "{{\"out\":\"{}\",\"bytes\":{}}}",
                policy::json_escape(&output),
                sealed.len()
            );
            Ok(())
        }
        "seal-pass" => with_elevation(args, || {
            // The daemon-bound passphrase file, in the exact envelope `daemon start --sealed`
            // opens: HKDF(verify_key, "phaseroot-seal-v1", "passphrase") -> AES-256-GCM with
            // AAD "pr-pass-v1". Without this an operator could only produce it from the manager.
            let secrets = load_secrets(args)?;
            let plain = read_input_bytes(args, "--in")?;
            let output = take_opt(args, "--out").ok_or("missing --out")?;
            let kek =
                pr_keys::derive_symmetric(&secrets.verify_key, b"phaseroot-seal-v1", b"passphrase")
                    .map_err(|e| format!("derive seal key: {e}"))?;
            let sealed = pr_keys::seal_symmetric(&kek, &plain, b"pr-pass-v1")
                .map_err(|e| format!("seal: {e}"))?;
            write_private_file(Path::new(&output), &sealed)?;
            println!(
                "{{\"out\":\"{}\",\"bytes\":{}}}",
                policy::json_escape(&output),
                sealed.len()
            );
            Ok(())
        }),
        "config" => with_elevation(args, || {
            // Writes the exact config the manager's own derivation produces for this passphrase.
            // The app derives key64 = PBKDF2(passphrase, fixed salt) and then HMAC("PhaseRoot:KernelSecrets:v1")
            // with fast_fail_key/verify_key/entry_id - the same pipeline as derive_kernel_secrets_from_key64.
            // crypto-host derive uses Argon2 instead, so an image built with that tool can never answer the
            // app: the passphrase matches, the keys do not.
            let raw_bytes = read_input_bytes(args, "--in")?;
            let output = take_opt(args, "--out").ok_or("missing --out <config-path>")?;
            let raw = Zeroizing::new(
                std::str::from_utf8(&raw_bytes)
                    .map_err(|_| "passphrase input is not valid utf-8")?
                    .trim()
                    .to_string(),
            );
            let bytes = Secrets::to_patch_config_bytes(&raw)?;
            write_private_file(Path::new(&output), &bytes)?;
            let secrets = Secrets::from_private_key(&raw)?;
            println!(
                "{{\"out\":\"{}\",\"entry_id\":{},\"syscall_nr\":{},\"kdf_profile\":\"manager-pbkdf2-v1\",\"bytes\":{}}}",
                policy::json_escape(&output),
                secrets.entry_id,
                secrets.syscall_nr(),
                bytes.len()
            );
            Ok(())
        }),
        "open" => {
            let input = take_opt(args, "--in").ok_or("missing --in")?;
            let output = take_opt(args, "--out").ok_or("missing --out")?;
            let salt_path = take_opt(args, "--salt").ok_or("missing --salt")?;
            let aad = take_opt(args, "--aad").unwrap_or_default();
            let salt = read_salt(&salt_path)?;
            let pass = read_stdin_line()?;
            let key = pr_keys::KeyMaterial::derive(pass.as_bytes(), &salt)
                .map_err(|e| format!("derive: {e}"))?;
            let blob = std::fs::read(&input).map_err(|e| format!("read {input}: {e}"))?;
            let plain = key
                .open(&blob, aad.as_bytes())
                .map_err(|e| format!("open: {e}"))?;
            write_private_file(Path::new(&output), &plain)?;
            println!(
                "{{\"out\":\"{}\",\"bytes\":{}}}",
                policy::json_escape(&output),
                plain.len()
            );
            Ok(())
        }
        "sign" => {
            let input = take_opt(args, "--in").ok_or("missing --in")?;
            let output = take_opt(args, "--out").ok_or("missing --out")?;
            let salt_path = take_opt(args, "--salt").ok_or("missing --salt")?;
            let salt = read_salt(&salt_path)?;
            let pass = read_stdin_line()?;
            let key = pr_keys::KeyMaterial::derive(pass.as_bytes(), &salt)
                .map_err(|e| format!("derive: {e}"))?;
            let msg = std::fs::read(&input).map_err(|e| format!("read {input}: {e}"))?;
            let sig = key.sign(&msg);
            std::fs::write(&output, &sig).map_err(|e| format!("write {output}: {e}"))?;
            println!(
                "{{\"sig_len\":{},\"fingerprint\":\"{}\"}}",
                sig.len(),
                key.fingerprint()
            );
            Ok(())
        }
        "verify" => {
            let pub_hex = take_opt(args, "--pub").ok_or("missing --pub")?;
            let input = take_opt(args, "--in").ok_or("missing --in")?;
            let sig_path = take_opt(args, "--sig").ok_or("missing --sig")?;
            let pubkey = verify::hex_decode(&pub_hex)?;
            let msg = std::fs::read(&input).map_err(|e| format!("read {input}: {e}"))?;
            let sig = std::fs::read(&sig_path).map_err(|e| format!("read {sig_path}: {e}"))?;
            let ok = pr_keys::verify_signature(&pubkey, &msg, &sig);
            println!("{{\"valid\":{ok}}}");
            if ok {
                Ok(())
            } else {
                Err("invalid signature".into())
            }
        }
        other => Err(format!("unknown key subcommand: {other}")),
    }
}

// ---------------------------------------------------------------- daemon

/// `prctl daemon`: daemon lifecycle management (starting requires passphrase, so only runs in an elevated context).
fn cmd_daemon(args: &[String]) -> CmdResult {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    let socket = take_opt(args, "--socket")
        .unwrap_or_else(|| "/data/adb/phaseroot/run/core.sock".to_string());
    match sub {
        "status" => {
            let present = Path::new(&socket).exists();
            let pid = read_pid_for(&socket);
            println!(
                "{{\"socket\":\"{}\",\"present\":{},\"pid\":{}}}",
                socket,
                present,
                pid.map(|p| p.to_string()).unwrap_or_else(|| "null".into())
            );
            Ok(())
        }
        "stop" => match read_pid_for(&socket) {
            Some(pid) => {
                let status = std::process::Command::new("/system/bin/kill")
                    .arg("-TERM")
                    .arg(pid.to_string())
                    .status()
                    .map_err(|e| format!("kill: {e}"))?;
                let mut exited = false;
                for _ in 0..20 {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    if read_pid_for(&socket).is_none() {
                        exited = true;
                        break;
                    }
                }
                daemon_stop_verdict(pid, !exited, status.code())?;
                let _ = std::fs::remove_file(&socket);
                let _ = std::fs::remove_file(format!("{socket}.pid"));
                println!(
                    "{{\"stopped\":{pid},\"status\":{}}}",
                    status.code().unwrap_or(-1)
                );
                Ok(())
            }
            None => Err("daemon not running".into()),
        },
        "seal" => {
            // Wrap the passphrase under a key derived from the boot-image secret.
            // The output file is ciphertext; the passphrase never persists in the clear.
            let pass_file = take_opt(args, "--pass-file");
            let pass_stdin = has_flag(args, "--pass-stdin");
            if pass_file.is_none() && !pass_stdin {
                return Err("missing --pass-file <path> or --pass-stdin".into());
            }
            let out = take_opt(args, "--out")
                .unwrap_or_else(|| "/data/adb/phaseroot/pass.sealed".to_string());
            let secrets = load_secrets(args)?;
            let pass = if pass_stdin {
                read_stdin_line()?
            } else {
                let pf = pass_file.as_deref().unwrap();
                let raw = Zeroizing::new(
                    std::fs::read_to_string(pf).map_err(|e| format!("read pass-file: {e}"))?,
                );
                Zeroizing::new(raw.trim_end_matches(['\n', '\r']).to_string())
            };
            if let Some(pf) = pass_file.as_deref() {
                // The whole point of sealing is that no plaintext passphrase is left behind; a
                // removal that fails must not pass silently.
                if let Err(e) = wipe_and_remove(Path::new(pf)) {
                    eprintln!("warn: the plaintext passphrase file {pf} could not be deleted ({e}): remove it manually");
                }
            }
            let kek =
                pr_keys::derive_symmetric(&secrets.verify_key, b"phaseroot-seal-v1", b"passphrase")
                    .map_err(|e| format!("derive seal key: {e}"))?;
            let blob = pr_keys::seal_symmetric(&kek, pass.as_bytes(), b"pr-pass-v1")
                .map_err(|e| format!("seal: {e}"))?;
            write_private_file(Path::new(&out), &blob)?;
            println!("{{\"sealed\":\"{out}\",\"bytes\":{}}}", blob.len());
            Ok(())
        }
        "start" => {
            let salt = take_opt(args, "--salt").ok_or("missing --salt <path>")?;
            let policy = take_opt(args, "--policy")
                .unwrap_or_else(|| "/data/adb/phaseroot/policy.json".to_string());
            let pass_file = take_opt(args, "--pass-file");
            let pass_stdin = has_flag(args, "--pass-stdin");
            // The ADMIN auth key comes only from the PatchConfig file: without this argument the daemon refuses ADMIN (fail closed),
            // and the CLI policy write can only fall back to a direct write, so it must be forwarded here.
            let mut admin_secrets = take_opt(args, "--secrets");
            if admin_secrets.is_none() {
                let candidate = state_dir(args).join("secrets");
                if candidate.is_file() {
                    admin_secrets = Some(candidate.display().to_string());
                }
            }
            if admin_secrets.is_none() {
                eprintln!(
                    "warn: no --secrets given: the daemon keeps ADMIN writes disabled (policy writes fall back to a direct write)"
                );
            }
            // Device-bound sealed passphrase: the file on disk is ciphertext only, and the
            // wrapping key comes from the boot image, so no plaintext credential is persisted.
            // For --pass-file, read it here (elevated) and pipe it over stdin so the daemon never
            // rejects an app-owned (uid != 0) temp file via read_trusted_root_file.
            let sealed = take_opt(args, "--sealed");
            let pipe_pass: Option<Zeroizing<String>> = if let Some(path) = sealed.as_deref() {
                let blob = std::fs::read(path).map_err(|e| format!("read sealed {path}: {e}"))?;
                let secrets = load_secrets(args)?;
                let kek = pr_keys::derive_symmetric(
                    &secrets.verify_key,
                    b"phaseroot-seal-v1",
                    b"passphrase",
                )
                .map_err(|e| format!("derive seal key: {e}"))?;
                let plain = Zeroizing::new(
                    pr_keys::open_symmetric(&kek, &blob, b"pr-pass-v1")
                        .map_err(|e| format!("open sealed: {e}"))?,
                );
                let s = std::str::from_utf8(&plain).map_err(|_| "sealed pass not utf8")?;
                Some(Zeroizing::new(s.to_string()))
            } else if pass_stdin {
                let pass = read_stdin_line()?;
                if pass.is_empty() {
                    return Err("empty passphrase".into());
                }
                Some(pass)
            } else if let Some(pf) = pass_file.as_deref() {
                let raw = Zeroizing::new(
                    std::fs::read_to_string(pf).map_err(|e| format!("read pass-file {pf}: {e}"))?,
                );
                let pass = Zeroizing::new(raw.trim_end_matches(['\n', '\r']).to_string());
                if pass.is_empty() {
                    return Err("empty passphrase".into());
                }
                Some(pass)
            } else {
                None
            };
            let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
            let daemon = take_opt(args, "--daemon-bin")
                .map(PathBuf::from)
                .filter(|p| p.is_file())
                .or_else(|| exe.parent().map(|d| d.join("pr-daemon")).filter(|p| p.is_file()))
                .or_else(|| exe.parent().map(|d| d.join("libpr_daemon.so")).filter(|p| p.is_file()))
                .or_else(|| {
                    let p = state_dir(args).join("bin").join("pr-daemon");
                    p.is_file().then_some(p)
                })
                .or_else(|| {
                    let p = PathBuf::from("/data/adb/phaseroot/bin/pr-daemon");
                    p.is_file().then_some(p)
                })
                .ok_or("cannot locate pr-daemon (checked beside prctl, libpr_daemon.so, and /data/adb/phaseroot/bin/pr-daemon)")?;
            // An instance is already running: return immediately and do **not** touch its socket (unlinking orphans its listener).
            if let Some(pid) = read_pid_for(&socket) {
                println!("{{\"pid\":{pid},\"socket_up\":true,\"note\":\"already running\"}}");
                return Ok(());
            }
            // No instance running here: remove any stale socket so file existence is not mistaken for readiness.
            let _ = std::fs::remove_file(&socket);
            // Do not blindly kill other sysmon processes: single-instance is enforced by per-socket flock;
            // otherwise starting socket A would kill the daemon serving socket B.
            // The pubkey path follows the socket: non-default sockets must never overwrite the production pubkey.
            let pub_out = if socket == "/data/adb/phaseroot/run/core.sock" {
                "/data/adb/phaseroot/keys/pub.hex".to_string()
            } else {
                format!("{socket}.pub")
            };
            // Write config to a root-only file so the command line only exposes argv[0].
            let mut conf = format!(
                "salt={salt}\nsocket={socket}\npolicy={policy}\npub_out={}\npass_file=\nname=hwmon\n",
                pub_out,
            );
            // Only emit the key when a path was given: an empty `secrets=` would make the daemon
            // treat an empty path as configured and log a misleading trust failure.
            if let Some(path) = &admin_secrets {
                conf.push_str(&format!("secrets={path}\n"));
            }
            // 0600 from creation: the content names the passphrase file, and an ignored chmod would
            // leave that readable to anyone the umask allows.
            // Best effort: the manager starts the daemon as an app uid, which cannot create files in
            // the root-owned state directory (measured: ENOENT from the manager, while the same command
            // from a shell succeeded). The daemon takes everything it needs from these arguments; the
            // file only records them for the next start, so failing to write it must not abort.
            let conf_written = match write_private_file(
                Path::new("/data/adb/phaseroot/daemon.conf"),
                conf.as_bytes(),
            ) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!(
                        "warn: daemon.conf not written ({e}): starting from the given arguments"
                    );
                    false
                }
            };
            let mut cmd = std::process::Command::new(daemon);
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                cmd.arg0("hwmon");
            }
            if !conf_written {
                cmd.args([
                    "--salt",
                    &salt,
                    "--socket",
                    &socket,
                    "--policy",
                    &policy,
                    "--pub-out",
                    &pub_out,
                    "--name",
                    "hwmon",
                ]);
                if pipe_pass.is_none() {
                    if let Some(pf) = &pass_file {
                        cmd.args(["--pass-file", pf]);
                    }
                }
                if let Some(path) = &admin_secrets {
                    cmd.args(["--secrets", path]);
                }
            }
            if pipe_pass.is_some() {
                cmd.stdin(std::process::Stdio::piped());
            } else {
                cmd.stdin(std::process::Stdio::inherit());
            }
            if let Some(parent) = Path::new(&socket).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            // Redirect child output to `<socket>.log`, otherwise startup failures only show `socket_up=false` with no diagnosis.
            let log_path = format!("{socket}.log");
            match std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
            {
                Ok(f) => {
                    let err = f.try_clone().map(std::process::Stdio::from);
                    cmd.stdout(std::process::Stdio::null());
                    match err {
                        Ok(e) => {
                            cmd.stderr(e);
                        }
                        Err(_) => {
                            cmd.stderr(std::process::Stdio::null());
                        }
                    }
                }
                Err(_) => {
                    cmd.stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null());
                }
            }
            let mut child = cmd.spawn().map_err(|e| format!("spawn daemon: {e}"))?;
            let pid = child.id();
            if let Some(pass) = pipe_pass.as_deref() {
                use std::io::Write;
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(pass.as_bytes());
                    let _ = stdin.write_all(b"\n");
                }
            }
            let mut up = false;
            for _ in 0..50 {
                std::thread::sleep(std::time::Duration::from_millis(100));
                if Path::new(&socket).exists() && read_pid_for(&socket).is_some() {
                    up = true;
                    break;
                }
            }
            println!("{{\"pid\":{pid},\"socket_up\":{up}}}");
            if up {
                Ok(())
            } else {
                Err("daemon did not create socket".into())
            }
        }
        other => Err(format!("expected: daemon start|stop|status, got {other}")),
    }
}

/// Verdict of `daemon stop`: a pid that is still observable was not stopped.
///
/// Removing the pid file of a process that ignored SIGTERM destroys the only handle to it, so the
/// record stays and the command reports the failure instead of claiming success.
fn daemon_stop_verdict(
    pid: u32,
    still_running: bool,
    exit_code: Option<i32>,
) -> Result<(), String> {
    if still_running {
        return Err(format!(
            "daemon {pid} is still running after SIGTERM (kill status={}): keeping the pid record so the stop can be retried",
            exit_code.map_or_else(|| "null".to_string(), |c| c.to_string())
        ));
    }
    Ok(())
}

/// Stops the daemon bound to `socket` (via `<socket>.pid`) without failing when absent.
pub(crate) fn stop_daemon_best_effort(socket: &str) -> bool {
    let Some(pid) = read_pid_for(socket) else {
        let _ = std::fs::remove_file(socket);
        let _ = std::fs::remove_file(format!("{socket}.pid"));
        return false;
    };
    let _ = std::process::Command::new("/system/bin/kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status();
    let mut exited = false;
    for _ in 0..20 {
        std::thread::sleep(std::time::Duration::from_millis(50));
        if read_pid_for(socket).is_none() {
            exited = true;
            break;
        }
    }
    if !exited {
        let _ = std::process::Command::new("/system/bin/kill")
            .arg("-KILL")
            .arg(pid.to_string())
            .status();
        for _ in 0..10 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            if read_pid_for(socket).is_none() {
                break;
            }
        }
    }
    let _ = std::fs::remove_file(socket);
    let _ = std::fs::remove_file(format!("{socket}.pid"));
    true
}

/// Locates the daemon via `<socket>.pid`.
///
/// **No comm-scan fallback**: that would mistake a daemon on another socket for this socket's instance,
/// causing `stop --socket B` to kill A's process (verified in testing—breaks device-wide su).
/// Returns None when the pid file is missing so the caller treats it as not running.
fn read_pid_for(socket: &str) -> Option<u32> {
    let pid_path = format!("{socket}.pid");
    let text = std::fs::read_to_string(&pid_path).ok()?;
    let pid = text.trim().parse::<u32>().ok()?;
    let proc_dir = format!("/proc/{pid}");
    if !Path::new(&proc_dir).exists() {
        return None;
    }
    // Guard against PID reuse: comm must still match the name we set.
    let comm = std::fs::read_to_string(format!("{proc_dir}/comm")).unwrap_or_default();
    if comm.trim() != "hwmon" {
        return None;
    }
    Some(pid)
}
// ---------------------------------------------------------------- doctor

/// `prctl doctor`: read-only end-to-end check of the full chain (entry -> pubkey -> daemon -> policy).
/// Whether an entry mode makes the entry unexecutable for everyone (no execute bit at all).
///
/// Pure so the rule can be tested: 0600 is the failure mode that broke su once, and it is invisible
/// to existence and length checks.
#[allow(dead_code)]
fn entry_not_executable(mode: u32) -> bool {
    mode & 0o111 == 0
}

/// The boot hook script. Pure so its content, the stage order and the retries can be tested.
///
/// The hook only does what must hold from the first moment of the boot:
/// 1. entry repair - a cleared execute bit breaks su for everyone, and nothing else can repair it.
/// 2. tree sync - the kernel-side file/process isolation must hold from the first moment and needs
///    nothing from the framework, so it cannot wait behind a framework probe.
/// 3. daemon start - bounded retry; the sealed passphrase or the key files can appear slightly later.
/// 4. stage records - advisory bookkeeping for the manager; a recovering policy reports a non-zero
///    exit by design and must never abort the hook.
/// 5. one reconcile attempt - covers a fast boot. The rest of the framework phase (identity recheck,
///    grant replay, repeated reconcile) is owned by the daemon: it needs the package service, which
///    answers minutes after sys.boot_completed, while this script runs inside a oneshot init service
///    whose process group init tears down as soon as it exits.
///
/// Every milestone carries a timestamp: the boot log is the only record of what ran before the
/// framework was up, and without times a failure cannot be placed in the boot sequence.
fn render_boot_sh(exe: &Path, dir: &Path) -> String {
    format!(
        concat!(
            "#!/system/bin/sh\n",
            "# PhaseRoot boot hook (generated by prctl boot install-hooks)\n",
            "# Do nothing without credentials: better no hook than a hook that changes policy with the wrong key.\n",
            "E=\"{}\"\n",
            "D=\"{}\"\n",
            "L=\"$D/boot-ran.log\"\n",
            // The log is appended on every boot and lives on userdata; keep it bounded so a long-lived
            // install cannot fill the partition with boot history.
            "if [ -f \"$L\" ] && [ \"$(wc -c < \"$L\")\" -gt 65536 ]; then\n",
            "  tail -n 100 \"$L\" > \"$L.tmp\" && mv \"$L.tmp\" \"$L\"\n",
            "fi\n",
            "run_log() {{\n",
            "  out=\"$(\"$@\" 2>&1)\"\n",
            "  printf '[%s] %s\\n' \"$(date +%H:%M:%S)\" \"$out\" >> \"$L\"\n",
            "}}\n",
            // The first session after a reboot can lose the race with the payload's own state
            // initialisation (measured at boot_completed: every probe returned -EINVAL, while the same
            // command from a shell a minute later succeeded). Retrying costs two sleeps and turns that
            // race into a one-line log instead of a boot that silently keeps the tables empty.
            "run_retry() {{\n",
            "  n=0\n",
            "  while [ \"$n\" -lt 3 ]; do\n",
            "    out=\"$(\"$@\" 2>&1)\"\n",
            "    printf '[%s] %s\\n' \"$(date +%H:%M:%S)\" \"$out\" >> \"$L\"\n",
            "    [ -n \"$out\" ] && case \"$out\" in *ERR*) ;; *) return 0;; esac\n",
            "    n=$((n + 1))\n",
            "    sleep 2\n",
            "  done\n",
            "  return 1\n",
            "}}\n",
            // Restore the entry execute bits before anything else: a cleared bit makes su fail for
            // everyone (even root), and the kernel cannot repair it from inside.
            "run_log \"$E\" entry repair --entry /data/local/tmp/.pr_su\n",
            "[ -f /data/local/tmp/.pr_sve ] && run_log \"$E\" entry repair --entry /data/local/tmp/.pr_sve\n",
            "run_log \"$E\" boot repair-keystore\n",
            "S=\"\"\n",
            "for c in \"$D/bin/secrets\" \"$D/secrets\"; do\n",
            "  [ -f \"$c\" ] && S=\"$c\" && break\n",
            "done\n",
            // Late phase, run by the second init service: the framework work that needs the package
            // service. It goes through the same su + script path as the fast pass, which is the path
            // device testing already validated for this build.
            "if [ \"$1\" = \"late\" ]; then\n",
            "  \"$E\" boot late-phase --dir \"$D\" --secrets \"$S\" >> \"$L\" 2>&1\n",
            "  exit 0\n",
            "fi\n",            "[ -n \"$S\" ] || exit 0\n",
            // Establish the view/tree tables in the kernel before anything can consult them: a subject
            // that never touches the su path would otherwise see an empty table for the whole boot.
            "run_retry \"$E\" tree sync --secrets \"$S\" --state \"$D\"\n",
            "if [ -f \"$D/pass.sealed\" ] && [ -f \"$D/keys/salt.bin\" ]; then\n",
            "  i=0\n",
            "  while [ \"$i\" -lt 3 ]; do\n",
            "    run_log \"$E\" daemon start --salt \"$D/keys/salt.bin\" --sealed \"$D/pass.sealed\" --secrets \"$S\"\n",
            "    \"$E\" daemon status >> \"$L\" 2>&1 && break\n",
            "    i=$((i + 1))\n",
            "    sleep 3\n",
            "  done\n",
            "fi\n",
            "for s in post-fs-data service boot-completed; do\n",
            "  \"$E\" mod boot-stage \"$s\" --dir \"$D/modules\" --state \"$D\" --secrets \"$S\" >> \"$L\" 2>&1 || true\n",
            "done\n",
            "run_log \"$E\" boot repair-keystore\n",
            // One attempt now: on a fast boot the framework is already up and this finishes the work;
            // on a slow boot the daemon's late phase retries once the package service answers.
            "out=\"$(\"$E\" privacy reconcile 2>&1)\"\n",
            "printf '[%s] %s\\n' \"$(date +%H:%M:%S)\" \"$out\" >> \"$L\"\n",
            "exit 0\n",
        ),
        exe.display(),
        dir.display()
    )
}
fn cmd_migrate(args: &[String]) -> CmdResult {
    let mode = args.first().map_or("", String::as_str);
    let root_arg = take_opt(args, "--root").unwrap_or_else(|| migrate::DEFAULT_ROOT.to_string());
    let root = std::path::Path::new(&root_arg);
    match mode {
        "scan" => {
            // Read-only: the manager calls this on the first successful connection and shows the list
            // before anything is removed.
            let found = migrate::scan(root)?;
            // The JSON lives in `migrate::scan_json` so its key set is covered by a test: the manager
            // parses it by name, and a rename here would silently kill the migration dialog.
            let self_present = root.join(migrate::OUR_DIR).exists();
            let asked_before = migrate::asked_before_for(root, &found);
            println!(
                "{}",
                migrate::scan_json(root, &found, self_present, asked_before)
            );
            Ok(())
        }
        "clean" => {
            let before = migrate::asked_before(root);
            let skip_shared = has_flag(args, "--skip-shared");
            let outcome = migrate::clean_with(
                root,
                migrate::CleanOptions {
                    yes: has_flag(args, "--yes"),
                    skip_shared,
                },
            )?;
            let remaining = migrate::scan(root)?
                .into_iter()
                .filter(|d| !(skip_shared && d.shared))
                .count();
            let all_clean =
                outcome.failed.is_empty() && outcome.refused.is_empty() && remaining == 0;
            migrate::record_answer(root, if all_clean { "cleaned" } else { "partial" });
            println!("{}", outcome.to_json(before));
            Ok(())
        }
        "keep" => {
            // The operator looked and chose to leave the other manager's files alone: record the
            // exact non-shared directories acknowledged so any newly appearing residue re-prompts.
            let found = migrate::scan(root)?;
            let answer = migrate::format_kept_answer(&found);
            migrate::record_answer(root, &answer);
            println!("{{\"recorded\":\"{}\"}}", policy::json_escape(&answer));
            Ok(())
        }
        _ => Err("expected: migrate scan|clean --yes|keep [--root DIR]".into()),
    }
}

/// Reports what this device provides, so an install is a profile decision instead of a code change.
///
/// Every path in the answer exists on the running system; a null means "this build does not have it"
/// and the caller must cope (for example, an absent su entry means the redirect has nothing to name).
fn cmd_device(args: &[String]) -> CmdResult {
    let sub = args.first().map_or("", String::as_str);
    let root = take_opt(args, "--root")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/"));
    let state = take_opt(args, "--state")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/data/adb/phaseroot"));
    match sub {
        "profile" => {
            let profile = device::detect(&root, &state);
            println!("{}", profile.to_json());
            Ok(())
        }
        _ => Err("expected: device profile [--root DIR] [--state DIR]".into()),
    }
}

fn cmd_doctor(args: &[String]) -> CmdResult {
    let mut problems: Vec<String> = Vec::new();
    let root = take_opt(args, "--root")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/"));
    let state = take_opt(args, "--state")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(sve::DEFAULT_STATE));
    let profile = device::detect(&root, &state);
    let profile_digest = profile.profile_digest();
    let entry_buf = profile
        .backing_entry()
        .unwrap_or_else(|| std::path::PathBuf::from("/data/local/tmp/.pr_su"));
    let entry = entry_buf.to_str().unwrap_or("/data/local/tmp/.pr_su");
    let _boot_fsm = std::fs::read_to_string(state.join("boot-fsm.json")).ok();
    let _ = &profile_digest;
    let entry_size = std::fs::metadata(entry).map(|m| m.len()).unwrap_or(0);
    if entry_size == 0 {
        problems.push("entry_missing".to_string());
    }
    // Linux refuses to execute a file that has no execute bit at all - not even for root. A
    // permission cleanup once left the entry at 0600 and broke su for every caller; this check
    // exists so that state is visible before someone tries to use it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(entry) {
            if entry_not_executable(meta.permissions().mode()) {
                problems.push("entry_not_executable".to_string());
            }
        }
    }
    let embedded = embedded_pubkey_fp(entry);
    if embedded.is_none() {
        problems.push("entry_pubkey_missing".to_string());
    }
    let socket_buf = state.join("run").join("core.sock");
    let socket = socket_buf
        .to_str()
        .unwrap_or("/data/adb/phaseroot/run/core.sock");
    let pid = read_pid_for(socket);
    if pid.is_none() {
        problems.push("daemon_not_running".to_string());
    }
    let daemon_fp = std::fs::read_to_string(state.join("keys").join("pub.hex"))
        .ok()
        .map(|s| s.trim().to_string())
        .and_then(|hex| verify::hex_decode(&hex).ok())
        .map(|pk| pr_keys::fingerprint_of(&pk));
    if let (Some(a), Some(b)) = (&embedded, &daemon_fp) {
        if a != b {
            problems.push("pubkey_mismatch".to_string());
        }
    }
    // Policy stats must come from structured parsing: substring counting on pretty-printed JSON (space after the colon) yields 0,
    // and zero-allowed and parse-failed are two different things that must not be conflated.
    let (policy_state, allowed) = match policy::read_rules(&state.join("policy.json")) {
        Ok(Some(rules)) => ("ok", rules.iter().filter(|r| r.allowed).count()),
        Ok(None) => ("missing", 0),
        Err(_) => ("corrupt", 0),
    };
    if policy_state == "corrupt" {
        problems.push("policy_corrupt".to_string());
    }
    let policy_gen_json = match subject_txn::read_gen_state(&state) {
        subject_txn::GenState::Valid(g) => g.to_string(),
        subject_txn::GenState::Missing => "null".to_string(),
        subject_txn::GenState::Corrupt(_) => {
            problems.push("gen_corrupt".to_string());
            "null".to_string()
        }
    };
    let boot_fsm_json = std::fs::read_to_string(state.join("boot-fsm.json"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| s.starts_with('{') && s.ends_with('}'))
        .unwrap_or_else(|| "null".to_string());
    let ok = problems.is_empty();
    println!(
        "{{\"ok\":{ok},\"version\":\"{}\",\"profile_digest\":\"{profile_digest}\",\"entry\":{{\"path\":\"{}\",\"size\":{entry_size},\"pubkey_fp\":{}}},\"daemon\":{{\"running\":{},\"pid\":{},\"pubkey_fp\":{}}},\"policy\":{{\"allowed\":{allowed},\"state\":\"{policy_state}\",\"gen\":{policy_gen_json}}},\"boot_fsm\":{boot_fsm_json},\"problems\":[{}]}}",
        env!("CARGO_PKG_VERSION"),
        policy::json_escape(entry),
        json_opt(embedded.as_deref()),
        pid.is_some(),
        pid.map(|p| p.to_string()).unwrap_or_else(|| "null".into()),
        json_opt(daemon_fp.as_deref()),
        problems
            .iter()
            .map(|p| format!("\"{}\"", policy::json_escape(p)))
            .collect::<Vec<_>>()
            .join(",")
    );
    if ok {
        Ok(())
    } else {
        Err(format!("doctor: {} problem(s)", problems.len()))
    }
}

fn json_opt(v: Option<&str>) -> String {
    match v {
        Some(s) => format!("\"{s}\""),
        None => "null".to_string(),
    }
}

/// Asks the entry binary to report its embedded public key fingerprint (avoids duplicating `SuConfig` layout here).
fn embedded_pubkey_fp(entry: &str) -> Option<String> {
    let out = std::process::Command::new(entry)
        .arg("--pubkey-fp")
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let hex = text.trim().strip_prefix("EMBEDDED_PUBKEY=")?;
    if hex == "none" {
        return None;
    }
    let pk = verify::hex_decode(hex).ok()?;
    Some(pr_keys::fingerprint_of(&pk))
}

#[cfg(test)]
mod tests {
    #[test]
    fn tail_args_stops_at_double_dash() {
        let args: Vec<String> = ["--secrets", "s.bin", "--", "ls", "-l"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let tail = super::tail_args(&args);
        assert_eq!(tail, vec!["ls".to_string(), "-l".to_string()]);
    }

    #[test]
    fn take_opt_returns_none_without_value() {
        let args: Vec<String> = ["--uid"].iter().map(|s| s.to_string()).collect();
        assert!(super::take_opt(&args, "--uid").is_none());
    }

    #[test]
    fn take_opt_stops_at_double_dash() {
        let args: Vec<String> = [
            "exec",
            "--key64-stdin",
            "--",
            "prctl",
            "daemon",
            "start",
            "--secrets",
            "/data/adb/phaseroot/secrets",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(super::take_opt(&args, "--secrets"), None);
        assert!(super::has_flag(&args, "--key64-stdin"));
    }

    #[test]
    fn has_flag_stops_at_double_dash() {
        let args: Vec<String> = ["exec", "--", "prctl", "--key64-stdin"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(!super::has_flag(&args, "--key64-stdin"));
    }

    #[test]
    fn every_prctl_example_in_the_docs_names_a_real_subcommand() {
        // The docs are the first thing a maintainer reads; an example naming a command that no
        // longer exists is worse than no example.
        let doc = include_str!("../../../docs/USAGE.md");
        let known = [
            "key", "auth", "daemon", "policy", "mod", "boot", "sve", "tree", "privacy", "prop",
            "service", "exec", "su", "verify", "bridge", "keygen", "entry", "doctor", "version",
            "help", "migrate",
        ];
        let mut checked = 0usize;
        for line in doc.lines() {
            let t = line
                .trim_start()
                .trim_start_matches(['$', '#'])
                .trim_start();
            let Some(rest) = t.strip_prefix("prctl ") else {
                continue;
            };
            let raw = rest.split_whitespace().next().unwrap_or("");
            let cmd = raw.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
            if cmd.is_empty() || cmd.starts_with('-') {
                continue;
            }
            assert!(
                known.contains(&cmd),
                "USAGE mentions an unknown subcommand: {cmd} (line: {line})"
            );
            checked += 1;
        }
        assert!(
            checked >= 20,
            "only {checked} examples were checked; the document may have moved"
        );
    }

    #[test]
    fn reconciliation_plans_grants_revokes_and_unsupported() {
        let kernel = |uid: u32| match uid {
            1 => Ok(true),
            2 => Ok(false),
            3 => Err(()),
            4 => Ok(true),
            5 => Ok(false),
            _ => Ok(false),
        };
        // desired {1,2,3}: 1 held, 2 missing, 3 unsupported; shadow {3,4,5}: 3 wanted,
        // 4 held (revoke), 5 not held (nothing to do).
        let plan = super::plan_reconciliation(&[1, 2, 3], &[3, 4, 5], &kernel);
        assert_eq!(plan.grant, vec![2]);
        assert_eq!(plan.revoke, vec![4]);
        assert_eq!(plan.unsupported, 1);
    }

    #[test]
    fn usage_text_lists_every_subcommand() {
        // If a subcommand is added to the dispatcher but not here, help output silently omits it.
        let usage = super::usage_text();
        for cmd in [
            "key", "auth", "daemon", "policy", "mod", "boot", "sve", "tree", "privacy", "prop",
            "service", "exec", "su", "verify", "bridge", "keygen", "entry", "doctor", "version",
        ] {
            assert!(
                usage.lines().any(|l| {
                    let l = l.trim_start();
                    l == cmd || l.starts_with(&format!("{cmd} "))
                }),
                "usage is missing {cmd}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_example_module_produces_its_documented_result() {
        let dir = std::env::temp_dir().join(format!("pr-effect-demo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/modules/effect-demo");
        let script = dir.join("run.sh");
        std::fs::copy(src.join("run.sh"), &script).unwrap();
        let status = std::process::Command::new("/bin/sh")
            .arg(&script)
            .env("MODDIR", &dir)
            .status()
            .expect("run example");
        assert!(status.success(), "example module exited non-zero");
        let got = std::fs::read_to_string(dir.join("demo-result.txt")).expect("result written");
        let want = std::fs::read_to_string(src.join("expected.txt")).expect("expected");
        assert_eq!(got, want);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_entry_without_any_execute_bit_is_a_problem() {
        assert!(super::entry_not_executable(0o600));
        assert!(super::entry_not_executable(0o644));
        assert!(!super::entry_not_executable(0o755));
        assert!(!super::entry_not_executable(0o700));
    }

    #[test]
    fn identity_revocations_revoke_everything_that_cannot_be_reverified() {
        use super::identity::{FakeOracle, PackageIdentity};
        use super::policy::AppRule;
        let rule = |uid: u32, kind: &str, certs: Option<&str>| AppRule {
            uid,
            package: format!("p{uid}"),
            allowed: true,
            updated_at: 0,
            caps_mask: 0,
            identity: super::policy::RuleIdentity {
                kind: kind.into(),
                sig_token: Some("tok".into()),
                sig_certs: certs.map(|c| c.to_string()),
                user_id: 0,
            },
        };
        let ident = |uid: u32, certs: &str| PackageIdentity {
            user_id: 0,
            uid,
            packages: vec![format!("p{uid}")],
            sig_tokens: vec!["tok".into()],
            sig_certs: certs.split(',').map(|s| s.to_string()).collect(),
            past_sig_tokens: vec![],
        };
        // 1001 matches, 1002 has a different certificate set, 1003 has no recorded signature,
        // 1004 is a registered platform subject (no APK to verify).
        let rules = vec![
            rule(1001, "app", Some("aa")),
            rule(1002, "app", Some("aa")),
            rule(1003, "app", None),
            rule(1004, "system", None),
        ];
        let oracle = FakeOracle {
            entries: vec![
                (0, "p1001".into(), ident(1001, "aa")),
                (0, "p1002".into(), ident(1002, "bb")),
            ],
            fail: None,
        };
        let revoked = super::identity_revocations(&rules, &oracle).expect("oracle answers");
        assert_eq!(
            revoked.iter().map(|(u, _)| *u).collect::<Vec<_>>(),
            vec![1002, 1003],
            "{revoked:?}"
        );
        assert!(revoked[0].1.contains("signature"), "{revoked:?}");
    }

    #[test]
    fn identity_recheck_defers_when_the_package_service_does_not_answer() {
        // At boot the package service is absent for minutes. That is not a verdict about the app: a pass
        // that revoked on it stripped every authorized app of its grant for the boot and, through the
        // pending record, for every boot after it.
        use super::identity::{FakeOracle, IdentityError};
        use super::policy::AppRule;
        let rules = vec![AppRule {
            uid: 10316,
            package: "com.example.tool".into(),
            allowed: true,
            updated_at: 0,
            caps_mask: 0,
            identity: super::policy::RuleIdentity {
                kind: "app".into(),
                sig_token: Some("tok".into()),
                sig_certs: Some("aa".into()),
                user_id: 0,
            },
        }];
        let oracle = FakeOracle {
            entries: Vec::new(),
            fail: Some(IdentityError::Probe(
                "cmd: Can't find service: package".into(),
            )),
        };
        let out = super::identity_revocations(&rules, &oracle);
        assert!(
            out.is_err(),
            "an unreachable oracle must defer, got {out:?}"
        );
    }

    #[test]
    fn identity_recheck_clears_only_pending_entries_it_made_obsolete() {
        // A verified subject whose pending entry was written by an earlier recheck must be cleared, or
        // its grant stays withheld forever ("su works only after the manager was opened once"). A
        // failed recheck keeps its entry, and so does an unclosed transaction: boot reconciliation still
        // owes those subjects a revoke.
        use super::policy::AppRule;
        let rule = |uid: u32, kind: &str| AppRule {
            uid,
            package: format!("p{uid}"),
            allowed: true,
            updated_at: 0,
            caps_mask: 0,
            identity: super::policy::RuleIdentity {
                kind: kind.into(),
                sig_token: Some("tok".into()),
                sig_certs: Some("aa".into()),
                user_id: 0,
            },
        };
        let rules = vec![
            rule(10316, "app"),
            rule(10317, "app"),
            rule(10318, "app"),
            rule(2000, "system"),
        ];
        let stale = super::pending_entries_cleared_by_identity(
            &rules,
            &[10318],
            &[10317],
            &[10316, 10317, 10318, 2000],
        );
        assert_eq!(stale, vec![10316], "{stale:?}");
    }

    #[test]
    fn desired_allow_set_excludes_recovering_and_root() {
        use super::policy::AppRule;
        let rule = |uid: u32, allowed: bool| AppRule {
            uid,
            package: format!("p{uid}"),
            allowed,
            updated_at: 0,
            caps_mask: 0,
            identity: super::policy::RuleIdentity {
                kind: "app".into(),
                sig_token: None,
                sig_certs: None,
                user_id: 0,
            },
        };
        let rules = vec![
            rule(0, true),     // root is never a subject
            rule(1001, true),  // allowed
            rule(1002, false), // explicitly denied
            rule(1003, true),  // allowed but awaiting a revocation
            rule(1004, true),  // allowed
        ];
        let desired = super::desired_allow_set(&rules, &[1003]);
        assert_eq!(desired, vec![1001, 1004]);
    }

    #[test]
    fn boot_stage_json_matches_manager_contract() {
        let json = super::boot_stage_json(
            "service",
            "ok",
            "known_good",
            "ok",
            false,
            true,
            3,
            2,
            1,
            0,
            0,
            0,
            2,
            1,
            1,
            "ok",
            "ok",
            "skipped",
            "failed",
        );
        assert!(json.contains("\"stage\":\"service\""));
        assert!(
            json.contains("\"policy\":{\"read\":\"ok\",\"total\":3,\"applied\":2,\"rejected\":1")
        );
        assert!(json.contains("\"revoked\":0,\"revoke_failed\":0"));
        assert!(json.contains("\"modules\":{\"total\":2,\"ok\":1,\"failed\":1}"));
        assert!(json.contains("\"status\":\"failed\""));
    }

    fn pkg_identity(uid: u32, certs: &[&str]) -> super::identity::PackageIdentity {
        super::identity::PackageIdentity {
            user_id: 0,
            uid,
            packages: vec!["com.demo".into()],
            sig_tokens: vec!["tok".into()],
            sig_certs: certs.iter().map(|s| s.to_string()).collect(),
            past_sig_tokens: Vec::new(),
        }
    }

    #[test]
    fn allow_requires_verified_identity() {
        // Both UID and certificate set match: allow and record binding.
        let ok = super::decide_identity_for_allow(10001, Ok(pkg_identity(10001, &["aa"])), false)
            .expect("a matching identity must pass");
        assert_eq!(ok.0.as_deref(), Some("tok"));
        assert_eq!(ok.1.as_deref(), Some("aa"));

        // UID mismatch: reinstall or UID reuse; must reject.
        assert!(
            super::decide_identity_for_allow(10001, Ok(pkg_identity(10002, &["aa"])), false)
                .is_err()
        );

        // Neither certs nor platform component declared: reject without falling back to UID-only.
        assert!(
            super::decide_identity_for_allow(10001, Ok(pkg_identity(10001, &[])), false).is_err()
        );

        // Platform component explicitly declared: allow without signature binding (explicitly noted in record).
        let sys = super::decide_identity_for_allow(2000, Ok(pkg_identity(2000, &[])), true)
            .expect("a platform component must be registrable explicitly");
        assert!(sys.1.is_none());

        // Lookup failed: reject.
        assert!(super::decide_identity_for_allow(
            10001,
            Err(super::identity::IdentityError::NotInstalled),
            false
        )
        .is_err());
    }

    #[test]
    fn boot_stage_json_reports_input_state() {
        let json = super::boot_stage_json(
            "service",
            "unknown_or_corrupt",
            "unknown",
            "ok",
            false,
            false,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            "unknown",
            "failed",
            "skipped",
            "failed",
        );
        assert!(json.contains("\"input\":\"unknown\""), "{json}");
        assert!(json.contains("\"modules_read\":\"unknown\""), "{json}");
        assert!(json.contains("\"status\":\"failed\""), "{json}");
    }

    #[test]
    fn boot_sh_runs_stages_in_order_and_retries_the_daemon() {
        let script = super::render_boot_sh(
            std::path::Path::new("/data/adb/phaseroot/bin/prctl"),
            std::path::Path::new("/data/adb/phaseroot/modules"),
        );
        assert!(
            script.starts_with("#!/system/bin/sh\n"),
            "must be a shell script"
        );
        assert!(
            script.contains("daemon start --salt"),
            "must start the daemon"
        );
        assert!(
            script.contains("daemon status"),
            "must verify the daemon came up"
        );
        assert!(
            script.contains("entry repair --entry /data/local/tmp/.pr_su")
                && script.contains("entry repair --entry /data/local/tmp/.pr_sve"),
            "must self-heal both the real and emulation entry execute bits"
        );
        assert!(
            script.contains("boot repair-keystore"),
            "must repair keystore sqlite ownership and MCS labels before starting modules"
        );
        assert!(
            script.contains("while [ \"$i\" -lt 3 ]"),
            "retry must be bounded"
        );
        assert!(
            script.contains("for s in post-fs-data service boot-completed; do"),
            "stages must run in order"
        );
        assert!(
            script.contains("[ -n \"$S\" ] || exit 0"),
            "no credentials => no work"
        );
        // The hook must not try to outlive init itself: init tears down a oneshot service's process
        // group, so a backgrounded child dies before the package service appears. The daemon (own
        // session, escaped cgroup) owns that phase; the hook keeps one attempt for a fast boot.
        assert!(
            !script.contains("setsid"),
            "the daemon owns the framework phase, not the hook"
        );
        // The late branch is what the second init service runs: it needs the package service, so it
        // must not be part of the fast pass, and it must not try to outlive init with setsid.
        assert!(
            script.contains("if [ \"$1\" = \"late\" ]"),
            "the second service needs a late entry point"
        );
        assert_eq!(
            script.matches("mod boot-stage").count(),
            1,
            "stage records are written from one place"
        );
        assert!(
            script.contains("--dir \"$D/modules\" --state \"$D\""),
            "boot-stage must target the modules subdirectory, not the state root"
        );
        // Kernel-side isolation must not queue behind a framework probe: on a slow boot the tables
        // would be empty for as long as the package service takes to appear.
        let trees = script.find("tree sync").expect("tree sync");
        let reconcile = script.find("privacy reconcile").expect("privacy reconcile");
        let daemon = script.find("daemon start --salt").expect("daemon start");
        assert!(trees < daemon, "isolation before the daemon");
        assert!(
            daemon < reconcile,
            "the daemon starts before the reconcile attempt"
        );
        // Every milestone carries a time, otherwise a slow boot cannot be placed in the sequence.
        assert!(
            script.contains("date +%H:%M:%S"),
            "milestones must be timestamped"
        );
        assert!(script.contains("65536"), "boot log must be rotated");
    }
    #[test]
    fn a_stale_late_phase_lock_is_reclaimed() {
        use std::time::{Duration, SystemTime};
        let now = SystemTime::now();
        let boot = Duration::from_secs(120);
        assert!(
            super::late_phase_lock_is_stale(None, now, boot),
            "a lock without a readable mtime must not block the phase"
        );
        assert!(!super::late_phase_lock_is_stale(
            Some(now - Duration::from_secs(60)),
            now,
            boot
        ));
        assert!(super::late_phase_lock_is_stale(
            Some(now - Duration::from_secs(3600)),
            now,
            boot
        ));
        // Written before this boot: the owner was killed by the reboot, so it must be reclaimed even
        // though it is only seconds old. This is the case that silently disabled the phase on device.
        assert!(super::late_phase_lock_is_stale(
            Some(now - Duration::from_secs(600)),
            now,
            Duration::from_secs(120)
        ));
    }
    #[test]
    fn boot_stage_json_is_valid_shape_for_manager_keys() {
        // Manager only reads these keys; adding or omitting one would silently give it 0.
        let json = super::boot_stage_json(
            "post-fs-data",
            "missing",
            "known_empty",
            "missing",
            false,
            false,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            "ok",
            "ok",
            "skipped",
            "empty",
        );
        for key in [
            "\"read\"",
            "\"total\"",
            "\"applied\"",
            "\"rejected\"",
            "\"failed\"",
            "\"aborted\"",
            "\"ledger\"",
            "\"shadow_saved\"",
            "\"revoked\"",
            "\"revoke_failed\"",
        ] {
            assert!(json.contains(key), "missing {key}: {json}");
        }
    }

    fn rule(uid: u32, allowed: bool) -> super::policy::AppRule {
        super::policy::AppRule {
            uid,
            package: format!("p{uid}"),
            allowed,
            caps_mask: super::policy::FULL_CAPS_MASK,
            updated_at: 0,
            identity: super::policy::RuleIdentity {
                user_id: 0,
                sig_token: None,
                sig_certs: None,
                kind: super::policy::KIND_APP.to_string(),
            },
        }
    }

    #[test]
    fn apply_rules_counts_allow_and_revoke_separately() {
        let rules = vec![rule(1001, true), rule(1002, true), rule(1003, false)];
        let (applied, rejected, failed, revoked, revoke_failed) =
            super::apply_rules(&rules, |_arg| 0);
        assert_eq!(
            (applied, rejected, failed, revoked, revoke_failed),
            (2, 0, 0, 1, 0)
        );
    }

    #[test]
    fn apply_rules_rejects_uid_zero_and_counts_failures() {
        let rules = vec![rule(0, true), rule(1004, true), rule(1005, false)];
        let (applied, rejected, failed, revoked, revoke_failed) =
            super::apply_rules(&rules, |arg| {
                // Only allow 1004 to succeed; all others return -EPERM.
                if (arg & 0xFFFF_FFFF) == 1004 {
                    0
                } else {
                    -1
                }
            });
        assert_eq!(applied, 1);
        assert_eq!(rejected, 1);
        assert_eq!(failed, 0);
        assert_eq!(revoked, 0);
        assert_eq!(revoke_failed, 1);
    }

    #[test]
    fn apply_rules_marks_failed_allow() {
        let rules = vec![rule(1006, true)];
        let (applied, _, failed, _, _) = super::apply_rules(&rules, |_| -12);
        assert_eq!((applied, failed), (0, 1));
    }

    #[test]
    fn caps_argument_is_honoured_or_refused() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            super::parse_caps_arg(&args(&[])).unwrap(),
            super::policy::FULL_CAPS_MASK
        );
        assert_eq!(
            super::parse_caps_arg(&args(&["--caps", "0x20"])).unwrap(),
            0x20
        );
        assert_eq!(super::parse_caps_arg(&args(&["--caps", "32"])).unwrap(), 32);
        // A typo must not widen the rule to the full mask.
        assert!(super::parse_caps_arg(&args(&["--caps", "0xzz"])).is_err());
        assert!(super::parse_caps_arg(&args(&["--caps", "0xffffffffffffffff"])).is_err());
    }

    #[test]
    fn policy_state_distinguishes_missing_from_corrupt() {
        assert_eq!(super::policy_state_of(&Ok(None)), ("missing", 0));
        assert_eq!(super::policy_state_of(&Ok(Some(vec![]))), ("ok", 0));
        assert_eq!(super::policy_state_of(&Err("boom".into())), ("corrupt", 0));
        let rules = vec![rule(1001, true), rule(1002, false)];
        assert_eq!(super::policy_state_of(&Ok(Some(rules))), ("ok", 2));
    }

    #[cfg(unix)]
    #[test]
    fn child_failure_code_reports_the_command_status() {
        use std::os::unix::process::ExitStatusExt;
        // Exit code 3.
        assert_eq!(
            super::child_failure_code(&std::process::ExitStatus::from_raw(3 << 8)),
            3
        );
        // Killed by SIGKILL: no exit code, shell convention 128 + 9.
        assert_eq!(
            super::child_failure_code(&std::process::ExitStatus::from_raw(9)),
            137
        );
        // An unobservable status never looks like success.
        assert_eq!(
            super::child_failure_code(&std::process::ExitStatus::from_raw(0)),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn private_file_is_never_world_readable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pr-cli-private-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secrets.bin");
        super::write_private_file(&path, b"k").expect("write");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // An existing file keeps its own mode unless the mode is enforced again.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        super::write_private_file(&path, b"k2").expect("rewrite");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"k2");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn desired_set_excludes_uid_zero_denied_and_unconfirmed() {
        let rules = vec![
            rule(0, true),
            rule(1001, true),
            rule(1002, false),
            rule(1003, true),
        ];
        assert_eq!(super::desired_allow_set(&rules, &[1003]), vec![1001]);
        assert_eq!(super::desired_allow_set(&rules, &[]), vec![1001, 1003]);
    }

    #[test]
    fn conservative_rewrite_never_grants() {
        use super::subject_txn::{
            conservative_membership, Intent, TABLE_ALLOW, TABLE_TREE, TABLE_VIEW,
        };
        let intent = |table: u32, uid: u32, on: bool| Intent {
            gen: 1,
            table,
            uid,
            on,
            phase: "prepared".into(),
            before: "00".into(),
            at: 0,
            txn: "t".into(),
        };
        // An unclosed grant is dropped from allow/view (the conservative side is "absent")...
        let allow_intent = intent(TABLE_ALLOW, 1001, true);
        assert_eq!(
            super::conservative_table(&[1001, 1002], TABLE_ALLOW, &[&allow_intent]),
            vec![1002]
        );
        let view_intent = intent(TABLE_VIEW, 1001, true);
        assert_eq!(
            super::conservative_table(&[1001], TABLE_VIEW, &[&view_intent]),
            Vec::<u32>::new()
        );
        // ...and an unclosed "let this subject see the tree" keeps it denied (present is
        // conservative for the tree table).
        let tree_intent = intent(TABLE_TREE, 2000, false);
        assert_eq!(
            super::conservative_table(&[], TABLE_TREE, &[&tree_intent]),
            vec![2000]
        );
        let tree_on = intent(TABLE_TREE, 2001, true);
        assert_eq!(
            super::conservative_table(&[2001], TABLE_TREE, &[&tree_on]),
            vec![2001]
        );
        assert!(conservative_membership(TABLE_TREE, false));
        assert!(!conservative_membership(TABLE_ALLOW, true));
    }

    #[test]
    fn named_credentials_must_load() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // No credential flag at all: the unprivileged path is a decision, not a failure.
        assert!(!super::names_credentials(&args(&[])));
        assert!(super::optional_secrets(&args(&[]))
            .expect("no secrets")
            .is_none());
        // A credential file the caller named must load, or the command fails instead of silently
        // running unprivileged (on the install path: with the wrong keys).
        assert!(super::names_credentials(&args(&[
            "--secrets",
            "/nonexistent/pr.bin"
        ])));
        assert!(super::optional_secrets(&args(&["--secrets", "/nonexistent/pr.bin"])).is_err());
        assert!(super::names_credentials(&args(&["--key64-stdin"])));
    }

    #[test]
    fn daemon_stop_is_reported_before_the_process_is_gone() {
        // Still observable after SIGTERM: the pid record must survive and the command must fail.
        assert!(super::daemon_stop_verdict(4242, true, Some(0)).is_err());
        assert!(super::daemon_stop_verdict(4242, true, None).is_err());
        assert!(super::daemon_stop_verdict(4242, false, Some(0)).is_ok());
    }

    #[test]
    fn tree_sync_skips_tables_when_sve_disabled() {
        assert!(super::tree_sync_tables(false, false).is_empty());
        assert_eq!(super::tree_sync_tables(true, false).len(), 1);
        assert_eq!(super::tree_sync_tables(true, true).len(), 2);
    }

    #[test]
    fn proc_stat_starttime_and_pid_reuse_guard() {
        // Field 22 (index 19 after `(<comm>)`) is 987654; comm contains spaces and parens.
        let stat = "1234 (my (svc) name) S 1 1234 1234 0 -1 4194304 10 0 0 0 1 2 0 0 20 0 1 0 987654 1024 10";
        assert_eq!(super::parse_proc_stat_starttime(stat), Some(987654));

        let orig = super::ServiceProc {
            pid: 1234,
            start_time: Some(987654),
        };
        assert!(super::should_sigkill_process(&orig, Some(987654), true));
        assert!(!super::should_sigkill_process(&orig, Some(999999), true));
        assert!(!super::should_sigkill_process(&orig, Some(987654), false));
        assert!(!super::should_sigkill_process(
            &super::ServiceProc {
                pid: 1234,
                start_time: None
            },
            None,
            true
        ));
    }

    #[test]
    fn key64_hex_cache_logic_produces_identical_secrets() {
        let hex = "32d9dc87eefedfa4caf21cce94d6a09ff1d117a4d8c376a4f5ceeff397b58c3d";
        let s1 = super::Secrets::from_key64_hex(hex).unwrap();
        let s2 = super::Secrets::from_key64_hex(hex).unwrap();
        assert_eq!(s1.entry_id, s2.entry_id);
        assert_eq!(s1.fast_fail_key, s2.fast_fail_key);
        assert_eq!(s1.verify_key, s2.verify_key);
    }

    #[test]
    fn apps_list_parses_cmd_package_and_packages_list_fallback() {
        let cmd_out = "package:/data/app/~~abc/com.foo-xyz/base.apk=com.foo uid:10234\npackage:/system/priv-app/Settings/Settings.apk=com.android.settings uid:1000\n";
        let parsed = super::parse_cmd_package_list_f(cmd_out);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].uid, 10234);
        assert!(!parsed[0].system);
        assert!(parsed[1].system);

        let plist = "com.example.app 10234 0 /data/user/0/com.example.app default:targetSdkVersion=35:partition=/data 0 1\ncom.android.systemui 10002 0 /data/user_de/0/com.android.systemui platform:privapp:targetSdkVersion=35 0 1\n";
        let fallback = super::parse_packages_list(plist, 0);
        assert_eq!(fallback.len(), 2);
        assert_eq!(fallback[0].uid, 10234);
        assert!(!fallback[0].system);
        assert!(fallback[1].system);
    }

    #[test]
    #[cfg(not(feature = "dev-entry"))]
    fn default_build_disables_dev_entry() {
        const {
            assert!(!cfg!(feature = "dev-entry"));
        }
    }

    #[test]
    fn patch_su_entry_bytes_updates_all_su_config_fields() {
        let mut bin = vec![0u8; 200];
        let off = 32usize;
        bin[off..off + 8].copy_from_slice(b"PRSU0001");
        let pubkey = vec![0xABu8; 65];
        super::patch_su_entry_bytes(&mut bin, 232, 0x1122_3344_5566_7788, &pubkey).unwrap();
        assert_eq!(
            u64::from_le_bytes(bin[off + 8..off + 16].try_into().unwrap()),
            232
        );
        assert_eq!(
            u64::from_le_bytes(bin[off + 16..off + 24].try_into().unwrap()),
            0x1122_3344_5566_7788
        );
        assert_eq!(&bin[off + 24..off + 89], &pubkey[..]);
        assert_eq!(
            u32::from_le_bytes(bin[off + 92..off + 96].try_into().unwrap()),
            65
        );
    }

    #[test]
    fn patch_su_entry_bytes_rejects_invalid_inputs() {
        let mut bin = vec![0u8; 200];
        let off = 16usize;
        bin[off..off + 8].copy_from_slice(b"PRSU0001");
        let pubkey = vec![1u8; 65];
        assert!(super::patch_su_entry_bytes(&mut bin, 0, 1, &pubkey).is_err());
        assert!(super::patch_su_entry_bytes(&mut bin, 232, 0, &pubkey).is_err());
        assert!(super::patch_su_entry_bytes(&mut bin, 232, 1, &[]).is_err());
        assert!(super::patch_su_entry_bytes(&mut bin, 232, 1, &[0u8; 32]).is_err());
        assert!(super::patch_su_entry_bytes(&mut bin, 232, 1, &[0u8; 66]).is_err());

        let mut missing = vec![0u8; 200];
        assert!(super::patch_su_entry_bytes(&mut missing, 232, 1, &pubkey).is_err());

        let mut dup = vec![0u8; 200];
        dup[16..24].copy_from_slice(b"PRSU0001");
        dup[80..88].copy_from_slice(b"PRSU0001");
        assert!(super::patch_su_entry_bytes(&mut dup, 232, 1, &pubkey).is_err());

        let mut truncated = vec![0u8; 40];
        truncated[16..24].copy_from_slice(b"PRSU0001");
        assert!(super::patch_su_entry_bytes(&mut truncated, 232, 1, &pubkey).is_err());
    }
}
