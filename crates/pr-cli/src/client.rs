// SPDX-License-Identifier: GPL-2.0-only
//! Direct PhaseRoot kernel client over raw AArch64 syscalls and `anon_inode` ioctls.

use std::fs;
use std::path::Path;

use crate::sha256::hmac_sha256;
use shared_abi::config::{self, PatchConfig};
use shared_abi::ioctl::{StubIoctl, MOD_PROC_TRUSTED_AVC};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const SYS_IOCTL: usize = 29;
/// fcntl, used to mark the session descriptor close-on-exec.
pub const SYS_FCNTL: usize = 25;
pub const SYS_UMOUNT2: usize = 39;
pub const SYS_MOUNT: usize = 40;
pub const SYS_CLOSE: usize = 57;
pub const SYS_EXIT_GROUP: usize = 94;
pub const SYS_UNSHARE: usize = 97;
pub const SYS_SYSLOG: usize = 116;
pub const SYS_KILL: usize = 129;
pub const SYS_REBOOT: usize = 142;
#[cfg(unix)]
pub const SYS_SETSID: usize = 157;
pub const SYS_GETUID: usize = 174;
pub const SYS_GETEUID: usize = 175;
pub const SYS_GETGID: usize = 176;
pub const SYS_GETEGID: usize = 177;
pub const SYS_CLONE: usize = 220;
pub const SYS_WAIT4: usize = 260;

pub const CLONE_NEWNS: usize = 0x0002_0000;
pub const SYSLOG_ACTION_READ_ALL: usize = 3;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Secrets {
    pub entry_id: u16,
    pub fast_fail_key: u64,
    pub verify_key: [u8; 32],
}

impl Secrets {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        if raw.len() != config::SIZE {
            return Err(format!(
                "invalid secrets length {} (expected {})",
                raw.len(),
                config::SIZE
            ));
        }
        let cfg = PatchConfig::from_bytes(&raw).map_err(|e| format!("bad PatchConfig: {e}"))?;
        Ok(Self {
            entry_id: cfg.entry_id,
            fast_fail_key: cfg.fast_fail_key,
            verify_key: cfg.verify_key,
        })
    }

    #[allow(dead_code)]
    pub fn from_private_key(raw_private_key: &str) -> Result<Self, String> {
        let key64 = crate::sha256::derive_key64_bytes(raw_private_key)?;
        let (entry_id, fast_fail_key, verify_key, _) =
            crate::sha256::derive_kernel_secrets_from_key64(&key64);
        Ok(Self {
            entry_id,
            fast_fail_key,
            verify_key,
        })
    }

    pub fn from_key64_hex(hex_str: &str) -> Result<Self, String> {
        let bytes = crate::verify::hex_decode(hex_str.trim())?;
        if bytes.len() != 32 {
            return Err(format!(
                "invalid key64 hex length {} (expected 32 B)",
                bytes.len()
            ));
        }
        let mut key64 = Zeroizing::new([0u8; 32]);
        key64.copy_from_slice(&bytes);
        let (entry_id, fast_fail_key, verify_key, _) =
            crate::sha256::derive_kernel_secrets_from_key64(&key64);
        Ok(Self {
            entry_id,
            fast_fail_key,
            verify_key,
        })
    }

    #[allow(dead_code)]
    pub fn from_key_file(path: &Path) -> Result<Self, String> {
        let raw = Zeroizing::new(
            fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?,
        );
        Self::from_private_key(raw.trim())
    }

    pub fn to_patch_config_bytes(raw_private_key: &str) -> Result<[u8; config::SIZE], String> {
        let key64 = crate::sha256::derive_key64_bytes(raw_private_key)?;
        let (entry_id, fast_fail_key, verify_key, priv_dir_hash) =
            crate::sha256::derive_kernel_secrets_from_key64(&key64);
        let mut cfg = PatchConfig::placeholder();
        cfg.entry_id = entry_id;
        cfg.flags = shared_abi::PatchFlags::L1_VFS.0;
        cfg.fast_fail_key = fast_fail_key;
        cfg.verify_key = verify_key;
        cfg.priv_dir_hash = priv_dir_hash;
        cfg.set_kdf_profile(shared_abi::config::KDF_PROFILE_MANAGER_PBKDF2_V1);
        cfg.seal();
        Ok(cfg.to_bytes())
    }

    pub fn syscall_nr(&self) -> usize {
        match self.entry_id {
            10 => 232, // mincore
            11 => 227, // msync
            12 => 90,  // capget
            13 => 141, // getpriority
            1 | 3 => SYS_SYSLOG,
            _ => SYS_REBOOT,
        }
    }

    /// Every syscall number an image may have been patched on, preferred one first.
    ///
    /// The entry is chosen per device: `pick_by_entry_id` selects from whichever candidates the
    /// kernel actually offers, so the same `entry_id` can land on different functions on a different
    /// build. Deriving one number from `entry_id` alone is therefore a guess, and a wrong guess is the
    /// difference between "no handshake" and a working session. Probing is cheap and harmless: the
    /// trampoline answers with a challenge only for the right key, every other candidate falls through
    /// to the real syscall and returns a negative errno.
    pub fn entry_syscalls(&self) -> Vec<usize> {
        let mut out = vec![self.syscall_nr()];
        for nr in ENTRY_SYSCALLS {
            if !out.contains(&nr) {
                out.push(nr);
            }
        }
        out
    }
}

/// All syscall numbers the entry screen can patch: openat, reboot, syslog, kexec_load, acct (the
/// default pool) plus mincore, msync, capget and getpriority (the app-seccomp-safe pool).
pub const ENTRY_SYSCALLS: [usize; 9] = [56, 142, 103, 104, 89, 232, 227, 90, 141];
pub fn compute_response(verify_key: &[u8; 32], challenge: u64, uid: u32) -> [u8; 32] {
    let ch = challenge.to_le_bytes();
    let u = uid.to_le_bytes();
    hmac_sha256(verify_key, &[b"phaseroot/response/v1", &ch, &u])
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub unsafe fn raw_syscall6(
    nr: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> isize {
    let ret: isize;
    core::arch::asm!(
        "svc #0",
        in("x8") nr,
        inlateout("x0") a0 as isize => ret,
        in("x1") a1,
        in("x2") a2,
        in("x3") a3,
        in("x4") a4,
        in("x5") a5,
        options(nostack)
    );
    ret
}

#[cfg(not(target_arch = "aarch64"))]
pub unsafe fn raw_syscall6(
    _nr: usize,
    _a0: usize,
    _a1: usize,
    _a2: usize,
    _a3: usize,
    _a4: usize,
    _a5: usize,
) -> isize {
    -38
}

pub fn current_uid() -> u32 {
    unsafe { raw_syscall6(SYS_GETUID, 0, 0, 0, 0, 0, 0) as u32 }
}

pub fn current_euid() -> u32 {
    unsafe { raw_syscall6(SYS_GETEUID, 0, 0, 0, 0, 0, 0) as u32 }
}

pub fn current_gid() -> u32 {
    unsafe { raw_syscall6(SYS_GETGID, 0, 0, 0, 0, 0, 0) as u32 }
}

pub fn current_egid() -> u32 {
    unsafe { raw_syscall6(SYS_GETEGID, 0, 0, 0, 0, 0, 0) as u32 }
}

pub fn read_kmsg(buf: &mut [u8]) -> isize {
    unsafe {
        raw_syscall6(
            SYS_SYSLOG,
            SYSLOG_ACTION_READ_ALL,
            buf.as_mut_ptr() as usize,
            buf.len(),
            0,
            0,
            0,
        )
    }
}

pub struct PhaseRootSession {
    fd: i32,
    sys_nr: usize,
    fast_fail_key: usize,
    session_id: u64,
}

impl PhaseRootSession {
    pub fn open(secrets: &Secrets) -> Result<Self, String> {
        let key = secrets.fast_fail_key as usize;
        // Try the number `entry_id` suggests first, then the rest of the pool: the entry is selected
        // from whichever candidates this kernel offers, so the same id can be a different function
        // on another build. A wrong candidate returns a negative errno and costs one syscall.
        let mut answered: Option<(usize, isize)> = None;
        let mut last = 0isize;
        for nr in secrets.entry_syscalls() {
            let challenge = unsafe { raw_syscall6(nr, key, 0, 0, 0, 0, 0) };
            last = challenge;
            if challenge > 0 {
                answered = Some((nr, challenge));
                break;
            }
        }
        let Some((sys_nr, challenge)) = answered else {
            return Err(format!("phase1 handshake failed: {last}"));
        };
        let uid = current_uid();
        let tag = compute_response(&secrets.verify_key, challenge as u64, uid);
        let a2 = u64::from_le_bytes(tag[0..8].try_into().unwrap()) as usize;
        let a3 = u64::from_le_bytes(tag[8..16].try_into().unwrap()) as usize;
        let a4 = u64::from_le_bytes(tag[16..24].try_into().unwrap()) as usize;
        let a5 = u64::from_le_bytes(tag[24..32].try_into().unwrap()) as usize;
        let fd = unsafe { raw_syscall6(sys_nr, key, 1, a2, a3, a4, a5) };
        if fd < 0 {
            return Err(format!("phase2 handshake failed: {fd}"));
        }
        // The kernel channel must not survive into an exec: a leaked session descriptor is a
        // capability leak, and on device it also hands unrelated tools an fd they never asked for.
        unsafe {
            raw_syscall6(
                SYS_FCNTL,
                fd as usize,
                2, // F_SETFD
                1, // FD_CLOEXEC
                0,
                0,
                0,
            )
        };
        let sid = unsafe {
            raw_syscall6(
                SYS_IOCTL,
                fd as usize,
                StubIoctl::GrantSession as usize,
                0,
                0,
                0,
                0,
            )
        };
        if sid < 1 {
            unsafe {
                raw_syscall6(SYS_CLOSE, fd as usize, 0, 0, 0, 0, 0);
            }
            return Err(format!("GrantSession failed after open: {sid}"));
        }
        Ok(Self {
            fd: fd as i32,
            sys_nr,
            fast_fail_key: key,
            session_id: sid as u64,
        })
    }

    pub fn raw_fd(&self) -> i32 {
        self.fd
    }

    pub fn sys_nr(&self) -> usize {
        self.sys_nr
    }

    pub fn ioctl_raw(&self, cmd: u32, arg: u64) -> isize {
        unsafe {
            raw_syscall6(
                SYS_IOCTL,
                self.fd as usize,
                cmd as usize,
                arg as usize,
                0,
                0,
                0,
            )
        }
    }

    pub fn dispatch_raw(&self, cmd: u32, arg: u64) -> isize {
        unsafe {
            raw_syscall6(
                self.sys_nr,
                self.fast_fail_key,
                2,
                self.session_id as usize,
                cmd as usize,
                arg as usize,
                0,
            )
        }
    }

    pub fn grant_session(&self) -> Result<u64, isize> {
        let r = self.ioctl_raw(StubIoctl::GrantSession as u32, 0);
        if r >= 1 {
            Ok(r as u64)
        } else {
            Err(r)
        }
    }

    pub fn elevate(&self) -> Result<(), isize> {
        let r = self.dispatch_raw(StubIoctl::ExecTransientSu as u32, 0);
        if r == 0 {
            Ok(())
        } else {
            Err(r)
        }
    }

    pub fn revert(&self) -> Result<(), isize> {
        let r = self.dispatch_raw(StubIoctl::ExecTransientSu as u32, 1);
        if r == 0 {
            Ok(())
        } else {
            Err(r)
        }
    }

    pub fn register_mod_proc(&self, arg: u64) -> Result<(), isize> {
        let r = self.dispatch_raw(StubIoctl::RegisterModProc as u32, arg);
        if r == 0 {
            Ok(())
        } else {
            Err(r)
        }
    }

    /// Closes the session descriptor without calling `ExecTransientSu(1)` revert, preserving
    /// credentials installed by `register_mod_proc` for a subsequent `execve`.
    pub fn close_keeping_creds(mut self) {
        if self.fd >= 0 {
            unsafe {
                raw_syscall6(SYS_CLOSE, self.fd as usize, 0, 0, 0, 0, 0);
            }
            self.fd = -1;
        }
    }

    /// Reloads `/data/adb/phaseroot/avc.allow` into the kernel stateless cross-domain allowlist.
    pub fn reload_avc_rules(&self) -> Result<usize, isize> {
        let r = self.dispatch_raw(StubIoctl::ReloadAvcRules as u32, 0);
        if r >= 0 {
            Ok(r as usize)
        } else {
            Err(r)
        }
    }

    /// Elevates privileges while preserving the caller's SELinux domain (`RegisterModProc` + `MOD_PROC_TRUSTED_AVC`).
    ///
    /// Unlike [`Self::elevate`], this does not switch `cred->security` to the kernel SID; it zeros
    /// uid/gid, applies the capability mask, and sets the credential-level trusted AVC marker so
    /// the kernel `avc_denied` hook allows kernel-side checks.
    ///
    /// Required when the caller's domain must be kept: `service_manager` permissions are evaluated
    /// in userspace by `servicemanager` using the caller's SID, where kernel hooks cannot intervene,
    /// so preserving the caller's domain (e.g. `u:r:shell:s0`) is necessary.
    #[allow(dead_code)]
    pub fn keep_domain_elevate(&self, caps: u64) -> Result<(), isize> {
        self.register_mod_proc(caps | MOD_PROC_TRUSTED_AVC)
    }

    pub fn revoke_session(&self, session_id: u64) -> Result<(), isize> {
        let r = self.ioctl_raw(StubIoctl::RevokeSession as u32, session_id);
        if r == 0 {
            Ok(())
        } else {
            Err(r)
        }
    }

    pub fn revoke_all(&self) -> Result<(), isize> {
        let r = self.ioctl_raw(StubIoctl::RevokeAll as u32, 0);
        if r == 0 {
            Ok(())
        } else {
            Err(r)
        }
    }

    /// Adds or removes a subject in the tree-deny table (kernel-side, table only).
    pub fn set_tree_denied(&self, uid: u32, denied: bool) -> Result<(), isize> {
        let arg = ((denied as u64) << 32) | (uid as u64);
        let r = self.dispatch_raw(StubIoctl::SetTreeUid as u32, arg);
        if r == 0 {
            Ok(())
        } else {
            Err(r)
        }
    }

    /// Adds or removes a subject in the controlled-view table (kernel-side, table only).
    pub fn set_view_uid(&self, uid: u32, on: bool) -> Result<(), isize> {
        let arg = ((on as u64) << 32) | (uid as u64);
        let r = self.dispatch_raw(StubIoctl::SetViewUid as u32, arg);
        if r == 0 {
            Ok(())
        } else {
            Err(r)
        }
    }

    pub fn set_policy_uid(&self, uid: u32, allowed: bool) -> Result<(), isize> {
        let arg = ((allowed as u64) << 32) | (uid as u64);
        let r = self.dispatch_raw(StubIoctl::SetPolicyUid as u32, arg);
        if r == 0 {
            Ok(())
        } else {
            Err(r)
        }
    }

    /// Reads back one subject table from the kernel: 1 = allowlist, 2 = controlled view, 3 = tree deny.
    ///
    /// A successful write only proves the kernel accepted the call. The two-phase commit needs the
    /// membership itself, so "runtime confirmed" means the table now reads the way the caller
    /// intended, instead of merely "the call returned 0".
    pub fn query_table(&self, table: u32, uid: u32) -> Result<bool, isize> {
        let arg = ((table as u64) << 32) | (uid as u64);
        match self.dispatch_raw(StubIoctl::QuerySubject as u32, arg) {
            1 => Ok(true),
            0 => Ok(false),
            other => Err(other),
        }
    }

    pub fn set_hide_pid(&self, pid: u32, hide: bool) -> Result<(), isize> {
        let op = u64::from(hide);
        let arg = (op << 32) | (pid as u64);
        let r = self.dispatch_raw(StubIoctl::SetHideTarget as u32, arg);
        if r == 0 {
            Ok(())
        } else {
            Err(r)
        }
    }

    pub fn clear_hidden_pids(&self) -> Result<(), isize> {
        let r = self.dispatch_raw(StubIoctl::SetHideTarget as u32, 0);
        if r == 0 {
            Ok(())
        } else {
            Err(r)
        }
    }

    pub fn set_sve_features(&self, flags: u32) -> Result<(), isize> {
        let arg = (2u64 << 32) | (flags as u64);
        let r = self.dispatch_raw(StubIoctl::SetHideTarget as u32, arg);
        if r == 0 {
            Ok(())
        } else {
            Err(r)
        }
    }

    pub fn query_sve_features(&self) -> Result<u32, isize> {
        let r = self.dispatch_raw(StubIoctl::SetHideTarget as u32, 3u64 << 32);
        if r >= 0 {
            Ok(r as u32)
        } else {
            Err(r)
        }
    }

    pub fn query_hidden_pid_count(&self) -> Result<usize, isize> {
        let r = self.dispatch_raw(StubIoctl::SetHideTarget as u32, 4u64 << 32);
        if r >= 0 {
            Ok(r as usize)
        } else {
            Err(r)
        }
    }

    pub fn query_sve_table_capacity(&self) -> Result<usize, isize> {
        let r = self.dispatch_raw(StubIoctl::SetHideTarget as u32, 5u64 << 32);
        if r >= 0 {
            Ok(r as usize)
        } else if r == -22 {
            // Older kernels without page-2 overflow support 16 slots.
            Ok(16)
        } else {
            Err(r)
        }
    }
}

pub fn phase_su_elevate(secrets: &Secrets) -> Result<(), isize> {
    let r = unsafe {
        raw_syscall6(
            secrets.syscall_nr(),
            secrets.fast_fail_key as usize,
            3, // PHASE_SU
            0,
            0,
            0,
            0,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(r)
    }
}

// ---------------------------------------------------------------- ADMIN channel (policy mutations)

/// Default daemon socket (same path the daemon binds; --socket overrides it).
pub const DEFAULT_DAEMON_SOCKET: &str = "/data/adb/phaseroot/run/core.sock";
/// Budget for one ADMIN exchange: a wedged daemon must not hang the CLI.
const ADMIN_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
/// Reply cap: a hostile or broken peer must not grow the receipt without bound.
const ADMIN_MAX_REPLY: u64 = 4096;

/// Mutation verb on the ADMIN channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminOp {
    /// Persist a rule carrying the supplied allowed flag.
    Set,
    /// Remove the subject from the persisted document.
    Del,
    /// Query whether a transaction id has already been committed.
    Query,
}

impl AdminOp {
    pub fn as_str(self) -> &'static str {
        match self {
            AdminOp::Set => "SET",
            AdminOp::Del => "DEL",
            AdminOp::Query => "QUERY",
        }
    }
}

/// One ADMIN mutation request.
///
/// Wire form (single line; `mac=` may sit anywhere after `ADMIN`, exactly once):
///   SET: ADMIN `<txn>` SET `<uid>` `<allowed 0|1>` `<kind>` `<certs|->` `<package>` mac=`<hex>`
///   DEL: ADMIN `<txn>` DEL `<uid>` mac=`<hex>`
/// MAC input (field order fixed, no trailing separator):
///   SET: txn|SET|uid|allowed|kind|certs|package
///   DEL: txn|DEL|uid
pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRequest {
    pub txn: String,
    pub ts: u64,
    pub op: AdminOp,
    pub uid: u32,
    /// SET only: whether the subject is allowed.
    pub allowed: bool,
    /// SET only: `app` or `system`.
    pub kind: String,
    /// SET only: certificate-set digest recorded at authorization time; None is sent as `-`.
    pub certs: Option<String>,
    /// SET only: package name.
    pub package: String,
}

impl AdminRequest {
    /// Overrides `ts` for deterministic tests.
    pub fn with_ts(mut self, ts: u64) -> Self {
        self.ts = ts;
        self
    }

    /// `SET <uid> <allowed> <kind> <certs|-> <package>`.
    pub fn set(
        txn: String,
        uid: u32,
        allowed: bool,
        kind: String,
        certs: Option<String>,
        package: String,
    ) -> Self {
        Self {
            txn,
            ts: now_unix_secs(),
            op: AdminOp::Set,
            uid,
            allowed,
            kind,
            certs,
            package,
        }
    }

    /// `DEL <uid>`: the daemon persists a deny rule of its own shape, so no other field is sent.
    pub fn del(txn: String, uid: u32) -> Self {
        Self {
            txn,
            ts: now_unix_secs(),
            op: AdminOp::Del,
            uid,
            allowed: false,
            kind: String::new(),
            certs: None,
            package: String::new(),
        }
    }

    /// `QUERY`: check whether `txn` has been committed by the daemon.
    pub fn query(txn: String) -> Self {
        Self {
            txn,
            ts: now_unix_secs(),
            op: AdminOp::Query,
            uid: 0,
            allowed: false,
            kind: String::new(),
            certs: None,
            package: String::new(),
        }
    }

    /// Arguments after the verb, in wire order.
    fn args(&self) -> Vec<String> {
        match self.op {
            AdminOp::Set => vec![
                self.uid.to_string(),
                u8::from(self.allowed).to_string(),
                self.kind.clone(),
                self.certs.clone().unwrap_or_else(|| "-".to_string()),
                self.package.clone(),
            ],
            AdminOp::Del => vec![self.uid.to_string()],
            AdminOp::Query => Vec::new(),
        }
    }

    /// Canonical MAC input string: `txn|op|arg1|...` (no trailing separator).
    pub fn mac_input(&self) -> String {
        let mut out = format!("{}|{}|{}", self.txn, self.op.as_str(), self.ts);
        for arg in self.args() {
            out.push('|');
            out.push_str(&arg);
        }
        out
    }

    /// Full request line (with trailing newline) carrying the supplied hex MAC.
    pub fn line(&self, mac_hex: &str) -> String {
        let mut out = format!("ADMIN {} {}", self.txn, self.op.as_str());
        for arg in self.args() {
            out.push(' ');
            out.push_str(&arg);
        }
        out.push_str(&format!(" ts={} mac={mac_hex}\n", self.ts));
        out
    }

    /// Rejects values that would break the single-line space-separated framing.
    fn validate(&self) -> Result<(), String> {
        if !crate::policy::valid_txn(&self.txn) {
            return Err(format!("invalid ADMIN transaction id: {:?}", self.txn));
        }
        let mut fields: Vec<(&str, &str)> = Vec::new();
        if self.op == AdminOp::Set {
            fields.push(("kind", self.kind.as_str()));
            fields.push(("package", self.package.as_str()));
            if let Some(certs) = self.certs.as_deref() {
                fields.push(("certs", certs));
            }
        }
        for (name, value) in fields {
            if value.is_empty()
                || value
                    .chars()
                    .any(|c| c.is_whitespace() || c == '|' || c.is_control())
            {
                return Err(format!("invalid ADMIN field {name}: {value:?}"));
            }
        }
        Ok(())
    }
}

/// Why an ADMIN exchange did not produce a receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminError {
    /// Nothing was sent (socket absent or refused, or the request could not be encoded):
    /// the caller may fall back to writing the policy file itself.
    NotApplied(String),
    /// The request may have reached the daemon but no trustworthy receipt came back.
    /// The caller must NOT write the policy file behind the daemon's back.
    Unconfirmed(String),
}

impl std::fmt::Display for AdminError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdminError::NotApplied(e) => write!(f, "ADMIN channel unavailable: {e}"),
            AdminError::Unconfirmed(e) => write!(f, "ADMIN channel unconfirmed: {e}"),
        }
    }
}

/// Parsed OK receipt: OK `<uid>` gen=`<n>` txn=`<t>`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminReceipt {
    pub uid: u32,
    /// Daemon-side commit generation, so a receipt ties to one mutation instead of only a UID.
    pub generation: u64,
    pub txn: String,
}

/// ADMIN MAC key derived from `verify_key` and `fast_fail_key` (byte-exact with the daemon):
///
///   prk   = HMAC-SHA256(key = "PhaseRoot:AdminAuth:v2", msg = verify_key || fast_fail_key le64)
///   key32 = HKDF-SHA256-Expand(prk, info = "admin_mac_key", 32)   // first block only
pub fn admin_mac_key(verify_key: &[u8; 32], fast_fail_key: u64) -> Zeroizing<[u8; 32]> {
    let prk = hmac_sha256(
        b"PhaseRoot:AdminAuth:v2",
        &[verify_key, &fast_fail_key.to_le_bytes()],
    );
    let mut key = Zeroizing::new([0u8; 32]);
    crate::sha256::hkdf_sha256_expand(&prk, b"admin_mac_key", key.as_mut());
    key
}

/// MAC over the canonical request string: HMAC-SHA256(key32, "txn|op|ts|arg...").
pub fn admin_mac(verify_key: &[u8; 32], fast_fail_key: u64, mac_input: &str) -> [u8; 32] {
    let key = admin_mac_key(verify_key, fast_fail_key);
    hmac_sha256(key.as_ref(), &[mac_input.as_bytes()])
}

/// Fresh transaction id: 8 random bytes hex-encoded, falling back to pid+nanos when the RNG is unavailable.
pub fn new_txn_id() -> String {
    let mut buf = [0u8; 8];
    if getrandom::getrandom(&mut buf).is_ok() {
        return buf.iter().map(|b| format!("{b:02x}")).collect();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}{:x}", std::process::id(), now)
}

/// Pure receipt parser: validates the verb, the echoed UID and the echoed transaction id.
fn parse_admin_reply(reply: &str, req: &AdminRequest) -> Result<AdminReceipt, AdminError> {
    let text = reply.trim();
    let fields: Vec<&str> = text.split(' ').filter(|f| !f.is_empty()).collect();
    match fields.first().copied() {
        Some("ERR") => {
            // These two are emitted before any mutation is attempted (peer check, then MAC check
            // ahead of argument parsing), so the policy document provably did not change and the
            // caller may fall back to a direct write. Every other error may follow a partial commit.
            let reason = fields.get(1).copied().unwrap_or("");
            if matches!(reason, "admin_auth" | "peer-not-root") {
                return Err(AdminError::NotApplied(text.to_string()));
            }
            Err(AdminError::Unconfirmed(text.to_string()))
        }
        Some("OK") => {
            if fields.len() != 4 {
                return Err(AdminError::Unconfirmed(format!(
                    "unexpected receipt field count: {text}"
                )));
            }
            let uid: u32 = fields[1]
                .parse()
                .map_err(|_| AdminError::Unconfirmed(format!("invalid receipt uid: {text}")))?;
            let generation: u64 = fields[2]
                .strip_prefix("gen=")
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| {
                    AdminError::Unconfirmed(format!("receipt is missing gen=: {text}"))
                })?;
            let txn = fields[3].strip_prefix("txn=").ok_or_else(|| {
                AdminError::Unconfirmed(format!("receipt is missing txn=: {text}"))
            })?;
            // A receipt for another subject or another transaction must never be accepted as ours.
            if uid != req.uid {
                return Err(AdminError::Unconfirmed(format!(
                    "receipt uid {uid} does not match the request {}",
                    req.uid
                )));
            }
            if txn != req.txn {
                return Err(AdminError::Unconfirmed(format!(
                    "receipt txn {txn} does not match the request {}",
                    req.txn
                )));
            }
            Ok(AdminReceipt {
                uid,
                generation,
                txn: txn.to_string(),
            })
        }
        _ => Err(AdminError::Unconfirmed(format!(
            "unrecognised receipt: {text}"
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminQueryReceipt {
    pub uid: u32,
    pub allowed: bool,
    pub generation: u64,
    pub txn: String,
}

pub fn parse_admin_query_reply(
    reply: &str,
    expected_txn: &str,
) -> Result<Option<AdminQueryReceipt>, AdminError> {
    let text = reply.trim();
    let fields: Vec<&str> = text.split(' ').filter(|f| !f.is_empty()).collect();
    match fields.first().copied() {
        Some("ERR") => {
            let reason = fields.get(1).copied().unwrap_or("");
            if reason == "txn_not_found" {
                return Ok(None);
            }
            if matches!(reason, "admin_auth" | "peer-not-root") {
                return Err(AdminError::NotApplied(text.to_string()));
            }
            Err(AdminError::Unconfirmed(text.to_string()))
        }
        Some("OK_QUERY") => {
            if fields.len() != 5 {
                return Err(AdminError::Unconfirmed(format!(
                    "unexpected query receipt field count: {text}"
                )));
            }
            let uid: u32 = fields[1]
                .strip_prefix("uid=")
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| AdminError::Unconfirmed(format!("invalid query uid: {text}")))?;
            let allowed = match fields[2].strip_prefix("allowed=") {
                Some("1") => true,
                Some("0") => false,
                _ => {
                    return Err(AdminError::Unconfirmed(format!(
                        "invalid query allowed: {text}"
                    )))
                }
            };
            let generation: u64 = fields[3]
                .strip_prefix("gen=")
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| AdminError::Unconfirmed(format!("invalid query gen: {text}")))?;
            let txn = fields[4]
                .strip_prefix("txn=")
                .ok_or_else(|| AdminError::Unconfirmed(format!("invalid query txn: {text}")))?;
            if txn != expected_txn {
                return Err(AdminError::Unconfirmed(format!(
                    "query receipt txn {txn} does not match {expected_txn}"
                )));
            }
            Ok(Some(AdminQueryReceipt {
                uid,
                allowed,
                generation,
                txn: txn.to_string(),
            }))
        }
        _ => Err(AdminError::Unconfirmed(format!(
            "unrecognised query receipt: {text}"
        ))),
    }
}

#[cfg(unix)]
pub fn admin_query(
    socket: &std::path::Path,
    secrets: &Secrets,
    txn: &str,
) -> Result<Option<AdminQueryReceipt>, AdminError> {
    let req = AdminRequest::query(txn.to_string());
    req.validate().map_err(AdminError::NotApplied)?;
    let mac_hex: String = admin_mac(&secrets.verify_key, secrets.fast_fail_key, &req.mac_input())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let line = req.line(&mac_hex);
    let mut stream = std::os::unix::net::UnixStream::connect(socket)
        .map_err(|e| AdminError::NotApplied(format!("connect {}: {e}", socket.display())))?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(2)));
    use std::io::{BufRead, Write};
    stream
        .write_all(line.as_bytes())
        .map_err(|e| AdminError::Unconfirmed(format!("write ADMIN QUERY: {e}")))?;
    let mut reply = String::new();
    std::io::BufReader::new(stream)
        .read_line(&mut reply)
        .map_err(|e| AdminError::Unconfirmed(format!("read ADMIN QUERY reply: {e}")))?;
    parse_admin_query_reply(&reply, txn)
}

#[cfg(not(unix))]
pub fn admin_query(
    _socket: &std::path::Path,
    _secrets: &Secrets,
    _txn: &str,
) -> Result<Option<AdminQueryReceipt>, AdminError> {
    Err(AdminError::NotApplied(
        "ADMIN socket is unix-only".to_string(),
    ))
}

/// Sends one ADMIN mutation and parses the receipt.
///
/// The peer must be root (the daemon enforces it); the CLI reaches this point only after elevation.
#[cfg(unix)]
pub fn admin_send(
    socket: &Path,
    secrets: &Secrets,
    req: &AdminRequest,
) -> Result<AdminReceipt, AdminError> {
    use std::io::{BufRead, BufReader, Read, Write};
    req.validate().map_err(AdminError::NotApplied)?;
    let mac = crate::verify::hex_encode(&admin_mac(
        &secrets.verify_key,
        secrets.fast_fail_key,
        &req.mac_input(),
    ));
    let line = req.line(&mac);
    // Only a failed connect proves nothing was sent; every later failure is unconfirmed.
    let mut stream = std::os::unix::net::UnixStream::connect(socket)
        .map_err(|e| AdminError::NotApplied(format!("connect {}: {e}", socket.display())))?;
    let _ = stream.set_write_timeout(Some(ADMIN_IO_TIMEOUT));
    let _ = stream.set_read_timeout(Some(ADMIN_IO_TIMEOUT));
    stream
        .write_all(line.as_bytes())
        .map_err(|e| AdminError::Unconfirmed(format!("write: {e}")))?;
    let mut reply = String::new();
    let mut reader = BufReader::new(stream.take(ADMIN_MAX_REPLY));
    match reader.read_line(&mut reply) {
        Ok(0) => Err(AdminError::Unconfirmed(
            "daemon sent no receipt (connection closed)".into(),
        )),
        Ok(_) => parse_admin_reply(&reply, req),
        Err(e) => Err(AdminError::Unconfirmed(format!("read: {e}"))),
    }
}

#[cfg(not(unix))]
/// Non-Unix hosts have no daemon socket: the caller falls back to the direct write path.
pub fn admin_send(
    socket: &Path,
    _secrets: &Secrets,
    _req: &AdminRequest,
) -> Result<AdminReceipt, AdminError> {
    Err(AdminError::NotApplied(format!(
        "{}: unix socket unavailable on this host",
        socket.display()
    )))
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod admin_tests {
    use super::*;

    const TS: u64 = 1_700_000_000;

    fn set_req() -> AdminRequest {
        AdminRequest::set(
            "0a1b2c3d4e5f6071".into(),
            10123,
            true,
            "app".into(),
            Some("aa,bb".into()),
            "com.demo".into(),
        )
        .with_ts(TS)
    }

    #[test]
    fn mac_input_is_fixed_order_with_dash_for_absent_certs() {
        assert_eq!(
            set_req().mac_input(),
            format!("0a1b2c3d4e5f6071|SET|{TS}|10123|1|app|aa,bb|com.demo")
        );
        let no_certs = AdminRequest::set(
            "0a1b2c3d4e5f6071".into(),
            10123,
            false,
            "system".into(),
            None,
            "com.demo".into(),
        )
        .with_ts(TS);
        assert_eq!(
            no_certs.mac_input(),
            format!("0a1b2c3d4e5f6071|SET|{TS}|10123|0|system|-|com.demo")
        );
        assert_eq!(
            AdminRequest::del("0a1b2c3d4e5f6071".into(), 10123)
                .with_ts(TS)
                .mac_input(),
            format!("0a1b2c3d4e5f6071|DEL|{TS}|10123")
        );
    }

    #[test]
    fn line_matches_daemon_field_order() {
        assert_eq!(
            set_req().line("00ff"),
            format!("ADMIN 0a1b2c3d4e5f6071 SET 10123 1 app aa,bb com.demo ts={TS} mac=00ff\n")
        );
        assert_eq!(
            AdminRequest::del("0a1b2c3d4e5f6071".into(), 10123)
                .with_ts(TS)
                .line("00ff"),
            format!("ADMIN 0a1b2c3d4e5f6071 DEL 10123 ts={TS} mac=00ff\n")
        );
    }

    #[test]
    fn mac_matches_the_daemon_reference_vector() {
        let vk = [7u8; 32];
        let key = admin_mac_key(&vk, 0x1122_3344_5566_7788);
        assert_eq!(
            crate::verify::hex_encode(key.as_ref()),
            "1fd2e2ba18f2dd75ac4076ba5915b607e139c05e194aab5d7752474aed97940e"
        );
        let mac = admin_mac(
            &vk,
            0x1122_3344_5566_7788,
            "t1|SET|1700000000|10315|1|app|ab12|com.example.demo",
        );
        assert_eq!(
            crate::verify::hex_encode(&mac),
            "357ffac21f9d3da8a4e594c8172301e4011aaa855e78c9a09fb1382a665af63a"
        );
        assert_ne!(
            mac,
            admin_mac(
                &vk,
                0x1122_3344_5566_7789,
                "t1|SET|1700000000|10315|1|app|ab12|com.example.demo"
            )
        );
    }

    #[test]
    fn parses_ok_receipt_and_rejects_mismatches() {
        let r = set_req();
        let ok = parse_admin_reply("OK 10123 gen=7 txn=0a1b2c3d4e5f6071\n", &r).expect("receipt");
        assert_eq!(
            ok,
            AdminReceipt {
                uid: 10123,
                generation: 7,
                txn: "0a1b2c3d4e5f6071".into()
            }
        );
        assert!(parse_admin_reply("OK 10124 gen=7 txn=0a1b2c3d4e5f6071", &r).is_err());
        assert!(parse_admin_reply("OK 10123 gen=7 txn=deadbeef", &r).is_err());
        assert!(parse_admin_reply("OK 10123 gen=7", &r).is_err());
        assert!(matches!(
            parse_admin_reply("ERR admin_auth", &r),
            Err(AdminError::NotApplied(_))
        ));
        assert!(matches!(
            parse_admin_reply("ERR peer-not-root", &r),
            Err(AdminError::NotApplied(_))
        ));
        assert!(matches!(
            parse_admin_reply("ERR policy_untrusted_owner", &r),
            Err(AdminError::Unconfirmed(_))
        ));
    }

    #[test]
    fn rejects_framing_breaking_fields() {
        let mut bad = set_req();
        bad.package = "com.demo extra".into();
        assert!(bad.validate().is_err());
        bad.package = "com.demo|1000".into();
        assert!(bad.validate().is_err());
        let mut bad_txn = set_req();
        bad_txn.txn = "a b".into();
        assert!(bad_txn.validate().is_err());
        bad_txn.txn = "a:b-c_d.e".into();
        assert!(bad_txn.validate().is_ok());
        bad_txn.txn = "a|b".into();
        assert!(bad_txn.validate().is_err());
        assert!(set_req().validate().is_ok());
    }

    #[test]
    fn daemon_side_verification_accepts_our_line() {
        let ffk = 0x1122_3344_5566_7788u64;
        let vk = [7u8; 32];
        let key = admin_mac_key(&vk, ffk);
        for r in [
            set_req(),
            AdminRequest::del("0a1b2c3d4e5f6071".into(), 10123).with_ts(TS),
            AdminRequest::set(
                "txn:1.a-b_c".into(),
                10315,
                false,
                "system".into(),
                None,
                "com.example.demo".into(),
            )
            .with_ts(TS),
        ] {
            let mac = crate::verify::hex_encode(&admin_mac(&vk, ffk, &r.mac_input()));
            let line = r.line(&mac);
            let fields: Vec<&str> = line.trim_end().split(' ').collect();
            assert_eq!(fields[0], "ADMIN", "{line}");
            let tail = &fields[1..];
            let mut rest: Vec<&str> = Vec::new();
            let mut seen_mac: Option<&str> = None;
            let mut seen_ts: Option<&str> = None;
            for f in tail {
                if let Some(v) = f.strip_prefix("mac=") {
                    assert!(seen_mac.is_none(), "duplicate mac in {line}");
                    seen_mac = Some(v);
                } else if let Some(v) = f.strip_prefix("ts=") {
                    assert!(seen_ts.is_none(), "duplicate ts in {line}");
                    seen_ts = Some(v);
                } else {
                    rest.push(f);
                }
            }
            let seen_mac = seen_mac.expect("mac field");
            let seen_ts = seen_ts.expect("ts field");
            assert_eq!(Some(seen_mac), Some(mac.as_str()));
            assert_eq!(seen_ts.parse::<u64>().ok(), Some(r.ts));
            let mut message = String::new();
            for (i, f) in rest.iter().enumerate() {
                if i > 0 {
                    message.push('|');
                }
                if i == 2 {
                    message.push_str(seen_ts);
                    message.push('|');
                }
                message.push_str(f);
            }
            assert_eq!(message, r.mac_input());
            assert_eq!(
                hmac_sha256(key.as_ref(), &[message.as_bytes()]),
                admin_mac(&vk, ffk, &r.mac_input())
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn round_trips_against_a_local_socket() {
        let secrets = Secrets {
            entry_id: 1,
            fast_fail_key: 0x0102_0304_0506_0708,
            verify_key: [0u8; 32],
        };
        let dir = std::env::temp_dir().join(format!("pr-admin-loop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("core.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let r = set_req();
        let expected_mac = crate::verify::hex_encode(&admin_mac(
            &secrets.verify_key,
            secrets.fast_fail_key,
            &r.mac_input(),
        ));
        let server = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            stream
                .write_all(b"OK 10123 gen=42 txn=0a1b2c3d4e5f6071\n")
                .unwrap();
            line
        });
        let receipt = admin_send(&socket, &secrets, &r).expect("receipt");
        let line = server.join().unwrap();
        assert_eq!(
            receipt,
            AdminReceipt {
                uid: 10123,
                generation: 42,
                txn: "0a1b2c3d4e5f6071".into()
            }
        );
        assert_eq!(
            line.trim_end(),
            format!(
                "ADMIN 0a1b2c3d4e5f6071 SET 10123 1 app aa,bb com.demo ts={TS} mac={expected_mac}"
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreachable_socket_is_not_applied() {
        let secrets = Secrets {
            entry_id: 1,
            fast_fail_key: 0x0102_0304_0506_0708,
            verify_key: [0u8; 32],
        };
        let dir = std::env::temp_dir().join(format!("pr-admin-{}", std::process::id()));
        let socket = dir.join("absent.sock");
        let err = admin_send(&socket, &secrets, &set_req()).expect_err("absent socket");
        assert!(matches!(err, AdminError::NotApplied(_)), "{err:?}");
    }
}
