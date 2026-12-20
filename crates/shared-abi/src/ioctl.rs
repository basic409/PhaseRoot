// SPDX-License-Identifier: GPL-2.0-only
//! `ioctl` command codes and session binding structures for the private `anon_inode` fd.

use crate::errno::Errno;

/// `ioctl` command codes.
///
/// Uses a private numbering space starting at `0x4B00` (does not collide with `_IO*` macro
/// encodings; matched directly as `u32` on the kernel side).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StubIoctl {
    /// v1 dispatcher returns the established session ID.
    GrantSession = 0x4B01,
    /// Transiently switch the current thread's `cred`.
    ExecTransientSu = 0x4B02,
    /// Grant scoped elevated privileges to an L0 native module process.
    RegisterModProc = 0x4B03,
    /// Commit the L1 virtual path redirection mapping table.
    CommitVfsMap = 0x4B04,
    /// Configure the process list that retains the stock view.
    SetHideTarget = 0x4B05,
    /// Revoke all sessions and temporary privileges.
    RevokeAll = 0x4B06,
    /// Revoke a single session.
    RevokeSession = 0x4B07,
    /// Configure the policy UID allowlist (low 32 bits: UID; high 32 bits: allow flag).
    SetPolicyUid = 0x4B08,
    /// Configure the subjects served a controlled view (low 32 bits: UID; high 32 bits: on/off).
    SetViewUid = 0x4B0A,
    /// Configure subjects denied the real management tree (low 32 bits: UID; high: on/off).
    SetTreeUid = 0x4B0B,
    /// Reserved legacy command. New kernels reject it with ENOSYS.
    PatchBootState = 0x4B09,
    /// Read back one subject table: high 32 bits = table id (1 allow, 2 view, 3 tree deny),
    /// low 32 bits = UID. Returns 1 (member), 0 (absent) or a negative errno.
    QuerySubject = 0x4B0C,
    /// Reload stateless cross-domain AVC allowlist from `/data/adb/phaseroot/avc.allow`.
    ReloadAvcRules = 0x4B0D,
}

impl StubIoctl {
    /// Parse from a raw command code; returns [`Errno::EINVAL`] for unknown commands.
    pub const fn from_raw(cmd: u32) -> Result<Self, Errno> {
        match cmd {
            0x4B01 => Ok(Self::GrantSession),
            0x4B02 => Ok(Self::ExecTransientSu),
            0x4B03 => Ok(Self::RegisterModProc),
            0x4B04 => Ok(Self::CommitVfsMap),
            0x4B05 => Ok(Self::SetHideTarget),
            0x4B06 => Ok(Self::RevokeAll),
            0x4B07 => Ok(Self::RevokeSession),
            0x4B08 => Ok(Self::SetPolicyUid),
            0x4B0A => Ok(Self::SetViewUid),
            0x4B0B => Ok(Self::SetTreeUid),
            0x4B09 => Ok(Self::PatchBootState),
            0x4B0C => Ok(Self::QuerySubject),
            0x4B0D => Ok(Self::ReloadAvcRules),
            _ => Err(Errno::EINVAL),
        }
    }
}

/// Session binding tuple.
///
/// Re-verified against `current` on every `ioctl` to block `SCM_RIGHTS` passing, `fork`
/// inheritance, and reuse across `execve` (`docs/SPEC.md` §2, AC-17).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionBinding {
    /// Monotonically increasing session ID.
    pub session_id: u64,
    /// Thread group ID at session creation.
    pub tgid: u32,
    /// Start time of the thread group leader (`task_struct->start_time`) to defend against PID reuse.
    pub start_time: u64,
    /// Original raw `kuid` at session creation.
    pub uid: u32,
}

impl SessionBinding {
    /// Check whether the current caller still owns this session.
    pub const fn matches(&self, tgid: u32, start_time: u64, uid: u32) -> bool {
        self.tgid == tgid && self.start_time == start_time && self.uid == uid
    }
}

/// Reserved certificate-binding request layout. v1 [`StubIoctl::GrantSession`] does not read this struct.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantSessionReq {
    /// Requesting UID.
    pub uid: u32,
    /// Alignment padding; must be 0.
    pub pad: u32,
    /// SHA-256 digest of the requester's APK signing certificate.
    pub cert_sha256: [u8; 32],
}

/// Full Linux capability bitmask (`CAP_LAST_CAP = 40`).
pub const CAP_FULL_SET: u64 = 0x0000_01FF_FFFF_FFFF;

/// [`StubIoctl::RegisterModProc`] flag: allow the current thread group to bypass AVC statelessly while keeping its own SELinux domain.
pub const MOD_PROC_TRUSTED_AVC: u64 = 1 << 61;

/// [`StubIoctl::RegisterModProc`] flag: preserve original `uid`/`gid` (do not switch to `0`).
pub const MOD_PROC_KEEP_UID: u64 = 1 << 62;

/// [`StubIoctl::RegisterModProc`] flag: also switch `cred->security` to the privileged kernel SID.
pub const MOD_PROC_KERNEL_SID: u64 = 1 << 63;

/// Superset of all known [`StubIoctl::RegisterModProc`] flags and capability bits.
pub const MOD_PROC_KNOWN_FLAGS: u64 =
    CAP_FULL_SET | MOD_PROC_TRUSTED_AVC | MOD_PROC_KEEP_UID | MOD_PROC_KERNEL_SID;

/// Encode the `arg` parameter for [`StubIoctl::RegisterModProc`].
pub const fn encode_mod_proc_arg(caps: u64, keep_uid: bool, kernel_sid: bool) -> u64 {
    let mut out = caps & CAP_FULL_SET;
    if keep_uid {
        out |= MOD_PROC_KEEP_UID;
    }
    if kernel_sid {
        out |= MOD_PROC_KERNEL_SID;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mod_proc_arg_encoding() {
        let caps = (1u64 << 1) | (1u64 << 21);
        assert_eq!(
            encode_mod_proc_arg(caps, false, true),
            caps | MOD_PROC_KERNEL_SID
        );
        assert_eq!(
            encode_mod_proc_arg(caps, true, false),
            caps | MOD_PROC_KEEP_UID
        );
        assert_eq!(
            encode_mod_proc_arg(u64::MAX, true, true),
            CAP_FULL_SET | MOD_PROC_KEEP_UID | MOD_PROC_KERNEL_SID
        );
    }
}
