// SPDX-License-Identifier: GPL-2.0-only
//! Slot index conventions for struct offsets and kernel symbols.
//!
//! The offline engine derives these values and writes them into
//! [`PatchConfig::offsets`](crate::PatchConfig::offsets) and
//! [`PatchConfig::sym_addrs`](crate::PatchConfig::sym_addrs). The kernel side indexes by slot
//! number only and never hardcodes concrete values.
//!
//! Total slot counts are expressed as standalone constants rather than a `Count` enum variant,
//! which would force every downstream `match` to add an unreachable invalid-slot branch and
//! allow callers to pass an out-of-range index legally.

/// Struct offset slot indices.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffsetSlot {
    /// `task_struct->cred`
    TaskCred = 0,
    /// `task_struct->real_cred`
    TaskRealCred = 1,
    /// `task_struct->start_time`
    TaskStartTime = 2,
    /// `task_struct->comm`
    TaskComm = 3,
    /// `cred->uid`
    CredUid = 4,
    /// `cred->cap_effective`
    CredCapEff = 5,
    /// `cred->security`
    CredSecurity = 6,
    /// `file->f_op`
    FileFop = 7,
    /// `file->private_data`
    FilePriv = 8,
    /// `file_operations->unlocked_ioctl`
    FopUnlockedIoctl = 9,
    /// `file_operations->release`
    FopRelease = 10,
    /// `task_struct->seccomp.mode`
    TaskSeccompMode = 11,
    /// `task_struct->mm`
    TaskMm = 12,
    /// `task_struct->tgid`
    TaskTgid = 13,
    /// `file->f_cred`
    FileCred = 14,
    /// `file->f_security`
    FileSecurity = 15,
    /// `task_struct->fs`
    TaskFs = 16,
    /// `fs_struct->pwd`
    FsPwd = 17,
    /// `fs_struct->lock`
    FsLock = 18,
}

impl OffsetSlot {
    /// Slot index.
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// Total number of valid offset slots.
pub const OFFSET_SLOT_COUNT: usize = 19;

/// Kernel symbol slot indices.
///
/// Values are **RVAs relative to the kernel image base**, not absolute addresses (which are
/// randomized by KASLR). The reference base is the kernel image base (the same coordinate space
/// as `__ksymtab`'s `value_offset` / `kallsyms`), **not** the stub placement address: if M2
/// relocates the payload into the module area via `module_alloc` / `execmem_alloc`, the module
/// area and kernel `_text` have independent KASLR slides, so referencing relative to the stub
/// address would crash.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymSlot {
    /// `prepare_creds`
    PrepareCreds = 0,
    /// `commit_creds`
    CommitCreds = 1,
    /// `override_creds`
    OverrideCreds = 2,
    /// `revert_creds`
    RevertCreds = 3,
    /// `anon_inode_getfd`
    AnonInodeGetfd = 4,
    /// `get_random_bytes`
    GetRandomBytes = 5,
    /// `aarch64_insn_patch_text_nosync`
    PatchTextNosync = 6,
    /// `module_alloc`
    ModuleAlloc = 7,
    /// `init_cred`
    InitCred = 8,
    /// `selinux_blob_sizes`
    SelinuxBlobSizes = 9,
    /// `selinux_state`
    SelinuxState = 10,
    /// `ebitmap_set_bit`
    EbitmapSetBit = 11,
    /// `sidtab_search_entry`
    SidtabSearchEntry = 12,
    /// `avc_ss_reset`
    AvcSsReset = 13,
    /// `avc_denied`
    AvcDenied = 14,
    /// `filename_lookup`
    FilenameLookup = 15,
    /// `do_filp_open`
    DoFilpOpen = 16,
    /// `getname_kernel`
    GetnameKernel = 17,
    /// `putname`
    Putname = 18,
    /// `_raw_spin_lock`
    RawSpinLock = 19,
    /// `_raw_spin_unlock`
    RawSpinUnlock = 20,
    /// `security_context_str_to_sid`
    SecurityContextStrToSid = 21,
    /// `__arch_copy_from_user`
    ArchCopyFromUser = 22,
    /// `__arch_copy_to_user`
    ArchCopyToUser = 23,
    /// `module_blacklist`
    ModuleBlacklist = 24,
    /// `init_task`
    InitTask = 25,
    /// `file_path`
    FilePath = 26,
    /// `fget_raw`
    FgetRaw = 27,
    /// `fput`
    Fput = 28,
    /// `d_path`
    DPath = 29,
    /// `path_put`
    PathPut = 30,
    /// `path_get`
    PathGet = 31,
}

impl SymSlot {
    /// Slot index.
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// Total number of valid kernel symbol slots.
pub const SYM_SLOT_COUNT: usize = 32;

/// Human-readable names for offset slots, used by the offline engine for reports and self-check logs.
pub const SLOT_NAMES: [&str; OFFSET_SLOT_COUNT] = [
    "task_struct.cred",
    "task_struct.real_cred",
    "task_struct.start_time",
    "task_struct.comm",
    "cred.uid",
    "cred.cap_effective",
    "cred.security",
    "file.f_op",
    "file.private_data",
    "file_operations.unlocked_ioctl",
    "file_operations.release",
    "task_struct.seccomp.mode",
    "task_struct.mm",
    "task_struct.tgid",
    "file.f_cred",
    "file.f_security",
    "task_struct.fs",
    "fs_struct.pwd",
    "fs_struct.lock",
];

/// Human-readable names for symbol slots.
pub const SYM_NAMES: [&str; SYM_SLOT_COUNT] = [
    "prepare_creds",
    "commit_creds",
    "override_creds",
    "revert_creds",
    "anon_inode_getfd",
    "get_random_bytes",
    "aarch64_insn_patch_text_nosync",
    "module_alloc",
    "init_cred",
    "selinux_blob_sizes",
    "selinux_state",
    "ebitmap_set_bit",
    "sidtab_search_entry",
    "avc_ss_reset",
    "avc_denied",
    "filename_lookup",
    "do_filp_open",
    "getname_kernel",
    "putname",
    "_raw_spin_lock",
    "_raw_spin_unlock",
    "security_context_str_to_sid",
    "__arch_copy_from_user",
    "__arch_copy_to_user",
    "module_blacklist",
    "init_task",
    "file_path",
    "fget_raw",
    "fput",
    "d_path",
    "path_put",
    "path_get",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{OFF_SLOTS, SYM_SLOTS};

    #[test]
    fn slot_names_cover_every_variant() {
        assert_eq!(SLOT_NAMES.len(), OFFSET_SLOT_COUNT);
        assert_eq!(SYM_NAMES.len(), SYM_SLOT_COUNT);
        // The last variant's index must equal COUNT - 1; adding/removing variants fails here first.
        assert_eq!(OffsetSlot::FsLock.index(), OFFSET_SLOT_COUNT - 1);
        assert_eq!(SymSlot::PathGet.index(), SYM_SLOT_COUNT - 1);
    }

    #[test]
    fn table_sizes_fit_the_config_block() {
        assert!(SLOT_NAMES.len() <= OFF_SLOTS);
        assert!(SYM_NAMES.len() <= SYM_SLOTS);
    }
}
