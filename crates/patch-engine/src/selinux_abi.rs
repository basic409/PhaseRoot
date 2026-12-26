// SPDX-License-Identifier: GPL-2.0-only
//! SELinux kernel ABI detection for `avc_denied` and `security_context_str_to_sid`.
//!
//! Linux changed the SELinux ABI in 6.4 (removing the `struct selinux_state *` first argument
//! from both `avc_denied` and `security_context_str_to_sid`). Instead of assuming a single
//! kernel layout, the offline patcher inspects the target kernel's `avc_denied` prologue to
//! classify the kernel family and sets the corresponding runtime hook and config flag.

/// Prologue shape of the target kernel's `avc_denied` function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvcDeniedShape {
    /// Linux 6.4+ (e.g. 6.6) 8-arg fast path: `tbnz w6, #0, +0x24` followed by `mov w0, #-13; ret`.
    /// Patched with a single `b __stub_avc_denied` at `avc_denied + 0x24`.
    V64InlineDeny24,
    /// Linux 6.4+ 8-arg general entry hook: `tbnz w6, #0` appears within the first 16 instructions,
    /// regardless of `bti c` / `paciasp` prologue or branch offset.
    V64EntryHook,
    /// Linux 5.10 / 5.15 / 6.1 / 6.3 9-arg entry hook: `tbnz w7, #0` appears within the first
    /// 16 instructions (first argument is `struct selinux_state *`).
    V61EntryHook,
}

/// Detected SELinux kernel ABI for the target kernel image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelinuxKernelAbi {
    /// How `avc_denied` must be hooked in the patched kernel.
    pub avc_denied: AvcDeniedShape,
    /// Whether `security_context_str_to_sid` (and `avc_denied`) takes `&selinux_state` as
    /// argument 0 (true for Linux <= 6.3, false for Linux >= 6.4).
    pub takes_selinux_state: bool,
}

/// Detects the SELinux kernel ABI from the target kernel image at `avc_rva`.
pub fn detect_selinux_abi(plain: &[u8], avc_rva: usize) -> Result<SelinuxKernelAbi, String> {
    let rd_insn = |off: usize| -> Result<u32, String> {
        let b = plain
            .get(off..off + 4)
            .ok_or_else(|| format!("instruction offset 0x{off:x} is out of bounds"))?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let avc_head = rd_insn(avc_rva)?;
    if avc_head == 0x3700_0126 {
        if let (Ok(at24), Ok(at28)) = (rd_insn(avc_rva + 0x24), rd_insn(avc_rva + 0x28)) {
            if at24 == 0x1280_0180 && at28 == 0xD65F_03C0 {
                return Ok(SelinuxKernelAbi {
                    avc_denied: AvcDeniedShape::V64InlineDeny24,
                    takes_selinux_state: false,
                });
            }
        }
    }
    let mut has_tbnz_w7 = false;
    let mut has_tbnz_w6 = false;
    for i in 0..16usize {
        if let Ok(w) = rd_insn(avc_rva + i * 4) {
            // `tbnz/tbz w7, #0` (0x3700_0007 / 0x3600_0007) or `tst w7, #1` (`ands wzr, w7, #1` = 0x7200_00ff)
            if (w & 0xFEF8_001F) == 0x3600_0007 || w == 0x7200_00FF {
                has_tbnz_w7 = true;
                break;
            }
            // `tbnz/tbz w6, #0` (0x3700_0006 / 0x3600_0006) or `tst w6, #1` (`ands wzr, w6, #1` = 0x7200_00df)
            if (w & 0xFEF8_001F) == 0x3600_0006 || w == 0x7200_00DF {
                has_tbnz_w6 = true;
            }
        }
    }
    if has_tbnz_w7 {
        return Ok(SelinuxKernelAbi {
            avc_denied: AvcDeniedShape::V61EntryHook,
            takes_selinux_state: true,
        });
    }
    if has_tbnz_w6 {
        return Ok(SelinuxKernelAbi {
            avc_denied: AvcDeniedShape::V64EntryHook,
            takes_selinux_state: false,
        });
    }
    Err(format!(
        "unsupported avc_denied shape (head=0x{avc_head:08x}): neither 8-arg (w6) nor 9-arg (w7) matched"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(insns: &[u32]) -> Vec<u8> {
        let mut v = Vec::with_capacity(insns.len() * 4 + 0x40);
        v.resize(0x40, 0);
        for &i in insns {
            v.extend_from_slice(&i.to_le_bytes());
        }
        v
    }

    #[test]
    fn detects_v64_inline_deny24_fast_path() {
        let mut insns = vec![0u32; 12];
        insns[0] = 0x3700_0126;
        insns[9] = 0x1280_0180; // +0x24
        insns[10] = 0xD65F_03C0; // +0x28
        let img = put(&insns);
        let abi = detect_selinux_abi(&img, 0x40).unwrap();
        assert_eq!(abi.avc_denied, AvcDeniedShape::V64InlineDeny24);
        assert!(!abi.takes_selinux_state);
    }

    #[test]
    fn detects_v64_general_entry_hook_with_bti_and_offset() {
        let insns = vec![
            0xd503_245f, // bti c
            0xd503_233f, // paciasp
            0x3700_0126, // tbnz w6, #0, different offset
        ];
        let img = put(&insns);
        let abi = detect_selinux_abi(&img, 0x40).unwrap();
        assert_eq!(abi.avc_denied, AvcDeniedShape::V64EntryHook);
        assert!(!abi.takes_selinux_state);
    }

    #[test]
    fn detects_v61_nine_arg_entry_hook() {
        let insns = vec![0xd503_245f, 0x3700_0107]; // bti c; tbnz w7, #0
        let img = put(&insns);
        let abi = detect_selinux_abi(&img, 0x40).unwrap();
        assert_eq!(abi.avc_denied, AvcDeniedShape::V61EntryHook);
        assert!(abi.takes_selinux_state);
    }

    #[test]
    fn rejects_unknown_prologue() {
        let insns = vec![0xd503_201f; 16];
        let img = put(&insns);
        assert!(detect_selinux_abi(&img, 0x40).is_err());
    }

    #[test]
    fn detects_clang19_tbz_and_tst_forms() {
        let img_tbz = put(&[0xd503_245f, 0x3600_0106]); // bti c; tbz w6, #0
        let abi = detect_selinux_abi(&img_tbz, 0x40).unwrap();
        assert_eq!(abi.avc_denied, AvcDeniedShape::V64EntryHook);
        assert!(!abi.takes_selinux_state);

        let img_tst = put(&[0xd503_245f, 0x7200_00FF]); // bti c; tst w7, #1
        let abi = detect_selinux_abi(&img_tst, 0x40).unwrap();
        assert_eq!(abi.avc_denied, AvcDeniedShape::V61EntryHook);
        assert!(abi.takes_selinux_state);
    }
}
