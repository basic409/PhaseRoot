// SPDX-License-Identifier: GPL-2.0-only
//! Executable AArch64 instruction-level simulation tests for trampoline, callbacks, and `call_kernel`.
//!
//! Directly links the real `stub.elf` / `stub.bin` produced from
//! `target/aarch64-unknown-none-softfloat/release/libkernel_stub.a` and steps through
//! `__stub_slot`, `callback_unlocked_ioctl`, `callback_release`, and `call_kernel`
//! machine code on the host to verify stack balance, register save/restore, `x18` (SCS),
//! `DAIF` (IRQ masking), and `paciasp` replay ordering.

#![allow(clippy::needless_range_loop)]
#![allow(clippy::type_complexity)]

use std::collections::HashMap;
use std::path::Path;

use shared_abi::PatchConfig;

const MEM_BASE: u64 = 0x1000_0000;
const KERN_ALIAS_BASE: u64 = 0xFFFF_0000_0000_0000 | MEM_BASE;
const MEM_SIZE: usize = 128 * 1024;
const STACK_TOP: u64 = MEM_BASE + 0xE000;
const PT_REGS_ADDR: u64 = MEM_BASE + 0xC000;
const STUB_BASE: u64 = MEM_BASE + 0x1000;
const KERNEL_TARGET: u64 = MEM_BASE + 0xB000;
const RESUME_PC: u64 = MEM_BASE + 0xA008;
const ORIG_X30: u64 = MEM_BASE + 0x9000;

struct Cpu {
    x: [u64; 31],
    sp: u64,
    pc: u64,
    nzcv: u64,
    daif: u64,
    mem: Vec<u8>,
    paciasp_sp: Option<u64>,
}

impl Cpu {
    fn new(blob: &[u8]) -> Self {
        let mut mem = vec![0u8; MEM_SIZE];
        let off = (STUB_BASE - MEM_BASE) as usize;
        mem[off..off + blob.len()].copy_from_slice(blob);
        Self {
            x: [0; 31],
            sp: STACK_TOP,
            pc: STUB_BASE,
            nzcv: 0,
            daif: 0,
            mem,
            paciasp_sp: None,
        }
    }

    fn addr_off(addr: u64) -> usize {
        let base = if (addr >> 48) == 0xFFFF {
            KERN_ALIAS_BASE
        } else {
            MEM_BASE
        };
        (addr - base) as usize
    }

    fn rd8(&self, addr: u64) -> u8 {
        self.mem[Self::addr_off(addr)]
    }

    fn rd32(&self, addr: u64) -> u32 {
        let off = Self::addr_off(addr);
        u32::from_le_bytes(self.mem[off..off + 4].try_into().unwrap())
    }

    fn rd64(&self, addr: u64) -> u64 {
        let off = Self::addr_off(addr);
        u64::from_le_bytes(self.mem[off..off + 8].try_into().unwrap())
    }

    fn wr64(&mut self, addr: u64, val: u64) {
        let off = Self::addr_off(addr);
        self.mem[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    fn wr_bytes(&mut self, addr: u64, bytes: &[u8]) {
        let off = Self::addr_off(addr);
        self.mem[off..off + bytes.len()].copy_from_slice(bytes);
    }

    fn reg(&self, r: u32) -> u64 {
        if r == 31 {
            0
        } else {
            self.x[r as usize]
        }
    }

    fn set_reg(&mut self, r: u32, v: u64) {
        if r < 31 {
            self.x[r as usize] = v;
        }
    }

    fn step_until_exit<F>(&mut self, mut on_call: F) -> u64
    where
        F: FnMut(&mut Cpu, u64),
    {
        for _ in 0..512 {
            if self.pc == ORIG_X30 || self.pc == RESUME_PC {
                return self.pc;
            }
            let insn = self.rd32(self.pc);
            let next_pc = self.pc + 4;

            // NOP / BTI C / PACIASP
            if insn == 0xD503_201F || insn == 0xD503_245F {
                self.pc = next_pc;
                continue;
            }
            if insn == 0xD503_233F {
                self.paciasp_sp = Some(self.sp);
                self.pc = next_pc;
                continue;
            }

            // RET / RET xN
            if (insn & 0xFFFF_FC1F) == 0xD65F_0000 {
                let rn = (insn >> 5) & 0x1F;
                self.pc = self.reg(rn);
                if self.pc == ORIG_X30 || self.pc == RESUME_PC {
                    return self.pc;
                }
                continue;
            }

            // BL imm26
            if (insn & 0xFC00_0000) == 0x9400_0000 {
                let imm26 = sign_ext((insn & 0x03FF_FFFF) as u64, 26) << 2;
                let target = (self.pc as i64 + imm26) as u64;
                self.set_reg(30, next_pc);
                on_call(self, target);
                self.pc = self.reg(30);
                continue;
            }

            // B imm26
            if (insn & 0xFC00_0000) == 0x1400_0000 {
                let imm26 = sign_ext((insn & 0x03FF_FFFF) as u64, 26) << 2;
                self.pc = (self.pc as i64 + imm26) as u64;
                continue;
            }

            // TBZ / TBNZ
            if (insn & 0x7E00_0000) == 0x3600_0000 {
                let is_nz = ((insn >> 24) & 1) == 1;
                let b5 = ((insn >> 31) & 1) << 5;
                let b40 = (insn >> 19) & 0x1F;
                let bit = b5 | b40;
                let imm14 = sign_ext(((insn >> 5) & 0x3FFF) as u64, 14) << 2;
                let rt = insn & 0x1F;
                let bit_set = ((self.reg(rt) >> bit) & 1) != 0;
                let taken = if is_nz { bit_set } else { !bit_set };
                self.pc = if taken {
                    (self.pc as i64 + imm14) as u64
                } else {
                    next_pc
                };
                continue;
            }

            // B.cond
            if (insn & 0xFF00_0010) == 0x5400_0000 {
                let cond = insn & 0xF;
                let imm19 = sign_ext(((insn >> 5) & 0x7_FFFF) as u64, 19) << 2;
                let z = (self.nzcv >> 30) & 1 == 1;
                let c = (self.nzcv >> 29) & 1 == 1;
                let taken = match cond {
                    0 => z,       // EQ
                    1 => !z,      // NE
                    2 => c,       // CS / HS
                    3 => !c,      // CC / LO
                    8 => c && !z, // HI
                    9 => !c || z, // LS
                    _ => panic!("unimplemented B.cond={cond}"),
                };
                self.pc = if taken {
                    (self.pc as i64 + imm19) as u64
                } else {
                    next_pc
                };
                continue;
            }

            // BLR xN
            if (insn & 0xFFFF_FC1F) == 0xD63F_0000 {
                let rn = (insn >> 5) & 0x1F;
                let target = self.reg(rn);
                self.set_reg(30, next_pc);
                on_call(self, target);
                self.pc = self.reg(30);
                continue;
            }

            // CBZ / CBNZ (32-bit and 64-bit): bit 31 selects width
            if (insn & 0x7E00_0000) == 0x3400_0000 {
                let sf = (insn >> 31) & 1;
                let is_nz = ((insn >> 24) & 1) == 1;
                let imm19 = sign_ext(((insn >> 5) & 0x7_FFFF) as u64, 19) << 2;
                let rt = insn & 0x1F;
                let v = if sf == 1 {
                    self.reg(rt)
                } else {
                    self.reg(rt) & 0xFFFF_FFFF
                };
                let taken = if is_nz { v != 0 } else { v == 0 };
                self.pc = if taken {
                    (self.pc as i64 + imm19) as u64
                } else {
                    next_pc
                };
                continue;
            }

            // ADR / ADRP
            if (insn & 0x1F00_0000) == 0x1000_0000 {
                let is_adrp = (insn >> 31) == 1;
                let rd = insn & 0x1F;
                let immhi = ((insn >> 5) & 0x7_FFFF) as u64;
                let immlo = ((insn >> 29) & 0x3) as u64;
                let imm21 = (immhi << 2) | immlo;
                let simm = sign_ext(imm21, 21);
                let val = if is_adrp {
                    ((self.pc & !0xFFF) as i64 + (simm << 12)) as u64
                } else {
                    (self.pc as i64 + simm) as u64
                };
                self.set_reg(rd, val);
                self.pc = next_pc;
                continue;
            }

            // ADD / SUB immediate (32-bit and 64-bit, S=0)
            if (insn & 0x7F00_0000) == 0x1100_0000 || (insn & 0x7F00_0000) == 0x5100_0000 {
                let sf = (insn >> 31) & 1;
                let is_sub = (insn >> 30) & 1 == 1;
                let sh = ((insn >> 22) & 1) * 12;
                let imm12 = (((insn >> 10) & 0xFFF) as u64) << sh;
                let rn = (insn >> 5) & 0x1F;
                let rd = insn & 0x1F;
                let base = if rn == 31 { self.sp } else { self.reg(rn) };
                let res = if sf == 1 {
                    if is_sub {
                        base.wrapping_sub(imm12)
                    } else {
                        base.wrapping_add(imm12)
                    }
                } else {
                    let b32 = base as u32;
                    let i32v = imm12 as u32;
                    u64::from(if is_sub {
                        b32.wrapping_sub(i32v)
                    } else {
                        b32.wrapping_add(i32v)
                    })
                };
                if rd == 31 {
                    self.sp = res;
                } else {
                    self.set_reg(rd, res);
                }
                self.pc = next_pc;
                continue;
            }

            // MOV (ORR Xd, XZR, Xm) / MOV (ORR Wd, WZR, Wm)
            if (insn & 0xFFE0_FFE0) == 0xAA00_03E0 {
                let rm = (insn >> 16) & 0x1F;
                let rd = insn & 0x1F;
                self.set_reg(rd, self.reg(rm));
                self.pc = next_pc;
                continue;
            }
            if (insn & 0xFFE0_FFE0) == 0x2A00_03E0 {
                let rm = (insn >> 16) & 0x1F;
                let rd = insn & 0x1F;
                self.set_reg(rd, self.reg(rm) & 0xFFFF_FFFF);
                self.pc = next_pc;
                continue;
            }

            // MOVZ Wd, #imm16, lsl #(hw*16) (e.g., mov w13, #4096)
            if (insn & 0xFF80_0000) == 0x5280_0000 {
                let hw = ((insn >> 21) & 0x3) * 16;
                let imm16 = ((insn >> 5) & 0xFFFF) as u64;
                let rd = insn & 0x1F;
                self.set_reg(rd, imm16 << hw);
                self.pc = next_pc;
                continue;
            }

            // LDRB Wt, [Xn], #1 (post-index, unsigned immediate 1)
            if (insn & 0xFFE0_0C00) == 0x3840_0400 {
                let rn = (insn >> 5) & 0x1F;
                let rt = insn & 0x1F;
                let base = if rn == 31 { self.sp } else { self.reg(rn) };
                let val = self.rd8(base);
                self.set_reg(rt, u64::from(val));
                let new_base = base.wrapping_add(1);
                if rn == 31 {
                    self.sp = new_base;
                } else {
                    self.set_reg(rn, new_base);
                }
                self.pc = next_pc;
                continue;
            }

            // MOVN Wd, #imm16, lsl #(hw*16) (e.g., mov w0, #-13)
            if (insn & 0xFF80_0000) == 0x1280_0000 {
                let hw = ((insn >> 21) & 0x3) * 16;
                let imm16 = (insn >> 5) & 0xFFFF;
                let rd = insn & 0x1F;
                let val = !(imm16 << hw);
                self.set_reg(rd, u64::from(val));
                self.pc = next_pc;
                continue;
            }

            // ADDS / SUBS immediate (CMN / CMP, sf = 0 or 1, S = 1)
            if (insn & 0x7F00_0000) == 0x3100_0000 || (insn & 0x7F00_0000) == 0x7100_0000 {
                let sf = (insn >> 31) & 1;
                let is_sub = (insn >> 30) & 1 == 1;
                let sh = ((insn >> 22) & 1) * 12;
                let imm12 = (((insn >> 10) & 0xFFF) as u64) << sh;
                let rn = (insn >> 5) & 0x1F;
                let rd = insn & 0x1F;
                let lhs = if rn == 31 { self.sp } else { self.reg(rn) };
                if sf == 1 {
                    let (res, c, v) = if is_sub {
                        let (r, borrow) = lhs.overflowing_sub(imm12);
                        let ov = ((lhs as i64).overflowing_sub(imm12 as i64)).1;
                        (r, !borrow, ov)
                    } else {
                        let (r, carry) = lhs.overflowing_add(imm12);
                        let ov = ((lhs as i64).overflowing_add(imm12 as i64)).1;
                        (r, carry, ov)
                    };
                    let n = (res >> 63) & 1;
                    let z = u64::from(res == 0);
                    self.nzcv = (n << 31) | (z << 30) | (u64::from(c) << 29) | (u64::from(v) << 28);
                    if rd != 31 {
                        self.set_reg(rd, res);
                    }
                } else {
                    let lhs32 = lhs as u32;
                    let rhs32 = imm12 as u32;
                    let (res, c, v) = if is_sub {
                        let (r, borrow) = lhs32.overflowing_sub(rhs32);
                        let ov = ((lhs32 as i32).overflowing_sub(rhs32 as i32)).1;
                        (r, !borrow, ov)
                    } else {
                        let (r, carry) = lhs32.overflowing_add(rhs32);
                        let ov = ((lhs32 as i32).overflowing_add(rhs32 as i32)).1;
                        (r, carry, ov)
                    };
                    let n = u64::from((res >> 31) & 1);
                    let z = u64::from(res == 0);
                    self.nzcv = (n << 31) | (z << 30) | (u64::from(c) << 29) | (u64::from(v) << 28);
                    if rd != 31 {
                        self.set_reg(rd, u64::from(res));
                    }
                }
                self.pc = next_pc;
                continue;
            }

            // AND Wd, Wn, #imm (32-bit logical immediate; supports contiguous masks with immr == 0)
            if (insn & 0xFF80_0000) == 0x1200_0000 {
                let immr = (insn >> 16) & 0x3F;
                let imms = (insn >> 10) & 0x3F;
                let rn = (insn >> 5) & 0x1F;
                let rd = insn & 0x1F;
                if immr == 0 && imms < 32 {
                    let mask = if imms == 31 {
                        u32::MAX
                    } else {
                        (1u32 << (imms + 1)) - 1
                    };
                    let lhs = self.reg(rn) as u32;
                    self.set_reg(rd, u64::from(lhs & mask));
                    self.pc = next_pc;
                    continue;
                }
            }

            // ORN Wd, Wn, Wm (covers MVN Wd, Wm when Rn == 31)
            if (insn & 0xFFE0_FC00) == 0x2A20_0000 {
                let rm = (insn >> 16) & 0x1F;
                let rn = (insn >> 5) & 0x1F;
                let rd = insn & 0x1F;
                let lhs = if rn == 31 { 0 } else { self.reg(rn) as u32 };
                let rhs = if rm == 31 { 0 } else { self.reg(rm) as u32 };
                self.set_reg(rd, u64::from(lhs | !rhs));
                self.pc = next_pc;
                continue;
            }

            // UBFM Wd, Wn, #immr, #imms (covers LSR and UBFX)
            if (insn & 0xFFC0_0000) == 0x5300_0000 {
                let immr = (insn >> 16) & 0x3F;
                let imms = (insn >> 10) & 0x3F;
                let rn = (insn >> 5) & 0x1F;
                let rd = insn & 0x1F;
                if imms >= immr && imms < 32 {
                    let width = imms - immr + 1;
                    let mask = if width == 32 {
                        u32::MAX
                    } else {
                        (1u32 << width) - 1
                    };
                    let val = (self.reg(rn) as u32).wrapping_shr(immr) & mask;
                    self.set_reg(rd, u64::from(val));
                    self.pc = next_pc;
                    continue;
                }
            }

            // LDRB Wt, [Xn, #uimm12]
            if (insn & 0xFFC0_0000) == 0x3940_0000 {
                let imm12 = ((insn >> 10) & 0xFFF) as u64;
                let rn = (insn >> 5) & 0x1F;
                let rt = insn & 0x1F;
                let base = if rn == 31 { self.sp } else { self.reg(rn) };
                let val = self.rd8(base + imm12);
                self.set_reg(rt, u64::from(val));
                self.pc = next_pc;
                continue;
            }

            // EOR Xd, Xn, Xm (shifted register, shift=0)
            if (insn & 0xFFE0_FC00) == 0xCA00_0000 {
                let rm = (insn >> 16) & 0x1F;
                let rn = (insn >> 5) & 0x1F;
                let rd = insn & 0x1F;
                self.set_reg(rd, self.reg(rn) ^ self.reg(rm));
                self.pc = next_pc;
                continue;
            }

            // LDR Wt, [Xn, #uimm12*4] (32-bit unsigned offset)
            if (insn & 0xFFC0_0000) == 0xB940_0000 {
                let imm12 = ((insn >> 10) & 0xFFF) as u64;
                let rn = (insn >> 5) & 0x1F;
                let rt = insn & 0x1F;
                let base = if rn == 31 { self.sp } else { self.reg(rn) };
                let val = self.rd32(base + imm12 * 4);
                self.set_reg(rt, u64::from(val));
                self.pc = next_pc;
                continue;
            }

            // LDR Xt, [Xn, #uimm12*8] (64-bit unsigned offset)
            if (insn & 0xFFC0_0000) == 0xF940_0000 {
                let imm12 = ((insn >> 10) & 0xFFF) as u64;
                let rn = (insn >> 5) & 0x1F;
                let rt = insn & 0x1F;
                let base = if rn == 31 { self.sp } else { self.reg(rn) };
                let val = self.rd64(base + imm12 * 8);
                self.set_reg(rt, val);
                self.pc = next_pc;
                continue;
            }

            // LDUR Xt, [Xn, #simm9]
            if (insn & 0xFFE0_0C00) == 0xF840_0000 {
                let simm9 = sign_ext(((insn >> 12) & 0x1FF) as u64, 9);
                let rn = (insn >> 5) & 0x1F;
                let rt = insn & 0x1F;
                let base = if rn == 31 { self.sp } else { self.reg(rn) };
                let val = self.rd64((base as i64 + simm9) as u64);
                self.set_reg(rt, val);
                self.pc = next_pc;
                continue;
            }

            // LDR Xt, [Xn], #simm9 (post-index)
            if (insn & 0xFFE0_0C00) == 0xF840_0400 {
                let simm9 = sign_ext(((insn >> 12) & 0x1FF) as u64, 9);
                let rn = (insn >> 5) & 0x1F;
                let rt = insn & 0x1F;
                let base = if rn == 31 { self.sp } else { self.reg(rn) };
                let val = self.rd64(base);
                self.set_reg(rt, val);
                let new_base = (base as i64 + simm9) as u64;
                if rn == 31 {
                    self.sp = new_base;
                } else {
                    self.set_reg(rn, new_base);
                }
                self.pc = next_pc;
                continue;
            }

            // STR Xt, [Xn, #simm9]! (pre-index)
            if (insn & 0xFFE0_0C00) == 0xF800_0C00 {
                let simm9 = sign_ext(((insn >> 12) & 0x1FF) as u64, 9);
                let rn = (insn >> 5) & 0x1F;
                let rt = insn & 0x1F;
                let base = if rn == 31 { self.sp } else { self.reg(rn) };
                let addr = (base as i64 + simm9) as u64;
                self.wr64(addr, self.reg(rt));
                if rn == 31 {
                    self.sp = addr;
                } else {
                    self.set_reg(rn, addr);
                }
                self.pc = next_pc;
                continue;
            }

            // STP Xt1, Xt2, [Xn, #simm7*8]! (pre-index) or [Xn, #simm7*8] (signed offset)
            if (insn & 0xFFC0_0000) == 0xA980_0000 || (insn & 0xFFC0_0000) == 0xA900_0000 {
                let pre = (insn & 0xFFC0_0000) == 0xA980_0000;
                let simm7 = sign_ext(((insn >> 15) & 0x7F) as u64, 7) * 8;
                let rt2 = (insn >> 10) & 0x1F;
                let rn = (insn >> 5) & 0x1F;
                let rt1 = insn & 0x1F;
                let base = if rn == 31 { self.sp } else { self.reg(rn) };
                let addr = (base as i64 + simm7) as u64;
                self.wr64(addr, self.reg(rt1));
                self.wr64(addr + 8, self.reg(rt2));
                if pre {
                    if rn == 31 {
                        self.sp = addr;
                    } else {
                        self.set_reg(rn, addr);
                    }
                }
                self.pc = next_pc;
                continue;
            }

            // LDP Xt1, Xt2, [Xn], #simm7*8 (post-index)
            if (insn & 0xFFC0_0000) == 0xA8C0_0000 {
                let simm7 = sign_ext(((insn >> 15) & 0x7F) as u64, 7) * 8;
                let rt2 = (insn >> 10) & 0x1F;
                let rn = (insn >> 5) & 0x1F;
                let rt1 = insn & 0x1F;
                let base = if rn == 31 { self.sp } else { self.reg(rn) };
                let v1 = self.rd64(base);
                let v2 = self.rd64(base + 8);
                self.set_reg(rt1, v1);
                self.set_reg(rt2, v2);
                let new_base = (base as i64 + simm7) as u64;
                if rn == 31 {
                    self.sp = new_base;
                } else {
                    self.set_reg(rn, new_base);
                }
                self.pc = next_pc;
                continue;
            }

            // MRS Xt, NZCV (0xD53B_4200) / DAIF (0xD53B_4220)
            if (insn & 0xFFFF_FFE0) == 0xD53B_4200 {
                let rt = insn & 0x1F;
                self.set_reg(rt, self.nzcv);
                self.pc = next_pc;
                continue;
            }
            if (insn & 0xFFFF_FFE0) == 0xD53B_4220 {
                let rt = insn & 0x1F;
                self.set_reg(rt, self.daif);
                self.pc = next_pc;
                continue;
            }

            // MSR NZCV, Xt (0xD51B_4200) / DAIF, Xt (0xD51B_4220)
            if (insn & 0xFFFF_FFE0) == 0xD51B_4200 {
                let rt = insn & 0x1F;
                self.nzcv = self.reg(rt);
                self.pc = next_pc;
                continue;
            }
            if (insn & 0xFFFF_FFE0) == 0xD51B_4220 {
                let rt = insn & 0x1F;
                self.daif = self.reg(rt);
                self.pc = next_pc;
                continue;
            }

            // MSR DAIFSet, #imm4 (0xD503_40DF | (imm << 8)) / DAIFClr, #imm4 (0xD503_40FF | (imm << 8))
            if (insn & 0xFFFF_F0FF) == 0xD503_40DF {
                let imm4 = ((insn >> 8) & 0xF) as u64;
                self.daif |= imm4 << 6;
                self.pc = next_pc;
                continue;
            }
            if (insn & 0xFFFF_F0FF) == 0xD503_40FF {
                let imm4 = ((insn >> 8) & 0xF) as u64;
                self.daif &= !(imm4 << 6);
                self.pc = next_pc;
                continue;
            }

            // UBFM Wd, Wn, #immr, #imms (covers LSL/LSR/UBFX on 32-bit regs)
            if (insn & 0xFFC0_0000) == 0x5300_0000 {
                let immr = (insn >> 16) & 0x3F;
                let imms = (insn >> 10) & 0x3F;
                let rn = (insn >> 5) & 0x1F;
                let rd = insn & 0x1F;
                let src = self.reg(rn) as u32;
                let out = if imms >= immr {
                    let width = imms - immr + 1;
                    let mask = if width == 32 {
                        u32::MAX
                    } else {
                        (1u32 << width) - 1
                    };
                    (src >> immr) & mask
                } else {
                    let sh = 32 - immr;
                    src.wrapping_shl(sh)
                };
                self.set_reg(rd, out as u64);
                self.pc = next_pc;
                continue;
            }

            // MOVN Xd/Wd, #imm16, LSL #hw (used for negative errno constants like #-3 / #-22)
            if (insn & 0xFF80_0000) == 0x9280_0000 || (insn & 0xFF80_0000) == 0x1280_0000 {
                let sf = (insn >> 31) & 1;
                let hw = ((insn >> 21) & 3) * 16;
                let imm16 = ((insn >> 5) & 0xFFFF) as u64;
                let rd = insn & 0x1F;
                let val = !(imm16 << hw);
                self.set_reg(rd, if sf == 1 { val } else { val as u32 as u64 });
                self.pc = next_pc;
                continue;
            }

            // MOVZ Xd/Wd, #imm16, LSL #hw
            if (insn & 0xFF80_0000) == 0xD280_0000 || (insn & 0xFF80_0000) == 0x5280_0000 {
                let sf = (insn >> 31) & 1;
                let hw = ((insn >> 21) & 3) * 16;
                let imm16 = ((insn >> 5) & 0xFFFF) as u64;
                let rd = insn & 0x1F;
                let val = imm16 << hw;
                self.set_reg(rd, if sf == 1 { val } else { val as u32 as u64 });
                self.pc = next_pc;
                continue;
            }

            // MOVK Xd/Wd, #imm16, LSL #hw
            if (insn & 0xFF80_0000) == 0xF280_0000 || (insn & 0xFF80_0000) == 0x7280_0000 {
                let sf = (insn >> 31) & 1;
                let hw = ((insn >> 21) & 3) * 16;
                let imm16 = ((insn >> 5) & 0xFFFF) as u64;
                let rd = insn & 0x1F;
                let mask = !(0xFFFFu64 << hw);
                let val = (self.reg(rd) & mask) | (imm16 << hw);
                self.set_reg(rd, if sf == 1 { val } else { val as u32 as u64 });
                self.pc = next_pc;
                continue;
            }

            // ORR Wd, Wn, Wm (unshifted register)
            if (insn & 0xFFE0_FC00) == 0x2A00_0000 {
                let rm = (insn >> 16) & 0x1F;
                let rn = (insn >> 5) & 0x1F;
                let rd = insn & 0x1F;
                let out = (self.reg(rn) as u32) | (self.reg(rm) as u32);
                self.set_reg(rd, out as u64);
                self.pc = next_pc;
                continue;
            }

            // CMP Xn, Xm (SUBS XZR, Xn, Xm) / CMP Wn, Wm (SUBS WZR, Wn, Wm)
            if (insn & 0xFFE0_FC1F) == 0xEB00_001F || (insn & 0xFFE0_FC1F) == 0x6B00_001F {
                let sf = (insn >> 31) & 1;
                let rm = (insn >> 16) & 0x1F;
                let rn = (insn >> 5) & 0x1F;
                let lhs = self.reg(rn);
                let rhs = self.reg(rm);
                if sf == 1 {
                    let (res, borrow) = lhs.overflowing_sub(rhs);
                    let n = (res >> 63) & 1;
                    let z = u64::from(res == 0);
                    self.nzcv = (n << 31) | (z << 30) | (u64::from(!borrow) << 29);
                } else {
                    let l32 = lhs as u32;
                    let r32 = rhs as u32;
                    let (res, borrow) = l32.overflowing_sub(r32);
                    let n = u64::from((res >> 31) & 1);
                    let z = u64::from(res == 0);
                    self.nzcv = (n << 31) | (z << 30) | (u64::from(!borrow) << 29);
                }
                self.pc = next_pc;
                continue;
            }

            // CBZ / CBNZ Xt (64-bit)
            if (insn & 0x7F00_0000) == 0x3400_0000 {
                let sf = (insn >> 31) & 1;
                let op = (insn >> 24) & 1;
                let imm19 = sign_ext(((insn >> 5) & 0x7FFFF) as u64, 19) * 4;
                let rt = insn & 0x1F;
                let val = self.reg(rt);
                let zero = if sf == 1 { val == 0 } else { (val as u32) == 0 };
                let take = if op == 0 { zero } else { !zero };
                self.pc = if take {
                    (self.pc as i64 + imm19) as u64
                } else {
                    next_pc
                };
                continue;
            }

            panic!(
                "unimplemented AArch64 instruction: 0x{insn:08x} @ pc=0x{:x}",
                self.pc
            );
        }
        panic!("emulation exceeded the step limit");
    }
}

fn sign_ext(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

fn elf64_symbols(elf: &[u8]) -> HashMap<String, u64> {
    let rd16 = |o: usize| u16::from_le_bytes(elf[o..o + 2].try_into().unwrap());
    let rd32 = |o: usize| u32::from_le_bytes(elf[o..o + 4].try_into().unwrap());
    let rd64 = |o: usize| u64::from_le_bytes(elf[o..o + 8].try_into().unwrap());
    assert_eq!(&elf[0..4], b"\x7fELF");
    let shoff = rd64(0x28) as usize;
    let shentsize = rd16(0x3a) as usize;
    let shnum = rd16(0x3c) as usize;

    let mut syms = HashMap::new();
    for i in 0..shnum {
        let sh = shoff + i * shentsize;
        let sh_type = rd32(sh + 4);
        if sh_type == 2 {
            // SHT_SYMTAB
            let sym_off = rd64(sh + 24) as usize;
            let sym_size = rd64(sh + 32) as usize;
            let str_idx = rd32(sh + 40) as usize;
            let entsize = rd64(sh + 56) as usize;
            let str_sh = shoff + str_idx * shentsize;
            let str_off = rd64(str_sh + 24) as usize;
            let str_size = rd64(str_sh + 32) as usize;
            let strtab = &elf[str_off..str_off + str_size];

            let mut off = sym_off;
            while off + entsize <= sym_off + sym_size {
                let st_name = rd32(off) as usize;
                let st_value = rd64(off + 8);
                if st_name < strtab.len() {
                    let end = strtab[st_name..].iter().position(|&b| b == 0).unwrap_or(0);
                    if let Ok(name) = std::str::from_utf8(&strtab[st_name..st_name + end]) {
                        if !name.is_empty() {
                            syms.insert(name.to_string(), STUB_BASE + st_value);
                        }
                    }
                }
                off += entsize;
            }
        }
    }
    syms
}

fn load_stub_and_syms() -> Option<(Vec<u8>, HashMap<String, u64>)> {
    static CACHED: std::sync::OnceLock<Option<(Vec<u8>, HashMap<String, u64>)>> =
        std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
            let audit_elf = manifest.join("../../target/stub-audit/stub.elf");
            let audit_bin = manifest.join("../../target/stub-audit/stub.bin");
            let (mut blob, elf) = if audit_elf.is_file() && audit_bin.is_file() {
                (std::fs::read(&audit_bin).expect("read stub.bin"), audit_elf)
            } else {
                let lib = manifest
                    .join("../../target/aarch64-unknown-none-softfloat/release/libkernel_stub.a");
                if !lib.is_file() {
                    eprintln!("skipping trampoline_sim: {} does not exist", lib.display());
                    return None;
                }
                let link = manifest.join("../kernel-stub/link.ld");
                let work = manifest.join("../../target/trampoline-sim-work");
                let b = patch_engine::build_blob(&lib, &link, &work).expect("build_blob");
                (b, work.join("stub.elf"))
            };
            // Write a typical prologue (`paciasp` + `sub sp, sp, #0x40`) into the replay slot.
            patch_engine::blob::write_replay_slot(&mut blob, [0xD503_233F, 0xD101_03FF])
                .expect("replay");
            let elf_bytes = std::fs::read(&elf).expect("read stub.elf");
            let syms = elf64_symbols(&elf_bytes);
            Some((blob, syms))
        })
        .clone()
}

fn write_test_config(blob: &mut [u8], key: u64) {
    let slot = patch_engine::inject::find_config_slot(blob).expect("config slot");
    let mut cfg = PatchConfig::placeholder();
    cfg.fast_fail_key = key;
    cfg.seal();
    blob[slot..slot + shared_abi::config::SIZE].copy_from_slice(&cfg.to_bytes());
}

fn seed_regs(cpu: &mut Cpu, token: u64) {
    for i in 0..31 {
        cpu.x[i] = 0x1111_0000_0000_0000 + i as u64;
    }
    cpu.x[0] = PT_REGS_ADDR;
    cpu.x[10] = RESUME_PC;
    cpu.x[18] = 0xDEAD_BEEF_1818_1818;
    cpu.x[29] = STACK_TOP + 0x100;
    cpu.x[30] = ORIG_X30;
    cpu.nzcv = 0x6000_0000;
    cpu.daif = 0x0;
    cpu.wr64(PT_REGS_ADDR, token);
}

#[test]
fn trampoline_miss_touches_no_stack_and_replays_paciasp_at_entry_sp() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    write_test_config(&mut blob, 0xCAFE_BABE_1234_5678);
    let mut cpu = Cpu::new(&blob);
    seed_regs(&mut cpu, 0xBAD0_0000_0000_0001);
    cpu.pc = syms["__stub_slot"];

    let exit_pc = cpu.step_until_exit(|_, target| panic!("a miss must not call 0x{target:x}"));
    assert_eq!(exit_pc, RESUME_PC);
    assert_eq!(cpu.paciasp_sp, Some(STACK_TOP));
    assert_eq!(cpu.sp, STACK_TOP - 0x40);
    assert_eq!(cpu.x[0], PT_REGS_ADDR);
    assert_eq!(cpu.x[18], 0xDEAD_BEEF_1818_1818);
    assert_eq!(cpu.x[29], STACK_TOP + 0x100);
    assert_eq!(cpu.x[30], ORIG_X30);
    assert_eq!(cpu.daif, 0);
}

#[test]
fn trampoline_zero_key_never_hits_even_with_zero_token() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    write_test_config(&mut blob, 0);
    let mut cpu = Cpu::new(&blob);
    seed_regs(&mut cpu, 0);
    cpu.pc = syms["__stub_slot"];

    let exit_pc =
        cpu.step_until_exit(|_, target| panic!("fast_fail_key==0 must not hit 0x{target:x}"));
    assert_eq!(exit_pc, RESUME_PC);
    assert_eq!(cpu.paciasp_sp, Some(STACK_TOP));
    assert_eq!(cpu.sp, STACK_TOP - 0x40);
}

#[test]
fn trampoline_hit_takeover_preserves_all_registers_daif_x18_and_sp() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    let key = 0xCAFE_BABE_1234_5678;
    write_test_config(&mut blob, key);
    let mut cpu = Cpu::new(&blob);
    seed_regs(&mut cpu, key);
    cpu.pc = syms["__stub_slot"];
    let stub_hit_addr = syms["stub_hit"];

    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, stub_hit_addr);
        assert_ne!(
            c.daif & 0x80,
            0,
            "IRQs must be masked while inside stub_hit"
        );
        assert_eq!(c.sp % 16, 0);
        assert_eq!(c.rd64(c.x[29]), STACK_TOP + 0x100);
        assert_eq!(c.rd64(c.x[29] + 8), ORIG_X30);
        assert_eq!(c.x[0], RESUME_PC);
        assert_eq!(c.x[1], PT_REGS_ADDR);
        assert_eq!(c.x[2], key);
        assert_eq!(c.x[3], 0xDEAD_BEEF_1818_1818);
        for r in 2..=18 {
            c.x[r] = 0xBAD0_0000 + r as u64;
        }
        c.nzcv = 0xF000_0000;
        c.x[0] = 0x42;
        c.x[1] = 1;
    });

    assert_eq!(exit_pc, ORIG_X30);
    assert_eq!(cpu.paciasp_sp, None);
    assert_eq!(cpu.sp, STACK_TOP);
    assert_eq!(cpu.x[0], 0x42);
    for i in 1..31 {
        if i == 16 || i == 17 {
            continue;
        }
        let expected = match i {
            10 => RESUME_PC,
            18 => 0xDEAD_BEEF_1818_1818,
            29 => STACK_TOP + 0x100,
            30 => ORIG_X30,
            _ => 0x1111_0000_0000_0000 + i as u64,
        };
        assert_eq!(cpu.x[i], expected, "x{i} was not restored");
    }
    assert_eq!(cpu.nzcv, 0x6000_0000);
    assert_eq!(cpu.daif, 0);
}

#[test]
fn trampoline_hit_no_takeover_restores_pt_regs_and_replays_paciasp() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    let key = 0xCAFE_BABE_1234_5678;
    write_test_config(&mut blob, key);
    let mut cpu = Cpu::new(&blob);
    seed_regs(&mut cpu, key);
    cpu.pc = syms["__stub_slot"];
    let stub_hit_addr = syms["stub_hit"];

    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, stub_hit_addr);
        for r in 2..=18 {
            c.x[r] = 0xBAD0_0000 + r as u64;
        }
        c.x[0] = 0;
        c.x[1] = 0;
    });

    assert_eq!(exit_pc, RESUME_PC);
    assert_eq!(cpu.paciasp_sp, Some(STACK_TOP));
    assert_eq!(cpu.sp, STACK_TOP - 0x40);
    assert_eq!(cpu.x[0], PT_REGS_ADDR);
    assert_eq!(cpu.x[18], 0xDEAD_BEEF_1818_1818);
    assert_eq!(cpu.x[29], STACK_TOP + 0x100);
    assert_eq!(cpu.x[30], ORIG_X30);
    assert_eq!(cpu.daif, 0);
}

#[test]
fn call_kernel_restores_x18_unmasks_irq_and_restores_daif_symmetrically() {
    let Some((blob, syms)) = load_stub_and_syms() else {
        return;
    };
    for entry_daif in [0x80u64, 0x00u64] {
        let mut cpu = Cpu::new(&blob);
        cpu.daif = entry_daif;
        cpu.x[0] = KERNEL_TARGET;
        cpu.x[1] = 0x1818_AAAA_BBBB_CCCC;
        cpu.x[2] = 10;
        cpu.x[3] = 20;
        cpu.x[4] = 30;
        cpu.x[5] = 40;
        cpu.x[18] = 0xDEAD_0000;
        cpu.x[29] = STACK_TOP + 0x80;
        cpu.x[30] = ORIG_X30;
        cpu.pc = syms["call_kernel"];

        let exit_pc = cpu.step_until_exit(|c, target| {
            assert_eq!(target, KERNEL_TARGET);
            assert_eq!(c.x[18], 0x1818_AAAA_BBBB_CCCC);
            assert_eq!(
                c.daif & 0x80,
                0,
                "IRQs must be enabled when calling a kernel function"
            );
            assert_eq!((c.x[0], c.x[1], c.x[2], c.x[3]), (10, 20, 30, 40));
            c.x[0] = 7;
        });

        assert_eq!(exit_pc, ORIG_X30);
        assert_eq!(cpu.x[0], 7);
        assert_eq!(cpu.sp, STACK_TOP);
        assert_eq!(cpu.x[29], STACK_TOP + 0x80);
        assert_eq!(cpu.x[30], ORIG_X30);
        assert_eq!(
            cpu.daif, entry_daif,
            "DAIF must be symmetric with the entry value"
        );
    }
}

#[test]
fn callbacks_mask_irq_preserve_x18_and_frame_record() {
    let Some((blob, syms)) = load_stub_and_syms() else {
        return;
    };
    for (entry_sym, body_sym) in [
        ("callback_unlocked_ioctl", "cb_unlocked_ioctl"),
        ("callback_release", "cb_release"),
    ] {
        let mut cpu = Cpu::new(&blob);
        cpu.daif = 0x0;
        cpu.x[0] = 0x1234;
        cpu.x[1] = 0x4B01;
        cpu.x[2] = 0;
        cpu.x[18] = 0xCAFE_1818_0000_0001;
        cpu.x[29] = STACK_TOP + 0x80;
        cpu.x[30] = ORIG_X30;
        cpu.pc = syms[entry_sym];
        let body = syms[body_sym];

        let exit_pc = cpu.step_until_exit(|c, target| {
            assert_eq!(target, body);
            assert_ne!(
                c.daif & 0x80,
                0,
                "IRQs must be masked while inside {entry_sym}"
            );
            if entry_sym == "callback_unlocked_ioctl" {
                assert_eq!(
                    c.x[3], 0xCAFE_1818_0000_0001,
                    "saved_x18 was not passed through"
                );
            }
            assert_eq!(c.rd64(c.x[29]), STACK_TOP + 0x80);
            assert_eq!(c.rd64(c.x[29] + 8), ORIG_X30);
            for r in 1..=18 {
                c.x[r] = 0xBAD0 + r as u64;
            }
            c.x[0] = 99;
        });

        assert_eq!(exit_pc, ORIG_X30);
        assert_eq!(cpu.x[0], 99);
        assert_eq!(cpu.sp, STACK_TOP);
        assert_eq!(cpu.x[18], 0xCAFE_1818_0000_0001);
        assert_eq!(cpu.x[29], STACK_TOP + 0x80);
        assert_eq!(cpu.x[30], ORIG_X30);
        assert_eq!(cpu.daif, 0);
    }
}

#[test]
fn call_kernel5_forwards_five_args_x18_and_irq_symmetrically() {
    let Some((blob, syms)) = load_stub_and_syms() else {
        return;
    };
    let mut cpu = Cpu::new(&blob);
    cpu.daif = 0x80;
    cpu.x[0] = KERNEL_TARGET;
    cpu.x[1] = 0x1818_1111_2222_3333;
    cpu.x[2] = 11;
    cpu.x[3] = 22;
    cpu.x[4] = 33;
    cpu.x[5] = 44;
    cpu.x[6] = 55;
    cpu.x[18] = 0xDEAD_BEEF;
    cpu.x[29] = STACK_TOP + 0x80;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["call_kernel5"];

    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, KERNEL_TARGET);
        assert_eq!(c.x[18], 0x1818_1111_2222_3333);
        assert_eq!(c.daif & 0x80, 0);
        assert_eq!(
            (c.x[0], c.x[1], c.x[2], c.x[3], c.x[4]),
            (11, 22, 33, 44, 55)
        );
        c.x[0] = 123;
    });

    assert_eq!(exit_pc, ORIG_X30);
    assert_eq!(cpu.x[0], 123);
    assert_eq!(cpu.sp, STACK_TOP);
    assert_eq!(cpu.daif, 0x80);
    assert_eq!(cpu.x[29], STACK_TOP + 0x80);
    assert_eq!(cpu.x[30], ORIG_X30);
}

#[test]
fn stub_avc_denied_handles_strict_fast_deny_and_rust_dispatch() {
    let Some((blob, syms)) = load_stub_and_syms() else {
        return;
    };
    // 1. AVC_STRICT (w6 bit 0 = 1): fast deny without calling Rust.
    let mut cpu = Cpu::new(&blob);
    cpu.daif = 0;
    cpu.x[3] = 0x10;
    cpu.x[6] = 1;
    cpu.x[7] = MEM_BASE + 0x18000;
    cpu.x[18] = 0xCAFE_1818;
    cpu.x[29] = STACK_TOP + 0x40;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_avc_denied"];

    let exit_pc =
        cpu.step_until_exit(|_, target| panic!("strict mode must not call Rust: 0x{target:x}"));
    assert_eq!(exit_pc, ORIG_X30);
    assert_eq!(cpu.x[0] as u32, (-13i32) as u32);
    assert_eq!(cpu.sp, STACK_TOP);
    assert_eq!(cpu.daif, 0);

    // 2. Non-strict: calls rust_avc_denied(w0=ssid, w1=tsid, w2=tclass, w3=requested, w4=flags<-w6, x5=avd<-x7) with IRQ masked.
    let mut cpu = Cpu::new(&blob);
    cpu.daif = 0;
    cpu.x[0] = 0x11;
    cpu.x[1] = 0x22;
    cpu.x[2] = 0x33;
    cpu.x[3] = 0x200;
    cpu.x[6] = 0;
    cpu.x[7] = MEM_BASE + 0x18000;
    cpu.x[18] = 0xCAFE_1818;
    cpu.x[29] = STACK_TOP + 0x40;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_avc_denied"];
    let rust_body = syms["rust_avc_denied"];

    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        assert_ne!(c.daif & 0x80, 0);
        assert_eq!(
            (
                c.x[0] as u32,
                c.x[1] as u32,
                c.x[2] as u16,
                c.x[3] as u32,
                c.x[4] as u32,
                c.x[5]
            ),
            (0x11, 0x22, 0x33, 0x200, 0, MEM_BASE + 0x18000)
        );
        c.x[18] = 0xDEAD_BAD0;
        c.x[0] = 0;
    });
    assert_eq!(exit_pc, ORIG_X30);
    assert_eq!(cpu.x[0], 0);
    assert_eq!(cpu.sp, STACK_TOP);
    assert_eq!(cpu.x[18], 0xCAFE_1818);
    assert_eq!(cpu.x[29], STACK_TOP + 0x40);
    assert_eq!(cpu.daif, 0);
}

#[test]
fn stub_avc_denied_v61_handles_strict_fast_pass_and_rust_dispatch() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    let orig_va = prepare_orig_trampoline(&mut blob, &syms, "__orig_avc_denied");

    // 1. AVC_STRICT (w7 bit 0 = 1): fast pass-through to __orig_avc_denied without calling Rust.
    let mut cpu = Cpu::new(&blob);
    cpu.daif = 0;
    cpu.x[1] = 0x11;
    cpu.x[7] = 1;
    cpu.x[18] = 0xCAFE_1818;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_avc_denied_v61"];
    let exit_pc =
        cpu.step_until_exit(|_, target| panic!("strict mode must not call Rust: 0x{target:x}"));
    assert_eq!(exit_pc, RESUME_PC);
    // prepare_orig_trampoline filled the replay slot with `paciasp; sub sp, sp, #0x130`,
    // so strict fast pass-through executes those two displaced instructions before RESUME_PC.
    assert_eq!(cpu.sp, STACK_TOP - 0x130);
    assert_eq!(cpu.x[18], 0xCAFE_1818);
    assert_eq!(cpu.daif, 0);
    let _ = orig_va;

    // 2. Non-strict allow: calls rust_avc_denied(ssid=w1, tsid=w2, tclass=w3, requested=w4, flags=w7, avd=[sp]) and returns 0.
    let mut cpu = Cpu::new(&blob);
    cpu.daif = 0;
    cpu.x[0] = 0xAAAA; // state
    cpu.x[1] = 0x11; // ssid
    cpu.x[2] = 0x22; // tsid
    cpu.x[3] = 0x33; // tclass
    cpu.x[4] = 0x200; // requested
    cpu.x[5] = 0xBBBB; // driver
    cpu.x[6] = 0xCCCC; // xperm
    cpu.x[7] = 0; // flags
    cpu.x[18] = 0xCAFE_1818;
    cpu.x[29] = STACK_TOP + 0x40;
    cpu.x[30] = ORIG_X30;
    let avd_addr = MEM_BASE + 0x18000;
    cpu.wr64(STACK_TOP, avd_addr);
    cpu.pc = syms["__stub_avc_denied_v61"];
    let rust_body = syms["rust_avc_denied"];
    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        assert_ne!(c.daif & 0x80, 0);
        assert_eq!(
            (
                c.x[0] as u32,
                c.x[1] as u32,
                c.x[2] as u32,
                c.x[3] as u32,
                c.x[4] as u32,
                c.x[5]
            ),
            (0x11, 0x22, 0x33, 0x200, 0, avd_addr)
        );
        c.x[18] = 0xDEAD_BAD0;
        c.x[0] = 0;
    });
    assert_eq!(exit_pc, ORIG_X30);
    assert_eq!(cpu.x[0], 0);
    assert_eq!(cpu.sp, STACK_TOP);
    assert_eq!(cpu.x[18], 0xCAFE_1818);
    assert_eq!(cpu.x[29], STACK_TOP + 0x40);
    assert_eq!(cpu.daif, 0);

    // 3. Non-strict deny (-13): restores x0..x7 and branches to __orig_avc_denied.
    let mut cpu = Cpu::new(&blob);
    cpu.daif = 0;
    cpu.x[0] = 0xAAAA;
    cpu.x[1] = 0x11;
    cpu.x[2] = 0x22;
    cpu.x[3] = 0x33;
    cpu.x[4] = 0x200;
    cpu.x[5] = 0xBBBB;
    cpu.x[6] = 0xCCCC;
    cpu.x[7] = 0;
    cpu.x[18] = 0xCAFE_1818;
    cpu.x[30] = ORIG_X30;
    cpu.wr64(STACK_TOP, avd_addr);
    cpu.pc = syms["__stub_avc_denied_v61"];
    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        c.x[0] = (-13i64) as u64;
    });
    assert_eq!(exit_pc, RESUME_PC);
    assert_eq!(cpu.x[0], 0xAAAA);
    assert_eq!(cpu.x[1], 0x11);
    assert_eq!(cpu.x[7], 0);
    assert_eq!(cpu.sp, STACK_TOP - 0x130);
    assert_eq!(cpu.x[18], 0xCAFE_1818);
    assert_eq!(cpu.daif, 0);
}

#[test]
fn stub_avc_denied_v64_handles_strict_fast_pass_and_rust_dispatch() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    let orig_va = prepare_orig_trampoline(&mut blob, &syms, "__orig_avc_denied");

    // 1. AVC_STRICT (w6 bit 0 = 1): fast pass-through to __orig_avc_denied without calling Rust.
    let mut cpu = Cpu::new(&blob);
    cpu.daif = 0;
    cpu.x[0] = 0x11;
    cpu.x[6] = 1;
    cpu.x[18] = 0xCAFE_1818;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_avc_denied_v64"];
    let exit_pc =
        cpu.step_until_exit(|_, target| panic!("strict mode must not call Rust: 0x{target:x}"));
    assert_eq!(exit_pc, RESUME_PC);
    assert_eq!(cpu.sp, STACK_TOP - 0x130);
    assert_eq!(cpu.x[18], 0xCAFE_1818);
    assert_eq!(cpu.daif, 0);
    let _ = orig_va;

    // 2. Non-strict allow: calls rust_avc_denied(ssid=w0, tsid=w1, tclass=w2, requested=w3, flags=w6, avd=x7) and returns 0.
    let mut cpu = Cpu::new(&blob);
    cpu.daif = 0;
    cpu.x[0] = 0x11; // ssid
    cpu.x[1] = 0x22; // tsid
    cpu.x[2] = 0x33; // tclass
    cpu.x[3] = 0x200; // requested
    cpu.x[4] = 0xBBBB; // driver
    cpu.x[5] = 0xCCCC; // xperm
    cpu.x[6] = 0; // flags
    cpu.x[7] = MEM_BASE + 0x18000; // avd
    cpu.x[18] = 0xCAFE_1818;
    cpu.x[29] = STACK_TOP + 0x40;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_avc_denied_v64"];
    let rust_body = syms["rust_avc_denied"];
    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        assert_ne!(c.daif & 0x80, 0);
        assert_eq!(
            (
                c.x[0] as u32,
                c.x[1] as u32,
                c.x[2] as u32,
                c.x[3] as u32,
                c.x[4] as u32,
                c.x[5]
            ),
            (0x11, 0x22, 0x33, 0x200, 0, MEM_BASE + 0x18000)
        );
        c.x[18] = 0xDEAD_BAD0;
        c.x[0] = 0;
    });
    assert_eq!(exit_pc, ORIG_X30);
    assert_eq!(cpu.x[0], 0);
    assert_eq!(cpu.sp, STACK_TOP);
    assert_eq!(cpu.x[18], 0xCAFE_1818);
    assert_eq!(cpu.x[29], STACK_TOP + 0x40);
    assert_eq!(cpu.daif, 0);

    // 3. Non-strict deny (-13): restores x0..x7 and branches to __orig_avc_denied.
    let mut cpu = Cpu::new(&blob);
    cpu.daif = 0;
    cpu.x[0] = 0x11;
    cpu.x[1] = 0x22;
    cpu.x[2] = 0x33;
    cpu.x[3] = 0x200;
    cpu.x[4] = 0xBBBB;
    cpu.x[5] = 0xCCCC;
    cpu.x[6] = 0;
    cpu.x[7] = MEM_BASE + 0x18000;
    cpu.x[18] = 0xCAFE_1818;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_avc_denied_v64"];
    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        c.x[0] = (-13i64) as u64;
    });
    assert_eq!(exit_pc, RESUME_PC);
    assert_eq!(cpu.x[0], 0x11);
    assert_eq!(cpu.x[1], 0x22);
    assert_eq!(cpu.x[6], 0);
    assert_eq!(cpu.x[7], MEM_BASE + 0x18000);
    assert_eq!(cpu.sp, STACK_TOP - 0x130);
    assert_eq!(cpu.x[18], 0xCAFE_1818);
    assert_eq!(cpu.daif, 0);
}

#[test]
fn stub_cfi_slowpath_allows_only_matching_callback_ids() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    let allow_off = (syms["__cfi_allow_ids"] - STUB_BASE) as usize;
    let id_ioctl: u64 = 0xff76_f8bc_78e5_b5ad;
    let id_release: u64 = 0xf723_7fe6_fc53_5ac8;
    patch_engine::write_cfi_allow_ids(&mut blob, allow_off, id_ioctl, id_release)
        .expect("write_cfi_allow_ids");
    let orig_va = prepare_orig_trampoline(&mut blob, &syms, "__orig_cfi_slowpath");

    // 1. Matching (callback_unlocked_ioctl, id_ioctl) -> ret.
    let mut cpu = Cpu::new(&blob);
    cpu.x[0] = id_ioctl;
    cpu.x[1] = syms["callback_unlocked_ioctl"];
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_cfi_slowpath"];
    let exit_pc =
        cpu.step_until_exit(|_, target| panic!("matching ioctl must not call orig: 0x{target:x}"));
    assert_eq!(exit_pc, ORIG_X30);
    assert_eq!(cpu.sp, STACK_TOP);

    // 2. Matching (callback_release, id_release) -> ret.
    let mut cpu = Cpu::new(&blob);
    cpu.x[0] = id_release;
    cpu.x[1] = syms["callback_release"];
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_cfi_slowpath"];
    let exit_pc = cpu
        .step_until_exit(|_, target| panic!("matching release must not call orig: 0x{target:x}"));
    assert_eq!(exit_pc, ORIG_X30);

    // 3. Wrong ID for callback_unlocked_ioctl -> __orig_cfi_slowpath.
    let mut cpu = Cpu::new(&blob);
    cpu.x[0] = id_release;
    cpu.x[1] = syms["callback_unlocked_ioctl"];
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_cfi_slowpath"];
    let exit_pc = cpu.step_until_exit(|_, _| {});
    assert_eq!(exit_pc, RESUME_PC);
    let _ = orig_va;

    // 4. Unrelated target -> __orig_cfi_slowpath.
    let mut cpu = Cpu::new(&blob);
    cpu.x[0] = id_ioctl;
    cpu.x[1] = syms["rust_avc_denied"];
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_cfi_slowpath"];
    let exit_pc = cpu.step_until_exit(|_, _| {});
    assert_eq!(exit_pc, RESUME_PC);
}

fn prepare_orig_trampoline(blob: &mut [u8], syms: &HashMap<String, u64>, sym: &str) -> u64 {
    let off = (syms[sym] - STUB_BASE) as usize;
    let resume = RESUME_PC - STUB_BASE;
    patch_engine::write_orig_trampoline(
        blob,
        STUB_BASE as usize,
        off,
        [0xD503_233F, 0xD104_C3FF], // paciasp; sub sp, sp, #0x130
        STUB_BASE as usize + resume as usize,
    )
    .expect("write_orig_trampoline");
    syms[sym]
}

#[test]
fn stub_filename_lookup_fast_miss_and_slow_paths_preserve_contract() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    let orig_va = prepare_orig_trampoline(&mut blob, &syms, "__orig_filename_lookup");

    // Helper to allocate kernel-alias struct filename -> cstr
    let setup_fname = |cpu: &mut Cpu, s: &[u8]| -> u64 {
        let str_va = KERN_ALIAS_BASE + 0x18400;
        let fname_va = KERN_ALIAS_BASE + 0x18300;
        cpu.wr_bytes(str_va, s);
        cpu.wr64(fname_va, str_va);
        fname_va
    };

    // 1. Fast miss: "/etc/hosts\0" jumps directly to __orig_filename_lookup with untouched regs & SP.
    let mut cpu = Cpu::new(&blob);
    // The asm fast path admits protected prefixes (p/d/s/v/o and '.'), repeated leading '/',
    // and paths containing ".."; use "/etc/hosts" outside that set to verify a pure fast miss.
    let fname = setup_fname(&mut cpu, b"/etc/hosts\0");
    cpu.x[0] = 0xFFFFFF9C;
    cpu.x[1] = fname;
    cpu.x[2] = 0x40;
    cpu.x[3] = 0x1111;
    cpu.x[4] = 0x2222;
    cpu.x[18] = 0x1818_9999;
    cpu.x[29] = STACK_TOP + 0x80;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_filename_lookup"];

    let exit_pc =
        cpu.step_until_exit(|_, target| panic!("a fast-path miss must not call: 0x{target:x}"));
    assert_eq!(exit_pc, RESUME_PC);
    assert_eq!(cpu.paciasp_sp, Some(STACK_TOP));
    assert_eq!(cpu.sp, STACK_TOP - 0x130);
    assert_eq!(
        (cpu.x[0], cpu.x[1], cpu.x[2], cpu.x[3], cpu.x[4]),
        (0xFFFFFF9C, fname, 0x40, 0x1111, 0x2222)
    );

    // 2. Slow handled=0 ("/proc/1234/status\0"): returns via __orig_filename_lookup with all args/x18/sp restored.
    let mut cpu = Cpu::new(&blob);
    let fname = setup_fname(&mut cpu, b"/proc/1234/status\0");
    cpu.x[0] = 0xFFFFFF9C;
    cpu.x[1] = fname;
    cpu.x[2] = 0x55;
    cpu.x[3] = 0x3333;
    cpu.x[4] = 0x4444;
    cpu.x[18] = 0x1818_AAAA;
    cpu.x[29] = STACK_TOP + 0x80;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_filename_lookup"];
    let rust_body = syms["rust_filename_lookup"];

    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        assert_ne!(c.daif & 0x80, 0);
        assert_eq!(c.x[5], 0x1818_AAAA);
        assert_eq!(c.x[6], orig_va);
        c.x[18] = 0xBAD0;
        c.x[0] = 0; // handled=0
        c.x[1] = 0;
    });
    assert_eq!(exit_pc, RESUME_PC);
    assert_eq!(cpu.paciasp_sp, Some(STACK_TOP));
    assert_eq!(cpu.sp, STACK_TOP - 0x130);
    assert_eq!(cpu.x[18], 0x1818_AAAA);
    assert_eq!(
        (cpu.x[0], cpu.x[1], cpu.x[2], cpu.x[3], cpu.x[4]),
        (0xFFFFFF9C, fname, 0x55, 0x3333, 0x4444)
    );
    assert_eq!(cpu.daif, 0);

    // 3. Slow handled=1 ("/product/bin/su\0"): takes over return value (-2 = -ENOENT) without running orig.
    let mut cpu = Cpu::new(&blob);
    let fname = setup_fname(&mut cpu, b"/product/bin/su\0");
    cpu.x[1] = fname;
    cpu.x[18] = 0x1818_BBBB;
    cpu.x[29] = STACK_TOP + 0x80;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_filename_lookup"];
    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        c.x[0] = 1; // handled=1
        c.x[1] = (-2i64) as u64;
    });
    assert_eq!(exit_pc, ORIG_X30);
    assert_eq!(cpu.paciasp_sp, None);
    assert_eq!(cpu.sp, STACK_TOP);
    assert_eq!(cpu.x[0], (-2i64) as u64);
    assert_eq!(cpu.x[18], 0x1818_BBBB);
    assert_eq!(cpu.daif, 0);

    // 4. Canonicalized fast-miss paths must bypass Rust with zero stack push.
    for p in [
        b"/proc/cmdline\0".as_slice(),
        b"/proc/self/status\0",
        b"/system/lib64/libc.so\0",
        b"/data/user/0/com.app/cache\0",
    ] {
        let mut cpu = Cpu::new(&blob);
        let fname = setup_fname(&mut cpu, p);
        cpu.x[0] = 0xFFFFFF9C;
        cpu.x[1] = fname;
        cpu.x[30] = ORIG_X30;
        cpu.pc = syms["__stub_filename_lookup"];
        let exit_pc = cpu.step_until_exit(|_, target| {
            panic!(
                "canonical fast-miss path {:?} called 0x{target:x}",
                String::from_utf8_lossy(p)
            )
        });
        assert_eq!(exit_pc, RESUME_PC);
        assert_eq!(cpu.sp, STACK_TOP - 0x130);
    }

    // 5. Aliases, sensitive canonical paths, and relative paths must enter Rust.
    for p in [
        b"/data//user/0/x\0".as_slice(),
        b"/foo/../data/adb\0",
        b"/proc/self/root/data/adb\0",
        b"/proc/self/task/1/root/x\0",
        b"/sys/class/kgsl/kgsl-3d0/gpubusy\0",
        b"/system/etc/init/vold.rc\0",
        b"gpubusy\0",
        b"10348\0",
    ] {
        let mut cpu = Cpu::new(&blob);
        let fname = setup_fname(&mut cpu, p);
        cpu.x[0] = 0xFFFFFF9C;
        cpu.x[1] = fname;
        cpu.x[18] = 0x1818_9999;
        cpu.x[29] = STACK_TOP + 0x80;
        cpu.x[30] = ORIG_X30;
        cpu.pc = syms["__stub_filename_lookup"];
        let mut called = false;
        let exit_pc = cpu.step_until_exit(|c, target| {
            assert_eq!(target, rust_body);
            called = true;
            c.x[0] = 0;
            c.x[1] = 0;
        });
        assert!(
            called,
            "expected Rust entry for {:?}",
            String::from_utf8_lossy(p)
        );
        assert_eq!(exit_pc, RESUME_PC);
    }
}

#[test]
fn stub_do_filp_open_fast_miss_and_handled_paths() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    let orig_va = prepare_orig_trampoline(&mut blob, &syms, "__orig_do_filp_open");

    // 1. NULL / ERR_PTR fast miss -> __orig_do_filp_open directly
    let mut cpu = Cpu::new(&blob);
    cpu.x[0] = 0xFFFFFF9C;
    cpu.x[1] = (-2i64) as u64; // ERR_PTR(-ENOENT)
    cpu.x[2] = MEM_BASE + 0x18200;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_do_filp_open"];
    let exit_pc =
        cpu.step_until_exit(|_, target| panic!("an ERR_PTR must not call Rust: 0x{target:x}"));
    assert_eq!(exit_pc, RESUME_PC);
    assert_eq!(cpu.sp, STACK_TOP - 0x130);

    // 2. "/product/bin/su\0" handled=1
    let mut cpu = Cpu::new(&blob);
    let str_va = KERN_ALIAS_BASE + 0x18400;
    let fname_va = KERN_ALIAS_BASE + 0x18300;
    cpu.wr_bytes(str_va, b"/product/bin/su\0");
    cpu.wr64(fname_va, str_va);
    cpu.x[0] = 0xFFFFFF9C;
    cpu.x[1] = fname_va;
    cpu.x[2] = MEM_BASE + 0x18200;
    cpu.x[18] = 0x1818_CCCC;
    cpu.x[29] = STACK_TOP + 0x80;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_do_filp_open"];
    let rust_body = syms["rust_do_filp_open"];

    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        assert_eq!(c.x[3], 0x1818_CCCC);
        assert_eq!(c.x[4], orig_va);
        c.x[0] = 1;
        c.x[1] = (-2i64) as u64;
    });
    assert_eq!(exit_pc, ORIG_X30);
    assert_eq!(cpu.x[0], (-2i64) as u64);
    assert_eq!(cpu.sp, STACK_TOP);
    assert_eq!(cpu.x[18], 0x1818_CCCC);
}

#[test]
fn stub_clock_gettime_fast_miss_and_pid_dispatch() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    let _orig_va = prepare_orig_trampoline(&mut blob, &syms, "__orig_clock_gettime");
    let rust_body = syms["rust_pid_check"];

    // 1. Positive clock (CLOCK_MONOTONIC = 1), self CPU clock (-2), and FD clock (-5) fast-miss.
    for clock_id in [1u64, (-2i32) as u64, (-5i32) as u64] {
        let mut cpu = Cpu::new(&blob);
        let regs_va = MEM_BASE + 0x18500;
        cpu.wr64(regs_va, clock_id);
        cpu.x[0] = regs_va;
        cpu.x[30] = ORIG_X30;
        cpu.pc = syms["__stub_clock_gettime"];
        let exit_pc = cpu.step_until_exit(|_, target| {
            panic!("clock_id=0x{clock_id:x} must fast-miss, got call 0x{target:x}")
        });
        assert_eq!(exit_pc, RESUME_PC);
        assert_eq!(cpu.sp, STACK_TOP - 0x130);
    }

    // 2. Dynamic cross-PID CPU clock: denied (-EINVAL).
    let pid_clock = (((!1234u32) << 3) | 2) as u64;
    let mut cpu = Cpu::new(&blob);
    let regs_va = MEM_BASE + 0x18500;
    cpu.wr64(regs_va, pid_clock);
    cpu.x[0] = regs_va;
    cpu.x[18] = 0x1818_DDDD;
    cpu.x[29] = STACK_TOP + 0x80;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_clock_gettime"];
    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        assert_eq!(c.x[0] as u32, 1234);
        assert_eq!(c.x[1] as u32, 0);
        assert_eq!(c.x[2], (-22i64) as u64);
        c.x[0] = (-22i64) as u64;
    });
    assert_eq!(exit_pc, ORIG_X30);
    assert_eq!(cpu.x[0], (-22i64) as u64);
    assert_eq!(cpu.sp, STACK_TOP);
    assert_eq!(cpu.x[18], 0x1818_DDDD);
    assert_eq!(cpu.daif, 0);

    // 3. Dynamic cross-PID CPU clock: allowed (0) -> tail-calls __orig_clock_gettime.
    let mut cpu = Cpu::new(&blob);
    cpu.wr64(regs_va, pid_clock);
    cpu.x[0] = regs_va;
    cpu.x[18] = 0x1818_EEEE;
    cpu.x[29] = STACK_TOP + 0x80;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_clock_gettime"];
    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        assert_eq!(c.x[0] as u32, 1234);
        assert_eq!(c.x[1] as u32, 0);
        assert_eq!(c.x[2], (-22i64) as u64);
        c.x[0] = 0;
    });
    assert_eq!(exit_pc, RESUME_PC);
    assert_eq!(cpu.x[0], regs_va);
    assert_eq!(cpu.x[18], 0x1818_EEEE);
    assert_eq!(cpu.daif, 0);
}

#[test]
fn stub_pid_hooks_fast_miss_and_esrch_dispatch() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    let rust_body = syms["rust_pid_check"];
    for (stub_sym, orig_sym) in [
        ("__stub_pid_kill", "__orig_pid_kill"),
        ("__stub_pid_pidfd_open", "__orig_pid_pidfd_open"),
        ("__stub_pid_getpgid", "__orig_pid_getpgid"),
        ("__stub_pid_getsid", "__orig_pid_getsid"),
        ("__stub_pid_sched_aff", "__orig_pid_sched_aff"),
    ] {
        let _orig_va = prepare_orig_trampoline(&mut blob, &syms, orig_sym);
        let regs_va = MEM_BASE + 0x18500;
        // pid <= 1 and negative pid fast-miss without calling Rust.
        for pid in [0u64, 1u64, (-1i32) as u64] {
            let mut cpu = Cpu::new(&blob);
            cpu.wr64(regs_va, pid);
            cpu.x[0] = regs_va;
            cpu.x[30] = ORIG_X30;
            cpu.pc = syms[stub_sym];
            let exit_pc = cpu.step_until_exit(|_, target| {
                panic!("{stub_sym} pid={pid} must fast-miss, got 0x{target:x}")
            });
            assert_eq!(exit_pc, RESUME_PC);
            assert_eq!(cpu.sp, STACK_TOP - 0x130);
        }
        // pid > 1 denied -> returns -ESRCH (-3).
        let mut cpu = Cpu::new(&blob);
        cpu.wr64(regs_va, 10348);
        cpu.x[0] = regs_va;
        cpu.x[18] = 0x1818_4444;
        cpu.x[29] = STACK_TOP + 0x80;
        cpu.x[30] = ORIG_X30;
        cpu.pc = syms[stub_sym];
        let exit_pc = cpu.step_until_exit(|c, target| {
            assert_eq!(target, rust_body);
            assert_eq!(c.x[0] as u32, 10348);
            assert_eq!(c.x[1] as u32, 0);
            assert_eq!(c.x[2], (-3i64) as u64);
            c.x[0] = (-3i64) as u64;
        });
        assert_eq!(exit_pc, ORIG_X30);
        assert_eq!(cpu.x[0], (-3i64) as u64);
        assert_eq!(cpu.sp, STACK_TOP);
        assert_eq!(cpu.x[18], 0x1818_4444);
        assert_eq!(cpu.daif, 0);
    }

    // tgkill(tgid, tid) forwards both arguments to rust_pid_check.
    let _orig_va = prepare_orig_trampoline(&mut blob, &syms, "__orig_pid_tgkill");
    let regs_va = MEM_BASE + 0x18500;
    let mut cpu = Cpu::new(&blob);
    cpu.wr64(regs_va, 10348);
    cpu.wr64(regs_va + 8, 10399);
    cpu.x[0] = regs_va;
    cpu.x[18] = 0x1818_3333;
    cpu.x[29] = STACK_TOP + 0x80;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_pid_tgkill"];
    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        assert_eq!(c.x[0] as u32, 10348);
        assert_eq!(c.x[1] as u32, 10399);
        assert_eq!(c.x[2], (-3i64) as u64);
        c.x[0] = (-3i64) as u64;
    });
    assert_eq!(exit_pc, ORIG_X30);
    assert_eq!(cpu.x[0], (-3i64) as u64);
    assert_eq!(cpu.sp, STACK_TOP);
    assert_eq!(cpu.x[18], 0x1818_3333);
    assert_eq!(cpu.daif, 0);
}

#[test]
fn stub_find_task_by_vpid_null_for_hidden_and_restores_arguments() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    let _orig_va = prepare_orig_trampoline(&mut blob, &syms, "__orig_find_task_by_vpid");
    let rust_body = syms["rust_pid_check"];

    // 1. pid 0/1 fast-miss: no Rust call, original lookup path resumes.
    for pid in [0u64, 1u64] {
        let mut cpu = Cpu::new(&blob);
        cpu.x[0] = pid;
        cpu.x[18] = 0x1818_AAAA;
        cpu.x[30] = ORIG_X30;
        cpu.pc = syms["__stub_find_task_by_vpid"];
        let exit_pc = cpu
            .step_until_exit(|_, target| panic!("pid={pid} must fast-miss, got call 0x{target:x}"));
        assert_eq!(exit_pc, RESUME_PC);
        assert_eq!(cpu.x[0], pid);
    }

    // 2. Hidden pid: rust_pid_check(nr, 0, 1) returns 1 -> stub returns NULL to the caller.
    let mut cpu = Cpu::new(&blob);
    cpu.x[0] = 8800;
    cpu.x[18] = 0x1818_BBBB;
    cpu.x[29] = STACK_TOP + 0x80;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_find_task_by_vpid"];
    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        assert_eq!(c.x[0] as u32, 8800);
        assert_eq!(c.x[1], 0);
        assert_eq!(c.x[2], 1);
        c.x[0] = 1;
    });
    assert_eq!(exit_pc, ORIG_X30);
    assert_eq!(cpu.x[0], 0);
    assert_eq!(cpu.sp, STACK_TOP);
    assert_eq!(cpu.x[18], 0x1818_BBBB);
    assert_eq!(cpu.daif, 0);

    // 3. Visible pid: rust_pid_check returns 0 -> original lookup runs with the original nr in x0.
    let mut cpu = Cpu::new(&blob);
    cpu.x[0] = 8800;
    cpu.x[18] = 0x1818_CCCC;
    cpu.x[29] = STACK_TOP + 0x80;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_find_task_by_vpid"];
    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        assert_eq!(c.x[0] as u32, 8800);
        c.x[0] = 0;
    });
    assert_eq!(exit_pc, RESUME_PC);
    assert_eq!(cpu.x[0], 8800);
    assert_eq!(cpu.x[18], 0x1818_CCCC);
    assert_eq!(cpu.daif, 0);
}

#[test]
fn stub_sched_family_and_prlimit_report_esrch_for_hidden_pids() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    let rust_body = syms["rust_pid_check"];
    for (stub_sym, orig_sym) in [
        (
            "__stub_pid_sched_getscheduler",
            "__orig_pid_sched_getscheduler",
        ),
        ("__stub_pid_sched_getparam", "__orig_pid_sched_getparam"),
        ("__stub_pid_sched_rr", "__orig_pid_sched_rr"),
        ("__stub_pid_sched_getattr", "__orig_pid_sched_getattr"),
        ("__stub_pid_prlimit64", "__orig_pid_prlimit64"),
    ] {
        let _orig_va = prepare_orig_trampoline(&mut blob, &syms, orig_sym);
        let regs_va = MEM_BASE + 0x18500;
        for pid in [0u64, 1u64, (-1i32) as u64] {
            let mut cpu = Cpu::new(&blob);
            cpu.wr64(regs_va, pid);
            cpu.x[0] = regs_va;
            cpu.x[30] = ORIG_X30;
            cpu.pc = syms[stub_sym];
            let exit_pc = cpu.step_until_exit(|_, target| {
                panic!("{stub_sym} pid={pid} must fast-miss, got 0x{target:x}")
            });
            assert_eq!(exit_pc, RESUME_PC);
        }
        let mut cpu = Cpu::new(&blob);
        cpu.wr64(regs_va, 8800);
        cpu.x[0] = regs_va;
        cpu.x[18] = 0x1818_5555;
        cpu.x[29] = STACK_TOP + 0x80;
        cpu.x[30] = ORIG_X30;
        cpu.pc = syms[stub_sym];
        let exit_pc = cpu.step_until_exit(|c, target| {
            assert_eq!(target, rust_body);
            assert_eq!(c.x[0] as u32, 8800);
            assert_eq!(c.x[1], 0);
            assert_eq!(c.x[2], (-3i64) as u64);
            c.x[0] = (-3i64) as u64;
        });
        assert_eq!(exit_pc, ORIG_X30);
        assert_eq!(cpu.x[0], (-3i64) as u64);
        assert_eq!(cpu.sp, STACK_TOP);
        assert_eq!(cpu.x[18], 0x1818_5555);
        assert_eq!(cpu.daif, 0);
    }
}

#[test]
fn stub_rt_sigqueueinfo_keeps_invalid_signal_errno_and_hides_valid_signal() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    let _orig_va = prepare_orig_trampoline(&mut blob, &syms, "__orig_pid_rt_sigqueueinfo");
    let rust_body = syms["rust_pid_check"];
    let regs_va = MEM_BASE + 0x18500;
    // Invalid signals (0, 65, negative) must pass through without hiding so stock returns -EINVAL.
    for sig in [0u64, 65u64, (-1i32) as u64] {
        let mut cpu = Cpu::new(&blob);
        cpu.wr64(regs_va, 8800);
        cpu.wr64(regs_va + 8, sig);
        cpu.x[0] = regs_va;
        cpu.x[30] = ORIG_X30;
        cpu.pc = syms["__stub_pid_rt_sigqueueinfo"];
        let exit_pc = cpu.step_until_exit(|_, target| {
            panic!("sig={sig} must pass through, got call 0x{target:x}")
        });
        assert_eq!(exit_pc, RESUME_PC);
    }
    // Valid signal + hidden pid -> -ESRCH.
    let mut cpu = Cpu::new(&blob);
    cpu.wr64(regs_va, 8800);
    cpu.wr64(regs_va + 8, 10);
    cpu.x[0] = regs_va;
    cpu.x[18] = 0x1818_6666;
    cpu.x[29] = STACK_TOP + 0x80;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_pid_rt_sigqueueinfo"];
    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        assert_eq!(c.x[0] as u32, 8800);
        assert_eq!(c.x[1], 0);
        assert_eq!(c.x[2], (-3i64) as u64);
        c.x[0] = (-3i64) as u64;
    });
    assert_eq!(exit_pc, ORIG_X30);
    assert_eq!(cpu.x[0], (-3i64) as u64);
    assert_eq!(cpu.sp, STACK_TOP);
    assert_eq!(cpu.x[18], 0x1818_6666);
    assert_eq!(cpu.daif, 0);
    // Valid signal + visible pid -> original syscall resumes.
    let mut cpu = Cpu::new(&blob);
    cpu.wr64(regs_va, 8800);
    cpu.wr64(regs_va + 8, 10);
    cpu.x[0] = regs_va;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_pid_rt_sigqueueinfo"];
    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        c.x[0] = 0;
    });
    assert_eq!(exit_pc, RESUME_PC);
}

#[test]
fn stub_filename_lookup_admits_metadata_vendor_helper() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    let _orig_va = prepare_orig_trampoline(&mut blob, &syms, "__orig_filename_lookup");
    let mut cpu = Cpu::new(&blob);
    let str_va = KERN_ALIAS_BASE + 0x18400;
    let fname_va = KERN_ALIAS_BASE + 0x18300;
    cpu.wr_bytes(str_va, b"/metadata/vendor-helper/vold.rc\0");
    cpu.wr64(fname_va, str_va);
    cpu.x[0] = 0xFFFFFF9C;
    cpu.x[1] = fname_va;
    cpu.x[18] = 0x1818_7777;
    cpu.x[29] = STACK_TOP + 0x80;
    cpu.x[30] = ORIG_X30;
    cpu.pc = syms["__stub_filename_lookup"];
    let rust_body = syms["rust_filename_lookup"];

    let exit_pc = cpu.step_until_exit(|c, target| {
        assert_eq!(target, rust_body);
        c.x[0] = 1; // handled=1
        c.x[1] = (-2i64) as u64; // -ENOENT
    });
    assert_eq!(exit_pc, ORIG_X30);
    assert_eq!(cpu.x[0], (-2i64) as u64);
    assert_eq!(cpu.sp, STACK_TOP);
    assert_eq!(cpu.x[18], 0x1818_7777);
    assert_eq!(cpu.daif, 0);
}

#[test]
fn stub_vfs_ioctl_dispatches_kgsl_wait_and_read_timestamp() {
    let Some((mut blob, syms)) = load_stub_and_syms() else {
        return;
    };
    let _orig_va = prepare_orig_trampoline(&mut blob, &syms, "__orig_vfs_ioctl");
    let rust_body = syms["rust_vfs_ioctl"];

    for cmd in [0x400C_0934u64, 0xC00C_0936u64] {
        let mut cpu = Cpu::new(&blob);
        cpu.x[0] = KERN_ALIAS_BASE + 0x18500; // struct file *filp
        cpu.x[1] = cmd; // unsigned int cmd
        cpu.x[2] = 0x7F00_1000; // unsigned long arg
        cpu.x[18] = 0x1818_5555;
        cpu.x[29] = STACK_TOP + 0x80;
        cpu.x[30] = ORIG_X30;
        cpu.pc = syms["__stub_vfs_ioctl"];

        let exit_pc = cpu.step_until_exit(|c, target| {
            assert_eq!(target, rust_body);
            assert_eq!(c.x[1] as u32, cmd as u32);
            c.x[0] = 1; // handled=1
            c.x[1] = (-22i64) as u64; // -EINVAL
        });
        assert_eq!(exit_pc, ORIG_X30);
        assert_eq!(cpu.x[0], (-22i64) as u64);
        assert_eq!(cpu.sp, STACK_TOP);
        assert_eq!(cpu.x[18], 0x1818_5555);
        assert_eq!(cpu.daif, 0);
    }
}
