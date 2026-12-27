// SPDX-License-Identifier: GPL-2.0-only
//! Extract an injectable flat blob from `libkernel_stub.a`.
//!
//! CI (`.github/workflows/ci.yml`, `payload` job) already runs this pipeline: `lld` links
//! the static library using `link.ld` -> `llvm-objcopy -O binary` produces the flat image.
//! This module wraps the same pipeline as a library function so `patch-engine patch` runs
//! end-to-end in a single command without invoking the toolchain manually.
//!
//! # Pipeline
//!
//! 1. `lld -flavor gnu -T link.ld -nostdlib --no-undefined --gc-sections -u __stub_slot`
//!    links the static library into `stub.elf`. `--gc-sections` pulls only referenced
//!    members—covering cross-crate calls into `shared-abi` / `crypto-kern` without pulling
//!    in `compiler_builtins`'s `lse_*.o` (which would fail linking without `__aarch64_have_lse_atomics`).
//! 2. `llvm-objcopy -O binary` extracts the flat blob.
//! 3. Verification: `__stub_slot` at offset 0, no undefined external symbols, no relocations,
//!    no FP/SIMD, and `x18` appearing exactly twice (explicit save/restore in the trampoline).
//!
//! # Why not emit the blob directly from Rust
//!
//! `kernel-stub` is an `aarch64-unknown-none` `staticlib` that relies on `link.ld` to fix
//! `ENTRY` and section order and `--gc-sections` to prune dead code. Calling the external
//! LLVM toolchain directly keeps host tooling simple and identical to CI assertions.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Reason for blob extraction failure.
///
/// Does not derive `PartialEq` because `Io(std::io::Error)` does not implement it; use `matches!`.
#[derive(Debug)]
pub enum BlobError {
    /// Static library not found (run `cargo build --release --target aarch64-unknown-none-softfloat -p kernel-stub` first).
    MissingLibrary(PathBuf),
    /// Linker script not found.
    MissingLinkScript(PathBuf),
    /// `rust-lld` / `llvm-objcopy` (`llvm-tools-preview` component) not found.
    ToolMissing {
        /// Tool name.
        tool: &'static str,
        /// Probed path description.
        probed: String,
    },
    /// External tool exited with non-zero status.
    ToolFailed {
        /// Tool name.
        tool: &'static str,
        /// Exit code.
        code: Option<i32>,
        /// Captured stderr.
        stderr: String,
    },
    /// Output violates payload constraints (`docs/SPEC.md` §4).
    Constraint(String),
    /// I/O error.
    Io(std::io::Error),
}

impl core::fmt::Display for BlobError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MissingLibrary(p) => write!(
                f,
                "cannot find {}: run `cargo build --release --target aarch64-unknown-none-softfloat -p kernel-stub`",
                p.display()
            ),
            Self::MissingLinkScript(p) => write!(f, "cannot find the link script {}", p.display()),
            Self::ToolMissing { tool, probed } => {
                write!(f, "cannot find {tool} (probed {probed}): install `llvm-tools-preview` component")
            }
            Self::ToolFailed { tool, code, stderr } => {
                write!(f, "{tool} failed (exit code {code:?}): {stderr}")
            }
            Self::Constraint(what) => write!(f, "payload violates a constraint: {what}"),
            Self::Io(e) => write!(f, "IO error: {e}"),
        }
    }
}

impl std::error::Error for BlobError {}

impl From<std::io::Error> for BlobError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Locate `rust-lld` and `llvm-objcopy`.
///
/// Prefers the `llvm-tools-preview` component under `rustc --print sysroot`
/// (matching the toolchain that compiled `kernel-stub`), falling back to `PATH`.
///
/// Scans `lib/rustlib/*/bin` directly instead of parsing `rustc -vV`'s `host:` field.
pub fn toolchain() -> Result<(PathBuf, PathBuf), BlobError> {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let sysroot = Command::new(&rustc)
        .args(["--print", "sysroot"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());

    if let Some(root) = sysroot {
        let rustlib = Path::new(&root).join("lib/rustlib");
        if let Ok(entries) = std::fs::read_dir(&rustlib) {
            for e in entries.flatten() {
                let bin = e.path().join("bin");
                // On Windows executables carry `.exe`, so try both.
                for (lld_name, objcopy_name) in [
                    ("rust-lld", "llvm-objcopy"),
                    ("rust-lld.exe", "llvm-objcopy.exe"),
                ] {
                    let lld = bin.join(lld_name);
                    let objcopy = bin.join(objcopy_name);
                    if lld.is_file() && objcopy.is_file() {
                        return Ok((lld, objcopy));
                    }
                }
            }
        }
    }
    // Fall back to PATH.
    let probe = |name: &str, tool: &'static str| -> Result<PathBuf, BlobError> {
        Command::new(name)
            .arg("--version")
            .output()
            .map(|_| PathBuf::from(name))
            .map_err(|_| BlobError::ToolMissing {
                tool,
                probed: format!("{name}（PATH）"),
            })
    };
    Ok((
        probe("rust-lld", "rust-lld")?,
        probe("llvm-objcopy", "llvm-objcopy")?,
    ))
}

fn run(tool: &'static str, cmd: &mut Command) -> Result<Vec<u8>, BlobError> {
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(BlobError::ToolFailed {
            tool,
            code: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    Ok(out.stdout)
}

/// Extract a flat blob from `libkernel_stub.a`, write artifacts to `out_dir`, and return the blob bytes.
///
/// `lib` is the static library path; `link_script` is `crates/kernel-stub/link.ld`.
/// Leaves `stub.bin` in `out_dir` for manual inspection.
pub fn build_blob(lib: &Path, link_script: &Path, out_dir: &Path) -> Result<Vec<u8>, BlobError> {
    if !lib.is_file() {
        return Err(BlobError::MissingLibrary(lib.to_path_buf()));
    }
    if !link_script.is_file() {
        return Err(BlobError::MissingLinkScript(link_script.to_path_buf()));
    }
    std::fs::create_dir_all(out_dir)?;
    let (lld, objcopy) = toolchain()?;
    let elf = out_dir.join("stub.elf");

    // Link: hand the entire static library to lld; `--gc-sections` pulls only referenced members.
    run(
        "rust-lld",
        Command::new(&lld)
            .arg("-flavor")
            .arg("gnu")
            .arg("-T")
            .arg(link_script)
            .args([
                "-nostdlib",
                "--no-undefined",
                "--gc-sections",
                "-u",
                "__stub_slot",
            ])
            .arg("-o")
            .arg(&elf)
            .arg(lib),
    )?;

    // Flatten: `find_config_slot` scans the entire blob (.text + .rodata + .data).
    // `llvm-objcopy -O binary` writes to a file rather than stdout, so read it back afterwards.
    run(
        "llvm-objcopy",
        Command::new(&objcopy)
            .args(["-O", "binary"])
            .arg(&elf)
            .arg(out_dir.join("stub.bin")),
    )?;
    let blob = std::fs::read(out_dir.join("stub.bin"))?;
    verify_elf_hash_slots(&elf, blob.len())?;
    verify_blob(&blob)?;
    Ok(blob)
}

/// Load and verify a pre-linked payload directly from a directory containing `stub.elf` and `stub.bin`.
pub fn load_prebuilt_blob(dir: &Path) -> Result<Vec<u8>, BlobError> {
    let elf = dir.join("stub.elf");
    let bin = dir.join("stub.bin");
    if !elf.is_file() {
        return Err(BlobError::MissingLibrary(elf));
    }
    if !bin.is_file() {
        return Err(BlobError::MissingLibrary(bin));
    }
    let blob = std::fs::read(&bin)?;
    verify_elf_hash_slots(&elf, blob.len())?;
    verify_blob(&blob)?;
    Ok(blob)
}

/// Actual **flat binary size** of the payload (used for code-cave capacity checks).
///
/// Uses the size of `stub.bin` produced by `objcopy -O binary` rather than the ELF virtual
/// address span, accurately reflecting the bytes actually injected.
pub fn binary_size(out_dir: &Path) -> Result<usize, BlobError> {
    let bin = out_dir.join("stub.bin");
    if !bin.is_file() {
        return Err(BlobError::Constraint("stub.bin not found".to_string()));
    }
    Ok(std::fs::metadata(&bin)?.len() as usize)
}

/// Full **memory footprint** of the payload (including `.bss`).
///
/// `objcopy -O binary` omits `NOBITS` sections, so the blob returned by [`build_blob`]
/// excludes `.bss`. At runtime `.bss` still needs space and relies on zero-initialized
/// memory at the placement site—so the injector checks cave capacity and zero-state
/// against the full footprint rather than the flat file size.
///
/// Read from `stub.elf`'s section table as `max(Address + Size)` across all `SHF_ALLOC` sections.
pub fn memory_footprint(out_dir: &Path) -> Result<usize, BlobError> {
    let elf = out_dir.join("stub.elf");
    let (lld, _objcopy) = toolchain()?;
    let _ = lld;
    // `llvm-readelf` is not in llvm-tools-preview; use `llvm-readobj --section-headers`.
    let readobj = readobj_path()?;
    let out = std::process::Command::new(&readobj)
        .arg("--section-headers")
        .arg(&elf)
        .output()?;
    if !out.status.success() {
        return Err(BlobError::ToolFailed {
            tool: "llvm-readobj",
            code: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut max_end = 0usize;
    let mut addr: Option<usize> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("Address: ") {
            addr = usize::from_str_radix(v.trim_start_matches("0x"), 16).ok();
        } else if let Some(v) = t.strip_prefix("Size: ") {
            if let (Some(a), Ok(s)) = (addr, usize::from_str_radix(v.trim_start_matches("0x"), 16))
            {
                // Count only ALLOC sections: `.debug_*` / `.symtab` have Address 0 and are not loaded.
                if a != 0 || s != 0 {
                    max_end = max_end.max(a.saturating_add(s));
                }
            }
        }
    }
    if max_end == 0 {
        return Err(BlobError::Constraint(
            "cannot read the stub.elf section table, so the memory footprint is unknown"
                .to_string(),
        ));
    }
    Ok(max_end)
}

/// Path to `llvm-readobj` (in the same directory as `llvm-objcopy`).
fn readobj_path() -> Result<PathBuf, BlobError> {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let sysroot = Command::new(&rustc)
        .args(["--print", "sysroot"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    if let Some(root) = sysroot {
        let rustlib = Path::new(&root).join("lib/rustlib");
        if let Ok(entries) = std::fs::read_dir(&rustlib) {
            for e in entries.flatten() {
                for name in ["llvm-readobj", "llvm-readobj.exe"] {
                    let p = e.path().join("bin").join(name);
                    if p.is_file() {
                        return Ok(p);
                    }
                }
            }
        }
    }
    Ok(PathBuf::from("llvm-readobj"))
}

/// Replay-slot anchor: `cbz x17, +8` -> `mov x0, x16` -> `ret` -> two `nop` slots.
///
/// Fixed sequence at the tail of the trampoline (after the takeover exit):
///
/// ```text
/// ldp  x16, x17, [sp], #16    ; restore stashed return value and takeover flag
/// cbz  x17, .Lreplay          ; not taken over -> jump to replay slots
/// mov  x0, x16                ; taken over: x0 = return value
/// ret                         ; return to invoke_syscall
/// .Lreplay:
/// nop                         ; displaced0 slot
/// nop                         ; displaced1 slot
/// ret  x10                    ; resume at entry + 8
/// ```
///
/// Matching all four instructions is far more reliable than searching for bare `nop`s
/// (which also appear in `mem*` and alignment padding). The injector overwrites the two
/// `nop` slots with the displaced entry instructions; if `hook == None`, they stay `nop`.
const REPLAY_ANCHOR: [u8; 16] = [
    0x71, 0x00, 0x00, 0xB4, // cbz x17, +8
    0xE0, 0x03, 0x10, 0xAA, // mov x0, x16
    0xC0, 0x03, 0x5F, 0xD6, // ret
    0x1F, 0x20, 0x03, 0xD5, // nop (displaced0 slot)
];
/// Immediately after the anchor: second `nop` (displaced1 slot) and `ret x10` (`0xD65F_0140`).
const RET_X10: [u8; 4] = [0x40, 0x01, 0x5F, 0xD6];

/// Locate the replay slots in `blob`, returning `(displaced0_offset, displaced1_offset)`.
///
/// Requires a unique match; multiple hits indicate duplicate trampolines in the linked output.
pub fn find_replay_slot(blob: &[u8]) -> Result<(usize, usize), BlobError> {
    let mut hit: Option<usize> = None;
    let mut i = 0usize;
    while i + REPLAY_ANCHOR.len() + 4 + RET_X10.len() <= blob.len() {
        if blob[i..i + REPLAY_ANCHOR.len()] == REPLAY_ANCHOR
            && blob[i + REPLAY_ANCHOR.len()..i + REPLAY_ANCHOR.len() + 4]
                == [0x1F, 0x20, 0x03, 0xD5]
            && blob[i + REPLAY_ANCHOR.len() + 4..i + REPLAY_ANCHOR.len() + 8] == RET_X10
        {
            if hit.is_some() {
                return Err(BlobError::Constraint(
                    "the replay-slot anchor matches in several places, so the overwrite site is ambiguous".to_string(),
                ));
            }
            hit = Some(i);
        }
        i += 1;
    }
    let at = hit.ok_or_else(|| {
        BlobError::Constraint(
            "replay slot not found (`cbz x17,+8` + `mov x0,x16` + `ret` + two nops + `ret x10`）"
                .to_string(),
        )
    })?;
    // Anchor bytes 12..16 are the displaced0 slot; bytes 16..20 are the displaced1 slot.
    Ok((at + 12, at + 16))
}

/// Write the two displaced original instructions into the replay slots.
pub fn write_replay_slot(blob: &mut [u8], displaced: [u32; 2]) -> Result<(), BlobError> {
    let (s0, s1) = find_replay_slot(blob)?;
    blob[s0..s0 + 4].copy_from_slice(&displaced[0].to_le_bytes());
    blob[s1..s1 + 4].copy_from_slice(&displaced[1].to_le_bytes());
    Ok(())
}

/// Verify that `blob` satisfies payload constraints (`docs/SPEC.md` §4).
///
/// Performs **byte-level** checks here (unique config-slot signature, leading `bti c`,
/// locatable replay and hash slots, size cap); symbol/relocation/FP-SIMD/x18 assertions
/// are checked by CI's `payload` job using `llvm-nm` / `llvm-readobj` / `llvm-objdump`.
fn verify_blob(blob: &[u8]) -> Result<(), BlobError> {
    // Config-slot signature must match exactly once, else the injector reports `AmbiguousConfigSlot`.
    let sig = shared_abi::PatchConfig::SIGNATURE;
    let hits = blob
        .windows(sig.len())
        .filter(|w| *w == sig.as_slice())
        .count();
    if hits != 1 {
        return Err(BlobError::Constraint(format!(
            "the config-slot signature matches {hits} times (exactly 1 required)"
        )));
    }
    // First instruction of the trampoline must be `bti c` (`0xD503_245F`).
    if blob.len() < 4 || blob[..4] != [0x5F, 0x24, 0x03, 0xD5] {
        return Err(BlobError::Constraint(
            "the trampoline first instruction is not bti c (0xD503_245F)".to_string(),
        ));
    }
    // Replay slot must be locatable (may remain unfilled when `hook == None`, but must exist).
    find_replay_slot(blob)?;
    // Callback type-hash slots must exist and be all zeros (backfilled by the injector).
    find_hash_slots(blob)?;
    // Total payload cap: code + read-only config <= 32 KiB (fits the 8-page .text cave on device).
    if blob.len() > 32 * 1024 {
        return Err(BlobError::Constraint(format!(
            "blob is {} B, over the 32 KiB limit",
            blob.len()
        )));
    }
    Ok(())
}

/// Default anti-root kernel modules blocked at load time (mirrors KernelSU #3655 defaults).
pub const DEFAULT_BLOCK_MODULES: &str = "vr,vklp,oplus_secure_guard,oplus_secure_guard_new,mkp";

/// Maximum byte length of the `--block-modules` list (leaves room for the trailing NUL).
pub const BLOCK_MODULES_MAX_LEN: usize = 255;

/// Byte length of the `__block_modules` slot inside the payload blob.
pub const BLOCK_MODULES_CAP: usize = 256;

/// Validates a comma-separated module blacklist (at most 255 bytes; empty string disables it).
pub fn valid_block_modules(modules: &str) -> bool {
    modules.len() <= BLOCK_MODULES_MAX_LEN
        && (modules.is_empty()
            || modules.split(',').all(|name| {
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'-')
            }))
}

/// Writes the NUL-terminated module blacklist into the inline `__block_modules` slot of `blob`.
pub fn write_block_modules(
    blob: &mut [u8],
    sym_off: usize,
    modules: &str,
) -> Result<(), BlobError> {
    if !valid_block_modules(modules) {
        return Err(BlobError::Constraint(
            "blocked module list must be at most 255 bytes and contain only letters, digits, '_' or '-'"
                .to_string(),
        ));
    }
    let end = sym_off
        .checked_add(BLOCK_MODULES_CAP)
        .ok_or_else(|| BlobError::Constraint("block-modules slot offset overflowed".to_string()))?;
    if sym_off == 0 || end > blob.len() {
        return Err(BlobError::Constraint(format!(
            "block-modules slot 0x{sym_off:x} is out of bounds (blob is {} B)",
            blob.len()
        )));
    }
    let slot = &mut blob[sym_off..end];
    slot.fill(0);
    slot[..modules.len()].copy_from_slice(modules.as_bytes());
    Ok(())
}

/// Writes the masked, length-prefixed module blacklist into `__block_modules`:
/// `[BLOCK_MODULES_MAGIC ^ m(0), len ^ m(1), payload[i] ^ m(2+i)]`, where `m(i) = block_modules_mask_byte(key, i)`.
pub fn write_block_modules_masked(
    blob: &mut [u8],
    sym_off: usize,
    modules: &str,
    mask_key: u64,
) -> Result<(), BlobError> {
    if !valid_block_modules(modules) || modules.len() > BLOCK_MODULES_MAX_LEN - 1 {
        return Err(BlobError::Constraint(
            "blocked module list must be at most 254 bytes and contain only letters, digits, '_' or '-'"
                .to_string(),
        ));
    }
    let end = sym_off
        .checked_add(BLOCK_MODULES_CAP)
        .ok_or_else(|| BlobError::Constraint("block-modules slot offset overflowed".to_string()))?;
    if sym_off == 0 || end > blob.len() {
        return Err(BlobError::Constraint(format!(
            "block-modules slot 0x{sym_off:x} is out of bounds (blob is {} B)",
            blob.len()
        )));
    }
    let slot = &mut blob[sym_off..end];
    slot.fill(0);
    if modules.is_empty() {
        return Ok(());
    }
    let mask = |idx: usize| shared_abi::config::block_modules_mask_byte(mask_key, idx);
    slot[0] = shared_abi::config::BLOCK_MODULES_MAGIC ^ mask(0);
    slot[1] = (modules.len() as u8) ^ mask(1);
    for (i, &b) in modules.as_bytes().iter().enumerate() {
        slot[2 + i] = b ^ mask(2 + i);
    }
    Ok(())
}

/// Verify that the pre-entry 4-byte offsets of callback symbols in `stub.elf` match
/// `HASH_SLOTS`, and ensure `.rodata` (excluding the config slot) contains no unrelocated
/// link-time pointers within `[0x100, blob_len)`.
fn verify_elf_hash_slots(elf_path: &Path, blob_len: usize) -> Result<(), BlobError> {
    let elf = std::fs::read(elf_path)?;
    if elf.len() < 0x40 || &elf[0..4] != b"\x7fELF" {
        return Err(BlobError::Constraint(
            "stub.elf is not a valid ELF64".to_string(),
        ));
    }
    let rd16 = |o: usize| -> Result<usize, BlobError> {
        let b = elf
            .get(o..o + 2)
            .ok_or_else(|| BlobError::Constraint("ELF header out of bounds".to_string()))?;
        Ok(u16::from_le_bytes([b[0], b[1]]) as usize)
    };
    let rd32 = |o: usize| -> Result<u32, BlobError> {
        let b = elf
            .get(o..o + 4)
            .ok_or_else(|| BlobError::Constraint("ELF header out of bounds".to_string()))?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let rd64 = |o: usize| -> Result<u64, BlobError> {
        let b = elf
            .get(o..o + 8)
            .ok_or_else(|| BlobError::Constraint("ELF header out of bounds".to_string()))?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    };

    let shoff = rd64(0x28)? as usize;
    let shentsize = rd16(0x3a)?;
    let shnum = rd16(0x3c)?;
    let shstrndx = rd16(0x3e)?;
    let shstr_sh = shoff + shstrndx * shentsize;
    let shstr_off = rd64(shstr_sh + 24)? as usize;
    let shstr_size = rd64(shstr_sh + 32)? as usize;
    let shstrtab = elf.get(shstr_off..shstr_off + shstr_size);

    let mut ioctl_addr: Option<usize> = None;
    let mut release_addr: Option<usize> = None;
    let mut rodata_span: Option<(usize, usize, usize)> = None; // (vaddr, file_off, size)
    let mut config_vaddr: Option<usize> = None;
    let mut block_modules_vaddr: Option<usize> = None;

    for i in 0..shnum {
        let sh = shoff + i * shentsize;
        let sh_type = rd32(sh + 4)?;
        if let Some(stab) = shstrtab {
            let nm_idx = rd32(sh)? as usize;
            if let Some(rest) = stab.get(nm_idx..) {
                let end = rest.iter().position(|&b| b == 0).unwrap_or(0);
                if &rest[..end] == b".rodata" && sh_type == 1 {
                    rodata_span = Some((
                        rd64(sh + 16)? as usize,
                        rd64(sh + 24)? as usize,
                        rd64(sh + 32)? as usize,
                    ));
                }
            }
        }
        if sh_type == 2 {
            // SHT_SYMTAB
            let sym_off = rd64(sh + 24)? as usize;
            let sym_size = rd64(sh + 32)? as usize;
            let str_idx = rd32(sh + 40)? as usize;
            let entsize = rd64(sh + 56)? as usize;
            let str_sh = shoff + str_idx * shentsize;
            let str_off = rd64(str_sh + 24)? as usize;
            let str_size = rd64(str_sh + 32)? as usize;
            let strtab = elf
                .get(str_off..str_off + str_size)
                .ok_or_else(|| BlobError::Constraint("ELF strtab out of bounds".to_string()))?;

            let mut off = sym_off;
            while entsize >= 24 && off + entsize <= sym_off + sym_size {
                let st_name = rd32(off)? as usize;
                let st_value = rd64(off + 8)? as usize;
                if let Some(rest) = strtab.get(st_name..) {
                    let end = rest.iter().position(|&b| b == 0).unwrap_or(0);
                    if let Ok(sym) = std::str::from_utf8(&rest[..end]) {
                        if sym == "callback_unlocked_ioctl" {
                            ioctl_addr = Some(st_value);
                        } else if sym == "callback_release" {
                            release_addr = Some(st_value);
                        } else if sym == "__patch_config" {
                            config_vaddr = Some(st_value);
                        } else if sym == "__block_modules" {
                            block_modules_vaddr = Some(st_value);
                        }
                    }
                }
                off += entsize;
            }
        }
    }

    if let Some((rva, foff, rsz)) = rodata_span {
        let cfg_start = config_vaddr.unwrap_or(rva);
        let cfg_end = cfg_start.saturating_add(shared_abi::config::SIZE);
        let blk_start = block_modules_vaddr.unwrap_or(usize::MAX);
        let blk_end = blk_start.saturating_add(BLOCK_MODULES_CAP);
        if let Some(ro_bytes) = elf.get(foff..foff + rsz) {
            let mut pos = 0usize;
            while pos + 8 <= ro_bytes.len() {
                let va = rva + pos;
                let in_cfg = va < cfg_end && va + 8 > cfg_start;
                let in_blk = va < blk_end && va + 8 > blk_start;
                if !in_cfg && !in_blk {
                    let w = u64::from_le_bytes(ro_bytes[pos..pos + 8].try_into().unwrap());
                    if (0x100..blob_len as u64).contains(&w) {
                        return Err(BlobError::Constraint(format!(
                            ".rodata+0x{pos:x} (va=0x{va:x}) holds an unrelocated link-time pointer 0x{w:x}"
                        )));
                    }
                }
                pos += 8;
            }
        }
    }

    let (Some(u), Some(r)) = (ioctl_addr, release_addr) else {
        return Err(BlobError::Constraint(
            "stub.elf is missing the callback_unlocked_ioctl or callback_release symbol"
                .to_string(),
        ));
    };
    let expected = (HASH_SLOTS[0].0, HASH_SLOTS[1].0);
    let actual = (u.saturating_sub(4), r.saturating_sub(4));
    if actual != expected {
        return Err(BlobError::Constraint(format!(
            "HASH_SLOTS (0x{:x}, 0x{:x}) does not match the actual callback slots in stub.elf (0x{:x}, 0x{:x})",
            expected.0, expected.1, actual.0, actual.1
        )));
    }
    Ok(())
}

/// Offset table in `stub.elf` for auxiliary hook entries and stock-resume trampolines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookElfOffsets {
    /// `__stub_avc_denied` offset.
    pub stub_avc_denied: usize,
    /// `__stub_filename_lookup` offset.
    pub stub_filename_lookup: usize,
    /// `__stub_do_filp_open` offset.
    pub stub_do_filp_open: usize,
    /// `__orig_filename_lookup` offset.
    pub orig_filename_lookup: usize,
    /// `__orig_do_filp_open` offset.
    pub orig_do_filp_open: usize,
    /// `__stub_slow_avc_audit` offset (audit suppression entry).
    pub stub_slow_avc_audit: usize,
    /// `__orig_slow_avc_audit` offset (stock resume trampoline).
    pub orig_slow_avc_audit: usize,
    /// `__stub_binder_transaction` offset (vendor-oracle denial entry; 0 when the stub predates it).
    pub stub_binder_transaction: usize,
    /// `__orig_binder_transaction` offset (stock resume trampoline; 0 when absent).
    pub orig_binder_transaction: usize,
    /// `__stub_vfs_ioctl` offset (KGSL cross-process ownership isolation; 0 when absent).
    pub stub_vfs_ioctl: usize,
    /// `__orig_vfs_ioctl` offset (stock resume trampoline; 0 when absent).
    pub orig_vfs_ioctl: usize,
    /// `__stub_clock_gettime` offset (protected-PID CPU clock consistency; 0 when absent).
    pub stub_clock_gettime: usize,
    /// `__orig_clock_gettime` offset (stock resume trampoline; 0 when absent).
    pub orig_clock_gettime: usize,
    /// `__stub_clock_getres` offset (protected-PID CPU clock consistency; 0 when absent).
    pub stub_clock_getres: usize,
    /// `__orig_clock_getres` offset (stock resume trampoline; 0 when absent).
    pub orig_clock_getres: usize,
    /// `__stub_pid_kill` offset (cross-PID signal consistency; 0 when absent).
    pub stub_pid_kill: usize,
    /// `__orig_pid_kill` offset (stock resume trampoline; 0 when absent).
    pub orig_pid_kill: usize,
    /// `__stub_pid_tgkill` offset (cross-PID/TID signal consistency; 0 when absent).
    pub stub_pid_tgkill: usize,
    /// `__orig_pid_tgkill` offset (stock resume trampoline; 0 when absent).
    pub orig_pid_tgkill: usize,
    /// `__stub_pid_pidfd_open` offset (cross-PID pidfd consistency; 0 when absent).
    pub stub_pid_pidfd_open: usize,
    /// `__orig_pid_pidfd_open` offset (stock resume trampoline; 0 when absent).
    pub orig_pid_pidfd_open: usize,
    /// `__stub_pid_getpgid` offset (cross-PID pgid consistency; 0 when absent).
    pub stub_pid_getpgid: usize,
    /// `__orig_pid_getpgid` offset (stock resume trampoline; 0 when absent).
    pub orig_pid_getpgid: usize,
    /// `__stub_pid_getsid` offset (cross-PID sid consistency; 0 when absent).
    pub stub_pid_getsid: usize,
    /// `__orig_pid_getsid` offset (stock resume trampoline; 0 when absent).
    pub orig_pid_getsid: usize,
    /// `__stub_pid_sched_aff` offset (cross-PID sched_getaffinity consistency; 0 when absent).
    pub stub_pid_sched_aff: usize,
    /// `__orig_pid_sched_aff` offset (stock resume trampoline; 0 when absent).
    pub orig_pid_sched_aff: usize,
    /// `__stub_find_task_by_vpid` offset (central pid->task lookup guard; 0 when absent).
    pub stub_find_task_by_vpid: usize,
    /// `__orig_find_task_by_vpid` offset (stock resume trampoline; 0 when absent).
    pub orig_find_task_by_vpid: usize,
    /// `__stub_pid_sched_getscheduler` offset (cross-PID sched_getscheduler consistency).
    pub stub_pid_sched_getscheduler: usize,
    /// `__orig_pid_sched_getscheduler` offset (stock resume trampoline).
    pub orig_pid_sched_getscheduler: usize,
    /// `__stub_pid_sched_getparam` offset (cross-PID sched_getparam consistency).
    pub stub_pid_sched_getparam: usize,
    /// `__orig_pid_sched_getparam` offset (stock resume trampoline).
    pub orig_pid_sched_getparam: usize,
    /// `__stub_pid_sched_rr` offset (cross-PID sched_rr_get_interval consistency).
    pub stub_pid_sched_rr: usize,
    /// `__orig_pid_sched_rr` offset (stock resume trampoline).
    pub orig_pid_sched_rr: usize,
    /// `__stub_pid_sched_getattr` offset (cross-PID sched_getattr consistency).
    pub stub_pid_sched_getattr: usize,
    /// `__orig_pid_sched_getattr` offset (stock resume trampoline).
    pub orig_pid_sched_getattr: usize,
    /// `__stub_pid_prlimit64` offset (cross-PID prlimit64 consistency).
    pub stub_pid_prlimit64: usize,
    /// `__orig_pid_prlimit64` offset (stock resume trampoline).
    pub orig_pid_prlimit64: usize,
    /// `__stub_pid_rt_sigqueueinfo` offset (cross-PID rt_sigqueueinfo consistency).
    pub stub_pid_rt_sigqueueinfo: usize,
    /// `__orig_pid_rt_sigqueueinfo` offset (stock resume trampoline).
    pub orig_pid_rt_sigqueueinfo: usize,
    /// `__stub_init_module` offset (module blacklist hook; 0 when absent).
    pub stub_init_module: usize,
    /// `__orig_init_module` offset (stock resume trampoline; 0 when absent).
    pub orig_init_module: usize,
    /// `__stub_finit_module` offset (module blacklist hook; 0 when absent).
    pub stub_finit_module: usize,
    /// `__orig_finit_module` offset (stock resume trampoline; 0 when absent).
    pub orig_finit_module: usize,
    /// `__block_modules` offset inside blob (0 when absent).
    pub block_modules: usize,
    /// `__stub_avc_denied_v61` offset (9-arg `avc_denied` Shape B; 0 when absent).
    pub stub_avc_denied_v61: usize,
    /// `__stub_avc_denied_v64` offset (8-arg `avc_denied` general entry hook; 0 when absent).
    pub stub_avc_denied_v64: usize,
    /// `__orig_avc_denied` offset (Shape B stock resume trampoline; 0 when absent).
    pub orig_avc_denied: usize,
    /// `__cfi_allow_ids` offset inside blob (two 64-bit jump-table CFI IDs; 0 when absent).
    pub cfi_allow_ids: usize,
    /// `__stub_cfi_slowpath` offset (5.10/5.15 jump-table CFI slowpath hook; 0 when absent).
    pub stub_cfi_slowpath: usize,
    /// `__orig_cfi_slowpath` offset (stock resume trampoline; 0 when absent).
    pub orig_cfi_slowpath: usize,
}

/// Extract auxiliary entry and stock-resume trampoline offsets from `stub.elf`'s symtab.
pub fn find_hook_symbols(elf_path: &Path) -> Result<HookElfOffsets, BlobError> {
    let elf = std::fs::read(elf_path)?;
    if elf.len() < 0x40 || &elf[0..4] != b"\x7fELF" {
        return Err(BlobError::Constraint(
            "stub.elf is not a valid ELF64".to_string(),
        ));
    }
    let rd16 = |o: usize| -> Result<usize, BlobError> {
        let b = elf
            .get(o..o + 2)
            .ok_or_else(|| BlobError::Constraint("ELF header out of bounds".to_string()))?;
        Ok(u16::from_le_bytes([b[0], b[1]]) as usize)
    };
    let rd32 = |o: usize| -> Result<u32, BlobError> {
        let b = elf
            .get(o..o + 4)
            .ok_or_else(|| BlobError::Constraint("ELF header out of bounds".to_string()))?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let rd64 = |o: usize| -> Result<u64, BlobError> {
        let b = elf
            .get(o..o + 8)
            .ok_or_else(|| BlobError::Constraint("ELF header out of bounds".to_string()))?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    };

    let shoff = rd64(0x28)? as usize;
    let shentsize = rd16(0x3a)?;
    let shnum = rd16(0x3c)?;

    let mut stub_avc_denied = None;
    let mut stub_filename_lookup = None;
    let mut stub_do_filp_open = None;
    let mut orig_filename_lookup = None;
    let mut orig_do_filp_open = None;
    let mut stub_slow_avc_audit = None;
    let mut stub_binder_transaction = None;
    let mut orig_binder_transaction = None;
    let mut stub_vfs_ioctl = None;
    let mut orig_vfs_ioctl = None;
    let mut stub_clock_gettime = None;
    let mut orig_clock_gettime = None;
    let mut stub_clock_getres = None;
    let mut orig_clock_getres = None;
    let mut stub_pid_kill = None;
    let mut orig_pid_kill = None;
    let mut stub_pid_tgkill = None;
    let mut orig_pid_tgkill = None;
    let mut stub_pid_pidfd_open = None;
    let mut orig_pid_pidfd_open = None;
    let mut stub_pid_getpgid = None;
    let mut orig_pid_getpgid = None;
    let mut stub_pid_getsid = None;
    let mut orig_pid_getsid = None;
    let mut stub_pid_sched_aff = None;
    let mut orig_pid_sched_aff = None;
    let mut stub_find_task_by_vpid = None;
    let mut orig_find_task_by_vpid = None;
    let mut stub_pid_sched_getscheduler = None;
    let mut orig_pid_sched_getscheduler = None;
    let mut stub_pid_sched_getparam = None;
    let mut orig_pid_sched_getparam = None;
    let mut stub_pid_sched_rr = None;
    let mut orig_pid_sched_rr = None;
    let mut stub_pid_sched_getattr = None;
    let mut orig_pid_sched_getattr = None;
    let mut stub_pid_prlimit64 = None;
    let mut orig_pid_prlimit64 = None;
    let mut stub_pid_rt_sigqueueinfo = None;
    let mut orig_pid_rt_sigqueueinfo = None;
    let mut orig_slow_avc_audit = None;
    let mut stub_init_module = None;
    let mut orig_init_module = None;
    let mut stub_finit_module = None;
    let mut orig_finit_module = None;
    let mut block_modules = None;
    let mut stub_avc_denied_v61 = None;
    let mut stub_avc_denied_v64 = None;
    let mut orig_avc_denied = None;
    let mut cfi_allow_ids = None;
    let mut stub_cfi_slowpath = None;
    let mut orig_cfi_slowpath = None;

    for i in 0..shnum {
        let sh = shoff + i * shentsize;
        if rd32(sh + 4)? == 2 {
            let sym_off = rd64(sh + 24)? as usize;
            let sym_size = rd64(sh + 32)? as usize;
            let str_idx = rd32(sh + 40)? as usize;
            let entsize = rd64(sh + 56)? as usize;
            let str_sh = shoff + str_idx * shentsize;
            let str_off = rd64(str_sh + 24)? as usize;
            let str_size = rd64(str_sh + 32)? as usize;
            let strtab = elf
                .get(str_off..str_off + str_size)
                .ok_or_else(|| BlobError::Constraint("ELF strtab out of bounds".to_string()))?;

            let mut off = sym_off;
            while entsize >= 24 && off + entsize <= sym_off + sym_size {
                let st_name = rd32(off)? as usize;
                let st_value = rd64(off + 8)? as usize;
                if let Some(rest) = strtab.get(st_name..) {
                    let end = rest.iter().position(|&b| b == 0).unwrap_or(0);
                    if let Ok(sym) = std::str::from_utf8(&rest[..end]) {
                        match sym {
                            "__stub_avc_denied" => stub_avc_denied = Some(st_value),
                            "__stub_filename_lookup" => stub_filename_lookup = Some(st_value),
                            "__stub_do_filp_open" => stub_do_filp_open = Some(st_value),
                            "__orig_filename_lookup" => orig_filename_lookup = Some(st_value),
                            "__orig_do_filp_open" => orig_do_filp_open = Some(st_value),
                            "__stub_binder_transaction" => stub_binder_transaction = Some(st_value),
                            "__orig_binder_transaction" => orig_binder_transaction = Some(st_value),
                            "__stub_vfs_ioctl" => stub_vfs_ioctl = Some(st_value),
                            "__orig_vfs_ioctl" => orig_vfs_ioctl = Some(st_value),
                            "__stub_clock_gettime" => stub_clock_gettime = Some(st_value),
                            "__orig_clock_gettime" => orig_clock_gettime = Some(st_value),
                            "__stub_clock_getres" => stub_clock_getres = Some(st_value),
                            "__orig_clock_getres" => orig_clock_getres = Some(st_value),
                            "__stub_pid_kill" => stub_pid_kill = Some(st_value),
                            "__orig_pid_kill" => orig_pid_kill = Some(st_value),
                            "__stub_pid_tgkill" => stub_pid_tgkill = Some(st_value),
                            "__orig_pid_tgkill" => orig_pid_tgkill = Some(st_value),
                            "__stub_pid_pidfd_open" => stub_pid_pidfd_open = Some(st_value),
                            "__orig_pid_pidfd_open" => orig_pid_pidfd_open = Some(st_value),
                            "__stub_pid_getpgid" => stub_pid_getpgid = Some(st_value),
                            "__orig_pid_getpgid" => orig_pid_getpgid = Some(st_value),
                            "__stub_pid_getsid" => stub_pid_getsid = Some(st_value),
                            "__orig_pid_getsid" => orig_pid_getsid = Some(st_value),
                            "__stub_pid_sched_aff" => stub_pid_sched_aff = Some(st_value),
                            "__orig_pid_sched_aff" => orig_pid_sched_aff = Some(st_value),
                            "__stub_find_task_by_vpid" => stub_find_task_by_vpid = Some(st_value),
                            "__orig_find_task_by_vpid" => orig_find_task_by_vpid = Some(st_value),
                            "__stub_pid_sched_getscheduler" => {
                                stub_pid_sched_getscheduler = Some(st_value)
                            }
                            "__orig_pid_sched_getscheduler" => {
                                orig_pid_sched_getscheduler = Some(st_value)
                            }
                            "__stub_pid_sched_getparam" => stub_pid_sched_getparam = Some(st_value),
                            "__orig_pid_sched_getparam" => orig_pid_sched_getparam = Some(st_value),
                            "__stub_pid_sched_rr" => stub_pid_sched_rr = Some(st_value),
                            "__orig_pid_sched_rr" => orig_pid_sched_rr = Some(st_value),
                            "__stub_pid_sched_getattr" => stub_pid_sched_getattr = Some(st_value),
                            "__orig_pid_sched_getattr" => orig_pid_sched_getattr = Some(st_value),
                            "__stub_pid_prlimit64" => stub_pid_prlimit64 = Some(st_value),
                            "__orig_pid_prlimit64" => orig_pid_prlimit64 = Some(st_value),
                            "__stub_pid_rt_sigqueueinfo" => {
                                stub_pid_rt_sigqueueinfo = Some(st_value)
                            }
                            "__orig_pid_rt_sigqueueinfo" => {
                                orig_pid_rt_sigqueueinfo = Some(st_value)
                            }
                            "__stub_slow_avc_audit" => stub_slow_avc_audit = Some(st_value),
                            "__orig_slow_avc_audit" => orig_slow_avc_audit = Some(st_value),
                            "__stub_init_module" => stub_init_module = Some(st_value),
                            "__orig_init_module" => orig_init_module = Some(st_value),
                            "__stub_finit_module" => stub_finit_module = Some(st_value),
                            "__orig_finit_module" => orig_finit_module = Some(st_value),
                            "__block_modules" => block_modules = Some(st_value),
                            "__stub_avc_denied_v61" => stub_avc_denied_v61 = Some(st_value),
                            "__stub_avc_denied_v64" => stub_avc_denied_v64 = Some(st_value),
                            "__orig_avc_denied" => orig_avc_denied = Some(st_value),
                            "__cfi_allow_ids" => cfi_allow_ids = Some(st_value),
                            "__stub_cfi_slowpath" => stub_cfi_slowpath = Some(st_value),
                            "__orig_cfi_slowpath" => orig_cfi_slowpath = Some(st_value),
                            _ => {}
                        }
                    }
                }
                off += entsize;
            }
        }
    }

    Ok(HookElfOffsets {
        stub_avc_denied: stub_avc_denied.ok_or_else(|| {
            BlobError::Constraint("stub.elf is missing the __stub_avc_denied symbol".to_string())
        })?,
        stub_filename_lookup: stub_filename_lookup.ok_or_else(|| {
            BlobError::Constraint(
                "stub.elf is missing the __stub_filename_lookup symbol".to_string(),
            )
        })?,
        stub_do_filp_open: stub_do_filp_open.ok_or_else(|| {
            BlobError::Constraint("stub.elf is missing the __stub_do_filp_open symbol".to_string())
        })?,
        orig_filename_lookup: orig_filename_lookup.ok_or_else(|| {
            BlobError::Constraint(
                "stub.elf is missing the __orig_filename_lookup symbol".to_string(),
            )
        })?,
        orig_do_filp_open: orig_do_filp_open.ok_or_else(|| {
            BlobError::Constraint("stub.elf is missing the __orig_do_filp_open symbol".to_string())
        })?,
        // Audit suppression is optional: treat missing symbols in older stubs as absent
        // so the engine skips it instead of failing the entire build.
        stub_slow_avc_audit: stub_slow_avc_audit.unwrap_or(0),
        orig_slow_avc_audit: orig_slow_avc_audit.unwrap_or(0),
        stub_binder_transaction: stub_binder_transaction.unwrap_or(0),
        orig_binder_transaction: orig_binder_transaction.unwrap_or(0),
        stub_vfs_ioctl: stub_vfs_ioctl.unwrap_or(0),
        orig_vfs_ioctl: orig_vfs_ioctl.unwrap_or(0),
        stub_clock_gettime: stub_clock_gettime.unwrap_or(0),
        orig_clock_gettime: orig_clock_gettime.unwrap_or(0),
        stub_clock_getres: stub_clock_getres.unwrap_or(0),
        orig_clock_getres: orig_clock_getres.unwrap_or(0),
        stub_pid_kill: stub_pid_kill.unwrap_or(0),
        orig_pid_kill: orig_pid_kill.unwrap_or(0),
        stub_pid_tgkill: stub_pid_tgkill.unwrap_or(0),
        orig_pid_tgkill: orig_pid_tgkill.unwrap_or(0),
        stub_pid_pidfd_open: stub_pid_pidfd_open.unwrap_or(0),
        orig_pid_pidfd_open: orig_pid_pidfd_open.unwrap_or(0),
        stub_pid_getpgid: stub_pid_getpgid.unwrap_or(0),
        orig_pid_getpgid: orig_pid_getpgid.unwrap_or(0),
        stub_pid_getsid: stub_pid_getsid.unwrap_or(0),
        orig_pid_getsid: orig_pid_getsid.unwrap_or(0),
        stub_pid_sched_aff: stub_pid_sched_aff.unwrap_or(0),
        orig_pid_sched_aff: orig_pid_sched_aff.unwrap_or(0),
        stub_find_task_by_vpid: stub_find_task_by_vpid.unwrap_or(0),
        orig_find_task_by_vpid: orig_find_task_by_vpid.unwrap_or(0),
        stub_pid_sched_getscheduler: stub_pid_sched_getscheduler.unwrap_or(0),
        orig_pid_sched_getscheduler: orig_pid_sched_getscheduler.unwrap_or(0),
        stub_pid_sched_getparam: stub_pid_sched_getparam.unwrap_or(0),
        orig_pid_sched_getparam: orig_pid_sched_getparam.unwrap_or(0),
        stub_pid_sched_rr: stub_pid_sched_rr.unwrap_or(0),
        orig_pid_sched_rr: orig_pid_sched_rr.unwrap_or(0),
        stub_pid_sched_getattr: stub_pid_sched_getattr.unwrap_or(0),
        orig_pid_sched_getattr: orig_pid_sched_getattr.unwrap_or(0),
        stub_pid_prlimit64: stub_pid_prlimit64.unwrap_or(0),
        orig_pid_prlimit64: orig_pid_prlimit64.unwrap_or(0),
        stub_pid_rt_sigqueueinfo: stub_pid_rt_sigqueueinfo.unwrap_or(0),
        orig_pid_rt_sigqueueinfo: orig_pid_rt_sigqueueinfo.unwrap_or(0),
        stub_init_module: stub_init_module.unwrap_or(0),
        orig_init_module: orig_init_module.unwrap_or(0),
        stub_finit_module: stub_finit_module.unwrap_or(0),
        orig_finit_module: orig_finit_module.unwrap_or(0),
        block_modules: block_modules.unwrap_or(0),
        stub_avc_denied_v61: stub_avc_denied_v61.unwrap_or(0),
        stub_avc_denied_v64: stub_avc_denied_v64.unwrap_or(0),
        orig_avc_denied: orig_avc_denied.unwrap_or(0),
        cfi_allow_ids: cfi_allow_ids.unwrap_or(0),
        stub_cfi_slowpath: stub_cfi_slowpath.unwrap_or(0),
        orig_cfi_slowpath: orig_cfi_slowpath.unwrap_or(0),
    })
}

/// Backfill a stock-function replay trampoline (`bti c` + `displaced0` + `displaced1` + `b <resume_rva>`).
pub fn write_orig_trampoline(
    blob: &mut [u8],
    blob_rva: usize,
    sym_off: usize,
    displaced: [u32; 2],
    resume_rva: usize,
) -> Result<(), BlobError> {
    if sym_off + 16 > blob.len() {
        return Err(BlobError::Constraint(format!(
            "stock trampoline offset 0x{sym_off:x} is out of bounds"
        )));
    }
    let w0 = u32::from_le_bytes(blob[sym_off..sym_off + 4].try_into().unwrap());
    let w1 = u32::from_le_bytes(blob[sym_off + 4..sym_off + 8].try_into().unwrap());
    let w2 = u32::from_le_bytes(blob[sym_off + 8..sym_off + 12].try_into().unwrap());
    let w3 = u32::from_le_bytes(blob[sym_off + 12..sym_off + 16].try_into().unwrap());
    if w0 != 0xD503_245F || w1 != 0xD503_201F || w2 != 0xD503_201F || w3 != 0x1400_0000 {
        return Err(BlobError::Constraint(format!(
            "stock trampoline 0x{sym_off:x} template mismatch: [{w0:08x}, {w1:08x}, {w2:08x}, {w3:08x}]"
        )));
    }
    let branch = crate::hook::encode_b(blob_rva + sym_off + 12, resume_rva).ok_or_else(|| {
        BlobError::Constraint(format!(
            "stock trampoline 0x{:x} to resume address 0x{resume_rva:x} exceeds +/-128 MiB",
            blob_rva + sym_off + 12
        ))
    })?;
    blob[sym_off + 4..sym_off + 8].copy_from_slice(&displaced[0].to_le_bytes());
    blob[sym_off + 8..sym_off + 12].copy_from_slice(&displaced[1].to_le_bytes());
    blob[sym_off + 12..sym_off + 16].copy_from_slice(&branch.to_le_bytes());
    Ok(())
}

/// Type-hash slots for callback entries (backfilled by the injector).
///
/// `callback_unlocked_ioctl` and `callback_release` each have a `.word 0x00000000`
/// placeholder 4 bytes before entry. The injector fills them with the hashes extracted
/// by `patch-engine typehash` so the kernel's kCFI check succeeds.
pub const HASH_SLOTS: [(usize, &str); 2] = [(0x174, "unlocked_ioctl"), (0x1a8, "release")];

/// Locate the callback type-hash slots in `blob`, returning `(unlocked_ioctl_off, release_off)`.
///
/// Requires unique, zero-initialized slots.
pub fn find_hash_slots(blob: &[u8]) -> Result<(usize, usize), BlobError> {
    let mut unlocked: Option<usize> = None;
    let mut release: Option<usize> = None;
    for (off, name) in HASH_SLOTS {
        if off + 4 > blob.len() {
            return Err(BlobError::Constraint(format!(
                "hash slot {} is out of bounds (blob is {} B)",
                name,
                blob.len()
            )));
        }
        // Placeholder must be all zeros (not yet populated by the injector).
        if blob[off..off + 4] != [0, 0, 0, 0] {
            return Err(BlobError::Constraint(format!(
                "hash slot {} is already occupied (0x{:08x}); it cannot be injected twice",
                name,
                u32::from_le_bytes([blob[off], blob[off + 1], blob[off + 2], blob[off + 3]])
            )));
        }
        match name {
            "unlocked_ioctl" => unlocked = Some(off),
            "release" => release = Some(off),
            _ => unreachable!(),
        }
    }
    match (unlocked, release) {
        (Some(u), Some(r)) => Ok((u, r)),
        _ => Err(BlobError::Constraint("incomplete hash slots".to_string())),
    }
}

/// Write type hashes into the callback entry slots.
pub fn write_hash_slots(blob: &mut [u8], unlocked: u32, release: u32) -> Result<(), BlobError> {
    let (u_off, r_off) = find_hash_slots(blob)?;
    blob[u_off..u_off + 4].copy_from_slice(&unlocked.to_le_bytes());
    blob[r_off..r_off + 4].copy_from_slice(&release.to_le_bytes());
    Ok(())
}

/// Write the two 64-bit jump-table CFI type IDs into `__cfi_allow_ids`.
pub fn write_cfi_allow_ids(
    blob: &mut [u8],
    off: usize,
    unlocked_ioctl: u64,
    release: u64,
) -> Result<(), BlobError> {
    if off == 0 || !off.is_multiple_of(8) || off + 16 > blob.len() {
        return Err(BlobError::Constraint(format!(
            "cfi allow-ids slot 0x{off:x} is out of bounds (blob is {} B)",
            blob.len()
        )));
    }
    if blob[off..off + 16].iter().any(|&b| b != 0) {
        return Err(BlobError::Constraint(
            "cfi allow-ids slot is already occupied; it cannot be injected twice".to_string(),
        ));
    }
    blob[off..off + 8].copy_from_slice(&unlocked_ioctl.to_le_bytes());
    blob[off + 8..off + 16].copy_from_slice(&release.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Write a complete trampoline tail (takeover exit + replay slots).
    fn write_tail(blob: &mut [u8], at: usize) {
        blob[at..at + 4].copy_from_slice(&0xB400_0071u32.to_le_bytes()); // cbz x17, +8
        blob[at + 4..at + 8].copy_from_slice(&0xAA10_03E0u32.to_le_bytes()); // mov x0, x16
        blob[at + 8..at + 12].copy_from_slice(&0xD65F_03C0u32.to_le_bytes()); // ret
        blob[at + 12..at + 16].copy_from_slice(&0xD503_201Fu32.to_le_bytes()); // nop slot 0
        blob[at + 16..at + 20].copy_from_slice(&0xD503_201Fu32.to_le_bytes()); // nop slot 1
        blob[at + 20..at + 24].copy_from_slice(&0xD65F_0140u32.to_le_bytes()); // ret x10
    }

    #[test]
    fn finds_replay_slot_after_the_takeover_exit() {
        let mut blob = vec![0u8; 0x100];
        blob[..4].copy_from_slice(&0xD503_245Fu32.to_le_bytes()); // bti c
        write_tail(&mut blob, 0x80);
        assert!(matches!(find_replay_slot(&blob), Ok((0x8c, 0x90))));
    }

    #[test]
    fn writes_displaced_instructions_into_replay_slot() {
        let mut blob = vec![0u8; 0x100];
        write_tail(&mut blob, 0x80);

        // Local `__arm64_sys_reboot` prologue: `paciasp` + `sub sp,sp,#0x150`
        write_replay_slot(&mut blob, [0xD503_233F, 0xD105_43FF]).expect("should write");
        assert_eq!(
            u32::from_le_bytes(blob[0x8c..0x90].try_into().unwrap()),
            0xD503_233F
        );
        assert_eq!(
            u32::from_le_bytes(blob[0x90..0x94].try_into().unwrap()),
            0xD105_43FF
        );
        // `ret x10` and the takeover exit must remain unchanged.
        assert_eq!(
            u32::from_le_bytes(blob[0x94..0x98].try_into().unwrap()),
            0xD65F_0140
        );
        assert_eq!(
            u32::from_le_bytes(blob[0x80..0x84].try_into().unwrap()),
            0xB400_0071
        );
    }

    #[test]
    fn rejects_blob_without_replay_slot() {
        let blob = vec![0u8; 0x100];
        assert!(matches!(
            find_replay_slot(&blob),
            Err(BlobError::Constraint(_))
        ));
    }

    #[test]
    fn rejects_ambiguous_replay_slot() {
        // Two anchors: cannot determine which one to overwrite.
        let mut blob = vec![0u8; 0x200];
        write_tail(&mut blob, 0x40);
        write_tail(&mut blob, 0xc0);
        assert!(matches!(
            find_replay_slot(&blob),
            Err(BlobError::Constraint(_))
        ));
    }

    #[test]
    fn verify_rejects_blob_without_config_signature() {
        let blob = vec![0x5F, 0x24, 0x03, 0xD5];
        assert!(matches!(verify_blob(&blob), Err(BlobError::Constraint(_))));
    }

    #[test]
    fn verify_rejects_wrong_first_instruction() {
        let mut blob = vec![0u8; 0x100];
        // First instruction is not `bti c`.
        blob[..4].copy_from_slice(&0xD503_201Fu32.to_le_bytes());
        let sig = shared_abi::PatchConfig::SIGNATURE;
        blob[0x40..0x40 + sig.len()].copy_from_slice(&sig);
        assert!(matches!(verify_blob(&blob), Err(BlobError::Constraint(_))));
    }

    #[test]
    fn verify_accepts_well_formed_blob() {
        // Fixture must cover the hash slots (`HASH_SLOTS`), otherwise `find_hash_slots` goes out of bounds.
        let mut blob = vec![0u8; 0x200];
        blob[..4].copy_from_slice(&0xD503_245Fu32.to_le_bytes());
        let sig = shared_abi::PatchConfig::SIGNATURE;
        blob[0x40..0x40 + sig.len()].copy_from_slice(&sig);
        // Replay slot anchor: takeover exit + two NOPs + `ret x10`.
        write_tail(&mut blob, 0x80);
        // Keep hash slots all-zero (not yet populated by the injector).
        assert!(verify_blob(&blob).is_ok());
    }

    #[test]
    fn writes_type_hashes_into_callback_slots() {
        let mut blob = vec![0u8; 0x200];
        blob[..4].copy_from_slice(&0xD503_245Fu32.to_le_bytes());
        // Device-measured hashes (both paths agree in `patch-engine typehash`).
        write_hash_slots(&mut blob, 0xe014_08cd, 0x8f07_ca55).expect("should write");
        let u_off = HASH_SLOTS[0].0;
        let r_off = HASH_SLOTS[1].0;
        assert_eq!(
            u32::from_le_bytes(blob[u_off..u_off + 4].try_into().unwrap()),
            0xe014_08cd
        );
        assert_eq!(
            u32::from_le_bytes(blob[r_off..r_off + 4].try_into().unwrap()),
            0x8f07_ca55
        );
        // Repeated writes must be rejected (slots are already occupied).
        assert!(matches!(
            write_hash_slots(&mut blob, 0xdead_beef, 0xdead_beef),
            Err(BlobError::Constraint(_))
        ));
    }

    #[test]
    fn verify_rejects_duplicate_signature() {
        let mut blob = vec![0u8; 0x200];
        blob[..4].copy_from_slice(&0xD503_245Fu32.to_le_bytes());
        let sig = shared_abi::PatchConfig::SIGNATURE;
        blob[0x40..0x40 + sig.len()].copy_from_slice(&sig);
        blob[0x80..0x80 + sig.len()].copy_from_slice(&sig);
        assert!(matches!(verify_blob(&blob), Err(BlobError::Constraint(_))));
    }

    #[test]
    fn verify_rejects_oversized_blob() {
        let mut blob = vec![0u8; 33 * 1024];
        blob[..4].copy_from_slice(&0xD503_245Fu32.to_le_bytes());
        let sig = shared_abi::PatchConfig::SIGNATURE;
        blob[0x40..0x40 + sig.len()].copy_from_slice(&sig);
        assert!(matches!(verify_blob(&blob), Err(BlobError::Constraint(_))));
    }

    #[test]
    fn validates_and_writes_block_modules() {
        assert!(valid_block_modules(DEFAULT_BLOCK_MODULES));
        assert!(valid_block_modules(""));
        assert!(valid_block_modules(
            "vr,vklp,oplus_secure_guard,oplus_secure_guard_new,mkp"
        ));
        assert!(!valid_block_modules("vr;rm -rf /"));
        assert!(!valid_block_modules("vr,,vklp"));
        assert!(!valid_block_modules(&"a".repeat(256)));

        let mut blob = vec![0xAAu8; 0x200];
        write_block_modules(&mut blob, 0x100, "vr,vklp").expect("write should succeed");
        assert_eq!(&blob[0x100..0x107], b"vr,vklp");
        assert_eq!(blob[0x107], 0);
        assert!(blob[0x108..0x140].iter().all(|&b| b == 0));
        assert!(write_block_modules(&mut blob, 0x100, "bad;name").is_err());
        assert!(write_block_modules(&mut blob, 0x1F0, "vr").is_err());
    }
}
