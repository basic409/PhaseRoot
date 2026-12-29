// SPDX-License-Identifier: GPL-2.0-only
//! `patch-engine` command-line entry point.

use std::path::Path;
use std::process::ExitCode;

use patch_engine::bootimg::BootImage;
use patch_engine::entry::{Replay, Verdict};
use patch_engine::image::{Compression, ImageHeader};
use patch_engine::inject::{inject, DEFAULT_ALIGN};
use patch_engine::kallsyms::Kallsyms;
use patch_engine::ksymtab::Ksymtab;
use patch_engine::pe;
use patch_engine::scan::{guess_compression, scan_payload, summarize};
use shared_abi::config::{HookDescriptor, PatchConfig, ScratchDescriptor};

/// Payload scan window (vendor padding rarely exceeds a few hundred KB; 8 MiB is ample).
const SCAN_WINDOW: usize = 8 * 1024 * 1024;

type CmdResult = Result<(), Box<dyn std::error::Error>>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first() else {
        usage();
        return ExitCode::from(2);
    };
    let rest = &args[1..];

    let result = match command.as_str() {
        "info" => cmd_info(rest),
        "layout" => cmd_layout(rest),
        "image-map" => cmd_image_map(rest),
        "extract" => cmd_extract(rest),
        "inject" => cmd_inject(rest),
        "symbols" => cmd_symbols(rest),
        "kallsyms" => cmd_kallsyms(rest),
        "offsets" => cmd_offsets(rest),
        "survey" => cmd_survey(rest),
        "assemble" => cmd_assemble(rest),
        "entries" => cmd_entries(rest),
        "dis" => cmd_dis(rest),
        "holes" => cmd_holes(rest),
        "typehash" => cmd_typehash(rest),
        "initrc-apply" => cmd_initrc_apply(rest),
        "patch" => cmd_patch(rest),
        "unpatch" => cmd_unpatch(rest),
        "ksu-check" => cmd_ksu_check(rest),
        "ksu-restore" => cmd_ksu_restore(rest),
        "emit-stub" => cmd_emit_stub(rest),
        other => {
            eprintln!("unknown subcommand: {other}");
            usage();
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage() {
    eprintln!(
        "usage:
  patch-engine info    <boot.img>
  patch-engine layout  <boot.img>
  patch-engine image-map <boot.img>         # JSON payload range and format, read-only
  patch-engine extract <boot.img> --payload kernel|ramdisk --out <path>
  patch-engine symbols <boot.img> [--prefix <PREFIX>] [--limit <N>]   # omit --limit to print all
  patch-engine kallsyms <boot.img> [--name <SYMBOL>]...
  patch-engine offsets <boot.img>
  patch-engine survey  <boot.img>          # every candidate of every slot at every anchor (diagnostic)
  patch-engine assemble <boot.img> --out <cfg.bin> [--entry <SYMBOL> --stub-offset <hex>]
  patch-engine entries  <boot.img> [--stub-offset <hex>]   # entry screening + patch preview
  patch-engine dis      <boot.img> --sym <SYMBOL> [--count N] [--off <hex>]   # prologue disassembly (H1 diagnostic)
  patch-engine holes    <boot.img>          # executable code hole (no runtime page-permission change)
  patch-engine typehash <boot.img>          # two-way cross-check of the indirect-call type hash
  patch-engine initrc-apply --secrets <cfg.bin> --source <vold.rc> --out <dir>
                        # host-side init.rc redirect artifacts (no flashing, no device access)
  patch-engine patch    <boot.img> --out <patched.img> [--entry <SYMBOL>] [--secrets <cfg.bin>] [--stub-dir <dir>]
                        [--block-modules <NAMES>] [--force-repatch] [--save-unpatched <stock.img>]
                        # one shot: extract stub -> derive -> assemble -> inject
  patch-engine unpatch  <patched.img> --out <restored.img> [--force-overwrite]
                        # exact reversal of a patched boot.img back to stock kernel
  patch-engine ksu-check <init_boot.img>
                        # inspect init_boot/boot ramdisk for KernelSU patches (JSON output)
  patch-engine ksu-restore <init_boot.img> --out <restored.img> [--force-overwrite]
                        # strip KernelSU from ramdisk (restores init.real -> init, preserves AVBf)
  patch-engine inject  <boot.img> --stub <blob> --config <cfg.bin> --out <path> [--align {DEFAULT_ALIGN}]
  patch-engine emit-stub --lib <libkernel_stub.a> --link-script <link.ld> --out <dir>
                        # emit stub.elf + stub.bin (the Manager APK assets; regenerate when the payload changes)"
    );
}

/// Decompress and write out a payload for manual verification that the output is a valid cpio / `Image`.
fn cmd_extract(args: &[String]) -> CmdResult {
    let mut image_path: Option<&str> = None;
    let mut payload = "kernel".to_string();
    let mut out_path: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--payload" => {
                payload = args
                    .get(i + 1)
                    .ok_or("--payload needs a value")?
                    .to_string();
                i += 2;
            }
            "--out" => {
                out_path = Some(args.get(i + 1).ok_or("--out needs a value")?);
                i += 2;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {other}").into())
            }
            other => {
                if image_path.is_some() {
                    return Err(format!("unexpected argument: {other}").into());
                }
                image_path = Some(other);
                i += 1;
            }
        }
    }

    let image_path = image_path.ok_or("missing image path")?;
    let out_path = out_path.ok_or("missing --out")?;
    let data = std::fs::read(image_path)?;
    let img = BootImage::parse(&data)?;
    let raw = match payload.as_str() {
        "kernel" => img.kernel,
        "ramdisk" => img.ramdisk,
        other => return Err(format!("--payload must be kernel or ramdisk: {other}").into()),
    };
    if raw.is_empty() {
        return Err(format!("{payload} payload is empty").into());
    }
    let compression = Compression::detect(raw);
    let plain = patch_engine::image::decompress(raw)?;
    std::fs::write(out_path, &plain)?;
    println!("{payload} compression = {}", compression.as_str());
    println!("{} B → {out_path}（{} B）", raw.len(), plain.len());
    if plain.len() >= 6 {
        println!("header magic = {:?}", String::from_utf8_lossy(&plain[..6]));
    }
    Ok(())
}

/// Extract the single positional argument (image path).
///
/// Errors if missing or extra arguments are supplied: extra arguments usually mean a
/// misplaced flag value (e.g., passing a `--stub` value to another subcommand), and
/// silently ignoring them would mislead the caller into reading the wrong file.
fn exactly_one<'a>(args: &'a [String], sub: &str) -> Result<&'a str, Box<dyn std::error::Error>> {
    match args {
        [one] => Ok(one.as_str()),
        [] => Err(format!("{sub} missing image path").into()),
        _ => Err(format!(
            "{sub} takes exactly one image path, got {} arguments",
            args.len()
        )
        .into()),
    }
}

/// Return the uncompressed kernel payload; transparently decompresses gzip / LZ4 streams.
///
/// Shared by `symbols`, `kallsyms`, `offsets`, `entries`, `holes`, `typehash`, `assemble`,
/// `survey`, `dis`, and `patch`.
fn raw_kernel<'a>(
    img: &'a BootImage<'a>,
) -> Result<std::borrow::Cow<'a, [u8]>, Box<dyn std::error::Error>> {
    if img.kernel.is_empty() {
        return Err("the image has no kernel payload".into());
    }
    match Compression::detect(img.kernel) {
        Compression::Raw => Ok(std::borrow::Cow::Borrowed(img.kernel)),
        Compression::Gzip | Compression::Lz4Frame | Compression::Lz4Legacy => {
            let out = patch_engine::image::decompress(img.kernel)?;
            Ok(std::borrow::Cow::Owned(out))
        }
        other => Err(format!(
            "the kernel is a {} stream; decompress it first",
            other.as_str()
        )
        .into()),
    }
}

fn cmd_info(args: &[String]) -> CmdResult {
    let path = exactly_one(args, "info")?;
    let data = std::fs::read(path)?;
    let img = BootImage::parse(&data)?;

    println!("file        : {path} ({} B)", data.len());
    println!(
        "header      : v{} ({} B)",
        img.header.header_version, img.header.header_size
    );
    println!("header pad  : {} B", img.header.padding);
    println!("payload at  : 0x{:x}", img.payload_start());
    println!("kernel      : {} B", img.header.kernel_size);
    println!("kernel pad  : {} B", img.kernel_pad);
    println!("ramdisk     : {} B", img.header.ramdisk_size);
    println!("tail kept   : {} B", img.trailing.len());
    if !img.header.cmdline.is_empty() {
        println!("cmdline     : {}", img.header.cmdline);
    }
    let (major, minor, patch, year, month) = img.header.os_version_parts();
    println!("os_version  : {major}.{minor}.{patch} ({year}-{month:02})");
    println!("v4 signature: {} B", img.header.signature_size);

    if !img.kernel.is_empty() {
        let compression = Compression::detect(img.kernel);
        println!("kernel comp : {}", compression.as_str());
        if matches!(compression, Compression::Raw) {
            match ImageHeader::parse(img.kernel) {
                Some(h) => println!(
                    "Image header: text_offset=0x{:x} image_size=0x{:x} flags=0x{:x}",
                    h.text_offset, h.image_size, h.flags
                ),
                None => println!("Image header: missing or invalid"),
            }
        } else {
            // Compressed streams hide the raw `Image` header; reporting "missing header" would misclassify compressed kernels as corrupt.
            println!("Image header: payload is compressed; run extract first");
        }
        match pe::parse(img.kernel) {
            Some(p) => println!(
                "PE header   : SizeOfImage=0x{:x} entry_rva=0x{:x}",
                p.size_of_image, p.address_of_entry
            ),
            None => println!("PE header   : none (not wrapped by an EFI stub)"),
        }
    }
    if !img.ramdisk.is_empty() {
        println!(
            "ramdisk comp: {}",
            Compression::detect(img.ramdisk).as_str()
        );
    }

    if let Some(off) = img.trailing.windows(4).position(|w| w == b"AVB0") {
        println!("AVB vbmeta  : offset 0x{off:x} inside the tail");
    }
    let tail_len = img.trailing.len();
    if tail_len >= 64 && &img.trailing[tail_len - 64..tail_len - 60] == b"AVBf" {
        println!("AVB footer  : AVBf present at the partition end");
    }
    Ok(())
}

fn cmd_layout(args: &[String]) -> CmdResult {
    let path = exactly_one(args, "layout")?;
    let data = std::fs::read(path)?;
    let img = BootImage::parse(&data)?;
    for (name, payload) in [("kernel", img.kernel), ("ramdisk", img.ramdisk)] {
        if payload.is_empty() {
            continue;
        }
        let report = scan_payload(payload, SCAN_WINDOW.min(payload.len()));
        println!("[{name}] {}", summarize(&report));
        println!(
            "[{name}] compression = {}",
            guess_compression(&report, payload).as_str()
        );
    }
    Ok(())
}

/// Emit the two payload ranges from the same parser used by `info`.
fn cmd_image_map(args: &[String]) -> CmdResult {
    let path = exactly_one(args, "image-map")?;
    let data = std::fs::read(path)?;
    let image = BootImage::parse(&data)?;
    let kernel_format = Compression::detect(image.kernel).as_str();
    let ramdisk_format = Compression::detect(image.ramdisk).as_str();
    println!(
        concat!(
            "{{\"schema_version\":1,\"tool_version\":\"{}\",\"header_version\":{},\"signature_bytes\":{},",
            "\"kernel\":{{\"offset\":{},\"bytes\":{},\"format\":\"{}\"}},",
            "\"ramdisk\":{{\"offset\":{},\"bytes\":{},\"format\":\"{}\"}}}}"
        ),
        env!("CARGO_PKG_VERSION"),
        image.header.header_version,
        image.header.signature_size,
        image.payload_start(),
        image.kernel.len(),
        kernel_format,
        image.ramdisk_start(),
        image.ramdisk.len(),
        ramdisk_format
    );
    Ok(())
}

/// Parse `__ksymtab` inside the kernel payload to list exported symbols or filter by prefix.
///
/// Covers **exported** symbols only; unexported functions (`commit_creds`, etc.) require `kallsyms`.
///
/// Omitting `--limit` prints all matches; passing `0` errors because `0` is neither
/// "unlimited" nor "summary only"—silently printing nothing would mislead scripts into
/// thinking no symbols exist. Summary span/count info is always printed below.
fn cmd_symbols(args: &[String]) -> CmdResult {
    let mut image_path: Option<&str> = None;
    let mut prefix: Option<&str> = None;
    let mut limit: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--prefix" => {
                prefix = Some(args.get(i + 1).ok_or("--prefix needs a value")?);
                i += 2;
            }
            "--limit" => {
                let raw = args.get(i + 1).ok_or("--limit needs a value")?;
                let n = raw
                    .parse::<usize>()
                    .map_err(|_| format!("--limit is not a decimal integer: {raw}"))?;
                if n == 0 {
                    return Err(
                        "--limit must be a positive integer (omit it to print everything)".into(),
                    );
                }
                limit = Some(n);
                i += 2;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {other}").into())
            }
            other => {
                if image_path.is_some() {
                    return Err(format!("unexpected argument: {other}").into());
                }
                image_path = Some(other);
                i += 1;
            }
        }
    }
    let path = image_path.ok_or("missing image path")?;

    let data = std::fs::read(path)?;
    let img = BootImage::parse(&data)?;
    let plain_cow = raw_kernel(&img)?;
    let plain: &[u8] = &plain_cow;

    let tab = Ksymtab::parse(plain)?;
    println!("spans         : {}", tab.spans().len());
    for (lo, hi) in tab.spans() {
        println!(
            "  0x{lo:x}..0x{hi:x}  entries {}",
            (hi - lo) / patch_engine::ksymtab::STRIDE + 1
        );
    }
    println!("exported syms : {}", tab.len());

    let mut names: Vec<&str> = match prefix {
        Some(p) => tab.names_with_prefix(p),
        None => tab.entries().iter().map(|e| e.name.as_str()).collect(),
    };
    names.sort_unstable();
    let shown = limit.map_or(names.len(), |n| names.len().min(n));
    for name in &names[..shown] {
        if let Some(sym) = tab.lookup(name) {
            println!(
                "  0x{:x}  {:<48} ns={}",
                sym.value,
                sym.name,
                if sym.namespace.is_empty() {
                    "-"
                } else {
                    &sym.namespace
                }
            );
        }
    }
    if shown < names.len() {
        println!(
            "  ... {} more (raise --limit, or omit it to print everything)",
            names.len() - shown
        );
    }
    Ok(())
}
/// Print all candidate offsets for every slot at every anchor (diagnostic, no ambiguity resolution).
///
/// Used to verify the rule table and generate audit reports; production uses `offsets`.
fn cmd_survey(args: &[String]) -> CmdResult {
    let path = exactly_one(args, "survey")?;
    let data = std::fs::read(path)?;
    let img = BootImage::parse(&data)?;
    let plain_cow = raw_kernel(&img)?;
    let plain: &[u8] = &plain_cow;
    let tab = Ksymtab::parse(plain)?;
    let ks = Kallsyms::parse(plain, &tab)?;
    let resolve = |name: &str| ks.value_of(name);
    let next_symbol = |addr: usize| ks.next_code_symbol(addr);

    for (slot, per_anchor) in patch_engine::insn::survey(plain, &resolve, &next_symbol) {
        println!("{slot}");
        if per_anchor.is_empty() {
            println!("  (no anchor matched)");
            continue;
        }
        for (anchor, cands) in per_anchor {
            let list = cands
                .iter()
                .map(|c| format!("0x{c:x}"))
                .collect::<Vec<_>>()
                .join(", ");
            let mark = if cands.len() == 1 { " " } else { "!" };
            println!("  {mark} {anchor:<28} {list}");
        }
    }
    Ok(())
}

/// Locate executable code holes inside `.text`.
///
/// Appending a payload to the tail of the image places it outside the executable region
/// (early page tables only map `_stext .. __start_rodata` executable); making it executable
/// would require splitting 2 MiB blocks or allocating fresh memory—which itself needs a
/// runtime trigger running from the appended region.
///
/// Reusing an **existing** executable mapping at the tail of `.text` sidesteps all of this:
/// this subcommand lists candidate holes and verifies safety invariants (page-aligned,
/// all-zero, no symbols, no data pointers, inside the executable range).
fn cmd_holes(args: &[String]) -> CmdResult {
    let path = exactly_one(args, "holes")?;
    let data = std::fs::read(path)?;
    let img = BootImage::parse(&data)?;
    let plain_cow = raw_kernel(&img)?;
    let plain: &[u8] = &plain_cow;

    let tab = Ksymtab::parse(plain)?;
    let ks = Kallsyms::parse(plain, &tab)?;

    let text_lo = ks.value_of("_stext").ok_or("_stext not found")?;
    let text_hi = ks
        .value_of("__start_rodata")
        .ok_or("__start_rodata not found")?;
    println!("exec mapping   : 0x{text_lo:x} .. 0x{text_hi:x}");
    println!(
        "segment size   : {} B ({:.1} MiB)",
        text_hi - text_lo,
        (text_hi - text_lo) as f64 / 1048576.0
    );
    println!();

    // Report region capacity only; whether a payload fits must be checked against its actual build footprint.
    let need = 1usize;
    match patch_engine::find_hole(plain, &ks, need) {
        Ok(hole) => {
            let kind = match hole.kind {
                patch_engine::HoleKind::Text => "text",
                patch_engine::HoleKind::RodataTail => "rodata-tail (boot-time ROX)",
                patch_engine::HoleKind::TailAppend => "tail-append (boot-time ROX)",
            };
            println!(
                "usable hole : 0x{:x} .. 0x{:x} [{}]",
                hole.start, hole.end, kind
            );
            println!(
                "capacity    : {} B ({} pages); payload fit not evaluated",
                hole.len(),
                hole.len() / patch_engine::hole::PAGE
            );
            println!("bound symbol : {}", hole.bound_symbol);
            println!();
            println!("safety criteria (all passed):");
            if hole.kind == patch_engine::HoleKind::Text {
                println!("  - inside the executable mapping");
            } else {
                println!("  - inside [__start_rodata, __init_begin) after static page tables");
                println!("  - mapped ROX at boot via init_rox_trampoline / mark_rodata_ro");
            }
            println!("  - start is page aligned");
            println!("  - content is all zero (overwriting destroys no vendor data)");
            println!("  - no kernel symbol inside the hole");
            println!("  - no data-section pointer refers to it");
        }
        Err(e) => {
            println!("no usable hole: {e}");
            return Err(e.into());
        }
    }
    Ok(())
}

/// Extract indirect-call type hashes with two-way cross-verification.
///
/// The payload constructs its own function table, and the kernel calls our callbacks
/// indirectly—so callback entry -4 bytes must hold the exact type hash. Hashes depend on
/// C signatures and compiler versions, so they must be extracted offline per image and
/// **never hardcoded**.
///
/// Two-way extraction: call-site `movz`/`movk` immediates + pre-entry 4 bytes of
/// same-signature reference functions. Any mismatch fails closed.
fn cmd_typehash(args: &[String]) -> CmdResult {
    let path = exactly_one(args, "typehash")?;
    let data = std::fs::read(path)?;
    let img = BootImage::parse(&data)?;
    let plain_cow = raw_kernel(&img)?;
    let plain: &[u8] = &plain_cow;

    let tab = Ksymtab::parse(plain)?;
    let ks = Kallsyms::parse(plain, &tab)?;

    let text_lo = ks.value_of("_stext").ok_or("_stext not found")? as usize;
    let text_hi = ks.value_of("_etext").ok_or("_etext not found")? as usize;
    println!("text     : 0x{text_lo:x} .. 0x{text_hi:x}");
    println!();

    match patch_engine::detect_cfi_scheme(plain, &ks) {
        Ok(patch_engine::CfiScheme::Kcfi {
            unlocked_ioctl,
            release,
        }) => {
            println!("CFI scheme: kCFI");
            println!("  unlocked_ioctl = 0x{unlocked_ioctl:08x}");
            println!("  release        = 0x{release:08x}");
            for target in [
                patch_engine::TypeHash::UnlockedIoctl,
                patch_engine::TypeHash::Release,
            ] {
                let name = target.name();
                match patch_engine::typehash::hash_from_entries(plain, &ks, target) {
                    Ok(h) => {
                        let refs: Vec<&str> = target
                            .reference_functions()
                            .iter()
                            .copied()
                            .filter(|n| ks.value_of(n).is_some())
                            .collect();
                        println!("{name}");
                        println!("  path 2 (4 bytes before entry): 0x{h:08x}  refs {refs:?}");
                        match patch_engine::typehash::hash_from_call_sites(plain, &ks, target) {
                            Some((cs, count)) => {
                                let mark = if cs == h { "ok match" } else { "MISMATCH" };
                                println!(
                                    "  path 1 (call-site immediate): 0x{cs:08x}  {count} sites  {mark}"
                                );
                            }
                            None => {
                                println!("  path 1 (call-site immediate): no call site found")
                            }
                        }
                    }
                    Err(e) => println!("{name}: {e}"),
                }
                println!();
            }
        }
        Ok(patch_engine::CfiScheme::JumpTable {
            slowpath_sym,
            unlocked_ioctl,
            release,
        }) => {
            println!("CFI scheme: LLVM Jump-Table ({slowpath_sym})");
            println!("  unlocked_ioctl = 0x{unlocked_ioctl:016x}");
            println!("  release        = 0x{release:016x}");
        }
        Ok(patch_engine::CfiScheme::None) => {
            println!("CFI scheme: none");
        }
        Err(e) => {
            println!("CFI scheme: error: {e}");
        }
    }
    Ok(())
}

/// Host-side artifacts for the kernel-side init.rc redirect (no image, no device).
///
/// Writes exactly two files into `--out`:
///
/// * `init.rc`      - byte copy of `--source` plus `import /data/adb/phaseroot/phaseroot.rc`;
/// * `phaseroot.rc` - one `oneshot` service in `class late_start` running `boot.sh`.
///
/// The kernel side (kernel-stub `initrc`) performs the redirect; this command only produces what
/// that redirect must find. `--secrets` is validated so a staged artifact is never generated for a
/// config that cannot authenticate (same rule as `patch --secrets`); only a short fingerprint of
/// it is printed and written, never key material.
fn cmd_initrc_apply(args: &[String]) -> CmdResult {
    let mut secrets_path: Option<&str> = None;
    let mut source_path: Option<&str> = None;
    let mut out_dir: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--secrets" => {
                secrets_path = Some(args.get(i + 1).ok_or("--secrets needs a value")?);
                i += 2;
            }
            "--source" => {
                source_path = Some(args.get(i + 1).ok_or("--source needs a value")?);
                i += 2;
            }
            "--out" => {
                out_dir = Some(args.get(i + 1).ok_or("--out needs a value")?);
                i += 2;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {other}").into())
            }
            other => return Err(format!("unexpected argument: {other}").into()),
        }
    }

    let secrets_path = secrets_path.ok_or("missing --secrets")?;
    let source_path = source_path.ok_or("missing --source")?;
    let out_dir = out_dir.ok_or("missing --out")?;

    // Refuse a source that is not the redirected file: the staged copy replaces it byte for byte.
    let source_name = std::path::Path::new(source_path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !patch_engine::initrc::is_redirect_source(&source_name) {
        return Err(format!(
            "--source must be the file the redirect replaces (vold.rc), got {source_name}"
        )
        .into());
    }
    let secrets = std::fs::read(secrets_path)
        .map_err(|e| format!("reading --secrets failed ({secrets_path}): {e}"))?;
    let cfg = PatchConfig::from_bytes(&secrets)
        .map_err(|e| format!("--secrets is not a valid PatchConfig: {e}"))?;
    if cfg.fast_fail_key == 0 {
        return Err(
            "--secrets has fast_fail_key 0 (not derived): refusing to generate artifacts".into(),
        );
    }
    let source = std::fs::read(source_path)
        .map_err(|e| format!("reading --source failed ({source_path}): {e}"))?;

    let fingerprint = patch_engine::initrc::config_fingerprint(&secrets);
    let plan = patch_engine::initrc::plan(&source, &fingerprint)?;
    let (init_rc_path, rc_path) = patch_engine::initrc::write(Path::new(out_dir), &plan)?;

    println!("[initrc-apply] input");
    println!(
        "  secrets      : {secrets_path}（PatchConfig {} B，entry_id={}，fast_fail_key≠0）",
        secrets.len(),
        cfg.entry_id
    );
    println!("  source       : {source_path}（{} B）", source.len());
    println!("  out          : {out_dir}");
    println!();
    println!("[initrc-apply] artifacts");
    println!(
        "  init.rc      : {}（{} B，sha256={}）",
        init_rc_path.display(),
        plan.init_rc.len(),
        patch_engine::initrc::sha256_hex(&plan.init_rc)
    );
    println!(
        "  phaseroot.rc : {}（{} B，sha256={}）",
        rc_path.display(),
        plan.phaseroot_rc.len(),
        patch_engine::initrc::sha256_hex(&plan.phaseroot_rc)
    );
    if plan.appended_import {
        println!(
            "  trailing import : appended ({} B added, {} lines at the end)",
            plan.init_rc.len() - source.len(),
            2
        );
    } else {
        println!("  trailing import : the source already has that line, not appended again");
    }
    println!("  config fingerprint : {fingerprint} (written into a phaseroot.rc comment, no key material)");
    println!();
    println!("[initrc-apply] device-side placement (this command only prints; it runs and flashes nothing)");
    println!(
        "  adb push {} {}",
        init_rc_path.display(),
        patch_engine::initrc::STAGED_INIT_RC
    );
    println!(
        "  adb push {} {}",
        rc_path.display(),
        patch_engine::initrc::PHASE_RC_PATH
    );
    println!(
        "  # boot.sh must be placed at {} (0755); the service starts in the late_start class",
        patch_engine::initrc::BOOT_SH_PATH
    );
    println!();
    println!("[initrc-apply] rollback");
    println!(
        "  deleting {} rolls back: when the redirect target is missing the kernel falls back to the original {},",
        patch_engine::initrc::STAGED_INIT_RC,
        patch_engine::initrc::TARGET_PATH
    );
    println!(
        "  so init never dies and no reflash is needed; delete phaseroot.rc together with init.rc."
    );
    Ok(())
}

/// One-shot patch: extract stub -> derive symbols/offsets -> screen entries -> assemble config -> inject.
///
/// Equivalent to running `blob` -> `kallsyms` -> `insn::derive` -> `entry::screen` ->
/// `hook::plan_hook` -> `assemble` -> `inject`. Any step failure aborts the whole run (fail-closed).
///
/// When `--entry` is omitted, selects automatically by `entry_id`; `--master-stdin` reads
/// the master key from stdin (CLI args would expose it in the process list).
fn cmd_patch(args: &[String]) -> CmdResult {
    let mut image_path: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut entry_name: Option<&str> = None;
    let mut entry_id: u16 = 0;
    let mut entry_id_explicit: Option<u16> = None;
    let mut secrets_path: Option<&str> = None;
    let mut secrets_raw_path: Option<&str> = None;
    let mut lib_path: Option<&str> = None;
    let mut link_script: Option<&str> = None;
    let mut stub_dir: Option<&str> = None;
    let mut force_repatch = false;
    let mut force_overwrite = false;
    let mut require_manager_kdf = false;
    let mut manifest_out: Option<&str> = None;
    let mut expect_input: Option<&str> = None;
    let mut block_modules: Option<String> = None;
    let mut payload_version: u16 = 0;
    let mut save_unpatched: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                out_path = Some(args.get(i + 1).ok_or("--out needs a value")?);
                i += 2;
            }
            "--entry" => {
                entry_name = Some(args.get(i + 1).ok_or("--entry needs a value")?);
                i += 2;
            }
            "--entry-id" => {
                let raw = args.get(i + 1).ok_or("--entry-id needs a value")?;
                entry_id = raw
                    .parse::<u16>()
                    .map_err(|_| format!("--entry-id is not a decimal integer: {raw}"))?;
                entry_id_explicit = Some(entry_id);
                i += 2;
            }
            "--secrets" => {
                secrets_path = Some(args.get(i + 1).ok_or("--secrets needs a value")?);
                i += 2;
            }
            "--secrets-raw" => {
                secrets_raw_path = Some(args.get(i + 1).ok_or("--secrets-raw needs a value")?);
                i += 2;
            }
            "--lib" => {
                lib_path = Some(args.get(i + 1).ok_or("--lib needs a value")?);
                i += 2;
            }
            "--link-script" => {
                link_script = Some(args.get(i + 1).ok_or("--link-script needs a value")?);
                i += 2;
            }
            "--stub-dir" => {
                stub_dir = Some(args.get(i + 1).ok_or("--stub-dir needs a value")?);
                i += 2;
            }
            "--force-repatch" => {
                force_repatch = true;
                i += 1;
            }
            "--force-overwrite" => {
                force_overwrite = true;
                i += 1;
            }
            "--expect-input" => {
                expect_input = Some(args.get(i + 1).ok_or("--expect-input needs a value")?);
                i += 2;
            }
            "--require-manager-kdf" => {
                require_manager_kdf = true;
                i += 1;
            }
            "--manifest-out" => {
                manifest_out = Some(args.get(i + 1).ok_or("--manifest-out needs a value")?);
                i += 2;
            }
            "--block-modules" => {
                block_modules = Some(
                    args.get(i + 1)
                        .ok_or("--block-modules needs a value")?
                        .clone(),
                );
                i += 2;
            }
            "--save-unpatched" => {
                save_unpatched = Some(args.get(i + 1).ok_or("--save-unpatched needs a value")?);
                i += 2;
            }
            "--payload-version" => {
                let raw = args.get(i + 1).ok_or("--payload-version needs a value")?;
                payload_version = raw
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --payload-version value: {raw}"))?;
                i += 2;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {other}").into())
            }
            other => {
                if image_path.is_some() {
                    return Err(format!("unexpected argument: {other}").into());
                }
                image_path = Some(other);
                i += 1;
            }
        }
    }
    let path = image_path.ok_or("missing image path")?;
    let out_path = out_path.ok_or("missing --out")?;
    let block_modules =
        block_modules.unwrap_or_else(|| patch_engine::DEFAULT_BLOCK_MODULES.to_string());
    if !patch_engine::valid_block_modules(&block_modules) {
        return Err("--block-modules must be at most 255 bytes and contain only letters, digits, '_' or '-'"
            .into());
    }
    // Default artifact paths relative to the workspace root.
    let lib = lib_path.unwrap_or("target/aarch64-unknown-none-softfloat/release/libkernel_stub.a");
    let link = link_script.unwrap_or("crates/kernel-stub/link.ld");

    let mut data = std::fs::read(path)?;
    // Release path requires the input to match the approved digest; reject on mismatch.
    if let Some(want) = expect_input {
        let got = sha256_hex(&data);
        if !got.eq_ignore_ascii_case(want.trim()) {
            return Err(format!(
                "input digest mismatch: expected {want}, got {got} (refusing to process)"
            )
            .into());
        }
    }
    // Entry guard against double-patching: see `find_existing_patch`.
    //
    // When `--force-repatch` is enabled on an already-patched image, first cleanly unpatches the
    // stock kernel (and optionally saves that clean stock image via `--save-unpatched`) before
    // re-parsing `data` so step 6 sees a clean stock buffer rather than stale stub bytes.
    {
        let img_pre = BootImage::parse(&data)?;
        let raw_pre = raw_kernel(&img_pre)?;
        if let Some(at) = find_existing_patch(&raw_pre) {
            if !force_repatch {
                return Err(format!(
                    "the input image is already patched (a valid PatchConfig at 0x{at:x}): use the original partition image;\
                     to deliberately repatch in place add --force-repatch"
                )
                .into());
            }
            eprintln!("warning: the input image already contains a PatchConfig (0x{at:x}); unpatching and repatching because of --force-repatch");
            let (clean_boot, rep) = patch_engine::unpatch_boot_image(&data)?;
            eprintln!(
                "      unpatched existing patch: cave 0x{:x}..0x{:x} ({} B), hooks restored {}, avc {}, rox {}",
                rep.stub_rva,
                rep.stub_rva + rep.cave_len,
                rep.cave_len,
                rep.hooks_restored,
                rep.avc_restored,
                rep.rox_reverted
            );
            if let Some(stock_path) = save_unpatched {
                let stock_tmp = format!("{stock_path}.tmp-{}", std::process::id());
                std::fs::write(&stock_tmp, &clean_boot)?;
                std::fs::rename(&stock_tmp, stock_path)?;
                println!(
                    "saved unpatched stock image: {stock_path} ({} B)",
                    clean_boot.len()
                );
            }
            data = clean_boot;
        } else if let Some(stock_path) = save_unpatched {
            let _ = stock_path;
            eprintln!("      note: input was not patched; skipping --save-unpatched");
        }
    }
    let img = BootImage::parse(&data)?;
    let plain_cow = raw_kernel(&img)?;
    let plain: &[u8] = &plain_cow;

    // Read secrets first: its `entry_id` drives entry selection (step 4), so it must
    // precede entry screening. Explicit `--entry-id` overrides it.
    // On-device Manager only holds the three derived fields and does not need the full
    // 512 B config; provide a 44-byte raw input so layout and sealing stay single-sourced here.
    let secrets = if let Some(p) = secrets_raw_path {
        let raw = std::fs::read(p)?;
        Some(config_from_raw_secrets(&raw)?)
    } else {
        match secrets_path {
            Some(p) => {
                let raw = std::fs::read(p)?;
                let s = PatchConfig::from_bytes(&raw)
                    .map_err(|e| format!("--secrets is not a valid PatchConfig: {e}"))?;
                if s.fast_fail_key == 0 {
                    return Err("--secrets has fast_fail_key 0 (not derived): refusing to generate the image".into());
                }
                let kdf_name = match s.kdf_profile() {
                    shared_abi::config::KDF_PROFILE_MANAGER_PBKDF2_V1 => "manager-pbkdf2-v1",
                    shared_abi::config::KDF_PROFILE_HOST_ARGON2_V1 => "host-argon2-v1",
                    _ => "legacy",
                };
                println!("      secrets kdf_profile: {kdf_name}");
                if s.kdf_profile() == shared_abi::config::KDF_PROFILE_HOST_ARGON2_V1 {
                    if require_manager_kdf {
                        return Err("--require-manager-kdf: secrets uses host-argon2-v1, which Manager cannot handshake; use `prctl key config`".into());
                    }
                    eprintln!("warning: secrets uses host-argon2-v1 (Manager cannot handshake with this image; use `prctl key config` for Manager compatibility)");
                } else if require_manager_kdf
                    && s.kdf_profile() != shared_abi::config::KDF_PROFILE_MANAGER_PBKDF2_V1
                {
                    return Err("--require-manager-kdf: legacy/unknown KDF profile".into());
                }
                Some(s)
            }
            None => None,
        }
    };
    if entry_id_explicit.is_none() {
        entry_id = secrets.as_ref().map_or(0, |s| s.entry_id);
    }

    // 1. stub blob.
    println!("[1/6] extracting the stub blob ...");
    let work = std::path::Path::new(out_path)
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .join("phaseroot-work");
    let mut blob = match stub_dir {
        Some(dir) => patch_engine::load_prebuilt_blob(std::path::Path::new(dir))?,
        None => {
            patch_engine::build_blob(std::path::Path::new(lib), std::path::Path::new(link), &work)?
        }
    };
    let stub_fp = {
        use sha2::{Digest, Sha256};
        let d = Sha256::digest(&blob);
        u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
    };
    let (slot0, slot1) = patch_engine::blob::find_replay_slot(&blob)?;
    println!(
        "      blob {} B (unique config-slot signature, first instruction bti c, replay slots 0x{slot0:x}/0x{slot1:x}, fp={stub_fp:016x})",
        blob.len()
    );

    // 2. Symbol tables.
    println!("[2/6] restoring the symbol table ...");
    if patch_engine::detect_apatch_kernel(plain).is_some() {
        return Err(
            "input boot image is patched by APatch/KernelPatch; strip APatch first (patch-engine ksu-restore) or provide stock boot.img"
                .into(),
        );
    }
    let tab = Ksymtab::parse(plain)?;
    let ks = Kallsyms::parse(plain, &tab)?;
    if let Some(sym) = patch_engine::detect_ksu_gki_in_kallsyms(&ks) {
        return Err(format!(
            "input boot image is a KernelSU/SukiSU GKI kernel (built-in symbol: {sym}); please provide the stock boot.img instead of patching over a KSU GKI kernel"
        )
        .into());
    }
    println!(
        "      __ksymtab {} symbols / kallsyms {} symbols (cross-check {} / {} agree)",
        tab.len(),
        ks.len(),
        tab.len(),
        tab.len()
    );

    // 3. Struct offsets.
    println!("[3/6] deriving struct offsets ...");
    let resolve = |name: &str| ks.value_of(name);
    let next_symbol = |addr: usize| ks.next_code_symbol(addr);
    let derived = patch_engine::insn::derive(plain, &resolve, &next_symbol)?;
    let n = derived.iter().filter(|d| d.is_some()).count();
    println!(
        "      {n} / {} slots converged",
        shared_abi::offsets::OFFSET_SLOT_COUNT
    );

    // 4. Entry screening + hook patch.
    //
    // Entry is selected by `--entry-id` (derived from the master key by `crypto-host derive`)
    // for **per-device diversity**: different devices patch 8 bytes in different cold-path
    // functions, avoiding a uniform signature across all devices. Explicit `--entry` overrides.
    println!("[4/6] screening entry candidates ...");
    // An explicitly named entry decides the pool: naming a normal syscall must not be forced
    // through the app-direct pool just because the stored entry_id happens to be >= 10.
    let explicit_normal = entry_name
        .map(|n| patch_engine::entry::ENTRY_CANDIDATES.contains(&n))
        .unwrap_or(false);
    let use_app_direct = !explicit_normal
        && (entry_id >= 10
            || entry_name
                .map(|n| patch_engine::entry::APP_DIRECT_CANDIDATES.contains(&n))
                .unwrap_or(false));
    let screened = if use_app_direct {
        patch_engine::entry::screen_app_direct(plain, &ks)
    } else {
        patch_engine::entry::screen(plain, &ks)
    };
    let usable_n = screened
        .iter()
        .filter(|(_, _, v)| matches!(v, Verdict::Usable { .. }))
        .count();
    let pick_idx = if use_app_direct && entry_id >= 10 {
        entry_id - 10
    } else {
        entry_id
    };
    let chosen = match entry_name {
        Some(name) => screened
            .iter()
            .find(|(n, _, _)| n == name)
            .ok_or_else(|| format!("entry candidate {name} is not in the pool"))?,
        None => {
            patch_engine::entry::pick_by_entry_id(&screened, pick_idx).ok_or("no usable entry")?
        }
    };
    let (name, entry, verdict) = chosen;
    println!("      {usable_n} usable; entry_id={entry_id} -> {name} @0x{entry:x}");

    // 5. Locate executable landing spot + assemble config.
    //
    // **Landing spot must be executable** (Full Audit F4): a tail-appended region has
    // neither a kernel VA mapping nor a `memblock_reserve` reservation—`map_kernel()` only
    // maps `[_stext,_etext)` / `[__start_rodata,__inittext_begin)` /
    // `[__inittext_begin,__inittext_end)` / `[__initdata_begin,__initdata_end)` /
    // `[_data,_end)`, and `init.c` only reserves `[_stext, _end)`. `Image` header `image_size`
    // is read only by the bootloader, not by `head.S`/`paging_init`/memblock.
    //
    // Therefore an image with an entry patch must land in a `.text` hole. If no hole is
    // available, **refuse to write** rather than producing an image that faults on first hit.
    println!("[5/6] locating the landing site + assembling the config ...");
    let binary_size = if stub_dir.is_some() {
        blob.len()
    } else {
        patch_engine::blob::binary_size(&work)?
    };
    let stub_padded =
        (binary_size + patch_engine::hole::PAGE - 1) & !(patch_engine::hole::PAGE - 1);
    let stock_scratch = patch_engine::find_scratch(&ks, patch_engine::scratch::STATE_SIZE).ok();
    let hole = if stock_scratch.is_some() {
        patch_engine::find_hole(plain, &ks, binary_size)
    } else {
        patch_engine::hole::find_tail_append_hole(
            plain,
            &ks,
            stub_padded + patch_engine::scratch::STATE_SIZE,
        )
        .ok_or(patch_engine::HoleError::TooSmall {
            need: stub_padded + patch_engine::scratch::STATE_SIZE,
            have: 0,
        })
    }
    .map_err(|e| {
        format!(
            "no executable landing site: {e}.\n\
             run `patch-engine holes` first to confirm."
        )
    })?;
    println!(
        "      code hole 0x{:x}..0x{:x} ({} B, {})",
        hole.start,
        hole.end,
        hole.len(),
        match hole.kind {
            patch_engine::HoleKind::Text => "text",
            patch_engine::HoleKind::RodataTail => "rodata-tail + boot-time ROX",
            patch_engine::HoleKind::TailAppend => "tail-append + boot-time ROX",
        }
    );

    let hook = patch_engine::plan_hook(name, verdict, hole.start, blob.len())?;
    // Replay slot: write the two displaced original instructions into the end of the trampoline.
    //
    // The first 8 bytes of the entry were overwritten with `adr x10,#8` + `b <stub>`, so
    // the original function will no longer run them; omitting replay unbalances the stack
    // frame and missing `paciasp` breaks epilogue `autiasp` authentication.
    patch_engine::blob::write_replay_slot(&mut blob, hook.displaced)?;
    if hook.needs_paciasp {
        println!(
            "      replay slots filled: {:08x} (paciasp) {:08x}; the trampoline pops the frame and runs",
            hook.displaced[0], hook.displaced[1]
        );
    } else {
        println!(
            "      replay slots filled: {:08x} {:08x}",
            hook.displaced[0], hook.displaced[1]
        );
    }

    // 5b. Auxiliary hooks and stock replay trampolines (`avc_denied + 0x24` stateless allow + per-UID `su` path virtualization).
    let elf_path = match stub_dir {
        Some(dir) => std::path::Path::new(dir).join("stub.elf"),
        None => work.join("stub.elf"),
    };
    let hook_offs = patch_engine::find_hook_symbols(&elf_path)?;
    let mcount = patch_engine::entry::read_mcount_table(plain, &ks);
    let mut extra_hooks: Vec<patch_engine::ExtraHookPatch> = Vec::new();

    // CFI scheme: kCFI 32-bit hashes or LLVM Jump-Table CFI 64-bit IDs (Linux 5.10/5.15).
    let cfi_scheme = patch_engine::detect_cfi_scheme(plain, &ks)
        .map_err(|e| format!("CFI scheme detection failed: {e}"))?;
    match cfi_scheme {
        patch_engine::CfiScheme::Kcfi {
            unlocked_ioctl,
            release,
        } => {
            patch_engine::blob::write_hash_slots(&mut blob, unlocked_ioctl, release)?;
            println!("      CFI scheme: kCFI (unlocked_ioctl=0x{unlocked_ioctl:08x}, release=0x{release:08x})");
        }
        patch_engine::CfiScheme::JumpTable {
            slowpath_sym,
            unlocked_ioctl,
            release,
        } => {
            if hook_offs.cfi_allow_ids == 0
                || hook_offs.stub_cfi_slowpath == 0
                || hook_offs.orig_cfi_slowpath == 0
            {
                return Err("stub.elf lacks jump-table CFI hook symbols".into());
            }
            patch_engine::blob::write_cfi_allow_ids(
                &mut blob,
                hook_offs.cfi_allow_ids,
                unlocked_ioctl,
                release,
            )?;
            println!(
                "      CFI scheme: LLVM Jump-Table ({slowpath_sym}, ioctl=0x{unlocked_ioctl:016x}, release=0x{release:016x})"
            );
        }
        patch_engine::CfiScheme::None => {
            println!("      CFI scheme: none");
        }
    }
    let mut footprint = plain.len() as u64;
    if let Some(h) = ImageHeader::parse(plain) {
        footprint = footprint.max(h.image_size);
    }
    if let Some(p) = pe::parse(plain) {
        footprint = footprint.max(p.size_of_image);
    }
    if hole.kind == patch_engine::HoleKind::TailAppend {
        footprint = footprint.max(hole.end as u64);
    }
    let hd = HookDescriptor {
        entry_rva: hook.entry as u64,
        displaced0: hook.displaced[0],
        displaced1: hook.displaced[1],
        resume_rva: hook.resume as u64,
    };

    // (1) `avc_denied`: detect the target kernel's SELinux ABI dynamically across Linux
    //     5.10 / 5.15 / 6.1 / 6.3 (9-arg, `w7`) and 6.4 / 6.6 / 6.12+ (8-arg, `w6`).
    let avc_rva = ks
        .value_of("avc_denied")
        .ok_or("kallsyms has no avc_denied")? as usize;
    let selinux_abi = patch_engine::detect_selinux_abi(plain, avc_rva)?;
    match selinux_abi.avc_denied {
        patch_engine::AvcDeniedShape::V64InlineDeny24 => {
            let avc_b = patch_engine::hook::encode_b(
                avc_rva + 0x24,
                hole.start + hook_offs.stub_avc_denied,
            )
            .ok_or("avc_denied + 0x24 to __stub_avc_denied exceeds +/-128 MiB")?;
            extra_hooks.push(patch_engine::ExtraHookPatch {
                name: "avc_denied+0x24".to_string(),
                at: avc_rva + 0x24,
                expect: vec![0x1280_0180],
                patch: vec![avc_b],
            });
        }
        patch_engine::AvcDeniedShape::V64EntryHook => {
            if hook_offs.stub_avc_denied_v64 == 0 || hook_offs.orig_avc_denied == 0 {
                return Err("stub.elf lacks __stub_avc_denied_v64 / __orig_avc_denied".into());
            }
            let v =
                patch_engine::entry::judge(plain, avc_rva, mcount.as_ref().map(|t| t.as_deref()));
            let hp = patch_engine::plan_hook(
                "avc_denied",
                &v,
                hole.start + hook_offs.stub_avc_denied_v64,
                blob.len(),
            )?;
            patch_engine::write_orig_trampoline(
                &mut blob,
                hole.start,
                hook_offs.orig_avc_denied,
                hp.displaced,
                hp.resume,
            )?;
            extra_hooks.push(patch_engine::ExtraHookPatch {
                name: "avc_denied".to_string(),
                at: hp.entry,
                expect: hp.displaced.to_vec(),
                patch: hp.insns.to_vec(),
            });
        }
        patch_engine::AvcDeniedShape::V61EntryHook => {
            if hook_offs.stub_avc_denied_v61 == 0 || hook_offs.orig_avc_denied == 0 {
                return Err("stub.elf lacks __stub_avc_denied_v61 / __orig_avc_denied".into());
            }
            let v =
                patch_engine::entry::judge(plain, avc_rva, mcount.as_ref().map(|t| t.as_deref()));
            let hp = patch_engine::plan_hook(
                "avc_denied",
                &v,
                hole.start + hook_offs.stub_avc_denied_v61,
                blob.len(),
            )?;
            patch_engine::write_orig_trampoline(
                &mut blob,
                hole.start,
                hook_offs.orig_avc_denied,
                hp.displaced,
                hp.resume,
            )?;
            extra_hooks.push(patch_engine::ExtraHookPatch {
                name: "avc_denied".to_string(),
                at: hp.entry,
                expect: hp.displaced.to_vec(),
                patch: hp.insns.to_vec(),
            });
        }
    }
    let abi_flags: u16 = if selinux_abi.takes_selinux_state {
        shared_abi::PatchFlags::SELINUX_STATE_ARG.0
    } else {
        0
    };
    println!(
        "      SELinux ABI: {:?} (takes_selinux_state={}, abi_flags=0x{:04x})",
        selinux_abi.avc_denied, selinux_abi.takes_selinux_state, abi_flags
    );

    // (1b) Jump-Table CFI slowpath hook (`__cfi_slowpath` on 5.10, `__cfi_slowpath_diag` on 5.15).
    if let patch_engine::CfiScheme::JumpTable { slowpath_sym, .. } = cfi_scheme {
        if hook_offs.stub_cfi_slowpath == 0 || hook_offs.orig_cfi_slowpath == 0 {
            return Err("stub.elf lacks __stub_cfi_slowpath / __orig_cfi_slowpath".into());
        }
        let slow_rva =
            ks.value_of(slowpath_sym)
                .ok_or_else(|| format!("kallsyms has no {slowpath_sym}"))? as usize;
        let v = patch_engine::entry::judge(plain, slow_rva, mcount.as_ref().map(|t| t.as_deref()));
        let hp = patch_engine::plan_hook(
            slowpath_sym,
            &v,
            hole.start + hook_offs.stub_cfi_slowpath,
            blob.len(),
        )?;
        patch_engine::write_orig_trampoline(
            &mut blob,
            hole.start,
            hook_offs.orig_cfi_slowpath,
            hp.displaced,
            hp.resume,
        )?;
        extra_hooks.push(patch_engine::ExtraHookPatch {
            name: slowpath_sym.to_string(),
            at: hp.entry,
            expect: hp.displaced.to_vec(),
            patch: hp.insns.to_vec(),
        });
    }

    // (2) Auxiliary hooks: hijack after `entry::judge` verification and populate stock replay trampolines.
    // SVE runtime extensions (`vfs_ioctl`, `__arm64_sys_clock_gettime`/`getres`) use zero-stack
    // assembly fast-paths gated via `SveRuntimeExt`; the protected-PID guards below all report
    // the same "no such process" errno family for hidden PIDs/TIDs across every hooked channel.
    // `binder_transaction` was removed: it was an always-installed hook (a confirmed detector
    // fingerprint) for a default-off OEM guard, and its 152 B of stub code are needed by the
    // cross-syscall PID consistency hooks.
    for (sym_name, stub_off, orig_off) in [
        (
            "filename_lookup",
            hook_offs.stub_filename_lookup,
            hook_offs.orig_filename_lookup,
        ),
        (
            "do_filp_open",
            hook_offs.stub_do_filp_open,
            hook_offs.orig_do_filp_open,
        ),
        (
            "vfs_ioctl",
            hook_offs.stub_vfs_ioctl,
            hook_offs.orig_vfs_ioctl,
        ),
        (
            "__arm64_sys_clock_gettime",
            hook_offs.stub_clock_gettime,
            hook_offs.orig_clock_gettime,
        ),
        (
            "__arm64_sys_clock_getres",
            hook_offs.stub_clock_getres,
            hook_offs.orig_clock_getres,
        ),
        (
            "__arm64_sys_kill",
            hook_offs.stub_pid_kill,
            hook_offs.orig_pid_kill,
        ),
        (
            "__arm64_sys_tgkill",
            hook_offs.stub_pid_tgkill,
            hook_offs.orig_pid_tgkill,
        ),
        (
            "__arm64_sys_pidfd_open",
            hook_offs.stub_pid_pidfd_open,
            hook_offs.orig_pid_pidfd_open,
        ),
        (
            "__arm64_sys_getpgid",
            hook_offs.stub_pid_getpgid,
            hook_offs.orig_pid_getpgid,
        ),
        (
            "__arm64_sys_getsid",
            hook_offs.stub_pid_getsid,
            hook_offs.orig_pid_getsid,
        ),
        (
            "__arm64_sys_sched_getaffinity",
            hook_offs.stub_pid_sched_aff,
            hook_offs.orig_pid_sched_aff,
        ),
        (
            "find_task_by_vpid",
            hook_offs.stub_find_task_by_vpid,
            hook_offs.orig_find_task_by_vpid,
        ),
        (
            "__arm64_sys_sched_getscheduler",
            hook_offs.stub_pid_sched_getscheduler,
            hook_offs.orig_pid_sched_getscheduler,
        ),
        (
            "__arm64_sys_sched_getparam",
            hook_offs.stub_pid_sched_getparam,
            hook_offs.orig_pid_sched_getparam,
        ),
        (
            "__arm64_sys_sched_rr_get_interval",
            hook_offs.stub_pid_sched_rr,
            hook_offs.orig_pid_sched_rr,
        ),
        (
            "__arm64_sys_sched_getattr",
            hook_offs.stub_pid_sched_getattr,
            hook_offs.orig_pid_sched_getattr,
        ),
        (
            "__arm64_sys_prlimit64",
            hook_offs.stub_pid_prlimit64,
            hook_offs.orig_pid_prlimit64,
        ),
        (
            "__arm64_sys_rt_sigqueueinfo",
            hook_offs.stub_pid_rt_sigqueueinfo,
            hook_offs.orig_pid_rt_sigqueueinfo,
        ),
        (
            "slow_avc_audit",
            hook_offs.stub_slow_avc_audit,
            hook_offs.orig_slow_avc_audit,
        ),
    ] {
        if stub_off == 0 || orig_off == 0 {
            eprintln!(
                "      note: the stub provides no entry symbol for {sym_name}; skipping this item"
            );
            continue;
        }
        // Auxiliary hooks follow a "best-effort with explicit reporting" policy: if a symbol's
        // prologue is not relocatable (PC-relative insns, LTO reordering, etc.), only that
        // auxiliary capability is affected and the overall patch should not fail.
        let rva = match ks.value_of(sym_name) {
            Some(v) => v as usize,
            None => {
                eprintln!("      note: kallsyms has no {sym_name}; skipping this auxiliary hook");
                continue;
            }
        };
        let v = patch_engine::entry::judge(plain, rva, mcount.as_ref().map(|t| t.as_deref()));
        let hp = match patch_engine::plan_hook(sym_name, &v, hole.start + stub_off, blob.len()) {
            Ok(hp) => hp,
            Err(e) => {
                eprintln!(
                    "      note: {sym_name} cannot be hooked ({e}); skipping this auxiliary hook"
                );
                continue;
            }
        };
        if let Err(e) = patch_engine::write_orig_trampoline(
            &mut blob,
            hole.start,
            orig_off,
            hp.displaced,
            hp.resume,
        ) {
            eprintln!("      note: writing the stock replay trampoline for {sym_name} failed ({e}); skipping this auxiliary hook");
            continue;
        }
        extra_hooks.push(patch_engine::ExtraHookPatch {
            name: sym_name.to_string(),
            at: hp.entry,
            expect: hp.displaced.to_vec(),
            patch: hp.insns.to_vec(),
        });
    }

    // (3) Anti-root kernel module blacklist filter (`init_module` + `finit_module`).
    let block_mask_key = secrets.as_ref().map_or(0, |s| s.fast_fail_key);
    if !block_modules.is_empty() {
        if hook_offs.block_modules == 0 {
            eprintln!(
                "      note: the stub provides no __block_modules slot; module blacklist writing skipped"
            );
        } else {
            match patch_engine::write_block_modules_masked(
                &mut blob,
                hook_offs.block_modules,
                &block_modules,
                block_mask_key,
            ) {
                Ok(()) => {
                    println!(
                        "      module blacklist: configured (masked, {} B)",
                        block_modules.len()
                    );
                }
                Err(e) => {
                    return Err(format!("writing module blacklist failed: {e}").into());
                }
            }
        }
        for (sym_name, stub_off, orig_off, hooked_label) in [
            (
                "__arm64_sys_init_module",
                hook_offs.stub_init_module,
                hook_offs.orig_init_module,
                "__stub_init_module",
            ),
            (
                "__arm64_sys_finit_module",
                hook_offs.stub_finit_module,
                hook_offs.orig_finit_module,
                "__stub_finit_module",
            ),
        ] {
            if stub_off == 0 || orig_off == 0 {
                eprintln!("      note: the stub lacks {hooked_label}; skipping module blacklist hook for {sym_name}");
                continue;
            }
            let rva = match ks.value_of(sym_name) {
                Some(v) => v as usize,
                None => {
                    eprintln!(
                        "      note: kallsyms has no {sym_name}; skipping module blacklist hook"
                    );
                    continue;
                }
            };
            let v = patch_engine::entry::judge(plain, rva, mcount.as_ref().map(|t| t.as_deref()));
            let hp = match patch_engine::plan_hook(sym_name, &v, hole.start + stub_off, blob.len())
            {
                Ok(hp) => hp,
                Err(e) => {
                    eprintln!(
                        "      note: {sym_name} cannot be hooked ({e}); skipping module blacklist hook"
                    );
                    continue;
                }
            };
            if let Err(e) = patch_engine::write_orig_trampoline(
                &mut blob,
                hole.start,
                orig_off,
                hp.displaced,
                hp.resume,
            ) {
                eprintln!("      note: writing the stock replay trampoline for {sym_name} failed ({e}); skipping");
                continue;
            }
            extra_hooks.push(patch_engine::ExtraHookPatch {
                name: sym_name.to_string(),
                at: hp.entry,
                expect: hp.displaced.to_vec(),
                patch: hp.insns.to_vec(),
            });
        }
    } else if hook_offs.block_modules != 0 {
        let _ = patch_engine::write_block_modules_masked(
            &mut blob,
            hook_offs.block_modules,
            "",
            block_mask_key,
        );
        println!("      module blacklist: disabled (empty)");
    }
    println!(
        "      auxiliary hooks ready: {} (avc_denied+0x24 candidate @0x{:x})",
        extra_hooks.len(),
        avc_rva + 0x24
    );

    if hole.kind == patch_engine::HoleKind::RodataTail {
        let (slot, rox_patches) =
            patch_engine::rox_map::plan_rodata_rox_patches(plain, &ks, &hole)?;
        println!(
            "      boot-time ROX mapping: init trampoline @0x{:x}, {} patches (map_kernel + mark_rodata_ro)",
            slot,
            rox_patches.len()
        );
        extra_hooks.extend(rox_patches);
    } else if hole.kind == patch_engine::HoleKind::TailAppend {
        let (slot, rox_patches) =
            patch_engine::rox_map::plan_tail_rox_patches(plain, &ks, &hole, blob.len())?;
        println!(
            "      boot-time ROX mapping: tail trampoline @0x{:x}, {} patches (memblock_reserve + map_kernel_segment + ROX)",
            slot,
            rox_patches.len()
        );
        extra_hooks.extend(rox_patches);
    }

    // Writable region: landing spot for payload handshake state (the `.text` hole is RX-only).
    let scratch = match stock_scratch {
        Some(s) => s,
        None => {
            if hole.kind != patch_engine::HoleKind::TailAppend
                || hole.end < hole.start + stub_padded + patch_engine::scratch::STATE_SIZE
            {
                return Err(
                    "no writable region: stock scratch missing and TailAppend too small".into(),
                );
            }
            patch_engine::Scratch {
                start: hole.start + stub_padded,
                end: hole.end,
            }
        }
    };
    let sd = ScratchDescriptor {
        scratch_rva: scratch.start as u64,
        scratch_size: scratch.len() as u64,
    };
    println!(
        "      writable region 0x{:x}..0x{:x} ({} B, handshake state {} B)",
        scratch.start,
        scratch.end,
        scratch.len(),
        patch_engine::scratch::STATE_SIZE
    );

    let mut cfg = PatchConfig::placeholder();
    patch_engine::assemble(&mut cfg, &ks, &derived, footprint, Some(&hd), Some(&sd))?;
    let anon_hash = if matches!(cfi_scheme, patch_engine::CfiScheme::Kcfi { .. }) {
        extract_anon_inode_getfd_hash(plain, &cfg)
    } else {
        0
    };
    cfg.set_anon_inode_getfd_hash(anon_hash);
    cfg.set_stub_rva(hole.start as u64);
    // Early-boot trigger target: the payload cannot spawn processes, but the kernel can run one
    // helper once the data partition is mounted.
    // This kernel exports _printk; plain printk is not in kallsyms.
    let printk_rva = ks
        .value_of("_printk")
        .or_else(|| ks.value_of("printk"))
        .unwrap_or(0) as u64;
    if printk_rva != 0 {
        cfg.set_printk_rva(printk_rva);
        println!("      diagnostic printk RVA = 0x{printk_rva:x}");
    } else {
        eprintln!("      note: kallsyms has no _printk; diagnostic logging unavailable");
    }
    for (idx, sym) in ["filp_open", "kernel_read", "filp_close"]
        .iter()
        .enumerate()
    {
        match ks.value_of(sym) {
            Some(v) => cfg.set_fileio_rva(idx, v),
            None => {
                eprintln!("      note: kallsyms has no {sym}; kernel-side file reading unavailable")
            }
        }
    }
    for (idx, sym) in ["prepare_kernel_cred", "put_cred"].iter().enumerate() {
        match ks.value_of(sym) {
            Some(v) => cfg.set_cred_rva(idx, v),
            None => eprintln!(
                "      note: kallsyms has no {sym}; the temporary-credential scheme is unavailable"
            ),
        }
    }
    let umh_rva = ks.value_of("call_usermodehelper").unwrap_or(0) as u64;
    if umh_rva != 0 {
        cfg.set_usermodehelper_rva(umh_rva);
    } else {
        eprintln!("      note: kallsyms has no call_usermodehelper; the early-boot trigger is unavailable");
    }
    cfg.set_stub_fingerprint(stub_fp);
    cfg.set_payload_version(payload_version);
    cfg.flags |= abi_flags;
    cfg.seal();

    // Secret fields: merge the `secrets` read earlier (its `entry_id` already drove entry selection).
    //
    // Without `--secrets`, zero placeholders remain—the output **cannot be flashed**
    // (`fast_fail_key == 0` means "unconfigured" in the trampoline, so handshakes never hit).
    // Intentional safeguard against producing an image without derived secrets.
    if let Some(s) = &secrets {
        cfg.entry_id = s.entry_id;
        cfg.flags = s.flags | abi_flags;
        cfg.fast_fail_key = s.fast_fail_key;
        cfg.verify_key = s.verify_key;
        cfg.priv_dir_hash = s.priv_dir_hash;
        cfg.set_kdf_profile(s.kdf_profile());
        cfg.seal();
        println!(
            "      key material merged in (entry_id={}, flags=0x{:04x}, kdf_profile={})",
            s.entry_id,
            cfg.flags,
            s.kdf_profile()
        );
    } else {
        println!("      WARNING: no --secrets: fast_fail_key = 0, so this artifact must not be flashed (layout validation only)");
    }
    // Payload has no `.data`/`.bss` (two-part placement: all writable state lives in trailing
    // alignment padding), so the payload is purely read-only and `.text` + `.rodata` is its full footprint.
    println!(
        "      stub lands at 0x{:x}, config at 0x{:x} (the payload is read-only; writable state lives in the tail padding)",
        hole.start,
        hole.start + patch_engine::inject::find_config_slot(&blob)?
    );

    // 6. Inject.
    println!("[6/6] injecting ...");
    let comp = Compression::detect(img.kernel);
    let out = if hole.kind == patch_engine::HoleKind::TailAppend {
        // TailAppend: extend the kernel image to `hole.start + align_up(blob.len(), PAGE)`,
        // write the stub, update ImageHeader.image_size and PE SizeOfImage to `hole.end`,
        // then apply hooks and rebuild the boot.img.
        let mut patched_kernel = plain.to_vec();
        let stub_padded =
            (blob.len() + patch_engine::hole::PAGE - 1) & !(patch_engine::hole::PAGE - 1);
        let needed_len = hole.start + stub_padded;
        if patched_kernel.len() < needed_len {
            patched_kernel.resize(needed_len, 0);
        }
        patch_engine::inject::patch_kernel_in_hole(
            &mut patched_kernel,
            &blob,
            &cfg.to_bytes(),
            &hook,
            hole.start,
            (binary_size, 0),
        )?;
        patch_engine::apply_extra_hooks(&mut patched_kernel, 0, &extra_hooks)?;
        // Update ImageHeader.image_size (offset 0x10, u64 LE) and PE SizeOfImage.
        if patched_kernel.len() >= 0x18 {
            patched_kernel[0x10..0x18].copy_from_slice(&(hole.end as u64).to_le_bytes());
        }
        if let Some(p) = pe::parse(plain) {
            let pe_off = p.size_of_image_offset;
            if pe_off + 4 <= patched_kernel.len() {
                patched_kernel[pe_off..pe_off + 4]
                    .copy_from_slice(&(hole.end as u32).to_le_bytes());
            }
        }
        let recompressed = if matches!(comp, Compression::Raw) {
            patched_kernel
        } else {
            patch_engine::image::compress_matching_source(&patched_kernel, img.kernel, comp)?
        };
        let rebuilt = img
            .rebuild_to_size(&data, &recompressed, img.ramdisk, data.len())
            .map_err(|e| format!("repacked tail-append image exceeds original partition: {e}"))?;
        rebuilt
    } else if matches!(comp, Compression::Raw) {
        let mut out = patch_engine::inject_into_hole(
            &img,
            &data,
            &blob,
            &cfg.to_bytes(),
            &hook,
            hole.start,
            (binary_size, 0), // BSS lives in the writable scratch region, not in the code hole.
        )?;
        patch_engine::apply_extra_hooks(&mut out, img.payload_start(), &extra_hooks)?;
        out
    } else {
        let mut patched_kernel = plain.to_vec();
        patch_engine::inject::patch_kernel_in_hole(
            &mut patched_kernel,
            &blob,
            &cfg.to_bytes(),
            &hook,
            hole.start,
            (binary_size, 0),
        )?;
        patch_engine::apply_extra_hooks(&mut patched_kernel, 0, &extra_hooks)?;
        let recompressed =
            patch_engine::image::compress_matching_source(&patched_kernel, img.kernel, comp)?;
        let rebuilt = img
            .rebuild_to_size(&data, &recompressed, img.ramdisk, data.len())
            .map_err(|e| format!("repacked compressed image exceeds original partition: {e}"))?;
        rebuilt
    };

    // Write out: temp file -> read-back verify -> atomic publish.
    // Overwriting the target directly risks leaving a half-written image on failure.
    if std::path::Path::new(out_path).exists() && !force_overwrite {
        return Err(format!(
            "target already exists: {out_path} (add --force-overwrite to overwrite it)"
        )
        .into());
    }
    // Input and output must not be the same file: overwriting input destroys the sole traceable source.
    let same_file = match (std::fs::canonicalize(path), std::fs::canonicalize(out_path)) {
        (Ok(a), Ok(b)) => a == b,
        _ => std::path::Path::new(path) == std::path::Path::new(out_path),
    };
    if same_file {
        return Err(
            "the output path equals the input: refusing to overwrite the original image".into(),
        );
    }
    let tmp_path = format!("{out_path}.tmp-{}", std::process::id());
    std::fs::write(&tmp_path, &out)?;
    // Read-back must match byte-for-byte: matching length/structure with different bytes
    // means the write was corrupted or truncated.
    let back = std::fs::read(&tmp_path)?;
    let back_digest = sha256_hex(&back);
    let out_digest = sha256_hex(&out);
    let structure_ok = if back.len() != out.len() {
        false
    } else {
        match BootImage::parse(&back) {
            Ok(bi) => match raw_kernel(&bi) {
                Ok(pl) => find_existing_patch(&pl).is_some(),
                Err(_) => false,
            },
            Err(_) => false,
        }
    };
    if back_digest != out_digest || !structure_ok {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "read-back verification failed (content or structure differs: read {back_digest}, generated {out_digest}); the temporary file was removed"
        )
        .into());
    }
    // Publish semantics: default "no overwrite"—commit via hard link so an existing target
    // fails atomically (`rename` would silently clobber). Only `--force-overwrite` replaces,
    // Post-patch final-image verification before publishing (P1-5):
    // Re-parse the embedded PatchConfig from the assembled kernel bytes and verify its
    // kdf_profile, entry_id, and keys match `cfg`.
    let final_bi = BootImage::parse(&back)?;
    let final_kernel_cow = raw_kernel(&final_bi)?;
    let final_kernel: &[u8] = &final_kernel_cow;
    let final_cfg_off = find_existing_patch(final_kernel)
        .ok_or("post-patch verification failed: embedded PatchConfig missing")?;
    let final_cfg = PatchConfig::from_bytes(
        &final_kernel[final_cfg_off..final_cfg_off + shared_abi::config::SIZE],
    )
    .map_err(|e| format!("post-patch verification failed: invalid embedded PatchConfig: {e}"))?;
    if final_cfg.kdf_profile() != cfg.kdf_profile()
        || final_cfg.entry_id != cfg.entry_id
        || final_cfg.fast_fail_key != cfg.fast_fail_key
        || final_cfg.verify_key != cfg.verify_key
        || final_cfg.stub_fingerprint() != cfg.stub_fingerprint()
        || final_cfg.payload_version() != cfg.payload_version()
    {
        return Err("post-patch verification failed: embedded PatchConfig mismatch".into());
    }
    if require_manager_kdf
        && final_cfg.kdf_profile() != shared_abi::config::KDF_PROFILE_MANAGER_PBKDF2_V1
    {
        return Err(format!(
            "post-patch verification failed: final image kdf_profile={} != manager-pbkdf2-v1",
            final_cfg.kdf_profile()
        )
        .into());
    }

    let manifest_tmp = if let Some(mpath) = manifest_out {
        let kdf_name = match final_cfg.kdf_profile() {
            shared_abi::config::KDF_PROFILE_MANAGER_PBKDF2_V1 => "manager-pbkdf2-v1",
            shared_abi::config::KDF_PROFILE_HOST_ARGON2_V1 => "host-argon2-v1",
            _ => "legacy",
        };
        let manifest_json = format!(
            "{{\"schema_version\":1,\"tool_version\":\"{}\",\"input_boot_sha256\":\"{}\",\"output_boot_sha256\":\"{out_digest}\",\"kdf_profile\":\"{kdf_name}\",\"entry_id\":{},\"entry_symbol\":\"{name}\",\"state_dir\":\"{}\",\"target_init_rc\":\"{}\",\"su_entry\":\"{}\"}}\n",
            env!("CARGO_PKG_VERSION"),
            sha256_hex(&data),
            final_cfg.entry_id,
            patch_engine::initrc::STATE_DIR,
            patch_engine::initrc::TARGET_PATH,
            patch_engine::initrc::SU_ENTRY_PATH
        );
        let mt = format!("{mpath}.tmp.{}", std::process::id());
        if let Err(e) = std::fs::write(&mt, manifest_json.as_bytes()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("staging manifest {mt} failed: {e}").into());
        }
        Some((mt, mpath))
    } else {
        None
    };

    // intended solely for private job caches.
    if force_overwrite {
        std::fs::rename(&tmp_path, out_path)?;
    } else {
        match std::fs::hard_link(&tmp_path, out_path) {
            Ok(()) => {
                let _ = std::fs::remove_file(&tmp_path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(format!(
                    "target already exists: {out_path} (a concurrent write or a stale artifact; add --force-overwrite to overwrite it)"
                )
                .into());
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(
                    format!("publish failed (cannot create the target atomically): {e}").into(),
                );
            }
        }
    }
    // Final-path read-back: matching the temp file does not guarantee the published path
    // matches (concurrent writers or filesystem quirks could alter it).
    let published = std::fs::read(out_path)?;
    let published_digest = sha256_hex(&published);
    if published_digest != out_digest {
        if !force_overwrite {
            let _ = std::fs::remove_file(out_path);
        }
        return Err(format!(
            "post-publish read-back differs: final path {published_digest}, generated {out_digest}"
        )
        .into());
    }
    println!();
    println!(
        "wrote {out_path} ({} B, partition length unchanged)",
        out.len()
    );
    println!("input sha256  : {}", sha256_hex(&data));
    println!("artifact sha256 : {published_digest} (final path read-back matches)");
    println!(
        "payload site : 0x{:x} (code hole, the b target of {name})",
        hole.start
    );
    println!(
        "entry        : {name} @0x{entry:x} (resume 0x{:x})",
        hook.resume
    );
    println!("image_size   : unchanged (the payload lands in an already executable mapping)");
    if let Some((mt, mpath)) = manifest_tmp {
        let publish_manifest = (|| -> Result<(), Box<dyn std::error::Error>> {
            std::fs::rename(&mt, mpath)?;
            let read_m = std::fs::read_to_string(mpath)?;
            if !read_m.contains(&published_digest) {
                return Err("post-publish manifest read-back mismatch".into());
            }
            Ok(())
        })();
        if let Err(e) = publish_manifest {
            let _ = std::fs::remove_file(&mt);
            if !force_overwrite {
                let _ = std::fs::remove_file(out_path);
            }
            return Err(e);
        }
        println!("manifest     : {mpath}");
    }
    Ok(())
}

fn cmd_unpatch(args: &[String]) -> CmdResult {
    let mut image_path: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut force_overwrite = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                out_path = Some(args.get(i + 1).ok_or("--out needs a value")?);
                i += 2;
            }
            "--force-overwrite" => {
                force_overwrite = true;
                i += 1;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {other}").into());
            }
            other => {
                if image_path.is_some() {
                    return Err(format!("unexpected argument: {other}").into());
                }
                image_path = Some(other);
                i += 1;
            }
        }
    }
    let path = image_path.ok_or("missing image path")?;
    let out_path = out_path.ok_or("missing --out")?;
    let data = std::fs::read(path)?;
    let (restored, rep) = patch_engine::unpatch_boot_image(&data)?;
    if std::path::Path::new(out_path).exists() && !force_overwrite {
        return Err(format!(
            "target already exists: {out_path} (add --force-overwrite to overwrite it)"
        )
        .into());
    }
    let tmp = format!("{out_path}.tmp-{}", std::process::id());
    std::fs::write(&tmp, &restored)?;
    std::fs::rename(&tmp, out_path)?;
    println!("restored {out_path} ({} B)", restored.len());
    println!(
        "cave 0x{:x}..0x{:x} ({} B), is_text_cave={}, hooks_restored={}, avc_restored={}, rox_reverted={}",
        rep.stub_rva,
        rep.stub_rva + rep.cave_len,
        rep.cave_len,
        rep.is_text_cave,
        rep.hooks_restored,
        rep.avc_restored,
        rep.rox_reverted
    );
    println!("input sha256    : {}", sha256_hex(&data));
    println!("restored sha256 : {}", sha256_hex(&restored));
    Ok(())
}

fn cmd_ksu_check(args: &[String]) -> CmdResult {
    let path = exactly_one(args, "ksu-check")?;
    let data = std::fs::read(path)?;
    let rep = patch_engine::inspect_ksu_boot(&data)?;
    let sha = rep.stock_sha1.as_deref().unwrap_or("");
    let gki_sym = rep.ksu_gki_symbol.unwrap_or("");
    let foreign_patched =
        rep.ksu_patched || rep.magisk_patched || rep.apatch_patched || rep.ksu_gki_patched;
    println!(
        "{{\"ksu_patched\":{},\"magisk_patched\":{},\"apatch_patched\":{},\"ksu_gki_patched\":{},\"foreign_patched\":{},\"foreign_manager\":\"{}\",\"foreign_kernel_manager\":\"{}\",\"ksu_gki_symbol\":\"{}\",\"has_init_real\":{},\"has_magisk_backup_init\":{},\"stock_sha1\":\"{}\",\"compression\":\"{}\",\"ramdisk_bytes\":{}}}",
        rep.ksu_patched,
        rep.magisk_patched,
        rep.apatch_patched,
        rep.ksu_gki_patched,
        foreign_patched,
        rep.foreign_manager,
        rep.foreign_kernel_manager,
        gki_sym,
        rep.has_init_real,
        rep.has_magisk_backup_init,
        sha,
        rep.compression,
        rep.ramdisk_bytes
    );
    Ok(())
}

fn cmd_ksu_restore(args: &[String]) -> CmdResult {
    let mut image_path: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut force_overwrite = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                out_path = Some(args.get(i + 1).ok_or("--out needs a value")?);
                i += 2;
            }
            "--force-overwrite" => {
                force_overwrite = true;
                i += 1;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {other}").into());
            }
            other => {
                if image_path.is_some() {
                    return Err(format!("unexpected argument: {other}").into());
                }
                image_path = Some(other);
                i += 1;
            }
        }
    }
    let path = image_path.ok_or("missing image path")?;
    let out_path = out_path.ok_or("missing --out")?;
    let data = std::fs::read(path)?;
    let (restored, rep) = patch_engine::restore_ksu_boot(&data)?;
    if std::path::Path::new(out_path).exists() && !force_overwrite {
        return Err(format!(
            "target already exists: {out_path} (add --force-overwrite to overwrite it)"
        )
        .into());
    }
    let tmp = format!("{out_path}.tmp-{}", std::process::id());
    std::fs::write(&tmp, &restored)?;
    std::fs::rename(&tmp, out_path)?;
    let removed_json = rep
        .removed
        .iter()
        .map(|n| format!("\"{}\"", n.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect::<Vec<_>>()
        .join(",");
    println!(
        "{{\"restored\":true,\"bytes\":{},\"sha256\":\"{}\",\"restored_init_real\":{},\"restored_magisk_backup\":{},\"restored_apatch\":{},\"foreign_manager\":\"{}\",\"removed\":[{}]}}",
        rep.bytes,
        sha256_hex(&restored),
        rep.restored_init_real,
        rep.restored_magisk_backup,
        rep.restored_apatch,
        rep.foreign_manager,
        removed_json
    );
    Ok(())
}

/// Screen entry candidates and preview patches (M2 prerequisite, `docs/SPEC.md` §10.1/§10.2).
///
/// Checks whether prologue shapes are replayable, whether `paciasp` must be replayed, and
/// whether the overwritten range hits any ftrace patch site. Strictly fail-closed: any
/// unverifiable item (missing symbols or tables) is rejected rather than allowed.
///
/// When `--stub-offset <hex>` is given, also prints the two instructions to write at
/// entry +0/+4 and the resume address—read-only preview; `inject` performs the actual write.
fn cmd_entries(args: &[String]) -> CmdResult {
    let mut image_path: Option<&str> = None;
    let mut stub_offset: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--stub-offset" => {
                let raw = args.get(i + 1).ok_or("--stub-offset needs a value")?;
                let s = raw.trim().trim_start_matches("0x");
                stub_offset = Some(
                    usize::from_str_radix(s, 16)
                        .map_err(|_| format!("--stub-offset is not a hex integer: {raw}"))?,
                );
                i += 2;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {other}").into())
            }
            other => {
                if image_path.is_some() {
                    return Err(format!("unexpected argument: {other}").into());
                }
                image_path = Some(other);
                i += 1;
            }
        }
    }
    let path = image_path.ok_or("missing image path")?;
    let data = std::fs::read(path)?;
    let img = BootImage::parse(&data)?;
    let plain_cow = raw_kernel(&img)?;
    let plain: &[u8] = &plain_cow;

    let tab = Ksymtab::parse(plain)?;
    let ks = Kallsyms::parse(plain, &tab)?;

    let mcount = patch_engine::entry::read_mcount_table(plain, &ks);
    match &mcount {
        Some(Some(t)) => println!("ftrace patch sites : {}", t.len()),
        Some(None) => {
            println!("ftrace patch sites : no ftrace subsystem on this host (all six probe symbols missing), so there is no patch-site risk")
        }
        None => println!(
            "ftrace patch sites : cannot be determined (symbols missing but the ftrace subsystem exists); refusing fail-closed"
        ),
    }
    println!();

    let mut usable = 0;
    for (name, entry, verdict) in patch_engine::entry::screen(plain, &ks) {
        match verdict {
            Verdict::Usable { patch_at, prologue } => {
                usable += 1;
                println!("usable  {name} @0x{patch_at:x}");
                for (i, insn) in prologue.iter().enumerate() {
                    let how = match insn.replay {
                        Replay::Noop => "no replay needed",
                        Replay::MustReplay => "must replay verbatim",
                        Replay::Reject => "reject",
                    };
                    println!(
                        "        +{i}: {:08x}  {:<20} {how}",
                        insn.raw, insn.mnemonic
                    );
                }
                if let Some(stub) = stub_offset {
                    // Stub length in preview only affects overlap checks; use a conservative placeholder.
                    let v = Verdict::Usable { patch_at, prologue };
                    match patch_engine::plan_hook(&name, &v, stub, 0x1000) {
                        Ok(p) => {
                            println!("        patch +0: {:08x}  adr x10, #8", p.insns[0]);
                            println!("        patch +4: {:08x}  b 0x{:x}", p.insns[1], stub);
                            println!("        resume address: 0x{:x}", p.resume);
                            if p.needs_paciasp {
                                println!(
                                    "        note: the prologue contains paciasp, so the trampoline must pop its own frame and\
                                     only replay it once sp is back to the entry value"
                                );
                            }
                        }
                        Err(e) => println!("        patch failed: {e}"),
                    }
                }
            }
            Verdict::Rejected { why } => {
                println!("reject  {name} @0x{entry:x}: {why}");
            }
        }
    }
    println!();
    println!("usable entries: {usable}");
    Ok(())
}

fn extract_anon_inode_getfd_hash(plain: &[u8], cfg: &PatchConfig) -> u32 {
    let rva = cfg.sym_addrs[shared_abi::offsets::SymSlot::AnonInodeGetfd.index()];
    if rva >= 4 {
        let end = rva as usize;
        if let Some(bytes) = plain.get(end - 4..end) {
            return u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
    }
    0
}

/// Derive symbols and offsets, seal into `PatchConfig`, and write the 512 B binary.
///
/// Secret fields are left empty (`entry_id`/`fast_fail_key`/`verify_key` are filled by
/// `crypto-host derive`); this subcommand only handles **image-dependent** symbol and
/// offset slots. Missing any core symbol or offset fails closed.
/// Emits the pre-linked payload (stub.elf + stub.bin) that the Manager bundles as APK assets.
///
/// Reproducible regeneration path for android/app/src/main/assets/patch/: rebuild both files from the
/// current kernel-stub whenever the payload changes, or on-device boot patching silently uses stale code.
fn cmd_emit_stub(args: &[String]) -> CmdResult {
    let mut lib: Option<&str> = None;
    let mut link: Option<&str> = None;
    let mut out: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--lib" => {
                lib = Some(args.get(i + 1).ok_or("--lib value")?);
                i += 2;
            }
            "--link-script" => {
                link = Some(args.get(i + 1).ok_or("--link-script value")?);
                i += 2;
            }
            "--out" => {
                out = Some(args.get(i + 1).ok_or("--out value")?);
                i += 2;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {other}").into())
            }
            other => return Err(format!("unexpected arg: {other}").into()),
        }
    }
    let lib = lib.ok_or("missing --lib")?;
    let link = link.ok_or("missing --link-script")?;
    let out = out.ok_or("missing --out")?;
    let blob = patch_engine::blob::build_blob(
        std::path::Path::new(lib),
        std::path::Path::new(link),
        std::path::Path::new(out),
    )
    .map_err(|e| format!("build_blob: {e}"))?;
    println!("{{\"out\":\"{out}\",\"blob_bytes\":{}}}", blob.len());
    Ok(())
}
fn cmd_assemble(args: &[String]) -> CmdResult {
    let mut image_path: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut entry_name: Option<&str> = None;
    let mut stub_offset: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                out_path = Some(args.get(i + 1).ok_or("--out needs a value")?);
                i += 2;
            }
            "--entry" => {
                entry_name = Some(args.get(i + 1).ok_or("--entry needs a value")?);
                i += 2;
            }
            "--stub-offset" => {
                let raw = args.get(i + 1).ok_or("--stub-offset needs a value")?;
                let s = raw.trim().trim_start_matches("0x");
                stub_offset = Some(
                    usize::from_str_radix(s, 16)
                        .map_err(|_| format!("--stub-offset is not a hex integer: {raw}"))?,
                );
                i += 2;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {other}").into())
            }
            other => {
                if image_path.is_some() {
                    return Err(format!("unexpected argument: {other}").into());
                }
                image_path = Some(other);
                i += 1;
            }
        }
    }
    let path = image_path.ok_or("missing image path")?;
    let out_path = out_path.ok_or("missing --out")?;

    let data = std::fs::read(path)?;
    let img = BootImage::parse(&data)?;
    let plain_cow = raw_kernel(&img)?;
    let plain: &[u8] = &plain_cow;

    let tab = Ksymtab::parse(plain)?;
    let ks = Kallsyms::parse(plain, &tab)?;
    let resolve = |name: &str| ks.value_of(name);
    let next_symbol = |addr: usize| ks.next_code_symbol(addr);
    let derived = patch_engine::insn::derive(plain, &resolve, &next_symbol)?;

    // Effective upper bound of the image: data symbols live in `.bss` (absent from file), so take the max of all three.
    let mut footprint = plain.len() as u64;
    if let Some(h) = ImageHeader::parse(plain) {
        footprint = footprint.max(h.image_size);
    }
    if let Some(p) = pe::parse(plain) {
        footprint = footprint.max(p.size_of_image);
    }

    // Entry hook descriptor: `--entry` must pass `entry::judge` screening first.
    let hook = match (entry_name, stub_offset) {
        (Some(name), Some(stub)) => {
            let mcount = patch_engine::entry::read_mcount_table(plain, &ks);
            let entry = ks
                .value_of(name)
                .and_then(|a| usize::try_from(a).ok())
                .ok_or_else(|| format!("entry symbol {name} is unresolved"))?;
            let verdict =
                patch_engine::entry::judge(plain, entry, mcount.as_ref().map(|t| t.as_deref()));
            let p = patch_engine::plan_hook(name, &verdict, stub, 0x1000)?;
            Some(HookDescriptor {
                entry_rva: p.entry as u64,
                displaced0: p.displaced[0],
                displaced1: p.displaced[1],
                resume_rva: p.resume as u64,
            })
        }
        (Some(_), None) => return Err("--entry also needs --stub-offset".into()),
        _ => None,
    };

    let mut cfg = PatchConfig::placeholder();
    patch_engine::assemble(&mut cfg, &ks, &derived, footprint, hook.as_ref(), None)?;
    cfg.set_anon_inode_getfd_hash(extract_anon_inode_getfd_hash(plain, &cfg));
    cfg.seal();
    let raw = cfg.to_bytes();
    std::fs::write(out_path, raw)?;

    println!("wrote {out_path} ({} B)", raw.len());
    println!("image upper bound : 0x{footprint:x}");
    for (i, name) in shared_abi::offsets::SYM_NAMES.iter().enumerate() {
        let v = cfg.sym_addrs[i];
        println!(
            "  sym[{i}] {name:<34} {}",
            if v == 0 {
                "not filled".to_string()
            } else {
                format!("0x{v:x}")
            }
        );
    }
    for (i, name) in shared_abi::offsets::SLOT_NAMES.iter().enumerate() {
        match cfg.offset_of_slot(i) {
            Some(v) => println!("  off[{i}] {name:<34} 0x{v:x}"),
            None => println!("  off[{i}] {name:<34} not converged"),
        }
    }
    Ok(())
}

/// Derive `OffsetSlot` values via instruction scanning and print the evidence chain.
///
/// Anchor addresses come from `kallsyms` (exported or not); offsets are derived via linear
/// provenance tracking + cross-function verification with zero hardcoded constants. Failure
/// on any slot fails the entire run (fail-closed).
fn cmd_offsets(args: &[String]) -> CmdResult {
    let path = exactly_one(args, "offsets")?;
    let data = std::fs::read(path)?;
    let img = BootImage::parse(&data)?;
    let plain_cow = raw_kernel(&img)?;
    let plain: &[u8] = &plain_cow;

    let tab = Ksymtab::parse(plain)?;
    let ks = Kallsyms::parse(plain, &tab)?;
    let resolve = |name: &str| ks.value_of(name);
    let next_symbol = |addr: usize| ks.next_code_symbol(addr);

    let derived = patch_engine::insn::derive(plain, &resolve, &next_symbol)?;
    for (i, slot) in derived.iter().enumerate() {
        let name = shared_abi::offsets::SLOT_NAMES[i];
        match slot {
            Some(d) => {
                println!(
                    "{name:<28} = 0x{:04x}   evidence {}: {}",
                    d.offset,
                    d.evidence.len(),
                    d.evidence
                        .iter()
                        .map(|(a, at)| format!("{a}@0x{at:x}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                if !d.kcfi_hashes.is_empty() {
                    println!(
                        "  kCFI hash: {}",
                        d.kcfi_hashes
                            .iter()
                            .map(|h| format!("0x{h:08x}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
            }
            None => return Err(format!("slot {name} was not derived").into()),
        }
    }
    Ok(())
}

/// Reconstruct `kallsyms`, print table locations, and look up symbols by name.
///
/// `__ksymtab` covers exported symbols only; unexported symbols like `commit_creds` come
/// from here. The parser cross-validates every `__ksymtab` entry and fails on any mismatch.
fn cmd_kallsyms(args: &[String]) -> CmdResult {
    let mut image_path: Option<&str> = None;
    let mut names: Vec<&str> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--name" => {
                names.push(args.get(i + 1).ok_or("--name needs a value")?);
                i += 2;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {other}").into())
            }
            other => {
                if image_path.is_some() {
                    return Err(format!("unexpected argument: {other}").into());
                }
                image_path = Some(other);
                i += 1;
            }
        }
    }
    let path = image_path.ok_or("missing image path")?;

    let data = std::fs::read(path)?;
    let img = BootImage::parse(&data)?;
    let plain_cow = raw_kernel(&img)?;
    let plain: &[u8] = &plain_cow;

    let tab = Ksymtab::parse(plain)?;
    let ks = Kallsyms::parse(plain, &tab)?;
    let lay = ks.layout();

    println!("kallsyms_offsets     : 0x{:x}", lay.offsets_at);
    println!("kallsyms_token_index : 0x{:x}", lay.token_index_at);
    println!("kallsyms_token_table : 0x{:x}", lay.token_table_at);
    println!(
        "kallsyms_markers     : 0x{:x} ({} entries)",
        lay.markers_at, lay.marker_count
    );
    println!("kallsyms_names       : 0x{:x}", lay.names_at);
    println!("total symbols        : {}", lay.symbol_count);
    println!("exported-symbol check: {} / {} agree", tab.len(), tab.len());

    for name in &names {
        let hits = ks.all_named(name);
        if hits.is_empty() {
            println!("  {name:<40} MISS");
        } else {
            for h in hits {
                println!("  {name:<40} 0x{:x}  {}", h.value, h.kind);
            }
        }
    }
    Ok(())
}
/// Disassemble the leading instructions of a symbol with prologue classification and branch targets (H1 diagnostics).
///
/// When diagnosing why a hook cannot be installed, the rejection reason alone is not enough:
/// inspecting exact encodings and branch targets shows whether to relocate or add replay support.
fn branch_target(raw: u32, pc: u64) -> Option<u64> {
    fn sext(v: u64, bits: u32) -> i64 {
        let sh = 64 - bits;
        ((v << sh) as i64) >> sh
    }
    // `b`/`bl` share imm26; `b.cond` and `cbz`/`cbnz` share imm19, differing only in bit masks.
    let (imm, bits) = if raw & 0xFC00_0000 == 0x1400_0000 || raw & 0xFC00_0000 == 0x9400_0000 {
        (u64::from(raw & 0x03FF_FFFF), 26) // b / bl
    } else if raw & 0xFF00_0000 == 0x5400_0000 || raw & 0x7E00_0000 == 0x3400_0000 {
        (u64::from((raw >> 5) & 0x7FFFF), 19) // b.cond / cbz / cbnz
    } else if raw & 0x7E00_0000 == 0x3600_0000 {
        (u64::from((raw >> 5) & 0x3FFF), 14) // tbz / tbnz
    } else {
        return None;
    };
    Some((pc as i64 + sext(imm, bits) * 4) as u64)
}

fn cmd_dis(args: &[String]) -> CmdResult {
    let mut image_path: Option<&str> = None;
    let mut sym: Option<&str> = None;
    let mut count = 8usize;
    let mut off: usize = 0;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sym" => {
                sym = Some(args.get(i + 1).ok_or("--sym needs a value")?);
                i += 2;
            }
            "--count" => {
                let raw = args.get(i + 1).ok_or("--count needs a value")?;
                count = raw
                    .parse()
                    .map_err(|_| format!("--count is not an integer: {raw}"))?;
                i += 2;
            }
            "--off" => {
                let raw = args.get(i + 1).ok_or("--off needs a value")?;
                let s = raw.trim().trim_start_matches("0x");
                off = usize::from_str_radix(s, 16)
                    .map_err(|_| format!("--off is not hexadecimal: {raw}"))?;
                i += 2;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {other}").into())
            }
            other => {
                if image_path.is_some() {
                    return Err(format!("unexpected argument: {other}").into());
                }
                image_path = Some(other);
                i += 1;
            }
        }
    }
    let path = image_path.ok_or("missing image path")?;
    let name = sym.ok_or("missing --sym")?;
    let data = std::fs::read(path)?;
    let img = BootImage::parse(&data)?;
    let plain_cow = raw_kernel(&img)?;
    let plain: &[u8] = &plain_cow;
    let tab = Ksymtab::parse(plain)?;
    let ks = Kallsyms::parse(plain, &tab)?;

    // `--sym 0x1234` disassembles by raw address: real bodies behind veneers often lack their own symbol.
    if let Some(hex) = name.strip_prefix("0x") {
        let base = usize::from_str_radix(hex.trim(), 16)
            .map_err(|_| format!("--sym is not a valid address: {name}"))?
            + off;
        dis_at(plain, base, count);
        return Ok(());
    }
    let hits = ks.all_named(name);
    if hits.is_empty() {
        return Err(format!("symbol does not exist: {name}").into());
    }
    for h in hits {
        let base = h.value as usize + off;
        println!("{name} @0x{base:x}  kind={}", h.kind);
        dis_at(plain, base, count);
    }
    Ok(())
}

/// Construct a sealed config from 44 bytes of raw secret material:
/// `entry_id` (u16 LE) || `flags` (u16 LE) || `fast_fail_key` (u64 LE) || `verify_key` (32 B).
///
/// The device side holds only these derived fields; config layout, CRC, and sealing remain
/// single-sourced here so Android never maintains a drifting copy of the ABI.
fn config_from_raw_secrets(raw: &[u8]) -> Result<shared_abi::PatchConfig, String> {
    const LEN: usize = 2 + 2 + 8 + 32;
    if raw.len() != LEN {
        return Err(format!(
            "--secrets-raw needs {LEN} bytes, got {}",
            raw.len()
        ));
    }
    let entry_id = u16::from_le_bytes([raw[0], raw[1]]);
    let flags = u16::from_le_bytes([raw[2], raw[3]]);
    let fast_fail_key = u64::from_le_bytes(raw[4..12].try_into().unwrap());
    if fast_fail_key == 0 {
        return Err(
            "--secrets-raw has fast_fail_key 0 (not derived): refusing to generate the image"
                .into(),
        );
    }
    let mut verify_key = [0u8; 32];
    verify_key.copy_from_slice(&raw[12..44]);
    // All-zero verify_key => all-zero handshake HMAC key: trivially forgeable, and the runtime
    // admission check (PatchConfig::from_runtime_bytes) rejects it, so the image would silently
    // never authorize. Fail closed at build time, exactly like fast_fail_key.
    if verify_key == [0u8; 32] {
        return Err("--secrets-raw has an all-zero verify_key (not derived): refusing to generate the image".into());
    }
    let mut cfg = shared_abi::PatchConfig::placeholder();
    cfg.entry_id = entry_id;
    cfg.flags = flags;
    cfg.fast_fail_key = fast_fail_key;
    cfg.verify_key = verify_key;
    cfg.set_kdf_profile(shared_abi::config::KDF_PROFILE_MANAGER_PBKDF2_V1);
    cfg.seal();
    Ok(cfg)
}

/// Compute a SHA-256 hex digest (used for build manifests and input allowlisting).
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Detect whether the input payload already contains a valid `PatchConfig` (i.e., already patched).
///
/// Re-patching treats a previously written `adr x10,#8; b <stub>` as a "veneer -> real body",
/// follows it into the injected region, mistakes trampoline branches for a function prologue,
/// and silently skips auxiliary hooks—which is how `boot-v7` (2026-12-09) lost
/// `filename_lookup` and `do_filp_open`. Reject such inputs up front rather than producing a
/// seemingly valid image.
fn find_existing_patch(plain: &[u8]) -> Option<usize> {
    let magic = shared_abi::MAGIC.to_le_bytes();
    let size = shared_abi::SIZE;
    let mut at = 0usize;
    while at + size <= plain.len() {
        if plain[at..at + 4] == magic
            && shared_abi::PatchConfig::from_bytes(&plain[at..at + size]).is_ok()
        {
            return Some(at);
        }
        at += 4;
    }
    None
}

/// Print each instruction in `[base, base + 4*count)`: encoding, mnemonic, replay class, and branch target.
fn dis_at(plain: &[u8], base: usize, count: usize) {
    for n in 0..count {
        let at = base + n * 4;
        let Some(chunk) = plain.get(at..at + 4) else {
            println!("        +{n}: <out of bounds>");
            break;
        };
        let raw = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let c = patch_engine::entry::classify(raw);
        let how = match c.replay {
            patch_engine::entry::Replay::Noop => "no replay needed",
            patch_engine::entry::Replay::MustReplay => "must replay",
            patch_engine::entry::Replay::Reject => "reject",
        };
        match branch_target(raw, at as u64) {
            Some(t) => println!(
                "        +{n}: {raw:08x}  {:<22} {how}  branch -> 0x{t:x} ({:+#} from here)",
                c.mnemonic,
                (t as i64) - (at as i64)
            ),
            None => println!("        +{n}: {raw:08x}  {:<22} {how}", c.mnemonic),
        }
    }
}

fn cmd_inject(args: &[String]) -> CmdResult {
    let mut image_path: Option<&str> = None;
    let mut stub_path: Option<&str> = None;
    let mut config_path: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut align = DEFAULT_ALIGN;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--stub" => {
                stub_path = Some(args.get(i + 1).ok_or("--stub needs a value")?);
                i += 2;
            }
            "--config" => {
                config_path = Some(args.get(i + 1).ok_or("--config needs a value")?);
                i += 2;
            }
            "--out" => {
                out_path = Some(args.get(i + 1).ok_or("--out needs a value")?);
                i += 2;
            }
            "--align" => {
                let raw = args.get(i + 1).ok_or("--align needs a value")?;
                align = raw
                    .parse::<usize>()
                    .map_err(|_| format!("--align is not a decimal integer: {raw}"))?;
                i += 2;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option: {other}").into())
            }
            other => {
                if image_path.is_some() {
                    return Err(format!("unexpected argument: {other}").into());
                }
                image_path = Some(other);
                i += 1;
            }
        }
    }

    let image_path = image_path.ok_or("missing image path")?;
    let stub_path = stub_path.ok_or("missing --stub")?;
    let config_path = config_path.ok_or("missing --config")?;
    let out_path = out_path.ok_or("missing --out")?;

    let data = std::fs::read(image_path)?;
    let img = BootImage::parse(&data)?;
    let stub = std::fs::read(stub_path)?;
    let config = std::fs::read(config_path)?;
    // Length check is handled by `PatchConfig::from_bytes` (verifies `SIZE` on its first line); do not duplicate here.
    let parsed = PatchConfig::from_bytes(&config)?;

    let (out, plan) = inject(&img, &data, &stub, &config, align, None)?;
    std::fs::write(out_path, &out)?;

    println!("wrote {out_path} ({} B)", out.len());
    println!("payload start : 0x{:x}", plan.payload_start);
    println!(
        "kernel_size  : {} -> {} (new padding {} B; old padding {} B)",
        plan.kernel_size_before, plan.kernel_size_after, plan.new_kernel_pad, plan.old_kernel_pad
    );
    println!("growth       : +{} B", plan.growth());
    println!(
        "stub offset  : 0x{:x} (inside the payload)",
        plan.stub_offset
    );
    println!(
        "config offset : 0x{:x} (inside the payload, 0x{:x} inside the stub)",
        plan.config_offset, plan.config_slot
    );
    println!(
        "image_size   : 0x{:x} → 0x{:x}",
        plan.image_size_before, plan.image_size_after
    );
    match plan.pe_size_offset {
        Some(off) => println!("PE SizeOfImage: written back (0x{off:x} inside the payload)"),
        None => println!("PE SizeOfImage: no PE header, skipping"),
    }
    println!("tail zero pad : absorbed {} B", plan.consumed_tail_pad);
    println!("entry_id     : {}", parsed.entry_id);
    println!("flags        : 0x{:04x}", parsed.flags);
    Ok(())
}

#[cfg(test)]
mod guard_tests {
    use super::find_existing_patch;

    fn sealed_config() -> [u8; shared_abi::SIZE] {
        let mut cfg = shared_abi::PatchConfig::placeholder();
        cfg.fast_fail_key = 0x1122_3344_5566_7788;
        cfg.entry_id = 11;
        cfg.seal();
        cfg.to_bytes()
    }

    #[test]
    fn finds_sealed_config_at_aligned_offset() {
        let cfg = sealed_config();
        let mut buf = vec![0u8; 4096];
        let at = 1024;
        buf[at..at + cfg.len()].copy_from_slice(&cfg);
        assert_eq!(find_existing_patch(&buf), Some(at));
    }

    #[test]
    fn rejects_magic_without_valid_crc() {
        // Magic matches but CRC is invalid: must not be treated as "already patched", or stock images could be falsely rejected.
        let cfg = sealed_config();
        let mut buf = vec![0u8; 4096];
        buf[512..512 + cfg.len()].copy_from_slice(&cfg);
        buf[512 + 4] ^= 0xFF; // Flip a byte outside magic to corrupt CRC.
        assert_eq!(find_existing_patch(&buf), None);
    }

    #[test]
    fn clean_payload_has_no_config() {
        assert_eq!(find_existing_patch(&vec![0u8; 8192]), None);
    }

    #[test]
    fn raw_secrets_build_sealed_config() {
        let mut raw = vec![0u8; 44];
        raw[0..2].copy_from_slice(&11u16.to_le_bytes());
        raw[2..4].copy_from_slice(&1u16.to_le_bytes());
        raw[4..12].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        raw[12..44].fill(0xA5);
        let cfg = super::config_from_raw_secrets(&raw)
            .expect("the 44-byte raw material must build a config");
        assert_eq!(cfg.entry_id, 11);
        assert_eq!(cfg.flags, 1);
        assert_eq!(cfg.fast_fail_key, 0x0102_0304_0506_0708);
        assert_eq!(cfg.verify_key[0], 0xA5);
        let bytes = cfg.to_bytes();
        assert!(shared_abi::PatchConfig::from_bytes(&bytes).is_ok());
    }

    #[test]
    fn raw_secrets_rejects_bad_length_and_zero_key() {
        assert!(super::config_from_raw_secrets(&[0u8; 43]).is_err());
        // Non-zero entry_id but all-zero fast_fail_key is rejected.
        let mut raw = vec![0u8; 44];
        raw[0..2].copy_from_slice(&10u16.to_le_bytes());
        assert!(super::config_from_raw_secrets(&raw).is_err());
        // Non-zero fast_fail_key but all-zero verify_key must also be rejected: an all-zero HMAC
        // key is trivially forgeable and the runtime refuses such a config, so building it silently
        // would ship a non-functional image.
        let mut raw = vec![0u8; 44];
        raw[0..2].copy_from_slice(&10u16.to_le_bytes());
        raw[4..12].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        assert!(
            super::config_from_raw_secrets(&raw).is_err(),
            "zero verify_key must fail"
        );
        // Same input with a non-zero verify_key succeeds.
        raw[12..44].fill(0xFF);
        assert!(super::config_from_raw_secrets(&raw).is_ok());
    }
}
