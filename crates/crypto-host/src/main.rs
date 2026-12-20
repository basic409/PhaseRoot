// SPDX-License-Identifier: GPL-2.0-only
//! Install-time key derivation CLI: turns a master passphrase into a directly injectable `PatchConfig` binary.

use std::process::ExitCode;

use crypto_host::{build_config, ARGON2_M_COST, ARGON2_P_COST, ARGON2_T_COST, ENTRY_CANDIDATES};
use shared_abi::PatchFlags;

// Create exclusively so an existing secret, link, or permissive file is never reused.
fn write_new_secret(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    let result = file.write_all(bytes).and_then(|_| file.sync_all());
    if result.is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
    }
    result
}

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  crypto-host derive --master <text> --salt <hex> [--flags <hex>] --out <cfg.bin>\n  \
         crypto-host derive --master-stdin --salt <hex> [--flags <hex>] --out <cfg.bin>\n\n\
         --master-stdin reads the master key from stdin (preferred: a command-line argument is exposed in the process list and shell history).\n\
         --flags is a hexadecimal **integer** (1-4 digits, optional 0x), not a byte sequence.\n\
         Argon2id(m={ARGON2_M_COST} KiB, t={ARGON2_T_COST}, p={ARGON2_P_COST}) → HKDF-SHA256；\n\
         entry_id is 0..{ENTRY_CANDIDATES}. The output binary is exactly shared-abi SIZE bytes."
    );
    ExitCode::from(2)
}

/// Parses a `u16` as a **hexadecimal integer** (optional `0x` prefix).
///
/// Cannot use `parse_hex` + `from_le_bytes`: `--flags 0001` would be decoded as bytes `[0x00, 0x01]`,
/// then reassembled little-endian as `0x0100`, which gets silently zeroed when masked with
/// `PatchFlags::KNOWN` (`0x7`)—the user thinks `L1_VFS` is enabled while the actual value is 0.
fn parse_hex_u16(s: &str) -> Option<u16> {
    let s = s.trim();
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.is_empty() || s.len() > 4 {
        return None;
    }
    u16::from_str_radix(s, 16).ok()
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.is_empty() || !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("derive") {
        return usage();
    }

    let mut master: Option<String> = None;
    let mut salt: Option<Vec<u8>> = None;
    let mut flags = PatchFlags(0);
    let mut out: Option<String> = None;

    let mut it = args[1..].iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--master" => {
                // Kept for scripting, but it puts the passphrase in the process list and the shell
                // history; --master-stdin exists for exactly that reason.
                eprintln!("warn: --master exposes the passphrase in the process list; prefer --master-stdin");
                master = it.next().cloned();
            }
            "--master-stdin" => {
                // Read master passphrase from stdin: CLI arguments leak via process lists and shell history.
                let mut buf = String::new();
                if std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf).is_err() {
                    eprintln!("--master-stdin: failed to read stdin");
                    return ExitCode::from(2);
                }
                master = Some(buf.trim_end_matches(['\n', '\r']).to_string());
            }
            "--salt" => {
                salt = it.next().and_then(|v| parse_hex(v));
                if salt.is_none() {
                    eprintln!("--salt must be an even-length hex string");
                    return ExitCode::from(2);
                }
            }
            "--flags" => {
                let Some(raw) = it.next() else {
                    eprintln!("--flags needs a value");
                    return ExitCode::from(2);
                };
                match parse_hex_u16(raw) {
                    Some(v) => flags = PatchFlags(v & PatchFlags::KNOWN),
                    None => {
                        eprintln!("--flags needs a 1-4 digit hex integer, e.g. 1 or 0x7");
                        return ExitCode::from(2);
                    }
                }
            }
            "--out" => out = it.next().cloned(),
            _ => return usage(),
        }
    }

    let (Some(master), Some(salt), Some(out)) = (master, salt, out) else {
        return usage();
    };
    if master.len() < 12 {
        eprintln!(
            "master key too short: at least 12 bytes required (got {})",
            master.len()
        );
        return ExitCode::from(2);
    }

    let cfg = match build_config(master.as_bytes(), &salt, flags) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("derivation failed: {e}");
            return ExitCode::from(1);
        }
    };
    let raw = cfg.to_bytes();
    if let Err(e) = write_new_secret(std::path::Path::new(&out), &raw) {
        eprintln!("write failed {out}: {e}");
        return ExitCode::from(1);
    }

    println!("output          : {out} ({} B)", raw.len());
    println!("entry_id        : {}", cfg.entry_id);
    println!("flags           : 0x{:04x}", cfg.flags);
    println!("verify_key      : written to the binary only (never printed)");
    ExitCode::SUCCESS
}
