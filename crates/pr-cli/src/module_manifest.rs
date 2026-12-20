// SPDX-License-Identifier: GPL-2.0-only
//! Offline inspection of a third-party module's public metadata.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use crate::policy::json_escape;

const MAX_BYTES: u64 = 64 * 1024;

pub fn inspect(dir: &Path) -> Result<String, String> {
    parse(&read_manifest(dir)?)
}

pub fn read_manifest(dir: &Path) -> Result<String, String> {
    let path = dir.join("module.prop");
    let metadata = fs::symlink_metadata(&path).map_err(|e| format!("read module.prop: {e}"))?;
    if !metadata.is_file() {
        return Err("module.prop must be a regular file".into());
    }
    let mut bytes = Vec::new();
    File::open(&path)
        .and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("read module.prop: {e}"))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("module.prop exceeds 64 KiB".into());
    }
    String::from_utf8(bytes).map_err(|_| "module.prop must be UTF-8".into())
}

fn parse(raw: &str) -> Result<String, String> {
    const FIELDS: [&str; 6] = [
        "id",
        "name",
        "version",
        "versionCode",
        "author",
        "description",
    ];
    let mut values = [None; FIELDS.len()];
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    for (index, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("expected key=value at line {}", index + 1));
        };
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() {
            return Err(format!("missing key at line {}", index + 1));
        }
        let Some(field) = FIELDS.iter().position(|&known| known == key) else {
            continue;
        };
        if values[field].replace(value).is_some() {
            return Err(format!("duplicate field {key}"));
        }
    }

    for (index, &field) in FIELDS[..3].iter().enumerate() {
        if values[index].is_none_or(str::is_empty) {
            return Err(format!("missing {field}"));
        }
    }
    let id = values[0].unwrap_or_default();
    if !valid_id(id) {
        return Err("invalid module id".into());
    }
    let version_code = values[3]
        .map(|value| {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err("versionCode must be a decimal u32");
            }
            value.parse::<u32>().map_err(|_| "versionCode exceeds u32")
        })
        .transpose()?;

    let mut fields = Vec::with_capacity(FIELDS.len() + 1);
    fields.push("\"schema_version\":1".to_owned());
    for (index, (&key, value)) in FIELDS.iter().zip(values).enumerate() {
        let json = if index == 3 {
            version_code.map_or_else(|| "null".into(), |number| number.to_string())
        } else {
            value.map_or_else(
                || "null".into(),
                |text| format!("\"{}\"", json_escape(text)),
            )
        };
        fields.push(format!("\"{key}\":{json}"));
    }
    Ok(format!("{{{}}}", fields.join(",")))
}

pub fn valid_id(id: &str) -> bool {
    let mut bytes = id.bytes();
    id.len() <= 64
        && bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}
