// SPDX-License-Identifier: GPL-2.0-only
//! M3 L0 Module Manager (`/data/adb/phaseroot/modules/<id>/`, zero overlayfs/sepolicy).

use std::fs;
#[cfg(unix)]
#[allow(unused_imports)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
// `Stdio` is only used on Unix targets; allow unused on host builds.
#[allow(unused_imports)]
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[cfg(unix)]
use crate::client::SYS_SETSID;
use crate::client::{
    raw_syscall6, PhaseRootSession, Secrets, SYS_CLONE, SYS_EXIT_GROUP, SYS_KILL, SYS_WAIT4,
};
use crate::policy::{json_escape, FULL_CAPS_MASK};
use shared_abi::ioctl::MOD_PROC_TRUSTED_AVC;

pub const DEFAULT_MODULES_DIR: &str = "/data/adb/phaseroot/modules";
pub const FOREIGN_MODULES_DIR: &str = "/data/adb/modules";

fn require_local_root(base: &Path) -> Result<(), String> {
    let foreign = Path::new(FOREIGN_MODULES_DIR);
    if base.starts_with(foreign)
        || fs::canonicalize(foreign)
            .is_ok_and(|root| fs::canonicalize(base).is_ok_and(|path| path.starts_with(root)))
    {
        return Err("foreign modules are inventory-only".into());
    }
    Ok(())
}
fn module_path(base: &Path, id: &str) -> Result<PathBuf, String> {
    require_local_root(base)?;
    if !crate::module_manifest::valid_id(id) {
        return Err("invalid module id".into());
    }
    let path = base.join(id);
    if path.is_symlink() {
        return Err("module directory is a symbolic link".into());
    }
    Ok(path)
}

fn valid_entry(entry: &str) -> bool {
    entry
        .split('/')
        .all(|p| !p.is_empty() && p != "." && p != ".." && !p.contains([':', '\\', '\0']))
}

fn wait_exit(status: i32) -> Result<i32, String> {
    match status & 0x7f {
        0 => Ok((status >> 8) & 0xff),
        0x7f => Err("child did not exit".into()),
        signal => Ok(128 + signal),
    }
}

#[test]
fn module_result_preserves_signal_failure() {
    assert_eq!(wait_exit(0), Ok(0));
    assert_eq!(wait_exit(3 << 8), Ok(3));
    assert_eq!(wait_exit(9), Ok(137));
    assert_eq!(wait_exit(11 | 128), Ok(139));
    assert!(wait_exit(127).is_err());
}
#[cfg(unix)]
const SYS_DUP3: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootStage {
    PostFsData,
    Service,
    BootCompleted,
}

impl BootStage {
    pub fn script_name(self) -> &'static str {
        match self {
            Self::PostFsData => "post-fs-data.sh",
            Self::Service => "service.sh",
            Self::BootCompleted => "boot-completed.sh",
        }
    }
}

pub fn parse_boot_stage(raw: &str) -> Result<BootStage, String> {
    match raw.trim() {
        "post-fs-data" => Ok(BootStage::PostFsData),
        "service" => Ok(BootStage::Service),
        "boot-completed" => Ok(BootStage::BootCompleted),
        other => Err(format!("unknown boot stage: {other}")),
    }
}

pub fn detect_entry(mod_dir: &Path, explicit_entry: Option<&str>) -> String {
    if let Some(e) = explicit_entry {
        if !e.trim().is_empty() {
            return e.trim().to_string();
        }
    }
    for cand in ["service.sh", "post-fs-data.sh", "run.sh"] {
        if mod_dir.join(cand).exists() {
            return cand.to_string();
        }
    }
    "run.sh".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleMode {
    Oneshot,
    Daemon,
}

impl ModuleMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oneshot => "oneshot",
            Self::Daemon => "daemon",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleKind {
    L0,
    L1,
}

impl ModuleKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::L0 => "l0",
            Self::L1 => "l1",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleMeta {
    pub id: String,
    pub name: String,
    pub version: String,
    pub version_code: Option<u32>,
    pub update_json: Option<String>,
    pub author: String,
    pub description: String,
    pub caps: u64,
    pub entry: String,
    pub enabled: bool,
    pub mode: ModuleMode,
    pub autostart: bool,
    pub secontext: Option<String>,
    pub trusted_avc: bool,
    pub stage: Option<BootStage>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub provides: Vec<String>,
    pub restart: Option<String>,
    pub kind: ModuleKind,
    pub requires: Vec<String>,
    /// Injection declaration (`type=l1` only): stage, entry library, ABI, and scope.
    pub inject_stage: Option<String>,
    pub inject_entry: Option<String>,
    pub inject_abi: Option<String>,
    pub inject_scope: Vec<String>,
    /// Injection loader family: `zygisk` / `lsposed` / `native` (optional).
    pub inject_loader: Option<String>,
    /// Injection target: `zygote` / `system_server` / `app` / `all` (optional).
    pub inject_target: Option<String>,
    /// Stateless cross-domain AVC allowlist pairs (`src->dst`) declared by this module.
    pub avc_allow: Vec<(String, String)>,
    /// Declared external observable surfaces this module intentionally touches.
    /// Empty means private module directory/process only. Unknown surfaces are rejected
    /// so a module cannot silently alter PASS_THROUGH behavior.
    pub observable_surfaces: Vec<String>,
    /// Whether `webroot/index.html` is present for Manager WebUI rendering.
    pub has_webroot: bool,
    layout_requirement: Option<&'static str>,
}

/// Host ABI version: modules negotiate capabilities against this; breaking changes must bump it.
pub const HOST_ABI_VERSION: u32 = 2;
/// Module runtime protocol version reported by `prctl mod runtime-version`.
pub const MODULE_RUNTIME_VERSION: u32 = 5;

/// Host capability table: `provided` means implemented by host; `declared` means the interface is
/// ready and can be fulfilled by an installed+enabled provider module (`provides=...`).
pub const CAPABILITIES: &[(&str, &str)] = &[
    ("selinux-domain", "provided"),
    ("trusted-avc", "provided"),
    ("avc-allow", "provided"),
    ("uid-gid-drop", "provided"),
    ("daemon-cgroup-escape", "provided"),
    ("boot-stages", "provided"),
    ("prop-patch", "provided"),
    ("module-registry", "provided"),
    ("native-inject", "declared"),
    ("zygote-stage", "declared"),
    // Zygisk Next class: zygote injection + module loader + system mount
    ("zygisk-loader", "declared"),
    ("system-mount", "declared"),
    // LSPosed class: zygote/system-process hook + scope declaration
    ("lsposed-hook", "declared"),
    ("hook-scope", "declared"),
    // TEESimulator class: Keystore/TEE proxy and binder channel
    ("tee-attest", "declared"),
    ("binder-proxy", "declared"),
];

/// Allowed values for `observable_surfaces` in module.prop.
/// Modules that touch any PASS_THROUGH surface (system tools, KGSL capability,
/// package visibility, global properties, public PATH/socket/paths) are rejected
/// at manifest parse time; they must be redesigned at the resource-owner layer.
pub const ALLOWED_OBSERVABLE_SURFACES: &[&str] =
    &["module-private", "tee-attestation", "binder-service"];

/// Returns whether a module-declared observable surface is allowed.
pub fn observable_surface_allowed(surface: &str) -> bool {
    ALLOWED_OBSERVABLE_SURFACES.contains(&surface)
}

/// Resolves all capabilities against installed+enabled AND runtime-verified provider modules.
pub fn resolve_capabilities_live(
    mods: &[ModuleMeta],
    base_dir: &Path,
    state_dir: &Path,
    boot_id: Option<&str>,
) -> Vec<(&'static str, &'static str, Option<String>)> {
    CAPABILITIES
        .iter()
        .map(|&(cap, host_status)| {
            if host_status == "provided" {
                (cap, "provided", Some("host".to_string()))
            } else if let Some(provider) = mods.iter().find(|m| {
                if !m.enabled || !m.provides.iter().any(|p| p == cap) {
                    return false;
                }
                match m.mode {
                    ModuleMode::Daemon => module_runtime(base_dir, &m.id).running,
                    ModuleMode::Oneshot => boot_id.is_some_and(|bid| {
                        let st = m.stage.unwrap_or(BootStage::Service);
                        let p = boot_stage_marker_dir(state_dir, bid, st)
                            .join(format!("{}.state", m.id));
                        fs::read_to_string(p)
                            .ok()
                            .is_some_and(|s| s.trim() == "succeeded")
                    }),
                }
            }) {
                (cap, "provided", Some(format!("module:{}", provider.id)))
            } else {
                (cap, "declared", None)
            }
        })
        .collect()
}

#[allow(dead_code)]
pub fn resolve_capabilities(
    mods: &[ModuleMeta],
) -> Vec<(&'static str, &'static str, Option<String>)> {
    resolve_capabilities_live(
        mods,
        Path::new(DEFAULT_MODULES_DIR),
        Path::new("/data/adb/phaseroot"),
        None,
    )
}

pub fn capabilities_json(base_dir: &Path) -> Result<String, String> {
    let mods = list_modules(base_dir)?;
    let state_dir = base_dir.parent().unwrap_or(base_dir);
    let boot_id = current_boot_id().ok();
    let resolved = resolve_capabilities_live(&mods, base_dir, state_dir, boot_id.as_deref());
    let items: Vec<String> = resolved
        .into_iter()
        .map(|(name, status, provider)| {
            let prov = provider
                .as_ref()
                .map_or_else(|| "null".to_string(), |p| format!("\"{}\"", json_escape(p)));
            format!(
                "{{\"name\":\"{}\",\"status\":\"{}\",\"provider\":{prov}}}",
                json_escape(name),
                json_escape(status)
            )
        })
        .collect();
    Ok(format!(
        "{{\"abi\":{},\"runtime_version\":{},\"capabilities\":[{}]}}",
        HOST_ABI_VERSION,
        MODULE_RUNTIME_VERSION,
        items.join(",")
    ))
}

fn read_uid_table_file(path: &Path) -> Vec<u32> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.parse::<u32>().ok())
        .collect()
}

fn collect_zygisk_libs(mod_dir: &Path) -> Vec<String> {
    let zdir = mod_dir.join("zygisk");
    let Ok(entries) = fs::read_dir(&zdir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in entries.flatten() {
        let p = ent.path();
        if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("so") {
            out.push(p.display().to_string());
        }
    }
    out.sort();
    out
}

pub fn registry_json(base_dir: &Path, state_dir: &Path) -> Result<String, String> {
    let mods = list_modules(base_dir)?;
    let boot_id = current_boot_id().ok();
    let resolved = resolve_capabilities_live(&mods, base_dir, state_dir, boot_id.as_deref());
    let provided_caps: Vec<&str> = resolved
        .iter()
        .filter(|(_, st, _)| *st == "provided")
        .map(|(n, _, _)| *n)
        .collect();
    let cap_items: Vec<String> = resolved
        .iter()
        .map(|(name, status, provider)| {
            let prov = provider
                .as_ref()
                .map_or_else(|| "null".to_string(), |p| format!("\"{}\"", json_escape(p)));
            format!(
                "\"{}\":{{\"status\":\"{}\",\"provider\":{prov}}}",
                json_escape(name),
                json_escape(status)
            )
        })
        .collect();
    let allow_uids = read_uid_table_file(&state_dir.join("allow.uids"));
    let tree_denied_uids = read_uid_table_file(&state_dir.join("tree.deny"));
    let view_uids = read_uid_table_file(&state_dir.join("view.uids"));
    let fmt_u32s = |v: &[u32]| -> String {
        v.iter()
            .map(|u| u.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut mod_items = Vec::new();
    for m in &mods {
        if !m.enabled {
            continue;
        }
        let mod_dir = base_dir.join(&m.id);
        let rt = module_runtime(base_dir, &m.id);
        let zygisk_libs: Vec<String> = collect_zygisk_libs(&mod_dir)
            .into_iter()
            .map(|p| format!("\"{}\"", json_escape(&p)))
            .collect();
        let provides: Vec<String> = m
            .provides
            .iter()
            .map(|p| format!("\"{}\"", json_escape(p)))
            .collect();
        let stage_s = m.stage.unwrap_or(BootStage::Service).stage_name();
        let uid_s = m.uid.map_or_else(|| "null".to_string(), |u| u.to_string());
        let gid_s = m.gid.map_or_else(|| "null".to_string(), |g| g.to_string());
        let mut base = m.to_json_with_runtime_and_providers(&rt, &provided_caps);
        if base.ends_with('}') {
            base.pop();
        }
        mod_items.push(format!(
            "{base},\"dir\":\"{}\",\"stage\":\"{stage_s}\",\"uid\":{uid_s},\"gid\":{gid_s},\"provides\":[{}],\"zygisk_libs\":[{}]}}",
            json_escape(&mod_dir.display().to_string()),
            provides.join(","),
            zygisk_libs.join(",")
        ));
    }
    Ok(format!(
        "{{\"schema_version\":2,\"abi\":{},\"runtime_version\":{},\"state_dir\":\"{}\",\"modules_dir\":\"{}\",\"capabilities\":{{{}}},\"policy\":{{\"allow_uids\":[{}],\"tree_denied_uids\":[{}],\"view_uids\":[{}]}},\"modules\":[{}]}}",
        HOST_ABI_VERSION,
        MODULE_RUNTIME_VERSION,
        json_escape(&state_dir.display().to_string()),
        json_escape(&base_dir.display().to_string()),
        cap_items.join(","),
        fmt_u32s(&allow_uids),
        fmt_u32s(&tree_denied_uids),
        fmt_u32s(&view_uids),
        mod_items.join(",")
    ))
}

impl BootStage {
    pub fn stage_name(self) -> &'static str {
        match self {
            Self::PostFsData => "post-fs-data",
            Self::Service => "service",
            Self::BootCompleted => "boot-completed",
        }
    }
}
pub fn capability_status(name: &str) -> Option<&'static str> {
    CAPABILITIES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, status)| *status)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleRuntime {
    pub running: bool,
    pub pid: Option<u32>,
    /// True when the recorded process cannot be observed either way (unreadable /proc, missing
    /// starttime). Callers must keep the record and the module files instead of treating this as
    /// "exited".
    pub unknown: bool,
}

impl ModuleMeta {
    /// Returns the first capability not yet provided (checking host + enabled provider modules).
    pub fn unavailable_reason(&self) -> Option<&'static str> {
        self.unavailable_reason_with_providers(&[])
    }

    pub fn unavailable_reason_with_providers(
        &self,
        provided_caps: &[&str],
    ) -> Option<&'static str> {
        let is_avail =
            |cap: &str| capability_status(cap) == Some("provided") || provided_caps.contains(&cap);
        for requirement in &self.requires {
            if !is_avail(requirement) {
                return CAPABILITIES
                    .iter()
                    .find(|(n, _)| n == requirement)
                    .map(|(n, _)| *n);
            }
        }
        if self.kind == ModuleKind::L1 {
            if !is_avail("native-inject") {
                return Some("native-inject");
            }
            None
        } else {
            match self.layout_requirement {
                Some(name) if !is_avail(name) => Some(name),
                _ => None,
            }
        }
    }

    /// Host provides the capability, but the current device still requires pre-run verification (e.g. domain switch).
    /// Counts explicit execution domains, provided device-dependent capabilities, and **directory-layout**-inferred
    /// capabilities (such as `sepolicy.rule`).
    pub fn needs_verification(&self) -> bool {
        if self.unavailable_reason().is_some() {
            return false;
        }
        self.secontext.is_some()
            || self
                .requires
                .iter()
                .any(|r| capability_status(r) == Some("provided"))
            || self
                .layout_requirement
                .is_some_and(|r| capability_status(r) == Some("provided"))
    }

    /// Layout-inferred capability name that requires pre-run verification (for diagnostics and docs).
    pub fn layout_verification_requirement(&self) -> Option<&'static str> {
        self.layout_requirement
            .filter(|r| capability_status(r) == Some("provided"))
    }

    fn check_requirements(&self) -> Result<(), String> {
        if let Some(name) = self.unavailable_reason() {
            return Err(format!("unsupported requirement: {name}"));
        }
        Ok(())
    }

    pub fn to_json(&self) -> String {
        self.to_json_with_runtime(&ModuleRuntime {
            running: false,
            pid: None,
            unknown: false,
        })
    }

    pub fn to_json_with_runtime(&self, rt: &ModuleRuntime) -> String {
        self.to_json_with_runtime_and_providers(rt, &[])
    }

    pub fn to_json_with_runtime_and_providers(
        &self,
        rt: &ModuleRuntime,
        provided_caps: &[&str],
    ) -> String {
        let sec_json = match &self.secontext {
            Some(s) => format!("\"{}\"", json_escape(s)),
            None => "null".to_string(),
        };
        let pid_json = match rt.pid {
            Some(p) => p.to_string(),
            None => "null".to_string(),
        };
        let requirement = self.unavailable_reason_with_providers(provided_caps);
        let unavailable = requirement.map_or_else(|| "null".into(), |name| format!("\"{name}\""));
        let requires = self
            .requires
            .iter()
            .map(|name| format!("\"{}\"", json_escape(name)))
            .collect::<Vec<_>>()
            .join(",");
        let declared = self.inject_stage.is_some() || self.inject_entry.is_some();
        let inject_state = if declared { "declared" } else { "undeclared" };
        // Serialize as `null` when undeclared (matching docs); emit an object only when declared.
        let inject = if !declared {
            "null".to_string()
        } else {
            format!(
                "{{\"stage\":{},\"entry\":{},\"abi\":{},\"scope\":[{}],\"loader\":{},\"target\":{}}}",
                self.inject_stage
                    .as_ref()
                    .map_or_else(|| "null".into(), |s| format!("\"{}\"", json_escape(s))),
                self.inject_entry
                    .as_ref()
                    .map_or_else(|| "null".into(), |s| format!("\"{}\"", json_escape(s))),
                self.inject_abi
                    .as_ref()
                    .map_or_else(|| "null".into(), |s| format!("\"{}\"", json_escape(s))),
                self.inject_scope
                    .iter()
                    .map(|s| format!("\"{}\"", json_escape(s)))
                    .collect::<Vec<_>>()
                    .join(","),
                self.inject_loader
                    .as_ref()
                    .map_or_else(|| "null".into(), |s| format!("\"{}\"", json_escape(s))),
                self.inject_target
                    .as_ref()
                    .map_or_else(|| "null".into(), |s| format!("\"{}\"", json_escape(s))),
            )
        };
        let avc_allow = self
            .avc_allow
            .iter()
            .map(|(s, d)| format!("\"{}->{}\"", json_escape(s), json_escape(d)))
            .collect::<Vec<_>>()
            .join(",");
        let version_code_json = self
            .version_code
            .map_or_else(|| "null".to_string(), |n| n.to_string());
        let update_json_json = self
            .update_json
            .as_ref()
            .map_or_else(|| "null".to_string(), |u| format!("\"{}\"", json_escape(u)));
        format!(
            "{{\"id\":\"{}\",\"name\":\"{}\",\"version\":\"{}\",\"version_code\":{},\"update_json\":{},\"author\":\"{}\",\"description\":\"{}\",\"caps\":{},\"caps_hex\":\"0x{:x}\",\"entry\":\"{}\",\"enabled\":{},\"mode\":\"{}\",\"autostart\":{},\"secontext\":{},\"trusted_avc\":{},\"avc_allow\":[{}],\"observable_surfaces\":[{}],\"running\":{},\"pid\":{},\"has_webroot\":{},\"type\":\"{}\",\"requires\":[{}],\"abi\":{},\"inject_state\":\"{}\",\"inject\":{},\"inject_loader\":{},\"inject_target\":{},\"needs_verification\":{},\"layout_requirement\":{},\"unavailable\":{},\"unsupported_requirement\":{}}}",
            json_escape(&self.id),
            json_escape(&self.name),
            json_escape(&self.version),
            version_code_json,
            update_json_json,
            json_escape(&self.author),
            json_escape(&self.description),
            self.caps,
            self.caps,
            json_escape(&self.entry),
            self.enabled && requirement.is_none(),
            self.mode.as_str(),
            self.autostart,
            sec_json,
            self.trusted_avc,
            avc_allow,
            self.observable_surfaces
                .iter()
                .map(|s| format!("\"{}\"", json_escape(s)))
                .collect::<Vec<_>>()
                .join(","),
            rt.running,
            pid_json,
            self.has_webroot,
            self.kind.as_str(),
            requires,
            HOST_ABI_VERSION,
            inject_state,
            inject,
            self.inject_loader
                .as_ref()
                .map_or_else(|| "null".to_string(), |v| format!("\"{}\"", json_escape(v))),
            self.inject_target
                .as_ref()
                .map_or_else(|| "null".to_string(), |v| format!("\"{}\"", json_escape(v))),
            self.needs_verification(),
            match self.layout_verification_requirement() {
                Some(name) => format!("\"{}\"", json_escape(name)),
                None => "null".to_string(),
            },
            requirement.is_some(),
            unavailable
        )
    }
}

fn parse_bool_prop(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!("bad boolean value '{other}'")),
    }
}

fn is_valid_selinux_ctx(ctx: &str) -> bool {
    !ctx.is_empty()
        && ctx.len() <= 95
        && ctx.starts_with("u:")
        && ctx.split(':').count() == 4
        && ctx.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

/// Collects deduplicated `avc_allow` pairs from all enabled modules and writes `<state_dir>/avc.allow`.
pub fn write_avc_allow_file(base_dir: &Path, state_dir: &Path) -> Result<usize, String> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    if base_dir.is_dir() {
        for meta in list_modules(base_dir)? {
            if !meta.enabled {
                continue;
            }
            for pair in meta.avc_allow {
                if !pairs.contains(&pair) {
                    pairs.push(pair);
                }
                if pairs.len() >= 16 {
                    break;
                }
            }
            if pairs.len() >= 16 {
                break;
            }
        }
    }
    let mut content = String::new();
    for (src, dst) in &pairs {
        content.push_str(src);
        content.push(' ');
        content.push_str(dst);
        content.push('\n');
    }
    let path = state_dir.join("avc.allow");
    crate::safe_fs::write_private_atomic(&path, content.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(pairs.len())
}

/// Persists `<state_dir>/avc.allow` and reloads it into the kernel stateless cross-domain table.
pub fn sync_avc_allow_rules(
    secrets: &Secrets,
    base_dir: &Path,
    state_dir: &Path,
) -> Result<usize, String> {
    let _count = write_avc_allow_file(base_dir, state_dir)?;
    let sess = PhaseRootSession::open(secrets)?;
    match sess.reload_avc_rules() {
        Ok(n) => Ok(n),
        Err(-25 | -38) => {
            eprintln!("warn: kernel does not support ReloadAvcRules; skipping avc.allow reload");
            Ok(0)
        }
        Err(e) => Err(format!("reload avc.allow failed: {e}")),
    }
}

pub fn parse_module_prop(raw: &str, dir_name: &str, enabled: bool) -> Result<ModuleMeta, String> {
    let mut id = dir_name.to_string();
    let mut name = dir_name.to_string();
    let mut version = "1.0.0".to_string();
    let mut version_code: Option<u32> = None;
    let mut update_json: Option<String> = None;
    let mut author = "unknown".to_string();
    let mut description = String::new();
    let mut caps = 0x0020_0002u64; // CAP_DAC_OVERRIDE | CAP_SYS_ADMIN
    let mut entry = "run.sh".to_string();
    let mut mode = ModuleMode::Oneshot;
    let mut autostart = true;
    let mut secontext: Option<String> = None;
    let mut trusted_avc = false;
    let mut stage: Option<BootStage> = None;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut provides: Vec<String> = Vec::new();
    let mut restart: Option<String> = None;
    let mut kind = ModuleKind::L0;
    let mut requires = Vec::new();
    let mut inject_stage: Option<String> = None;
    let mut inject_entry: Option<String> = None;
    let mut inject_abi: Option<String> = None;
    let mut inject_scope: Vec<String> = Vec::new();
    let mut inject_loader: Option<String> = None;
    let mut inject_target: Option<String> = None;
    let mut avc_allow: Vec<(String, String)> = Vec::new();
    let mut observable_surfaces: Vec<String> = Vec::new();
    // Track field presence separately from non-empty values: empty fields still participate in cross-type and pairing checks.
    let mut saw_stage = false;
    let mut saw_entry = false;
    let mut saw_abi = false;
    let mut saw_scope = false;
    let mut seen_keys: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    for line in raw.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Non-comment, non-empty lines must be `key=value` with a non-empty key; otherwise treat the manifest as corrupt (matching offline checker).
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("expected key=value, got '{line}'"));
        };
        if k.trim().is_empty() {
            return Err(format!("missing key in line '{line}'"));
        }
        let k = k.trim();
        let v = v.trim();
        // Always reject duplicate keys (no last-wins or accumulation) to avoid ambiguous manifest semantics.
        if !seen_keys.insert(k.to_string()) {
            return Err(format!("duplicate field '{k}'"));
        }
        if k.starts_with("inject.")
            && !matches!(
                k,
                "inject.stage"
                    | "inject.entry"
                    | "inject.abi"
                    | "inject.scope"
                    | "inject.loader"
                    | "inject.target"
            )
        {
            return Err(format!("unknown inject field '{k}'"));
        }
        match k {
            "id" if !v.is_empty() => id = v.to_string(),
            "name" if !v.is_empty() => name = v.to_string(),
            "version" if !v.is_empty() => version = v.to_string(),
            "versionCode" if !v.is_empty() => {
                if !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("versionCode must be a decimal u32".into());
                }
                version_code = Some(
                    v.parse::<u32>()
                        .map_err(|_| "versionCode exceeds u32".to_string())?,
                );
            }
            "updateJson" if !v.is_empty() => {
                if v.len() > 512
                    || v.chars().any(|c| c.is_whitespace() || c.is_control())
                    || !(v.starts_with("https://") || v.starts_with("http://"))
                {
                    return Err("updateJson must be an http(s) URL (<= 512 chars)".into());
                }
                update_json = Some(v.to_string());
            }
            "author" => author = v.to_string(),
            "description" => description = v.to_string(),
            "caps" => {
                caps = parse_u64_hex_or_dec(v)?;
            }
            "entry" if !v.is_empty() => entry = v.to_string(),
            "mode" => {
                mode = match v.to_ascii_lowercase().as_str() {
                    "oneshot" => ModuleMode::Oneshot,
                    "daemon" => ModuleMode::Daemon,
                    other => return Err(format!("unknown mode '{other}'")),
                };
            }
            "autostart" => {
                autostart = parse_bool_prop(v)?;
            }
            "secontext" if !v.is_empty() => {
                secontext = Some(v.to_string());
            }
            "type" => {
                kind = match v {
                    "l0" => ModuleKind::L0,
                    "l1" => ModuleKind::L1,
                    _ => return Err(format!("unknown module type '{v}'")),
                };
            }
            "requires" => {
                for name in v.split(',').map(str::trim).filter(|name| !name.is_empty()) {
                    // Accept only capability names registered in CAPABILITIES so new capabilities need no edits here.
                    if capability_status(name).is_none() {
                        return Err(format!("unknown module requirement: {name}"));
                    }
                    if !requires.iter().any(|known| known == name) {
                        requires.push(name.to_owned());
                    }
                }
            }
            "trusted_avc" => {
                trusted_avc = parse_bool_prop(v)?;
            }
            "avc_allow" => {
                for item in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let Some((src, dst)) = item.split_once("->") else {
                        return Err(format!("avc_allow entry '{item}' must be '<src>-><dst>'"));
                    };
                    let src = src.trim();
                    let dst = dst.trim();
                    if !is_valid_selinux_ctx(src) || !is_valid_selinux_ctx(dst) {
                        return Err(format!("invalid SELinux context in avc_allow '{item}'"));
                    }
                    let pair = (src.to_string(), dst.to_string());
                    if !avc_allow.contains(&pair) {
                        avc_allow.push(pair);
                    }
                }
            }
            "observable_surfaces" => {
                for surface in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if !observable_surface_allowed(surface) {
                        return Err(format!(
                            "observable surface '{surface}' is forbidden; PASS_THROUGH surfaces (system tools, KGSL capability, package visibility, global props, public PATH/sockets/paths) must stay unchanged"
                        ));
                    }
                    if !observable_surfaces.iter().any(|s| s == surface) {
                        observable_surfaces.push(surface.to_owned());
                    }
                }
            }
            "stage" if !v.is_empty() => {
                stage = Some(parse_boot_stage(v)?);
            }
            "uid" if !v.is_empty() => {
                uid = Some(
                    v.parse::<u32>()
                        .map_err(|e| format!("bad uid '{v}': {e}"))?,
                );
            }
            "gid" if !v.is_empty() => {
                gid = Some(
                    v.parse::<u32>()
                        .map_err(|e| format!("bad gid '{v}': {e}"))?,
                );
            }
            "provides" => {
                for cap in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if capability_status(cap).is_none() {
                        return Err(format!("unknown provided capability: {cap}"));
                    }
                    if !provides.iter().any(|c| c == cap) {
                        provides.push(cap.to_owned());
                    }
                }
            }
            "restart" if !v.is_empty() => {
                if v != "never" {
                    return Err(format!("restart={v} is not yet supported"));
                }
                restart = Some(v.to_string());
            }
            "inject.stage" => {
                saw_stage = true;
                if v.is_empty() {
                    return Err("inject.stage must not be empty".into());
                }
                if !matches!(v, "zygote" | "app" | "system") {
                    return Err(format!("unknown inject.stage '{v}'"));
                }
                inject_stage = Some(v.to_string());
            }
            "inject.entry" => {
                saw_entry = true;
                if v.is_empty() {
                    return Err("inject.entry must not be empty".into());
                }
                if v.contains('/') || v.contains('\\') || v.contains('\0') {
                    return Err("inject.entry must be a plain file name".into());
                }
                inject_entry = Some(v.to_string());
            }
            "inject.abi" => {
                saw_abi = true;
                if v.is_empty() {
                    return Err("inject.abi must not be empty".into());
                }
                if !matches!(v, "arm64-v8a" | "armeabi-v7a" | "x86_64") {
                    return Err(format!("unknown inject.abi '{v}'"));
                }
                inject_abi = Some(v.to_string());
            }
            "inject.loader" => {
                if v.is_empty() {
                    return Err("inject.loader must not be empty".into());
                }
                // Accept only known loader families; reject unknown values to prevent unimplemented declarations.
                if !matches!(v, "zygisk" | "lsposed" | "native") {
                    return Err(format!("unknown inject.loader '{v}'"));
                }
                inject_loader = Some(v.to_string());
            }
            "inject.target" => {
                if v.is_empty() {
                    return Err("inject.target must not be empty".into());
                }
                if !matches!(v, "zygote" | "system_server" | "app" | "all") {
                    return Err(format!("unknown inject.target '{v}'"));
                }
                inject_target = Some(v.to_string());
            }
            "inject.scope" => {
                saw_scope = true;
                if v.is_empty() {
                    return Err("inject.scope must not be empty".into());
                }
                for item in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if item.chars().any(|c| c.is_control()) {
                        return Err(
                            "inject.scope entries must not contain control characters".into()
                        );
                    }
                    if !inject_scope.iter().any(|known| known == item) {
                        inject_scope.push(item.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    if !crate::module_manifest::valid_id(&id) || !valid_entry(&entry) {
        return Err("invalid module id or entry path".into());
    }
    if caps & FULL_CAPS_MASK == 0 {
        return Err("empty module capability mask".into());
    }
    // Evaluate optional conditions by field presence (even empty values count as present):
    let declares_inject = saw_stage
        || saw_entry
        || saw_abi
        || saw_scope
        || inject_loader.is_some()
        || inject_target.is_some();
    if declares_inject && kind != ModuleKind::L1 {
        return Err("inject.* fields require type=l1".into());
    }
    // Stage and entry library must appear together; specifying only ABI or scope also counts as a partial declaration.
    if declares_inject && !(saw_stage && saw_entry) {
        return Err(
            "inject.stage and inject.entry must both be declared when any inject.* field is present"
                .into(),
        );
    }
    let has_webroot = false;
    Ok(ModuleMeta {
        id,
        name,
        version,
        version_code,
        update_json,
        author,
        description,
        caps,
        entry,
        enabled,
        mode,
        autostart,
        secontext,
        trusted_avc,
        stage,
        uid,
        gid,
        provides,
        restart,
        kind,
        requires,
        inject_stage,
        inject_entry,
        inject_abi,
        inject_scope,
        inject_loader,
        inject_target,
        avc_allow,
        observable_surfaces,
        has_webroot,
        layout_requirement: None,
    })
}

pub fn parse_u64_hex_or_dec(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|e| format!("bad hex '{s}': {e}"))
    } else {
        s.parse::<u64>().map_err(|e| format!("bad int '{s}': {e}"))
    }
}

pub fn list_modules(base_dir: &Path) -> Result<Vec<ModuleMeta>, String> {
    require_local_root(base_dir)?;
    if !base_dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let entries =
        fs::read_dir(base_dir).map_err(|e| format!("read_dir {}: {e}", base_dir.display()))?;
    for ent in entries {
        let ent = ent.map_err(|e| format!("dir entry: {e}"))?;
        let path = ent.path();
        if path.is_symlink()
            || !path.is_dir()
            || has_entry(&path, "remove")
            || has_entry(&path, ".pr-installing")
            || has_entry(&path, ".pr-removing")
        {
            continue;
        }
        let prop_path = path.join("module.prop");
        if prop_path.is_symlink() || !prop_path.is_file() {
            continue;
        }
        let dir_name = ent.file_name().to_string_lossy().to_string();
        let enabled = !has_entry(&path, "disable");
        let parsed = crate::module_manifest::read_manifest(&path).and_then(|raw| {
            let explicit = raw
                .lines()
                .filter_map(|l| l.split_once('='))
                .any(|(k, v)| k.trim() == "entry" && !v.trim().is_empty());
            Ok((parse_module_prop(&raw, &dir_name, enabled)?, explicit))
        });
        let (mut meta, has_explicit_entry) = match parsed {
            Ok((m, flag)) if m.id == dir_name => (m, flag),
            Ok(_) => {
                eprintln!(
                    "skip {}: manifest id differs from directory",
                    path.display()
                );
                continue;
            }
            Err(e) => {
                eprintln!("skip {}: {e}", path.display());
                continue;
            }
        };
        if !has_explicit_entry {
            meta.entry = detect_entry(&path, None);
        }
        meta.layout_requirement = layout_requirement(&path);
        meta.has_webroot = fs::symlink_metadata(path.join("webroot").join("index.html"))
            .is_ok_and(|m| m.is_file());
        out.push(meta);
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

fn has_entry(dir: &Path, name: &str) -> bool {
    dir.join(name).symlink_metadata().is_ok()
}

/// Capability requirement inferred from directory layout (treated identically to `requires`).
fn layout_requirement(dir: &Path) -> Option<&'static str> {
    if has_entry(dir, "zygisk") || has_entry(dir, "customize.sh") {
        Some("native-inject")
    } else if has_entry(dir, "sepolicy.rule") {
        Some("selinux-domain")
    } else {
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ForeignModule {
    id: String,
    name: String,
    version: String,
    source: &'static str,
    enabled: bool,
    has_zygisk_dir: bool,
    has_customize_sh: bool,
    has_sepolicy_rule: bool,
    compat: &'static str,
}

impl ForeignModule {
    pub fn to_json(&self) -> String {
        format!(
            concat!("{{\"id\":\"{}\",\"name\":\"{}\",\"version\":\"{}\",\"source\":\"{}\",\"enabled\":{},",
                "\"has_zygisk_dir\":{},\"has_customize_sh\":{},\"has_sepolicy_rule\":{},\"compat\":\"{}\"}}"),
            json_escape(&self.id), json_escape(&self.name), json_escape(&self.version), self.source,
            self.enabled, self.has_zygisk_dir, self.has_customize_sh, self.has_sepolicy_rule, self.compat
        )
    }
}

pub fn list_foreign_modules(dirs: &[&Path]) -> Result<Vec<ForeignModule>, String> {
    let mut report = Vec::new();
    for base in dirs {
        let entries = match fs::read_dir(base) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("read_dir {}: {e}", base.display())),
        };
        let source = if *base == Path::new(DEFAULT_MODULES_DIR) {
            "phaseroot"
        } else {
            "foreign"
        };
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let dir = entry.path();
            if !entry.file_type().map_err(|e| e.to_string())?.is_dir()
                || has_entry(&dir, "remove")
                || has_entry(&dir, ".pr-installing")
                || (source == "phaseroot" && has_entry(&dir, ".pr-removing"))
            {
                continue;
            }
            let Ok(raw) = crate::module_manifest::read_manifest(&dir) else {
                continue;
            };
            let dir_name = entry.file_name();
            let Some(id) = dir_name
                .to_str()
                .filter(|id| crate::module_manifest::valid_id(id))
            else {
                continue;
            };
            let mut name = id;
            let mut version = "1.0.0";
            let mut manifest_id = id;
            let mut explicit_entry = None;
            for (key, value) in raw
                .trim_start_matches('\u{feff}')
                .lines()
                .filter_map(|line| line.split_once('='))
            {
                let value = value.trim();
                if value.is_empty() {
                    continue;
                }
                match key.trim() {
                    "id" => manifest_id = value,
                    "name" => name = value,
                    "version" => version = value,
                    "entry" => explicit_entry = Some(value),
                    _ => continue,
                }
            }
            if manifest_id != id {
                continue;
            }
            let has_zygisk_dir = dir
                .join("zygisk")
                .symlink_metadata()
                .is_ok_and(|m| m.is_dir());
            let has_customize_sh = has_entry(&dir, "customize.sh");
            let has_sepolicy_rule = has_entry(&dir, "sepolicy.rule");
            let script = detect_entry(&dir, explicit_entry);
            let shell = valid_entry(&script)
                && script.ends_with(".sh")
                && dir
                    .join(&script)
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_file());
            let compat = if has_sepolicy_rule {
                "requires-policy"
            } else if has_entry(&dir, "zygisk") || has_customize_sh {
                "requires-injector"
            } else if shell {
                "l0-compatible"
            } else {
                "unknown"
            };
            report.push(ForeignModule {
                id: id.to_owned(),
                name: name.to_owned(),
                version: version.to_owned(),
                source,
                enabled: !has_entry(&dir, "disable"),
                has_zygisk_dir,
                has_customize_sh,
                has_sepolicy_rule,
                compat,
            });
        }
    }
    report.sort_by(|a, b| a.id.cmp(&b.id).then(a.source.cmp(b.source)));
    Ok(report)
}

pub fn current_boot_id() -> Result<String, String> {
    if let Ok(test_id) = std::env::var("PHASEROOT_TEST_BOOT_ID") {
        let t = test_id.trim();
        if !t.is_empty() {
            return Ok(t.to_string());
        }
    }
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|e| format!("boot_id unavailable: {e}"))
        .and_then(|s| {
            let t = s.trim().to_string();
            if t.is_empty() {
                Err("boot_id unavailable: empty".to_string())
            } else {
                Ok(t)
            }
        })
}

fn boot_stage_marker_dir(state_dir: &Path, boot_id: &str, stage: BootStage) -> PathBuf {
    let stage_name = match stage {
        BootStage::PostFsData => "post-fs-data",
        BootStage::Service => "service",
        BootStage::BootCompleted => "boot-completed",
    };
    let safe_boot: String = boot_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    state_dir
        .join("run")
        .join("boot-stages")
        .join(safe_boot)
        .join(stage_name)
}

fn boot_stage_marker_should_retry(previous: Option<&str>) -> bool {
    previous.map(str::trim) != Some("succeeded")
}

fn prune_stale_boot_markers(state_dir: &Path, current_boot: &str) {
    let root = state_dir.join("run").join("boot-stages");
    let Ok(entries) = fs::read_dir(&root) else {
        return;
    };
    let safe_current: String = current_boot
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    for ent in entries.flatten() {
        if let Ok(name) = ent.file_name().into_string() {
            if name != safe_current {
                let _ = fs::remove_dir_all(ent.path());
            }
        }
    }
}

/// Kahn's topological sort over `provides -> requires`, returning `(ordered, cyclic_ids)`.
pub fn order_modules_by_deps(mods: Vec<ModuleMeta>) -> (Vec<ModuleMeta>, Vec<String>) {
    use std::collections::{BTreeMap, BTreeSet};
    let mut cap_providers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for m in &mods {
        if !m.enabled {
            continue;
        }
        for cap in &m.provides {
            cap_providers
                .entry(cap.clone())
                .or_default()
                .push(m.id.clone());
        }
    }
    let mut by_id: BTreeMap<String, ModuleMeta> =
        mods.into_iter().map(|m| (m.id.clone(), m)).collect();
    let mut in_deg: BTreeMap<String, usize> = by_id.keys().map(|id| (id.clone(), 0)).collect();
    let mut adj: BTreeMap<String, BTreeSet<String>> = by_id
        .keys()
        .map(|id| (id.clone(), BTreeSet::new()))
        .collect();

    for m in by_id.values() {
        for req in &m.requires {
            if let Some(provs) = cap_providers.get(req) {
                for pid in provs {
                    if pid != &m.id && adj.get_mut(pid).is_some_and(|s| s.insert(m.id.clone())) {
                        *in_deg.get_mut(&m.id).unwrap() += 1;
                    }
                }
            }
        }
    }

    let mut ready: BTreeSet<String> = in_deg
        .iter()
        .filter(|(_, d)| **d == 0)
        .map(|(id, _)| id.clone())
        .collect();
    let mut ordered = Vec::with_capacity(by_id.len());
    while let Some(id) = ready.pop_first() {
        if let Some(m) = by_id.remove(&id) {
            ordered.push(m);
        }
        if let Some(nexts) = adj.get(&id) {
            for nxt in nexts {
                if let Some(d) = in_deg.get_mut(nxt) {
                    *d = d.saturating_sub(1);
                    if *d == 0 {
                        ready.insert(nxt.clone());
                    }
                }
            }
        }
    }
    let cyclic: Vec<String> = by_id.keys().cloned().collect();
    (ordered, cyclic)
}

#[cfg(unix)]
fn lock_module_stage(marker_dir: &Path, mod_id: &str) -> Result<fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let lock_path = marker_dir.join(format!("{mod_id}.lock"));
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|e| format!("open {}: {e}", lock_path.display()))?;
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(format!(
            "flock {}: {}",
            lock_path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(f)
}
#[allow(dead_code)]
pub fn run_boot_stage(
    secrets: &Secrets,
    base_dir: &Path,
    stage: BootStage,
) -> Result<Vec<(String, i32)>, String> {
    let state_dir = base_dir.parent().unwrap_or(base_dir);
    let boot_id = current_boot_id()?;
    run_boot_stage_once(secrets, base_dir, state_dir, stage, &boot_id)
}

pub fn run_boot_stage_once(
    secrets: &Secrets,
    base_dir: &Path,
    state_dir: &Path,
    stage: BootStage,
    boot_id: &str,
) -> Result<Vec<(String, i32)>, String> {
    require_local_root(base_dir)?;
    if !base_dir.exists() {
        return Ok(Vec::new());
    }
    prune_stale_boot_markers(state_dir, boot_id);
    if let Err(e) = sync_avc_allow_rules(secrets, base_dir, state_dir) {
        eprintln!("boot-stage: avc_allow sync failed: {e}");
    }
    let marker_dir = boot_stage_marker_dir(state_dir, boot_id, stage);
    let _ = fs::create_dir_all(&marker_dir);
    let mut results = Vec::new();
    if stage == BootStage::PostFsData {
        let mut pending = Vec::new();
        for ent in
            fs::read_dir(base_dir).map_err(|e| format!("read_dir {}: {e}", base_dir.display()))?
        {
            let ent = ent.map_err(|e| format!("dir entry: {e}"))?;
            if !ent.file_type().map_err(|e| e.to_string())?.is_dir()
                || !has_entry(&ent.path(), "remove")
            {
                continue;
            }
            if let Ok(id) = ent.file_name().into_string() {
                if crate::module_manifest::valid_id(&id) {
                    pending.push(id);
                }
            }
        }
        pending.sort_unstable();
        for id in pending {
            match remove_module(Some(secrets), base_dir, &id) {
                Ok(()) => results.push((id, 0)),
                Err(error) => {
                    eprintln!("deferred removal of module '{id}': {error}");
                    results.push((id, 1));
                }
            }
        }
    }
    let raw_mods = list_modules(base_dir)?;
    let all_mods = raw_mods.clone();
    let (mods, cyclic_ids) = order_modules_by_deps(raw_mods);
    for cid in cyclic_ids {
        eprintln!("boot-stage: dependency cycle detected involving '{cid}'");
        results.push((cid, 1));
    }
    let mut provided_caps: Vec<String> =
        resolve_capabilities_live(&all_mods, base_dir, state_dir, Some(boot_id))
            .into_iter()
            .filter(|(_, st, _)| *st == "provided")
            .map(|(n, _, _)| n.to_string())
            .collect();
    for meta in mods {
        if !meta.enabled {
            continue;
        }
        let cap_refs: Vec<&str> = provided_caps.iter().map(String::as_str).collect();
        let mod_dir = absolute_module_dir(base_dir, &meta.id)?;
        let script = mod_dir.join(stage.script_name());
        let daemon_stage = meta.stage.unwrap_or(BootStage::Service);
        let daemon = stage == daemon_stage && meta.mode == ModuleMode::Daemon && meta.autostart;
        if !daemon && !valid_module_file(&mod_dir, &script) {
            continue;
        }
        #[cfg(unix)]
        let _stage_lock = match lock_module_stage(&marker_dir, &meta.id) {
            Ok(g) => g,
            Err(e) => {
                eprintln!("skip {}: {e}", meta.id);
                results.push((meta.id, 1));
                continue;
            }
        };
        let state_file = marker_dir.join(format!("{}.state", meta.id));
        if let Ok(prev) = fs::read_to_string(&state_file) {
            let trimmed = prev.trim();
            if trimmed == "succeeded" {
                continue;
            }
            if boot_stage_marker_should_retry(Some(trimmed)) {
                eprintln!(
                    "boot-stage: {} previous state was '{trimmed}'; retrying",
                    meta.id
                );
            }
        }
        if let Err(e) = crate::safe_fs::write_private_atomic(&state_file, b"started\n") {
            eprintln!(
                "skip {}: boot-stage state {}: {e}",
                meta.id,
                state_file.display()
            );
            results.push((meta.id, 1));
            continue;
        }
        // Shares the same pre-run gate as the manual path: capabilities, module data, and custom execution domain.
        if let Err(error) = prestart_gate_with_providers(&meta, &mod_dir, &cap_refs) {
            let _ = crate::safe_fs::write_private_atomic(
                &state_file,
                format!("failed prestart: {error}\n").as_bytes(),
            );
            eprintln!("skip {}: {error}", meta.id);
            results.push((meta.id, 1));
            continue;
        }
        if daemon {
            if !valid_module_file(&mod_dir, &mod_dir.join(&meta.entry)) {
                let _ =
                    crate::safe_fs::write_private_atomic(&state_file, b"failed invalid_entry\n");
                eprintln!("skip {}: invalid module entry", meta.id);
                results.push((meta.id, 1));
                continue;
            }
            match start_daemon(secrets, &mod_dir, &meta) {
                Ok(rt) if rt.running => {
                    let _ = crate::safe_fs::write_private_atomic(&state_file, b"succeeded\n");
                    results.push((meta.id, 0));
                }
                Ok(_) => {
                    let _ =
                        crate::safe_fs::write_private_atomic(&state_file, b"failed not_running\n");
                    results.push((meta.id, 1));
                }
                Err(error) => {
                    let _ = crate::safe_fs::write_private_atomic(
                        &state_file,
                        format!("failed daemon: {error}\n").as_bytes(),
                    );
                    eprintln!("skip {}: {error}", meta.id);
                    results.push((meta.id, 1));
                }
            }
        } else {
            match run_module_script(secrets, &mod_dir, &meta, &script) {
                Ok(0) => {
                    let _ = crate::safe_fs::write_private_atomic(&state_file, b"succeeded\n");
                    results.push((meta.id, 0));
                }
                Ok(rc) => {
                    let _ = crate::safe_fs::write_private_atomic(
                        &state_file,
                        format!("failed rc={rc}\n").as_bytes(),
                    );
                    results.push((meta.id, rc));
                }
                Err(error) => {
                    let _ = crate::safe_fs::write_private_atomic(
                        &state_file,
                        format!("failed exec: {error}\n").as_bytes(),
                    );
                    eprintln!("skip {}: {error}", meta.id);
                    results.push((meta.id, 1));
                }
            }
        }
        if !meta.provides.is_empty() {
            provided_caps =
                resolve_capabilities_live(&all_mods, base_dir, state_dir, Some(boot_id))
                    .into_iter()
                    .filter(|(_, st, _)| *st == "provided")
                    .map(|(n, _, _)| n.to_string())
                    .collect();
        }
    }
    Ok(results)
}

fn absolute_module_dir(base_dir: &Path, id: &str) -> Result<PathBuf, String> {
    std::path::absolute(base_dir.join(id)).map_err(|e| format!("resolve module directory: {e}"))
}

/// Runs a script once under the module's own credentials and execution domain (shared by `run_boot_stage` and manual paths).
///
/// Child process: open session -> register module credentials -> write `/proc/self/attr/current` (when `secontext` is declared)
/// -> exec target script. Domain write failure is treated as execution failure and never falls back to the default context.
#[cfg(unix)]
fn run_module_script(
    secrets: &Secrets,
    mod_dir: &Path,
    meta: &ModuleMeta,
    script: &Path,
) -> Result<i32, String> {
    use std::os::unix::process::CommandExt;
    let pid = unsafe { raw_syscall6(SYS_CLONE, 17, 0, 0, 0, 0, 0) };
    if pid < 0 {
        return Err(format!("clone failed: {pid}"));
    }
    if pid == 0 {
        let rc = (|| -> i32 {
            let entry_fd_opt = match open_entry_fd_for_drop(script, meta) {
                Ok(v) => v,
                Err(code) => return code,
            };
            let Ok(sess) = PhaseRootSession::open(secrets) else {
                return 125;
            };
            if sess.register_mod_proc(mod_proc_arg(meta)).is_err() {
                return 126;
            }
            if let Some(ctx) = meta.secontext.as_deref() {
                let mut zctx = ctx.as_bytes().to_vec();
                zctx.push(0);
                if fs::write("/proc/self/attr/current", &zctx).is_err() {
                    return 124;
                }
            } else {
                maybe_normalize_app_domain(meta);
            }
            sess.close_keeping_creds();
            if let Err(code) = apply_uid_gid_drop(meta) {
                return code;
            }
            let mut cmd = Command::new("/system/bin/sh");
            if let Some(ref f) = entry_fd_opt {
                use std::os::unix::io::AsRawFd;
                cmd.arg(format!("/proc/self/fd/{}", f.as_raw_fd()));
                configure_mod_env(&mut cmd, mod_dir);
                cmd.current_dir("/");
            } else {
                cmd.arg(script);
                configure_mod_env(&mut cmd, mod_dir);
            }
            cmd.stdin(Stdio::null());
            let err = cmd.exec();
            drop(entry_fd_opt);
            eprintln!("exec module script: {err}");
            127
        })();
        unsafe {
            raw_syscall6(SYS_EXIT_GROUP, rc as usize, 0, 0, 0, 0, 0);
        }
        unreachable!();
    }
    let mut status = 0i32;
    let waited = unsafe {
        raw_syscall6(
            SYS_WAIT4,
            pid as usize,
            &mut status as *mut i32 as usize,
            0,
            0,
            0,
            0,
        )
    };
    if waited < 0 {
        return Err(format!("wait4 failed: {waited}"));
    }
    // Unified exit status: termination by signal must be non-zero (128+signal), not 0 from the high byte.
    wait_exit(status)
}

#[cfg(not(unix))]
fn run_module_script(
    _secrets: &Secrets,
    _mod_dir: &Path,
    _meta: &ModuleMeta,
    _script: &Path,
) -> Result<i32, String> {
    Err("module execution requires a unix runtime".into())
}
fn configure_mod_env(cmd: &mut Command, mod_dir: &Path) {
    let mods_dir = mod_dir.parent().unwrap_or(mod_dir);
    let state_dir = mods_dir.parent().unwrap_or(mods_dir);
    let mod_id = mod_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    cmd.current_dir(mod_dir)
        .env("MODDIR", mod_dir)
        .env("PHASEROOT", "true")
        .env("PHASEROOT_MODULE_ID", mod_id)
        .env("PHASEROOT_MODULES_DIR", mods_dir)
        .env("PHASEROOT_STATE_DIR", state_dir)
        .env("PHASEROOT_MODULE_DATA", mod_dir.join("data"))
        .env("PHASEROOT_VER", "1.0.0")
        .env("PHASEROOT_VER_CODE", "10000")
        // Host ABI version and capability table: modules negotiate against these and degrade when capabilities are missing.
        .env("PHASEROOT_ABI", HOST_ABI_VERSION.to_string())
        .env("PHASEROOT_RUNTIME_VER", MODULE_RUNTIME_VERSION.to_string())
        .env(
            "PHASEROOT_CAPABILITIES",
            CAPABILITIES
                .iter()
                .map(|(n, s)| format!("{n}={s}"))
                .collect::<Vec<_>>()
                .join(","),
        )
        .env_remove("KSU")
        .env_remove("KSU_VER")
        .env_remove("KSU_VER_CODE")
        .env_remove("KSU_KERNEL_VER_CODE")
        .env_remove("ASH_STANDALONE");
    // Loader/interpreter hooks must not reach a module that runs with elevated privileges: the
    // module should see a deterministic environment, not one inherited from the invoking shell.
    for hook in [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "LD_DEBUG",
        "BASH_ENV",
        "ENV",
        "IFS",
        "PYTHONPATH",
        "PYTHONHOME",
        "PERLLIB",
        "PERL5LIB",
        "RUBYLIB",
        "NODE_PATH",
    ] {
        cmd.env_remove(hook);
    }
}

enum ProcStatRead {
    Present(char, String),
    Gone,
    Unreadable,
}

fn read_proc_stat(pid: u32) -> ProcStatRead {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(raw) => {
            let Some(rparen) = raw.rfind(')') else {
                return ProcStatRead::Unreadable;
            };
            let Some(rest) = raw.get(rparen + 2..) else {
                return ProcStatRead::Unreadable;
            };
            let mut fields = rest.split_whitespace();
            let Some(state) = fields.next().and_then(|s| s.chars().next()) else {
                return ProcStatRead::Unreadable;
            };
            let Some(start_time) = fields.nth(18) else {
                return ProcStatRead::Unreadable;
            };
            ProcStatRead::Present(state, start_time.to_string())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if Path::new("/proc/self/stat").is_file() {
                ProcStatRead::Gone
            } else {
                ProcStatRead::Unreadable
            }
        }
        Err(_) => ProcStatRead::Unreadable,
    }
}

#[allow(dead_code)]
fn read_proc_starttime(pid: u32) -> Option<(char, String)> {
    match read_proc_stat(pid) {
        ProcStatRead::Present(state, st) => Some((state, st)),
        _ => None,
    }
}

pub fn module_runtime(base_dir: &Path, id: &str) -> ModuleRuntime {
    let Ok(dir) = module_path(base_dir, id) else {
        return ModuleRuntime {
            running: false,
            pid: None,
            unknown: false,
        };
    };
    let run_dir = dir.join("run");
    let Ok(pid_s) = fs::read_to_string(run_dir.join("pid")) else {
        return ModuleRuntime {
            running: false,
            pid: None,
            unknown: false,
        };
    };
    let Ok(pid) = pid_s.trim().parse::<u32>() else {
        return ModuleRuntime {
            running: false,
            pid: None,
            unknown: false,
        };
    };
    let expected_st = fs::read_to_string(run_dir.join("starttime"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // A missing starttime cannot prove identity; stay "unknown" so callers keep the record.
    let Some(want_st) = expected_st else {
        return ModuleRuntime {
            running: false,
            pid: None,
            unknown: true,
        };
    };
    match read_proc_stat(pid) {
        ProcStatRead::Gone => ModuleRuntime {
            running: false,
            pid: None,
            unknown: false,
        },
        ProcStatRead::Unreadable => ModuleRuntime {
            running: false,
            pid: None,
            unknown: true,
        },
        ProcStatRead::Present(state, live_st) => {
            // A mismatch means the pid was reused, so the original daemon is confirmed gone.
            if want_st != live_st {
                return ModuleRuntime {
                    running: false,
                    pid: None,
                    unknown: false,
                };
            }
            if state == 'Z' || state == 'X' {
                return ModuleRuntime {
                    running: false,
                    pid: None,
                    unknown: false,
                };
            }
            ModuleRuntime {
                running: true,
                pid: Some(pid),
                unknown: false,
            }
        }
    }
}

/// Builds the `RegisterModProc` arg (`caps` + optional trusted AVC / kernel SID).
///
/// The kernel SID is **opt-in** (DESIGN §5: bit63 "切换到内核 SID，默认不用") and modules never ask for it:
/// `u:r:kernel:s0` fails the userspace checks `servicemanager` makes on the caller SID, so a module that
/// reaches framework services (package, activity, keystore) would be denied where the kernel `avc_denied`
/// hook cannot intervene. Keeping the caller's domain is what makes `trusted_avc` mean "own domain, kernel
/// denials allowed" — the documented contract — instead of "kernel domain, everything else denied".
///
/// Domain switching (`secontext`) is applied afterwards by the caller, so the caller's domain must still be
/// in place at that point; requesting the kernel SID first would lose switchability.
pub fn mod_proc_arg(meta: &ModuleMeta) -> u64 {
    let caps = meta.caps & FULL_CAPS_MASK;
    let avc_flag = if meta.trusted_avc {
        MOD_PROC_TRUSTED_AVC
    } else {
        0
    };
    caps | avc_flag
}

/// Normalizes an App caller's SELinux context (`u:r:untrusted_app:s0:cXXX,cYYY` / MCS) to a
/// clean, category-free `u:r:shell:s0` domain when no explicit `secontext` is declared.
#[cfg(unix)]
fn normalize_app_domain_to_shell() {
    if let Ok(cur) = fs::read_to_string("/proc/self/attr/current") {
        let cur = cur.trim_end_matches('\0').trim();
        if cur.starts_with("u:r:untrusted_app")
            || cur.starts_with("u:r:priv_app")
            || cur.starts_with("u:r:isolated_app")
            || cur.contains(":s0:c")
        {
            if let Err(e) = fs::write("/proc/self/attr/current", b"u:r:shell:s0\0") {
                eprintln!(
                    "warn: normalize module SELinux domain to u:r:shell:s0 failed: {e} (module keeps non-keystore domain)"
                );
            }
        }
    }
}

#[cfg(not(unix))]
#[allow(dead_code)]
fn normalize_app_domain_to_shell() {}

#[cfg(unix)]
fn maybe_normalize_app_domain(meta: &ModuleMeta) {
    if meta.secontext.is_some() {
        return;
    }
    normalize_app_domain_to_shell();
}

#[cfg(unix)]
fn open_entry_fd_for_drop(entry_path: &Path, meta: &ModuleMeta) -> Result<Option<fs::File>, i32> {
    if meta.uid.is_none() && meta.gid.is_none() {
        return Ok(None);
    }
    let f = fs::File::open(entry_path).map_err(|_| 120i32)?;
    use std::os::unix::io::AsRawFd;
    let fd = f.as_raw_fd();
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
            return Err(120);
        }
    }
    Ok(Some(f))
}

#[cfg(unix)]
fn apply_uid_gid_drop(meta: &ModuleMeta) -> Result<(), i32> {
    if meta.uid.is_none() && meta.gid.is_none() {
        return Ok(());
    }
    #[cfg(target_arch = "aarch64")]
    {
        const SYS_SETRESUID: usize = 147;
        const SYS_SETRESGID: usize = 149;
        const SYS_SETGROUPS: usize = 159;
        let sg_rc = unsafe { raw_syscall6(SYS_SETGROUPS, 0, 0, 0, 0, 0, 0) };
        if sg_rc != 0 {
            return Err(121);
        }
        let target_gid = meta.gid.or(meta.uid);
        if let Some(gid) = target_gid {
            let rc = unsafe {
                raw_syscall6(
                    SYS_SETRESGID,
                    gid as usize,
                    gid as usize,
                    gid as usize,
                    0,
                    0,
                    0,
                )
            };
            if rc != 0 {
                return Err(123);
            }
        }
        if let Some(uid) = meta.uid {
            let rc = unsafe {
                raw_syscall6(
                    SYS_SETRESUID,
                    uid as usize,
                    uid as usize,
                    uid as usize,
                    0,
                    0,
                    0,
                )
            };
            if rc != 0 {
                return Err(122);
            }
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    let _ = meta;
    Ok(())
}

#[cfg(unix)]
fn escape_root_cgroup() {
    let pid = format!("{}\n", std::process::id());
    for path in ["/sys/fs/cgroup/cgroup.procs", "/acct/tasks"] {
        if fs::write(path, pid.as_bytes()).is_ok() {
            break;
        }
    }
}

#[cfg(unix)]
fn start_daemon(
    secrets: &Secrets,
    mod_dir: &Path,
    meta: &ModuleMeta,
) -> Result<ModuleRuntime, String> {
    use std::fs::File;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::CommandExt;

    let base_dir = mod_dir.parent().unwrap_or(mod_dir);
    let existing = module_runtime(base_dir, &meta.id);
    if existing.running {
        return Ok(existing);
    }
    let entry_path = mod_dir.join(&meta.entry);
    if !valid_module_file(mod_dir, &entry_path) {
        return Err(format!("module entry missing: {}", entry_path.display()));
    }
    let run_dir = mod_dir.join("run");
    if meta.secontext.is_none() {
        normalize_app_domain_to_shell();
    }
    fs::create_dir_all(&run_dir).map_err(|e| format!("mkdir {}: {e}", run_dir.display()))?;
    let out_file =
        File::create(run_dir.join("stdout.log")).map_err(|e| format!("create stdout.log: {e}"))?;
    let err_file =
        File::create(run_dir.join("stderr.log")).map_err(|e| format!("create stderr.log: {e}"))?;
    let devnull = File::open("/dev/null").map_err(|e| format!("open /dev/null: {e}"))?;

    let pid = unsafe { raw_syscall6(SYS_CLONE, 17, 0, 0, 0, 0, 0) };
    if pid < 0 {
        return Err(format!("clone daemon failed: {pid}"));
    }
    if pid == 0 {
        let rc = (|| -> i32 {
            let entry_fd_opt = match open_entry_fd_for_drop(&entry_path, meta) {
                Ok(v) => v,
                Err(code) => return code,
            };
            let _ = unsafe { raw_syscall6(SYS_SETSID, 0, 0, 0, 0, 0, 0) };
            escape_root_cgroup();
            let Ok(sess) = PhaseRootSession::open(secrets) else {
                return 125;
            };
            if sess.register_mod_proc(mod_proc_arg(meta)).is_err() {
                return 126;
            }
            if let Some(ref ctx) = meta.secontext {
                let mut zctx = ctx.as_bytes().to_vec();
                zctx.push(0);
                if fs::write("/proc/self/attr/current", &zctx).is_err() {
                    return 124;
                }
            } else {
                maybe_normalize_app_domain(meta);
            }
            // Close anon_inode fd prior to execve without reverting credentials; the trusted-AVC
            // marker lives in cred->securebits and survives execve.
            sess.close_keeping_creds();
            if let Err(code) = apply_uid_gid_drop(meta) {
                return code;
            }

            let null_fd = devnull.as_raw_fd() as usize;
            let out_fd = out_file.as_raw_fd() as usize;
            let err_fd = err_file.as_raw_fd() as usize;
            if null_fd != 0 {
                let _ = unsafe { raw_syscall6(SYS_DUP3, null_fd, 0, 0, 0, 0, 0) };
            }
            if out_fd != 1 {
                let _ = unsafe { raw_syscall6(SYS_DUP3, out_fd, 1, 0, 0, 0, 0) };
            }
            if err_fd != 2 {
                let _ = unsafe { raw_syscall6(SYS_DUP3, err_fd, 2, 0, 0, 0, 0) };
            }

            let mut cmd = if entry_path.extension().and_then(|s| s.to_str()) == Some("sh") {
                let mut c = Command::new("/system/bin/sh");
                if let Some(ref f) = entry_fd_opt {
                    use std::os::unix::io::AsRawFd;
                    c.arg(format!("/proc/self/fd/{}", f.as_raw_fd()));
                    configure_mod_env(&mut c, mod_dir);
                    c.current_dir("/");
                } else {
                    c.arg(&entry_path);
                    configure_mod_env(&mut c, mod_dir);
                }
                c
            } else if let Some(ref f) = entry_fd_opt {
                use std::os::unix::io::AsRawFd;
                let mut c = Command::new(format!("/proc/self/fd/{}", f.as_raw_fd()));
                configure_mod_env(&mut c, mod_dir);
                c.current_dir("/");
                c
            } else {
                let mut c = Command::new(&entry_path);
                configure_mod_env(&mut c, mod_dir);
                c
            };
            let err = cmd.exec();
            eprintln!("exec daemon entry: {err}");
            drop(entry_fd_opt);
            127
        })();
        unsafe { raw_syscall6(SYS_EXIT_GROUP, rc as usize, 0, 0, 0, 0, 0) };
    }

    let child_pid = pid as u32;
    // The pid/starttime pair is what makes this process observable and stoppable later. A daemon
    // that starts without a trustworthy record is invisible to `mod status`/`mod stop` (and the
    // stop path would report "not running" while the process lives on), so a failed record is a
    // failed start: the child is killed instead of being left unmanaged.
    let recorded = crate::safe_fs::write_private_atomic(
        &run_dir.join("pid"),
        format!("{child_pid}\n").as_bytes(),
    )
    .and_then(|()| match read_proc_starttime(child_pid) {
        Some((_, st)) => crate::safe_fs::write_private_atomic(
            &run_dir.join("starttime"),
            format!("{st}\n").as_bytes(),
        ),
        None => Err("starttime unavailable".to_string()),
    });
    if let Err(e) = recorded {
        let _ = unsafe { raw_syscall6(SYS_KILL, child_pid as usize, 9, 0, 0, 0, 0) };
        let _ = fs::remove_file(run_dir.join("pid"));
        let _ = fs::remove_file(run_dir.join("starttime"));
        return Err(format!(
            "record daemon {child_pid} in {}: {e}",
            run_dir.display()
        ));
    }
    thread::sleep(Duration::from_millis(80));
    let rt = module_runtime(base_dir, &meta.id);
    if !rt.running {
        let err_tail = fs::read_to_string(run_dir.join("stderr.log")).unwrap_or_default();
        let _ = fs::remove_file(run_dir.join("pid"));
        let _ = fs::remove_file(run_dir.join("starttime"));
        return Err(format!(
            "daemon '{}' exited immediately: {}",
            meta.id,
            err_tail.trim()
        ));
    }
    Ok(rt)
}

#[cfg(not(unix))]
fn start_daemon(
    _secrets: &Secrets,
    _mod_dir: &Path,
    _meta: &ModuleMeta,
) -> Result<ModuleRuntime, String> {
    Err("daemon start is only supported on Linux/Android".into())
}

#[cfg(unix)]
fn copy_webroot_recursive(
    src: &Path,
    dst: &Path,
    owner_uid: u32,
    depth: usize,
    total: &mut u64,
) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::{AsRawFd, IntoRawFd};
    const MAX_DEPTH: usize = 16;
    const MAX_BYTES: u64 = 64 * 1024 * 1024;
    if depth > MAX_DEPTH {
        return Err("webroot tree exceeds max depth".into());
    }
    let src_dir_fd = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(src)
        .map_err(|e| format!("open src dir {}: {e}", src.display()))?
        .into_raw_fd();
    let dst_dir_fd = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dst)
        .map_err(|e| format!("open dst dir {}: {e}", dst.display()))?
        .into_raw_fd();
    let res = (|| -> Result<(), String> {
        unsafe {
            if libc::fchown(dst_dir_fd, owner_uid, owner_uid) != 0 {
                return Err(format!(
                    "fchown dst {}: {}",
                    dst.display(),
                    std::io::Error::last_os_error()
                ));
            }
            if libc::fchmod(dst_dir_fd, 0o700) != 0 {
                return Err(format!(
                    "fchmod dst {}: {}",
                    dst.display(),
                    std::io::Error::last_os_error()
                ));
            }
        }
        let entries = fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))?;
        for ent in entries {
            let ent = ent.map_err(|e| format!("dir entry: {e}"))?;
            let name = ent.file_name();
            let cname = CString::new(name.as_bytes()).map_err(|_| "NUL in filename".to_string())?;
            let ft = ent.file_type().map_err(|e| format!("file_type: {e}"))?;
            let s_child = src.join(&name);
            let d_child = dst.join(&name);
            if ft.is_dir() {
                let d_fd = unsafe { libc::mkdirat(dst_dir_fd, cname.as_ptr(), 0o700) };
                if d_fd != 0 {
                    return Err(format!(
                        "mkdirat {}: {}",
                        d_child.display(),
                        std::io::Error::last_os_error()
                    ));
                }
                copy_webroot_recursive(&s_child, &d_child, owner_uid, depth + 1, total)?;
            } else if ft.is_file() {
                let mut source = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&s_child)
                    .map_err(|e| format!("open {}: {e}", s_child.display()))?;
                let smeta = source
                    .metadata()
                    .map_err(|e| format!("fstat {}: {e}", s_child.display()))?;
                if !smeta.file_type().is_file() {
                    return Err(format!("{}: not a regular file", s_child.display()));
                }
                *total = total.saturating_add(smeta.len());
                if *total > MAX_BYTES {
                    return Err("webroot exceeds size limit".into());
                }
                let mut target = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&d_child)
                    .map_err(|e| format!("create {}: {e}", d_child.display()))?;
                std::io::copy(&mut source, &mut target).map_err(|e| {
                    format!("copy {} -> {}: {e}", s_child.display(), d_child.display())
                })?;
                unsafe {
                    if libc::fchown(target.as_raw_fd(), owner_uid, owner_uid) != 0 {
                        return Err(format!(
                            "fchown {}: {}",
                            d_child.display(),
                            std::io::Error::last_os_error()
                        ));
                    }
                    if libc::fchmod(target.as_raw_fd(), 0o600) != 0 {
                        return Err(format!(
                            "fchmod {}: {}",
                            d_child.display(),
                            std::io::Error::last_os_error()
                        ));
                    }
                }
            } else {
                return Err(format!(
                    "webroot contains non-regular entry: {}",
                    s_child.display()
                ));
            }
        }
        Ok(())
    })();
    unsafe {
        libc::close(src_dir_fd);
        libc::close(dst_dir_fd);
    }
    res
}

/// On Android, `/data/user/0` is a system-managed symlink to `/data/data`, and app cache
/// directories arrive under `/data/user/0/<pkg>/...`. Rewrite only that verified system prefix to
/// the canonical `/data/data/...` form so `ensure_real_dir` does not reject the legitimate
/// platform symlink; every other path component remains strictly symlink-checked.
#[cfg(unix)]
fn normalize_android_user0_prefix(path: &Path) -> PathBuf {
    use std::os::unix::fs::MetadataExt;

    let Some(rest) = path.to_str().and_then(|s| {
        if s == "/data/user/0" {
            Some("")
        } else {
            s.strip_prefix("/data/user/0/")
        }
    }) else {
        return path.to_path_buf();
    };
    let Ok(user_meta) = fs::symlink_metadata("/data/user") else {
        return path.to_path_buf();
    };
    if user_meta.file_type().is_symlink() || !user_meta.is_dir() || user_meta.uid() != 0 {
        return path.to_path_buf();
    }
    let Ok(link) = fs::read_link("/data/user/0") else {
        return path.to_path_buf();
    };
    if link != Path::new("/data/data") && link != Path::new("../data") {
        return path.to_path_buf();
    }
    let base = PathBuf::from("/data/data");
    if rest.is_empty() {
        base
    } else {
        base.join(rest)
    }
}

/// Stages a module's `webroot` directory to `dest_dir` owned by `owner_uid` (Manager UID),
/// rejecting symlinks/special files and keeping files private (`0600` files, `0700` dirs)
/// instead of world-readable `cp -a` + `chmod -R a+rX`.
#[cfg(unix)]
pub fn stage_module_webroot(
    base_dir: &Path,
    id: &str,
    dest_dir: &Path,
    owner_uid: u32,
) -> Result<(), String> {
    let normalized_dest;
    let dest_dir = if dest_dir.is_absolute() {
        normalized_dest = normalize_android_user0_prefix(dest_dir);
        normalized_dest.as_path()
    } else {
        dest_dir
    };
    let mod_dir = module_path(base_dir, id)?;
    let src = mod_dir.join("webroot");
    let src_meta =
        fs::symlink_metadata(&src).map_err(|e| format!("stat {}: {e}", src.display()))?;
    if src_meta.file_type().is_symlink() || !src_meta.is_dir() {
        return Err("module webroot is missing or not a real directory".into());
    }
    if !dest_dir.is_absolute() {
        return Err("destination directory must be absolute".into());
    }
    let parent = dest_dir
        .parent()
        .ok_or_else(|| "destination directory has no parent".to_string())?;
    let name = dest_dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "invalid destination directory name".to_string())?;
    match fs::symlink_metadata(dest_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err("refusing symlink destination".into());
            }
            crate::safe_fs::remove_entry_beneath_dirfd(parent, name)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat destination {}: {e}", dest_dir.display())),
    }
    crate::safe_fs::ensure_real_dir(parent, 0o700)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        use std::os::unix::io::AsRawFd;
        let p = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)
            .map_err(|e| format!("open parent {}: {e}", parent.display()))?;
        let meta = p.metadata().map_err(|e| format!("fstat parent: {e}"))?;
        if meta.uid() == 0 {
            unsafe {
                if libc::fchown(p.as_raw_fd(), owner_uid, owner_uid) != 0 {
                    return Err(format!(
                        "fchown parent {}: {}",
                        parent.display(),
                        std::io::Error::last_os_error()
                    ));
                }
                if libc::fchmod(p.as_raw_fd(), 0o700) != 0 {
                    return Err(format!(
                        "fchmod parent {}: {}",
                        parent.display(),
                        std::io::Error::last_os_error()
                    ));
                }
            }
        }
    }
    crate::safe_fs::ensure_real_dir(dest_dir, 0o700)?;
    let mut total = 0u64;
    copy_webroot_recursive(&src, dest_dir, owner_uid, 0, &mut total)?;
    let idx = dest_dir.join("index.html");
    let meta = fs::symlink_metadata(&idx).map_err(|e| format!("stat {}: {e}", idx.display()))?;
    if !meta.file_type().is_file() {
        return Err("staged webroot index.html is not a regular file".into());
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn stage_module_webroot(
    _base_dir: &Path,
    _id: &str,
    _dest_dir: &Path,
    _owner_uid: u32,
) -> Result<(), String> {
    Err("stage_module_webroot requires Unix".into())
}

pub fn stop_module(base_dir: &Path, id: &str) -> Result<bool, String> {
    let rt = module_runtime(base_dir, id);
    let run_dir = module_path(base_dir, id)?.join("run");
    if rt.unknown {
        // Identity or exit state cannot be observed: keep the record and the files. Reporting
        // "stopped" here is what previously let an uninstall delete a live module.
        return Err(format!(
            "module {id}: process state unknown; refusing to report stopped"
        ));
    }
    let Some(pid) = rt.pid else {
        let _ = fs::remove_file(run_dir.join("pid"));
        let _ = fs::remove_file(run_dir.join("starttime"));
        return Ok(false);
    };
    let rc = unsafe {
        raw_syscall6(SYS_KILL, pid as usize, 15 /* SIGTERM */, 0, 0, 0, 0)
    };
    if rc != 0 && rc != -3 {
        return Err(format!("kill({pid}, SIGTERM) failed: {rc}"));
    }
    for _ in 0..30 {
        if !module_runtime(base_dir, id).running {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if module_runtime(base_dir, id).running {
        let _ = unsafe {
            raw_syscall6(SYS_KILL, pid as usize, 9 /* SIGKILL */, 0, 0, 0, 0)
        };
        for _ in 0..6 {
            if !module_runtime(base_dir, id).running {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
    // Only clear the record after observing the process gone; "unknown" keeps it.
    let after = module_runtime(base_dir, id);
    if after.running || after.unknown {
        return Err(format!(
            "module {id}: process {pid} not confirmed exited (running={} unknown={})",
            after.running, after.unknown
        ));
    }
    if module_meta_touches_keystore(base_dir, id) {
        let _ = crate::boot_flash::repair_keystore_dir();
    }
    let _ = fs::remove_file(run_dir.join("pid"));
    let _ = fs::remove_file(run_dir.join("starttime"));
    Ok(true)
}

fn module_meta_touches_keystore(base_dir: &Path, id: &str) -> bool {
    let Ok(dir) = module_path(base_dir, id) else {
        return false;
    };
    let Ok(raw) = fs::read_to_string(dir.join("module.prop")) else {
        return false;
    };
    match parse_module_prop(&raw, id, true) {
        Ok(meta) => {
            meta.trusted_avc
                || meta
                    .avc_allow
                    .iter()
                    .any(|(s, t)| s.contains("keystore") || t.contains("keystore"))
                || meta
                    .secontext
                    .as_deref()
                    .is_some_and(|c| c.contains("keystore"))
        }
        Err(_) => false,
    }
}

pub fn read_module_logs(base_dir: &Path, id: &str, max_bytes: usize) -> (String, String) {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(dir) = module_path(base_dir, id) else {
        return Default::default();
    };
    let run_dir = dir.join("run");
    let tail_read = |p: PathBuf| -> String {
        let Ok(mut f) = fs::File::open(p) else {
            return String::new();
        };
        let Ok(len) = f.seek(SeekFrom::End(0)) else {
            return String::new();
        };
        if f.seek(SeekFrom::Start(len.saturating_sub(max_bytes as u64)))
            .is_err()
        {
            return String::new();
        }
        let mut bytes = Vec::new();
        if f.take(max_bytes as u64).read_to_end(&mut bytes).is_err() {
            return String::new();
        }
        String::from_utf8_lossy(&bytes).into_owned()
    };
    (
        tail_read(run_dir.join("stdout.log")),
        tail_read(run_dir.join("stderr.log")),
    )
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn install_module(base_dir: &Path, src_dir: &Path) -> Result<ModuleMeta, String> {
    install_module_with_replace(base_dir, src_dir, false, false)
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn install_l0_module(base_dir: &Path, src_dir: &Path) -> Result<ModuleMeta, String> {
    install_module_with_replace(base_dir, src_dir, true, false)
}

pub fn install_module_with_replace(
    base_dir: &Path,
    src_dir: &Path,
    l0_only: bool,
    replace: bool,
) -> Result<ModuleMeta, String> {
    if src_dir.is_symlink() || !src_dir.is_dir() {
        return Err("invalid module source directory".into());
    }
    let prop_path = src_dir.join("module.prop");
    if prop_path.is_symlink() || !prop_path.is_file() {
        return Err("invalid module.prop".into());
    }
    let raw = crate::module_manifest::read_manifest(src_dir)?;
    let dir_name = src_dir
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "module".to_string());
    let mut meta = parse_module_prop(&raw, &dir_name, true)?;
    meta.layout_requirement = layout_requirement(src_dir);
    meta.has_webroot =
        fs::symlink_metadata(src_dir.join("webroot").join("index.html")).is_ok_and(|m| m.is_file());
    if l0_only {
        meta.check_requirements()?;
        for reserved in [
            "run",
            "remove",
            "disable",
            ".pr-installing",
            "system",
            "system.prop",
        ] {
            if has_entry(src_dir, reserved) {
                return Err(format!("unsupported ZIP entry: {reserved}"));
            }
        }
        let explicit = raw
            .lines()
            .filter_map(|line| line.split_once('='))
            .any(|(key, value)| key.trim() == "entry" && !value.trim().is_empty());
        if !explicit {
            meta.entry = detect_entry(src_dir, None);
        }
        if !meta.entry.ends_with(".sh") || !valid_module_file(src_dir, &src_dir.join(&meta.entry)) {
            return Err("ZIP must contain a valid L0 shell entry".into());
        }
    }
    let dst_dir = module_path(base_dir, &meta.id)?;
    if src_dir.join("data").symlink_metadata().is_ok() {
        return Err("data/ is reserved for private runtime files".into());
    }
    fs::create_dir_all(base_dir).map_err(|e| e.to_string())?;
    if base_dir
        .canonicalize()
        .map_err(|e| e.to_string())?
        .starts_with(src_dir.canonicalize().map_err(|e| e.to_string())?)
    {
        return Err("destination inside module source".into());
    }
    let existing = fs::symlink_metadata(&dst_dir).is_ok();
    if existing && !replace {
        return Err(format!(
            "new module directory required: {}",
            dst_dir.display()
        ));
    }
    let mut preserved_data: Option<PathBuf> = None;
    if existing && replace {
        if has_entry(&dst_dir, ".pr-installing") || has_entry(&dst_dir, ".pr-removing") {
            return Err(format!("module '{}' is busy; retry later", meta.id));
        }
        if module_runtime(base_dir, &meta.id).running {
            return Err(format!("stop module '{}' before upgrading it", meta.id));
        }
        let old_data = dst_dir.join("data");
        if fs::symlink_metadata(&old_data).is_ok() {
            validate_module_data(&dst_dir)?;
            let staged_tmp = base_dir.join(format!(
                ".pr-data-preserve-{}-{}",
                meta.id,
                std::process::id()
            ));
            if let Some(name) = staged_tmp.file_name().and_then(|n| n.to_str()) {
                let _ = crate::safe_fs::remove_entry_beneath_dirfd(base_dir, name);
            }
            fs::rename(&old_data, &staged_tmp)
                .map_err(|e| format!("preserve existing module data/: {e}"))?;
            preserved_data = Some(staged_tmp);
        }
    }
    let target_dir = if existing {
        base_dir.join(format!(".pr-upgrade-{}-{}", meta.id, std::process::id()))
    } else {
        dst_dir.clone()
    };
    if existing {
        if let Some(name) = target_dir.file_name().and_then(|n| n.to_str()) {
            let _ = crate::safe_fs::remove_entry_beneath_dirfd(base_dir, name);
        }
    }
    let publish = || -> Result<(), String> {
        fs::create_dir(&target_dir).map_err(|e| format!("new module directory required: {e}"))?;
        // Tighten module directory permissions: `run_uninstall_hook` requires the module directory and hook script
        // to be root-owned and not world-writable, or it refuses to run the hook. `create_dir` inherits the process umask,
        // which under a permissive parent like `/data/adb/phaseroot` (0777) would yield 0777 and break uninstall hooks.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target_dir, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("set module directory permissions: {e}"))?;
        }
        // An incomplete installation must never be scheduled.
        let installing = target_dir.join(".pr-installing");
        fs::File::create_new(&installing).map_err(|e| e.to_string())?;
        if preserved_data.is_none() {
            if let Err(e) = create_module_data(&target_dir) {
                let _ = fs::remove_file(&installing);
                let _ = fs::remove_dir_all(&target_dir);
                return Err(e);
            }
        }
        let copy_res = copy_dir_all(src_dir, &target_dir).and_then(|_| {
            #[cfg(unix)]
            normalize_module_permissions(&target_dir, &meta.entry)?;
            fs::remove_file(&installing).map_err(|e| format!("complete module installation: {e}"))
        });
        if let Err(e) = copy_res {
            let _ = fs::remove_dir_all(&target_dir);
            return Err(e);
        }
        if let Some(ref tmp_data) = preserved_data {
            let new_data = target_dir.join("data");
            if let Err(e) = fs::rename(tmp_data, &new_data) {
                let _ = fs::remove_dir_all(&target_dir);
                return Err(format!("restore existing module data/: {e}"));
            }
        }
        if existing {
            if let Some(parent) = dst_dir.parent() {
                if let Some(name) = dst_dir.file_name().and_then(|n| n.to_str()) {
                    crate::safe_fs::remove_entry_beneath_dirfd(parent, name).map_err(|e| {
                        format!("replace old module dir {}: {e}", dst_dir.display())
                    })?;
                }
            }
            fs::rename(&target_dir, &dst_dir)
                .map_err(|e| format!("publish upgraded module dir: {e}"))?;
        }
        Ok(())
    };
    if let Err(e) = publish() {
        // Restore preserved data/ back into dst_dir if it was moved into target_dir/data.
        if let Some(tmp_data) = preserved_data {
            if tmp_data.exists() && dst_dir.exists() && !dst_dir.join("data").exists() {
                let _ = fs::rename(&tmp_data, dst_dir.join("data"));
            } else {
                let moved_data = target_dir.join("data");
                if moved_data.exists() && dst_dir.exists() && !dst_dir.join("data").exists() {
                    let _ = fs::rename(&moved_data, dst_dir.join("data"));
                }
            }
        }
        if let Some(parent) = target_dir.parent() {
            if let Some(name) = target_dir.file_name().and_then(|n| n.to_str()) {
                let _ = crate::safe_fs::remove_entry_beneath_dirfd(parent, name);
            }
        }
        return Err(e);
    }
    Ok(meta)
}

/// Restores POSIX execute bits after ZIP extraction (Java ZipFile drops +x on scripts/binaries).
#[cfg(unix)]
fn normalize_module_permissions(dir: &Path, entry: &str) -> Result<(), String> {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    fn walk(root: &Path, cur: &Path, entry: &str) -> Result<(), String> {
        let rel = cur.strip_prefix(root).unwrap_or(cur);
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        for ent in fs::read_dir(cur).map_err(|e| format!("read_dir {}: {e}", cur.display()))? {
            let ent = ent.map_err(|e| format!("dir entry: {e}"))?;
            let p = ent.path();
            let name = ent.file_name().to_string_lossy().to_string();
            if name == "data" && rel_str.is_empty() {
                continue;
            }
            let meta = ent
                .metadata()
                .map_err(|e| format!("metadata {}: {e}", p.display()))?;
            if meta.is_dir() {
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755))
                    .map_err(|e| format!("chmod dir {}: {e}", p.display()))?;
                walk(root, &p, entry)?;
            } else if meta.is_file() {
                let child_rel = if rel_str.is_empty() {
                    name.clone()
                } else {
                    format!("{rel_str}/{name}")
                };
                let mut is_exec = child_rel == entry
                    || child_rel == "bin"
                    || child_rel.starts_with("bin/")
                    || name.ends_with(".sh");
                if !is_exec && !name.ends_with(".so") && meta.len() >= 4 {
                    if let Ok(mut f) = fs::File::open(&p) {
                        let mut magic = [0u8; 4];
                        if f.read_exact(&mut magic).is_ok()
                            && (&magic == b"\x7fELF" || &magic[..2] == b"#!")
                        {
                            is_exec = true;
                        }
                    }
                }
                let mode = if is_exec { 0o755 } else { 0o644 };
                fs::set_permissions(&p, fs::Permissions::from_mode(mode))
                    .map_err(|e| format!("chmod {}: {e}", p.display()))?;
            }
        }
        Ok(())
    }
    walk(dir, dir, entry)
}

fn is_device_runtime_path(module: &Path) -> bool {
    cfg!(target_os = "android") || module.starts_with("/data/adb")
}

fn create_module_data(module: &Path) -> Result<(), String> {
    let path = module.join("data");
    if is_device_runtime_path(module) && crate::client::current_euid() != 0 {
        return Err("module installation requires a root-owned data directory on Android".into());
    }
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    };
    builder
        .create(&path)
        .map_err(|e| format!("create {}: {e}", path.display()))
}

fn validate_module_data(module: &Path) -> Result<(), String> {
    let data = module.join("data");
    let metadata = match data.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("inspect module data/: {e}")),
    };
    if !metadata.is_dir() {
        return Err("module data/ must be a real directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if metadata.mode() & 0o7777 != 0o700
            || (is_device_runtime_path(module) && metadata.uid() != 0)
        {
            return Err("module data/ must have mode 0700 and be owned by root on Android".into());
        }
        for name in ["admin.token", "control.sock"] {
            let meta = match data.join(name).symlink_metadata() {
                Ok(meta) => meta,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("inspect {name}: {e}")),
            };
            let right_type = if name == "admin.token" {
                meta.is_file()
            } else {
                meta.file_type().is_socket()
            };
            if !right_type
                || meta.mode() & 0o7777 != 0o600
                || meta.uid() != metadata.uid()
                || (name == "admin.token" && meta.nlink() != 1)
            {
                return Err(format!(
                    "invalid {name}: expected mode 0600, module data owner, and correct file type"
                ));
            }
        }
    }
    Ok(())
}

fn copy_dir_all(src: &Path, dst: &Path) -> Result<(), String> {
    for ent in fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))? {
        let ent = ent.map_err(|e| format!("dir entry: {e}"))?;
        let s = ent.path();
        let d = dst.join(ent.file_name());
        let kind = ent.file_type().map_err(|e| e.to_string())?;
        if ent.file_name() == ".pr-installing"
            || ent.file_name() == ".pr-removing"
            || (!kind.is_dir() && !kind.is_file())
        {
            return Err("reserved entry, link, or special file in module".into());
        }
        if kind.is_dir() {
            crate::safe_fs::ensure_real_dir(&d, 0o755)?;
            copy_dir_all(&s, &d)?;
        } else {
            let copy = || -> Result<(), String> {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
                    let mut source = fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&s)
                        .map_err(|e| format!("open {}: {e}", s.display()))?;
                    let smeta = source
                        .metadata()
                        .map_err(|e| format!("fstat {}: {e}", s.display()))?;
                    if !smeta.file_type().is_file() {
                        return Err(format!("{}: not a regular file", s.display()));
                    }
                    let mut target = fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&d)
                        .map_err(|e| format!("create {}: {e}", d.display()))?;
                    std::io::copy(&mut source, &mut target)
                        .map_err(|e| format!("copy {} -> {}: {e}", s.display(), d.display()))?;
                    target
                        .set_permissions(fs::Permissions::from_mode(smeta.mode() & 0o755))
                        .map_err(|e| format!("chmod {}: {e}", d.display()))?;
                }
                #[cfg(not(unix))]
                {
                    let mut source =
                        fs::File::open(&s).map_err(|e| format!("open {}: {e}", s.display()))?;
                    let mut target = fs::File::create_new(&d)
                        .map_err(|e| format!("create {}: {e}", d.display()))?;
                    std::io::copy(&mut source, &mut target)
                        .map_err(|e| format!("copy {} -> {}: {e}", s.display(), d.display()))?;
                    target
                        .set_permissions(
                            source.metadata().map_err(|e| e.to_string())?.permissions(),
                        )
                        .map_err(|e| format!("chmod {}: {e}", d.display()))?;
                }
                Ok(())
            };
            copy()?;
        }
    }
    Ok(())
}

pub fn set_module_enabled(base_dir: &Path, id: &str, enabled: bool) -> Result<(), String> {
    let mod_dir = module_path(base_dir, id)?;
    if !mod_dir.is_dir() {
        return Err(format!("module '{id}' not found"));
    }
    let flag = mod_dir.join("disable");
    if enabled {
        let meta = list_modules(base_dir)?
            .into_iter()
            .find(|m| m.id == id)
            .ok_or_else(|| format!("module '{id}' not found"))?;
        meta.check_requirements()?;
        if flag.exists() {
            fs::remove_file(&flag).map_err(|e| format!("remove {}: {e}", flag.display()))?;
        }
    } else {
        match fs::File::create_new(&flag) {
            Ok(_) => (),
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    && !flag.is_symlink()
                    && flag.is_file() => {}
            Err(e) => return Err(format!("create {}: {e}", flag.display())),
        }
    }
    Ok(())
}

pub fn remove_module(secrets: Option<&Secrets>, base_dir: &Path, id: &str) -> Result<(), String> {
    let touches_keystore = module_meta_touches_keystore(base_dir, id);
    let res = remove_module_with(base_dir, id, |dir, script, meta| {
        let secrets = secrets.ok_or("uninstall hook requires PhaseRoot credentials")?;
        run_uninstall_hook(secrets, dir, script, meta)
    });
    if res.is_ok() && touches_keystore {
        let _ = crate::boot_flash::repair_keystore_dir();
    }
    res
}

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(any(test, all(unix, target_arch = "aarch64"))), allow(dead_code))]
enum UninstallExit {
    Exited(i32),
    TimedOut,
}

impl std::fmt::Display for UninstallExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exited(code) => write!(f, "exit code {code}"),
            Self::TimedOut => f.write_str("timed out after 30 seconds"),
        }
    }
}

fn remove_module_with(
    base_dir: &Path,
    id: &str,
    run_hook: impl FnOnce(&Path, &Path, &ModuleMeta) -> Result<UninstallExit, String>,
) -> Result<(), String> {
    module_path(base_dir, id)?;
    let mod_dir = absolute_module_dir(base_dir, id)?;
    if !mod_dir.is_dir() {
        return Err(format!("module '{id}' not found"));
    }
    if has_entry(&mod_dir, ".pr-installing") {
        return Err(format!("module '{id}' is still installing"));
    }
    let marker = mod_dir.join(".pr-removing");
    fs::File::create_new(&marker).map_err(|e| format!("begin removal of module '{id}': {e}"))?;
    let result = (|| {
        if module_runtime(base_dir, id).running {
            return Err(format!("stop module '{id}' before removing it"));
        }
        let script = mod_dir.join("uninstall.sh");
        match script.symlink_metadata() {
            Ok(_) => {
                let meta = uninstall_meta(&mod_dir, &script, id)
                    .map_err(|e| format!("module '{id}' retained: {e}"))?;
                if let Some(name) = meta.unavailable_reason() {
                    eprintln!(
                        "module '{id}' uninstall.sh skipped: unsupported requirement: {name}"
                    );
                } else {
                    if meta.trusted_avc {
                        return Err("trusted_avc hooks are unsupported".into());
                    }
                    let exit = validate_module_data(&mod_dir)
                        .and_then(|()| run_hook(&mod_dir, &script, &meta))
                        .map_err(|e| format!("module '{id}' retained: {e}"))?;
                    eprintln!("module '{id}' uninstall.sh: {exit}");
                    if exit != UninstallExit::Exited(0) {
                        return Err(format!("module '{id}' retained after uninstall.sh: {exit}"));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(format!("inspect uninstall.sh: {e}")),
        }
        if let Some(parent) = mod_dir.parent() {
            if let Some(name) = mod_dir.file_name().and_then(|n| n.to_str()) {
                crate::safe_fs::remove_entry_beneath_dirfd(parent, name)
                    .map_err(|e| format!("remove {}: {e}", mod_dir.display()))
            } else {
                Err(format!(
                    "invalid module directory name {}",
                    mod_dir.display()
                ))
            }
        } else {
            Err(format!(
                "module directory has no parent: {}",
                mod_dir.display()
            ))
        }
    })();
    if result.is_err() {
        let _ = fs::remove_file(&marker);
    }
    result
}

fn uninstall_meta(dir: &Path, script: &Path, id: &str) -> Result<ModuleMeta, String> {
    if !valid_module_file(dir, script) || !valid_module_file(dir, &dir.join("module.prop")) {
        return Err("invalid hook or manifest path".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = script.symlink_metadata().map_err(|e| e.to_string())?;
        if metadata.nlink() != 1 {
            return Err("uninstall.sh must not have other hard links".into());
        }
    }
    let raw = crate::module_manifest::read_manifest(dir)?;
    let mut meta = parse_module_prop(&raw, id, false)?;
    if meta.id != id {
        return Err("manifest id differs from directory".into());
    }
    meta.layout_requirement = layout_requirement(dir);
    Ok(meta)
}

#[cfg(all(unix, target_arch = "aarch64"))]
fn run_uninstall_hook(
    secrets: &Secrets,
    dir: &Path,
    script: &Path,
    meta: &ModuleMeta,
) -> Result<UninstallExit, String> {
    use std::os::unix::{fs::MetadataExt, process::CommandExt};

    // A writable ancestor could be renamed after the file checks below.
    // The standard Android path is already guarded by /data/adb (root:0700).
    let trusted_root = Path::new("/data/adb");
    if dir.canonicalize().map_err(|e| e.to_string())? != dir {
        return Err("uninstall hook requires a canonical module directory".into());
    }
    let mut root_only = false;
    let ancestors = dir
        .ancestors()
        .skip(1)
        .take_while(|path| !dir.starts_with(trusted_root) || path.starts_with(trusted_root));
    for ancestor in ancestors.collect::<Vec<_>>().into_iter().rev() {
        let metadata = ancestor.symlink_metadata().map_err(|e| e.to_string())?;
        if !metadata.is_dir() || metadata.uid() != 0 || (!root_only && metadata.mode() & 0o022 != 0)
        {
            return Err(format!(
                "untrusted uninstall hook ancestor: {}",
                ancestor.display()
            ));
        }
        root_only |= metadata.mode() & 0o077 == 0;
    }
    for path in [dir, script, &dir.join("module.prop")] {
        let metadata = path.symlink_metadata().map_err(|e| e.to_string())?;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(format!(
                "uninstall hook requires a root-owned, non-writable-by-others path: {}",
                path.display()
            ));
        }
    }
    let mut cmd = Command::new("/system/bin/sh");
    cmd.arg(script)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    configure_mod_env(&mut cmd, dir);

    // This CLI path runs on a single thread. Give the hook its own session so a
    // timeout can stop the foreground shell and its ordinary descendants.
    let pid = unsafe { raw_syscall6(SYS_CLONE, 17, 0, 0, 0, 0, 0) };
    if pid < 0 {
        return Err(format!("clone uninstall hook failed: {pid}"));
    }
    if pid == 0 {
        let rc = (|| {
            if unsafe { raw_syscall6(SYS_SETSID, 0, 0, 0, 0, 0, 0) } < 0 {
                eprintln!("create uninstall hook session failed");
                return 124;
            }
            // Leave stdout available for the CLI's JSON result.
            if unsafe { raw_syscall6(SYS_DUP3, 2, 1, 0, 0, 0, 0) } < 0 {
                eprintln!("redirect uninstall hook output failed");
                return 124;
            }
            let session = match PhaseRootSession::open(secrets) {
                Ok(session) => session,
                Err(e) => {
                    eprintln!("open uninstall hook credentials: {e}");
                    return 125;
                }
            };
            if let Err(e) = session.register_mod_proc(mod_proc_arg(meta)) {
                eprintln!("register uninstall hook credentials: {e}");
                return 126;
            }
            session.close_keeping_creds();
            let err = cmd.exec();
            eprintln!("exec uninstall.sh: {err}");
            127
        })();
        unsafe { raw_syscall6(SYS_EXIT_GROUP, rc, 0, 0, 0, 0, 0) };
    }
    wait_for_uninstall_hook(pid, Duration::from_secs(30))
}

#[cfg(all(unix, target_arch = "aarch64"))]
fn wait_for_uninstall_hook(pid: isize, timeout: Duration) -> Result<UninstallExit, String> {
    use std::time::Instant;

    let deadline = Instant::now() + timeout;
    let mut status = 0i32;
    loop {
        const WNOHANG: usize = 1;
        const EINTR: isize = -4;
        let mut wait = || unsafe {
            raw_syscall6(
                SYS_WAIT4,
                pid as usize,
                std::ptr::addr_of_mut!(status) as usize,
                WNOHANG,
                0,
                0,
                0,
            )
        };
        match wait() {
            n if n == pid => return wait_exit(status).map(UninstallExit::Exited),
            0 | EINTR => (),
            n => return Err(format!("wait for uninstall hook failed: {n}")),
        }
        if Instant::now() >= deadline {
            let group = unsafe { raw_syscall6(SYS_KILL, (-pid) as usize, 9, 0, 0, 0, 0) };
            if group == -3 {
                // The child may not have reached setsid yet.
                let killed = unsafe { raw_syscall6(SYS_KILL, pid as usize, 9, 0, 0, 0, 0) };
                if killed != 0 && killed != -3 {
                    return Err(format!("stop uninstall hook failed: {killed}"));
                }
                // Catch a process group created between the two signal attempts.
                let group = unsafe { raw_syscall6(SYS_KILL, (-pid) as usize, 9, 0, 0, 0, 0) };
                if group != 0 && group != -3 {
                    return Err(format!("stop uninstall hook group failed: {group}"));
                }
            } else if group != 0 {
                return Err(format!("stop uninstall hook group failed: {group}"));
            }
            // Keep the directory if the process does not stop after SIGKILL.
            let reap_deadline = Instant::now() + Duration::from_secs(1);
            loop {
                match wait() {
                    n if n == pid => return Ok(UninstallExit::TimedOut),
                    0 | EINTR if Instant::now() < reap_deadline => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    n => return Err(format!("reap timed-out uninstall hook failed: {n}")),
                }
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(not(all(unix, target_arch = "aarch64")))]
fn run_uninstall_hook(
    _secrets: &Secrets,
    _dir: &Path,
    _script: &Path,
    _meta: &ModuleMeta,
) -> Result<UninstallExit, String> {
    Err("module credentials require an ARM64 PhaseRoot runtime".into())
}

/// Unified pre-start gate shared by all three execution paths (manual daemon, manual oneshot, boot stage).
///
/// Any failed check blocks startup with a diagnostic reason:
/// - Capability unavailable (`unavailable_reason`) -> reject;
/// - Custom execution domain declared -> must pass `mod selftest` first;
/// - Module data directory validation failed -> reject.
fn prestart_gate_with_providers(
    meta: &ModuleMeta,
    mod_dir: &Path,
    provided_caps: &[&str],
) -> Result<(), String> {
    if let Some(name) = meta.unavailable_reason_with_providers(provided_caps) {
        return Err(format!("unsupported requirement: {name}"));
    }
    validate_module_data(mod_dir)?;
    // Modules requiring pre-run verification (custom domain / provided device-dependent capabilities) must pass selftest first,
    // and the selftest record must match the **currently declared execution domain**: changing domains invalidates prior results.
    // Modules with no declared domain that still require device-dependent capability verification currently have no
    // probe that proves those capabilities, so they remain unverified and blocked (readable context is not proof).
    if meta.needs_verification() && meta.secontext.is_none() {
        return Err(format!(
            "module '{}' requires device-dependent verification ({:?}) but declares no secontext; \
             there is no probe that can prove it — refusing to start",
            meta.id, meta.requires
        ));
    }
    if meta.needs_verification()
        && !crate::selftest::selftest_passed_for(mod_dir, meta.secontext.as_deref())
    {
        {
            return Err(format!(
                "module '{}' needs runtime verification (secontext={}) but the controlled record {} \
                 is missing, untrusted, or no longer matches; run 'prctl mod selftest --dir {}' first",
                meta.id,
                meta.secontext.as_deref().unwrap_or("(none)"),
                crate::selftest::state_record_path(&meta.id).display(),
                mod_dir.display()
            ));
        }
    }
    Ok(())
}

fn valid_module_file(module: &Path, entry: &Path) -> bool {
    entry.symlink_metadata().is_ok_and(|meta| meta.is_file())
        && entry.canonicalize().is_ok_and(|resolved| {
            module
                .canonicalize()
                .is_ok_and(|module| resolved.starts_with(module))
        })
}

pub fn run_module(
    secrets: &Secrets,
    base_dir: &Path,
    id: &str,
) -> Result<(i32, String, String), String> {
    let mods = list_modules(base_dir)?;
    let meta = mods
        .into_iter()
        .find(|m| m.id == id)
        .ok_or_else(|| format!("module '{id}' not found"))?;
    if !meta.enabled {
        return Err(format!("module '{id}' is disabled"));
    }
    let mod_dir = absolute_module_dir(base_dir, &meta.id)?;
    // Unified gate: capabilities (with live providers), module data, and custom execution domain.
    let state_dir = base_dir.parent().unwrap_or(base_dir);
    let boot_id = current_boot_id().ok();
    let all_mods = list_modules(base_dir)?;
    let resolved = resolve_capabilities_live(&all_mods, base_dir, state_dir, boot_id.as_deref());
    let provided_caps: Vec<&str> = resolved
        .iter()
        .filter(|(_, st, _)| *st == "provided")
        .map(|(n, _, _)| *n)
        .collect();
    prestart_gate_with_providers(&meta, &mod_dir, &provided_caps)?;
    if let Err(e) = sync_avc_allow_rules(secrets, base_dir, state_dir) {
        eprintln!("mod run: avc_allow sync failed: {e}");
    }
    let entry_path = mod_dir.join(&meta.entry);
    if !valid_module_file(&mod_dir, &entry_path) {
        return Err(format!(
            "invalid or missing module entry: {}",
            entry_path.display()
        ));
    }

    if meta.mode == ModuleMode::Daemon {
        let rt = start_daemon(secrets, &mod_dir, &meta)?;
        return Ok((
            0,
            format!("DAEMON_STARTED pid={}\n", rt.pid.unwrap_or(0)),
            String::new(),
        ));
    }

    let run_dir = base_dir.join(&meta.id).join("run");
    fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
    if run_dir.is_symlink() {
        return Err("invalid runtime directory".into());
    }
    let tmp_out = run_dir.join("stdout.log");
    let tmp_err = run_dir.join("stderr.log");
    for path in [&tmp_out, &tmp_err] {
        match fs::remove_file(path) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.to_string()),
        }
    }
    let mut captured_out = fs::File::create_new(&tmp_out).map_err(|e| e.to_string())?;
    let mut captured_err = fs::File::create_new(&tmp_err).map_err(|e| e.to_string())?;
    let pid = unsafe { raw_syscall6(SYS_CLONE, 17, 0, 0, 0, 0, 0) };
    if pid < 0 {
        return Err(format!("clone failed: {pid}"));
    }
    if pid == 0 {
        let rc = (|| -> i32 {
            #[cfg(unix)]
            let entry_fd_opt = match open_entry_fd_for_drop(&entry_path, &meta) {
                Ok(v) => v,
                Err(code) => return code,
            };
            #[cfg(not(unix))]
            let entry_fd_opt: Option<fs::File> = None;
            let Ok(sess) = PhaseRootSession::open(secrets) else {
                return 125;
            };
            let arg = mod_proc_arg(&meta);
            if sess.register_mod_proc(arg).is_err() {
                return 126;
            }
            if let Some(ref ctx) = meta.secontext {
                let mut zctx = ctx.as_bytes().to_vec();
                zctx.push(0);
                // Domain switch failure must abort; otherwise the module would run in the wrong domain.
                if fs::write("/proc/self/attr/current", &zctx).is_err() {
                    return 124;
                }
            } else {
                #[cfg(unix)]
                maybe_normalize_app_domain(&meta);
            }
            sess.close_keeping_creds();
            #[cfg(unix)]
            if let Err(code) = apply_uid_gid_drop(&meta) {
                return code;
            }
            let out = if entry_path.extension().and_then(|s| s.to_str()) == Some("sh") {
                let mut c = Command::new("/system/bin/sh");
                if let Some(ref f) = entry_fd_opt {
                    #[cfg(unix)]
                    {
                        use std::os::unix::io::AsRawFd;
                        c.arg(format!("/proc/self/fd/{}", f.as_raw_fd()));
                    }
                    #[cfg(not(unix))]
                    let _ = f;
                    configure_mod_env(&mut c, &mod_dir);
                    c.current_dir("/");
                } else {
                    c.arg(&entry_path);
                    configure_mod_env(&mut c, &mod_dir);
                }
                c.output()
            } else if let Some(ref f) = entry_fd_opt {
                #[cfg(unix)]
                let mut c = {
                    use std::os::unix::io::AsRawFd;
                    Command::new(format!("/proc/self/fd/{}", f.as_raw_fd()))
                };
                #[cfg(not(unix))]
                let mut c = {
                    let _ = f;
                    Command::new(&entry_path)
                };
                configure_mod_env(&mut c, &mod_dir);
                c.current_dir("/");
                c.output()
            } else {
                let mut c = Command::new(&entry_path);
                configure_mod_env(&mut c, &mod_dir);
                c.output()
            };
            drop(entry_fd_opt);
            match out {
                Ok(o) => {
                    use std::io::Write;
                    if captured_out.write_all(&o.stdout).is_err()
                        || captured_err.write_all(&o.stderr).is_err()
                    {
                        return 125;
                    }
                    o.status.code().unwrap_or({
                        #[cfg(unix)]
                        {
                            use std::os::unix::process::ExitStatusExt;
                            128 + o.status.signal().unwrap_or(0)
                        }
                        #[cfg(not(unix))]
                        {
                            1
                        }
                    })
                }
                Err(e) => {
                    use std::io::Write;
                    let _ = writeln!(captured_err, "exec failed: {e}");
                    127
                }
            }
        })();
        unsafe { raw_syscall6(SYS_EXIT_GROUP, rc as usize, 0, 0, 0, 0, 0) };
    }

    let mut status: i32 = 0;
    let w = unsafe {
        raw_syscall6(
            SYS_WAIT4,
            pid as usize,
            (&mut status as *mut i32) as usize,
            0,
            0,
            0,
            0,
        )
    };
    if w != pid {
        return Err(format!("wait4 failed: {w}"));
    }
    let exit_code = wait_exit(status)?;
    let (stdout, stderr) = read_module_logs(base_dir, &meta.id, 32 * 1024);
    Ok((exit_code, stdout, stderr))
}

#[cfg(test)]
mod compatibility_tests {
    use super::*;

    /// Whether this filesystem actually applies the mode bits we set.
    ///
    /// On 9p/drvfs every chmod is a no-op and stat keeps reporting 0777, so a mode assertion fails
    /// for a reason that has nothing to do with the code under test. Detect it once and skip those
    /// assertions instead of requiring every reader to remember an environment variable.
    #[cfg(unix)]
    fn fs_honours_modes_at(base: &std::path::Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        let dir = base.join(format!("pr-mode-probe-{}", std::process::id()));
        if fs::create_dir_all(&dir).is_err() {
            return false;
        }
        let ok = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).is_ok()
            && fs::symlink_metadata(&dir)
                .map(|m| m.permissions().mode() & 0o777 == 0o700)
                .unwrap_or(false);
        let _ = fs::remove_dir_all(&dir);
        ok
    }

    #[cfg(unix)]
    fn fs_honours_modes() -> bool {
        fs_honours_modes_at(&std::env::temp_dir())
    }

    #[cfg(not(unix))]
    #[allow(dead_code)]
    fn fs_honours_modes() -> bool {
        false
    }

    struct Fixture(PathBuf);

    impl Fixture {
        fn new(name: &str) -> Self {
            let workspace_target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
            let configured =
                std::env::var_os("PHASEROOT_TEST_ROOT").map_or(workspace_target, PathBuf::from);
            // These tests assert permission bits; a filesystem that ignores chmod (9p/drvfs) makes
            // them meaningless, so fall back to the temp dir, which is native on such hosts.
            #[cfg(unix)]
            let root = if fs_honours_modes_at(&configured) {
                configured
            } else {
                std::env::temp_dir().join("phaseroot-module-tests")
            };
            #[cfg(not(unix))]
            let root = configured;
            let path = root.join(format!("module-compat-{name}-{}", std::process::id()));
            // A leftover directory from an interrupted run would make create_dir fail; the fixture
            // owns this path for the duration of one test.
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }

        fn module(&self, path: &str, manifest: &str) -> PathBuf {
            let path = self.0.join(path);
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("module.prop"), manifest).unwrap();
            path
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    const FIXTURE_SECRETS: Secrets = Secrets {
        entry_id: 0,
        fast_fail_key: 0,
        verify_key: [0; 32],
    };

    #[test]
    fn declares_module_type_and_requirements() {
        let l0 = parse_module_prop("id=demo\nrequires=", "demo", true).unwrap();
        assert_eq!(l0.kind, ModuleKind::L0);
        assert!(l0.requires.is_empty());
        assert!(l0.to_json().contains("\"type\":\"l0\",\"requires\":[]"));
        let l1 = parse_module_prop(
            "type=l1\nrequires=zygote-stage, native-inject",
            "demo",
            true,
        )
        .unwrap();
        assert_eq!(l1.kind, ModuleKind::L1);
        assert_eq!(l1.requires, ["zygote-stage", "native-inject"]);
        assert!(parse_module_prop("type=xyz", "demo", true).is_err());
        assert!(parse_module_prop("requires=unknown", "demo", true).is_err());
    }

    #[test]
    fn installed_module_directory_is_not_world_writable() {
        // `run_uninstall_hook` requires the module directory to be root-owned and not world-writable.
        // `create_dir` uses the process umask, which under a permissive parent becomes 0777 and breaks uninstall hooks.
        let fixture = Fixture::new("perm");
        let src = fixture.module("src/demo", "id=demo\nname=Demo\nversion=1\nentry=run.sh");
        fs::write(src.join("run.sh"), "#!/system/bin/sh\nexit 0\n").unwrap();
        let base = fixture.0.join("managed");
        fs::create_dir_all(&base).unwrap();
        install_module(&base, &src).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = base.join("demo");
            if fs_honours_modes() {
                let mode = fs::symlink_metadata(&dir).unwrap().permissions().mode() & 0o7777;
                assert_eq!(
                    mode & 0o022,
                    0,
                    "module dir must not be group/world writable"
                );
                let data = fs::symlink_metadata(dir.join("data")).unwrap();
                assert_eq!(data.permissions().mode() & 0o7777, 0o700);
            } else {
                eprintln!("skipped mode assertions: filesystem does not apply permission bits");
            }
        }
    }

    #[test]
    fn secontext_modules_are_available_since_r3() {
        // R3 delivered: `selinux-domain` is no longer a missing capability. L0 modules declaring `secontext` or
        // `requires=selinux-domain` must be available (gated by selftest).
        let declared =
            parse_module_prop("id=demo\nsecontext=u:r:keystore:s0", "demo", true).unwrap();
        assert_eq!(declared.unavailable_reason(), None);
        let requires = parse_module_prop("id=demo\nrequires=selinux-domain", "demo", true).unwrap();
        assert_eq!(requires.unavailable_reason(), None);
        // Undelivered capabilities must still be rejected.
        let inject = parse_module_prop("id=demo\nrequires=native-inject", "demo", true).unwrap();
        assert_eq!(inject.unavailable_reason(), Some("native-inject"));
        let zygote = parse_module_prop("id=demo\nrequires=zygote-stage", "demo", true).unwrap();
        assert_eq!(zygote.unavailable_reason(), Some("zygote-stage"));
        let l1 = parse_module_prop("id=demo\ntype=l1", "demo", true).unwrap();
        assert_eq!(l1.unavailable_reason(), Some("native-inject"));
    }

    #[test]
    fn module_credentials_never_request_the_kernel_sid() {
        // DESIGN §5: bit63 (KERNEL_SID) is opt-in and unused. `u:r:kernel:s0` fails the userspace
        // checks servicemanager makes on the caller SID, so a module that reaches framework
        // services (package, activity, keystore) must keep its own domain; trusted_avc only covers
        // kernel-side denials.
        use shared_abi::ioctl::MOD_PROC_KERNEL_SID;

        let plain = parse_module_prop("id=demo", "demo", true).unwrap();
        assert_eq!(mod_proc_arg(&plain), plain.caps & FULL_CAPS_MASK);
        let avc = parse_module_prop("id=demo\ntrusted_avc=true", "demo", true).unwrap();
        assert_eq!(
            mod_proc_arg(&avc),
            (avc.caps & FULL_CAPS_MASK) | MOD_PROC_TRUSTED_AVC
        );
        let domained = parse_module_prop(
            "id=demo\nsecontext=u:r:shell:s0\ntrusted_avc=true",
            "demo",
            true,
        )
        .unwrap();
        assert_eq!(mod_proc_arg(&domained) & MOD_PROC_KERNEL_SID, 0);
    }

    #[test]
    fn the_shipped_teesim_module_is_startable_without_a_selftest_gate() {
        // Inline manifest fixture for the TEESimulator-class PhaseRoot module contract.
        let raw = "id=teesim\nname=TEESimulator (PhaseRoot)\nversion=v4.0-77-83f75fc-pr1\nauthor=PhaseRoot\ntype=l0\nmode=daemon\nautostart=true\nstage=service\nentry=supervise.sh\ncaps=0x2800E6\ntrusted_avc=true\navc_allow=u:r:keystore:s0->u:object_r:adb_data_file:s0\nprovides=tee-attest,binder-proxy\nrestart=never\n";
        let mut meta = parse_module_prop(raw, "teesim", true).unwrap();
        meta.layout_requirement = None;

        assert_eq!(meta.id, "teesim");
        assert_eq!(meta.mode, ModuleMode::Daemon);
        assert_eq!(meta.stage, Some(BootStage::Service));
        assert!(meta.autostart);
        assert!(meta.trusted_avc);
        assert_eq!(meta.entry, "supervise.sh");
        assert!(meta.provides.iter().any(|c| c == "tee-attest"));
        assert!(meta.provides.iter().any(|c| c == "binder-proxy"));
        assert_ne!(meta.caps & (1 << 19), 0, "caps must include CAP_SYS_PTRACE");
        assert_eq!(meta.unavailable_reason(), None);
        assert!(!meta.needs_verification());
    }

    #[test]
    fn l0_install_accepts_trusted_avc_and_restores_permissions_and_replace() {
        let fixture = Fixture::new("l0-trusted-avc");
        let base = fixture.0.join("managed");
        let source = fixture.module(
            "source/teesim",
            "id=teesim\ntrusted_avc=true\nentry=supervise.sh\n",
        );
        fs::write(source.join("supervise.sh"), "#!/system/bin/sh\nexit 0\n").unwrap();
        fs::create_dir_all(source.join("bin")).unwrap();
        fs::write(source.join("bin/resetprop"), "#!/system/bin/sh\nexit 0\n").unwrap();
        fs::write(source.join("libdemo.so"), b"\x7fELF\x02\x01\x01\x00").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Simulate Java ZipFile extraction dropping +x bits.
            fs::set_permissions(
                source.join("supervise.sh"),
                fs::Permissions::from_mode(0o644),
            )
            .unwrap();
            fs::set_permissions(
                source.join("bin/resetprop"),
                fs::Permissions::from_mode(0o644),
            )
            .unwrap();
        }

        let installed = install_l0_module(&base, &source).unwrap();
        assert!(installed.trusted_avc);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let entry_mode = fs::metadata(base.join("teesim/supervise.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let bin_mode = fs::metadata(base.join("teesim/bin/resetprop"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let so_mode = fs::metadata(base.join("teesim/libdemo.so"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(entry_mode, 0o755);
            assert_eq!(bin_mode, 0o755);
            assert_eq!(so_mode, 0o644);
        }
        // Preserve runtime data/ across in-place replacement upgrade.
        fs::write(base.join("teesim/data/keep.txt"), "persisted").unwrap();
        let installed2 = install_module_with_replace(&base, &source, true, true).unwrap();
        assert_eq!(installed2.id, "teesim");
        assert_eq!(
            fs::read(base.join("teesim/data/keep.txt")).unwrap(),
            b"persisted"
        );
        assert!(!base.join("teesim/.pr-installing").exists());
    }

    #[test]
    fn boot_stage_marker_only_skips_succeeded() {
        assert!(!boot_stage_marker_should_retry(Some("succeeded")));
        assert!(!boot_stage_marker_should_retry(Some(" succeeded\n")));
        assert!(boot_stage_marker_should_retry(Some("started")));
        assert!(boot_stage_marker_should_retry(Some("failed not_running")));
        assert!(boot_stage_marker_should_retry(Some(
            "failed daemon: daemon exited immediately"
        )));
        assert!(boot_stage_marker_should_retry(Some("failed rc=1")));
        assert!(boot_stage_marker_should_retry(Some("")));
        assert!(boot_stage_marker_should_retry(None));
    }

    #[cfg(unix)]
    #[test]
    fn unsupported_modules_are_rejected_before_execution() {
        let fixture = Fixture::new("unsupported");
        let module = fixture.module("managed/demo", "id=demo\nrequires=zygote-stage");
        fs::write(module.join("service.sh"), "exit 99\n").unwrap();
        let base = module.parent().unwrap();
        let json = list_modules(base).unwrap()[0].to_json();
        assert!(json.contains("\"enabled\":false"));
        assert!(json.contains("\"unavailable\":true"));
        assert_eq!(
            run_module(&FIXTURE_SECRETS, base, "demo").unwrap_err(),
            "unsupported requirement: zygote-stage"
        );
        assert_eq!(
            run_boot_stage(&FIXTURE_SECRETS, base, BootStage::Service).unwrap(),
            [("demo".into(), 1)]
        );
        assert!(!module.join("run").exists());
    }

    #[cfg(unix)]
    #[test]
    fn foreign_modules_are_inventory_only() {
        let fixture = Fixture::new("inventory");
        let module = fixture.module("foreign/demo", "id=demo\nname=Demo\nversion=2");
        fs::create_dir(module.join("zygisk")).unwrap();
        fs::write(module.join("service.sh"), "exit 99\n").unwrap();
        fs::write(module.join("disable"), "").unwrap();
        let managed = fixture.0.join("managed");
        let report = list_foreign_modules(&[module.parent().unwrap(), &managed]).unwrap();
        assert_eq!(report.len(), 1);
        assert_eq!(report[0].compat, "requires-injector");
        assert_eq!(report[0].source, "foreign");
        assert!(!report[0].enabled);
        assert!(report[0].has_zygisk_dir);
        assert!(
            run_boot_stage(&FIXTURE_SECRETS, &managed, BootStage::Service)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            run_boot_stage(
                &FIXTURE_SECRETS,
                Path::new(FOREIGN_MODULES_DIR),
                BootStage::Service
            )
            .unwrap_err(),
            "foreign modules are inventory-only"
        );
    }

    #[test]
    fn installed_native_layout_stays_unavailable_and_data_is_reserved() {
        let fixture = Fixture::new("install");
        let source = fixture.module("source/demo", "id=demo");
        fs::create_dir(source.join("zygisk")).unwrap();
        let base = fixture.0.join("managed");
        let module = install_module(&base, &source).unwrap();
        assert_eq!(module.unavailable_reason(), Some("native-inject"));
        let data = base.join("demo/data");
        assert!(data.is_dir());
        assert!(validate_module_data(&base.join("demo")).is_ok());
        let other = fixture.module("source/other", "id=other");
        fs::create_dir(other.join("data")).unwrap();
        assert!(install_module(&base, &other).is_err());
        assert!(!base.join("other").exists());
    }

    #[test]
    fn l0_install_validates_before_publishing_module() {
        let fixture = Fixture::new("l0-install");
        let base = fixture.0.join("managed");
        let source = fixture.module("source/demo", "id=demo\n");
        assert!(install_l0_module(&base, &source)
            .unwrap_err()
            .contains("valid L0 shell entry"));
        assert!(!base.join("demo").exists());
        fs::write(source.join("service.sh"), "exit 0\n").unwrap();
        fs::write(source.join("customize.sh"), "exit 1\n").unwrap();
        assert!(install_l0_module(&base, &source)
            .unwrap_err()
            .contains("native-inject"));
        fs::remove_file(source.join("customize.sh")).unwrap();
        let installed = install_l0_module(&base, &source).unwrap();
        assert_eq!(installed.entry, "service.sh");
        assert_eq!(list_modules(&base).unwrap(), [installed]);
        assert!(install_l0_module(&base, &source).is_err());
        assert_eq!(fs::read(base.join("demo/service.sh")).unwrap(), b"exit 0\n");
        assert!(!base.join("demo/.pr-installing").exists());
    }

    #[test]
    fn module_env_drops_loader_and_interpreter_hooks() {
        let mut c = std::process::Command::new("/bin/sh");
        super::configure_mod_env(&mut c, std::path::Path::new("/tmp/mod"));
        let removed: Vec<String> = c
            .get_envs()
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        for hook in ["LD_PRELOAD", "LD_LIBRARY_PATH", "BASH_ENV", "PYTHONPATH"] {
            assert!(
                removed.iter().any(|k| k == hook),
                "missing {hook}: {removed:?}"
            );
        }
        // The explicit module variables must still be present.
        let set: Vec<String> = c
            .get_envs()
            .filter(|(_, v)| v.is_some())
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        assert!(set.iter().any(|k| k == "MODDIR"), "{set:?}");
    }

    #[cfg(unix)]
    #[test]
    fn installed_tree_is_never_group_or_world_writable() {
        if !fs_honours_modes() {
            eprintln!("skipped mode assertion: filesystem does not apply permission bits");
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let fixture = Fixture::new("mode-tighten");
        let source = fixture.module("source/demo", "id=demo");
        // A hostile source: a writable script and a writable subdirectory.
        std::fs::create_dir_all(source.join("scripts")).unwrap();
        std::fs::write(source.join("scripts/helper.sh"), "#!/system/bin/sh\n").unwrap();
        std::fs::set_permissions(
            source.join("scripts/helper.sh"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        std::fs::set_permissions(
            source.join("scripts"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        let base = fixture.0.join("managed");
        std::fs::create_dir_all(&base).unwrap();
        install_module(&base, &source).unwrap();
        let helper = base.join("demo/scripts/helper.sh");
        let dir = base.join("demo/scripts");
        assert_eq!(
            std::fs::metadata(&helper).unwrap().permissions().mode() & 0o022,
            0,
            "installed file must not be group/world writable"
        );
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o022,
            0,
            "installed dir must not be group/world writable"
        );
    }

    #[test]
    fn installed_script_reads_relative_files_from_its_module_dir() {
        let shell = match std::env::var_os("PHASEROOT_TEST_SHELL") {
            Some(shell) => shell,
            None if cfg!(unix) => "/bin/sh".into(),
            None => return,
        };
        let fixture = Fixture::new("cwd");
        let source = fixture.module("source/demo", "id=demo\nentry=run.sh");
        fs::write(source.join("input.txt"), "relative input\n").unwrap();
        fs::write(
            source.join("run.sh"),
            "set -eu\ncat ./input.txt > ./result.txt\n",
        )
        .unwrap();
        let base = fixture.0.join("managed");
        install_module(&base, &source).unwrap();
        let module = absolute_module_dir(&base, "demo").unwrap();
        let mut command = Command::new(shell);
        // The shell resolves the script and its input relative to the configured directory.
        command.arg("./run.sh");
        configure_mod_env(&mut command, &module);
        let result = command.output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            fs::read(module.join("result.txt")).unwrap(),
            b"relative input\n"
        );
        assert!(!source.join("result.txt").exists());
        println!("installed entry wrote result.txt containing: relative input");
    }

    #[test]
    fn uninstall_hook_runs_before_removing_disabled_module() {
        let shell = match std::env::var_os("PHASEROOT_TEST_SHELL") {
            Some(shell) => shell,
            None if cfg!(unix) => "/bin/sh".into(),
            None => return,
        };
        let fixture = Fixture::new("uninstall-shell");
        let source = fixture.module("source/demo", "id=demo\n");
        let base = fixture.0.join("managed");
        fs::write(
            source.join("uninstall.sh"),
            "set -eu\ntest -f ./module.prop\ntest -n \"$PHASEROOT_MODULE_DATA\"\nprintf cleaned > ../../uninstall-result\n",
        )
        .unwrap();
        install_module(&base, &source).unwrap();
        set_module_enabled(&base, "demo", false).unwrap();
        remove_module_with(&base, "demo", |dir, script, meta| {
            assert_eq!(script, dir.join("uninstall.sh"));
            assert_eq!(meta.id, "demo");
            assert!(list_modules(&base).unwrap().is_empty());
            let mut command = Command::new(shell);
            command.arg("./uninstall.sh");
            configure_mod_env(&mut command, dir);
            let result = command.output().unwrap();
            assert!(result.status.success(), "{:?}", result);
            Ok(UninstallExit::Exited(0))
        })
        .unwrap();
        assert_eq!(
            fs::read(fixture.0.join("uninstall-result")).unwrap(),
            b"cleaned"
        );
        assert!(!base.join("demo").exists());
    }

    #[test]
    fn uninstall_failure_keeps_module_available_for_retry() {
        let fixture = Fixture::new("uninstall-failure");
        let module = fixture.module("managed/demo", "id=demo\n");
        fs::write(module.join("uninstall.sh"), "exit 9\n").unwrap();
        let base = module.parent().unwrap();
        assert!(remove_module(None, base, "demo")
            .unwrap_err()
            .contains("credentials"));
        for exit in [UninstallExit::Exited(9), UninstallExit::TimedOut] {
            let diagnostic = exit.to_string();
            assert!(remove_module_with(base, "demo", |_, _, _| Ok(exit))
                .unwrap_err()
                .contains(&diagnostic));
            assert_eq!(list_modules(base).unwrap()[0].id, "demo");
            assert!(!module.join(".pr-removing").exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn post_fs_data_retains_module_when_deferred_hook_cannot_start() {
        let fixture = Fixture::new("deferred-uninstall");
        let blocked = fixture.module("managed/blocked", "id=blocked\n");
        fs::write(blocked.join("uninstall.sh"), "exit 0\n").unwrap();
        // A private-data validation error occurs before the hook can start.
        fs::write(blocked.join("data"), "not a directory\n").unwrap();
        fs::write(blocked.join("remove"), "").unwrap();
        let plain = fixture.module("managed/plain", "id=plain\n");
        fs::write(plain.join("remove"), "").unwrap();
        let base = blocked.parent().unwrap();
        assert_eq!(
            run_boot_stage(&FIXTURE_SECRETS, base, BootStage::PostFsData).unwrap(),
            [("blocked".into(), 1), ("plain".into(), 0)]
        );
        assert!(blocked.join("remove").is_file());
        assert!(blocked.join("uninstall.sh").is_file());
        assert!(!blocked.join(".pr-removing").exists());
        assert!(!plain.exists());
        assert!(list_modules(base).unwrap().is_empty());
    }

    #[test]
    fn uninstall_preserves_module_with_invalid_manifest() {
        let fixture = Fixture::new("uninstall-invalid-manifest");
        let module = fixture.module("managed/demo", "id=other\n");
        let script = module.join("uninstall.sh");
        fs::write(&script, "exit 0\n").unwrap();
        let err = remove_module(None, module.parent().unwrap(), "demo").unwrap_err();
        assert!(err.contains("manifest id differs from directory"), "{err}");
        assert!(script.is_file());
        assert!(!module.join(".pr-removing").exists());
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_preserves_module_with_linked_hook() {
        let fixture = Fixture::new("uninstall-linked-hook");
        let module = fixture.module("managed/demo", "id=demo\n");
        let original = fixture.0.join("source.sh");
        fs::write(&original, "exit 0\n").unwrap();
        let hook = module.join("uninstall.sh");
        fs::hard_link(&original, &hook).unwrap();
        let err = remove_module(None, module.parent().unwrap(), "demo").unwrap_err();
        assert!(err.contains("other hard links"), "{err}");
        assert!(hook.is_file());
        fs::remove_file(&hook).unwrap();
        std::os::unix::fs::symlink(&original, &hook).unwrap();
        let err = remove_module(None, module.parent().unwrap(), "demo").unwrap_err();
        assert!(err.contains("invalid hook or manifest path"), "{err}");
        assert!(hook.is_symlink());
        assert!(original.is_file());
        assert!(!module.join(".pr-removing").exists());
    }

    #[test]
    fn uninstall_skips_unavailable_and_foreign_hooks() {
        let fixture = Fixture::new("uninstall-unavailable");
        let module = fixture.module("managed/demo", "id=demo\ntype=l1\n");
        fs::write(module.join("uninstall.sh"), "exit 91\n").unwrap();
        remove_module_with(module.parent().unwrap(), "demo", |_, _, _| {
            panic!("unavailable hook executed")
        })
        .unwrap();
        assert!(!module.exists());
        assert_eq!(
            remove_module_with(Path::new(FOREIGN_MODULES_DIR), "demo", |_, _, _| {
                panic!("foreign hook executed")
            })
            .unwrap_err(),
            "foreign modules are inventory-only"
        );
    }

    #[cfg(all(unix, target_arch = "aarch64"))]
    #[test]
    #[allow(
        clippy::zombie_processes,
        reason = "wait_for_uninstall_hook reaps the child via wait4"
    )]
    fn uninstall_wait_reports_real_exit_and_kills_timed_out_process_group() {
        use std::os::unix::process::CommandExt;
        use std::time::Instant;

        let shell = std::env::var_os("PHASEROOT_TEST_SHELL").unwrap_or_else(|| "/bin/sh".into());
        let spawn = |script| {
            Command::new(&shell)
                .args(["-c", script])
                .process_group(0)
                .spawn()
                .unwrap()
        };
        let child = spawn("exit 9");
        assert_eq!(
            wait_for_uninstall_hook(child.id() as isize, Duration::from_secs(5)),
            Ok(UninstallExit::Exited(9))
        );

        let started = Instant::now();
        let child = spawn("exec sleep 30");
        let pid = child.id() as isize;
        assert_eq!(
            wait_for_uninstall_hook(pid, Duration::from_millis(250)),
            Ok(UninstallExit::TimedOut)
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(
            unsafe { raw_syscall6(SYS_KILL, (-pid) as usize, 0, 0, 0, 0, 0) },
            -3,
            "timed-out process group should no longer exist"
        );
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_preserves_files_on_private_data_validation_failure() {
        let fixture = Fixture::new("uninstall-private-data");
        let module = fixture.module("managed/demo", "id=demo\n");
        let base = module.parent().unwrap();
        fs::write(module.join("uninstall.sh"), "exit 0\n").unwrap();
        create_module_data(&module).unwrap();
        let token = module.join("data/admin.token");
        fs::write(&token, "fixture\n").unwrap();
        fs::set_permissions(&token, fs::Permissions::from_mode(0o644)).unwrap();
        let result = remove_module_with(base, "demo", |_, _, _| {
            panic!("hook executed with an invalid token")
        });
        assert!(result.unwrap_err().contains("invalid admin.token"));
        assert!(token.is_file());
        assert!(!module.join(".pr-removing").exists());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_nonprivate_token_before_execution() {
        let fixture = Fixture::new("permissions");
        let source = fixture.module("source/demo", "id=demo");
        let base = fixture.0.join("managed");
        install_module(&base, &source).unwrap();
        let data = base.join("demo/data");
        if fs_honours_modes() {
            assert_eq!(
                data.metadata().unwrap().permissions().mode() & 0o7777,
                0o700
            );
        } else {
            eprintln!("skipped mode assertion: filesystem does not apply permission bits");
        }
        let token = data.join("admin.token");
        fs::write(&token, "fixture\n").unwrap();
        fs::set_permissions(&token, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(run_module(&FIXTURE_SECRETS, &base, "demo")
            .unwrap_err()
            .contains("invalid admin.token"));
        fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(validate_module_data(&base.join("demo")).is_ok());
    }

    #[test]
    fn l1_injection_declaration_is_parsed_and_validated() {
        let ok = parse_module_prop(
            "id=demo\ntype=l1\ninject.stage=zygote\ninject.entry=libdemo.so\ninject.abi=arm64-v8a\ninject.scope=com.example.a,all",
            "demo",
            true,
        )
        .unwrap();
        assert_eq!(ok.inject_stage.as_deref(), Some("zygote"));
        assert_eq!(ok.inject_entry.as_deref(), Some("libdemo.so"));
        assert_eq!(ok.inject_abi.as_deref(), Some("arm64-v8a"));
        assert_eq!(ok.inject_scope, ["com.example.a", "all"]);
        let json = ok.to_json();
        assert!(json.contains("\"abi\":2"));
        assert!(json.contains("\"inject\":{\"stage\":\"zygote\""));
        assert!(parse_module_prop(
            "id=demo\ninject.stage=zygote\ninject.entry=libdemo.so",
            "demo",
            true,
        )
        .is_err());
        assert!(parse_module_prop("id=demo\ntype=l1\ninject.stage=zygote", "demo", true).is_err());
        assert!(parse_module_prop(
            "id=demo\ntype=l1\ninject.stage=boot\ninject.entry=libdemo.so",
            "demo",
            true,
        )
        .is_err());
        assert!(parse_module_prop(
            "id=demo\ntype=l1\ninject.stage=zygote\ninject.entry=../libdemo.so",
            "demo",
            true,
        )
        .is_err());
        assert!(parse_module_prop(
            "id=demo\ntype=l1\ninject.stage=zygote\ninject.entry=libdemo.so\ninject.abi=mips",
            "demo",
            true,
        )
        .is_err());
    }

    #[test]
    fn capability_table_reports_status() {
        assert_eq!(capability_status("selinux-domain"), Some("provided"));
        assert_eq!(capability_status("native-inject"), Some("declared"));
        assert_eq!(capability_status("zygote-stage"), Some("declared"));
        assert_eq!(capability_status("nope"), None);
        let m = parse_module_prop("id=demo\nrequires=zygote-stage", "demo", true).unwrap();
        assert_eq!(m.unavailable_reason(), Some("zygote-stage"));
        let ok = parse_module_prop("id=demo\nrequires=selinux-domain", "demo", true).unwrap();
        assert_eq!(ok.unavailable_reason(), None);
    }

    #[test]
    fn undeclared_inject_serializes_as_null_with_state() {
        let m = parse_module_prop("id=demo\ntype=l1", "demo", true).unwrap();
        let json = m.to_json();
        assert!(json.contains("\"inject_state\":\"undeclared\""));
        assert!(json.contains("\"inject\":null"));
        let declared = parse_module_prop(
            "id=demo\ntype=l1\ninject.stage=app\ninject.entry=libdemo.so",
            "demo",
            true,
        )
        .unwrap();
        let json = declared.to_json();
        assert!(json.contains("\"inject_state\":\"declared\""));
        assert!(json.contains("\"inject\":{\"stage\":\"app\""));
    }

    #[test]
    fn manifest_contract_rejects_ambiguous_input() {
        // Always reject duplicate keys (no last-wins or accumulation)
        assert!(parse_module_prop("id=demo\nid=demo2", "demo", true).is_err());
        assert!(parse_module_prop(
            "id=demo\ntype=l1\ninject.stage=app\ninject.stage=zygote\ninject.entry=libdemo.so",
            "demo",
            true,
        )
        .is_err());
        // Reject unknown inject fields
        assert!(parse_module_prop("id=demo\ninject.target=zygote", "demo", true).is_err());
        // Empty fields still participate in cross-type and pairing validation
        assert!(parse_module_prop("id=demo\ninject.stage=", "demo", true).is_err());
        assert!(parse_module_prop(
            "id=demo\ntype=l1\ninject.stage=app\ninject.entry=",
            "demo",
            true,
        )
        .is_err());
        // Specifying only ABI or only scope counts as a partial declaration
        assert!(
            parse_module_prop("id=demo\ntype=l1\ninject.abi=arm64-v8a", "demo", true,).is_err()
        );
        assert!(parse_module_prop("id=demo\ntype=l1\ninject.scope=all", "demo", true).is_err());
    }

    /// Minimal JSON field extractor: only for structural assertions, with no extra dependencies.
    fn json_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
        let needle = format!("\"{key}\":");
        let start = json.find(&needle)? + needle.len();
        let rest = &json[start..];
        if let Some(stripped) = rest.strip_prefix('"') {
            let end = stripped.find('"')?;
            Some(&stripped[..end])
        } else {
            let end = rest.find([',', '}']).unwrap_or(rest.len());
            Some(rest[..end].trim())
        }
    }

    #[test]
    fn manifest_json_structure_is_asserted_by_field() {
        let declared = parse_module_prop(
            "id=demo\ntype=l1\ninject.stage=app\ninject.entry=libdemo.so\ninject.abi=arm64-v8a\ninject.scope=all",
            "demo",
            true,
        )
        .unwrap();
        let json = declared.to_json();
        // Field-level assertions on type, state, and nested structure rather than raw substring checks.
        assert_eq!(json_field(&json, "id"), Some("demo"));
        assert_eq!(json_field(&json, "type"), Some("l1"));
        assert_eq!(json_field(&json, "abi"), Some("2"));
        assert_eq!(json_field(&json, "inject_state"), Some("declared"));
        assert_eq!(json_field(&json, "needs_verification"), Some("false"));
        assert_eq!(json_field(&json, "unavailable"), Some("true"));
        assert_eq!(
            json_field(&json, "unsupported_requirement"),
            Some("native-inject")
        );
        let undeclared = parse_module_prop("id=demo", "demo", true)
            .unwrap()
            .to_json();
        assert_eq!(json_field(&undeclared, "inject_state"), Some("undeclared"));
        assert_eq!(json_field(&undeclared, "inject"), Some("null"));
        assert_eq!(json_field(&undeclared, "unavailable"), Some("false"));
    }

    #[test]
    fn manifest_syntax_edges_are_rejected() {
        // Non-comment, non-empty line missing '=' -> reject (no longer silently skipped).
        assert!(parse_module_prop("id=demo\nbroken-line", "demo", true).is_err());
        // Reject empty key
        assert!(parse_module_prop("=value", "demo", true).is_err());
        // Comments and blank lines are valid
        assert!(parse_module_prop("# comment\n\nid=demo", "demo", true).is_ok());
    }

    #[test]
    fn accepts_zygisk_and_lsposed_declarations() {
        let zygisk = parse_module_prop(
            "id=zy\ntype=l1\ninject.stage=zygote\ninject.entry=libzy.so\ninject.abi=arm64-v8a\ninject.loader=zygisk\ninject.target=zygote\nrequires=zygisk-loader,system-mount",
            "zy",
            true,
        )
        .unwrap();
        assert_eq!(zygisk.inject_loader.as_deref(), Some("zygisk"));
        assert_eq!(zygisk.inject_target.as_deref(), Some("zygote"));
        assert!(zygisk.requires.iter().any(|r| r == "zygisk-loader"));
        let json = zygisk.to_json();
        assert!(json.contains("\"loader\":\"zygisk\""));
        assert!(json.contains("\"target\":\"zygote\""));

        let lsp = parse_module_prop(
            "id=lp\ntype=l1\ninject.stage=app\ninject.entry=liblp.so\ninject.loader=lsposed\ninject.target=all\nrequires=lsposed-hook,hook-scope",
            "lp",
            true,
        )
        .unwrap();
        assert_eq!(lsp.inject_loader.as_deref(), Some("lsposed"));
    }

    #[test]
    fn rejects_unknown_loader_and_target() {
        assert!(parse_module_prop(
            "id=bad\ntype=l1\ninject.stage=app\ninject.entry=lib.so\ninject.loader=magisk",
            "bad",
            true
        )
        .is_err());
        assert!(parse_module_prop(
            "id=bad2\ntype=l1\ninject.stage=app\ninject.entry=lib.so\ninject.target=kernel",
            "bad2",
            true
        )
        .is_err());
    }

    #[test]
    fn zygisk_module_is_declared_but_blocked() {
        let meta = parse_module_prop(
        "id=zy_test\ntype=l1\ninject.stage=zygote\ninject.entry=libzy.so\ninject.abi=arm64-v8a\ninject.loader=zygisk\ninject.target=zygote\nrequires=zygisk-loader,system-mount",
        "zy_test",
        true,
    )
    .unwrap();
        // Interface declared, runtime not yet implemented -> must be marked unavailable with the first missing capability as reason.
        assert_eq!(meta.unavailable_reason(), Some("zygisk-loader"));
        // Unavailable modules do not enter the "needs verification" set (avoid misleading users into running selftest).
        assert!(!meta.needs_verification());
        assert!(meta
            .to_json()
            .contains("\"unsupported_requirement\":\"zygisk-loader\""));
    }

    #[test]
    fn tee_module_reports_binder_proxy_when_that_is_missing_first() {
        let meta = parse_module_prop(
            "id=tee_test\ntype=l0\nentry=run.sh\nrequires=binder-proxy,tee-attest",
            "tee_test",
            true,
        )
        .unwrap();
        assert_eq!(meta.unavailable_reason(), Some("binder-proxy"));
    }

    #[test]
    fn tee_and_binder_capabilities_are_declared_not_provided() {
        assert_eq!(capability_status("tee-attest"), Some("declared"));
        assert_eq!(capability_status("binder-proxy"), Some("declared"));
        assert_eq!(capability_status("selinux-domain"), Some("provided"));
    }

    /// A daemon record without its starttime cannot prove identity, so the runtime must report
    /// "unknown" (keep the record) instead of "exited". That invariant is why `start_daemon` treats a
    /// failed pid/starttime write as a failed start instead of ignoring it.
    #[test]
    fn missing_starttime_is_unknown_not_exited() {
        let dir = std::env::temp_dir().join(format!("pr-mod-runtime-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let module = dir.join("demo");
        fs::create_dir_all(module.join("run")).unwrap();
        fs::write(module.join("module.prop"), "id=demo\nname=demo\n").unwrap();
        // A pid that certainly exists (this process), but no recorded starttime.
        fs::write(module.join("run/pid"), format!("{}\n", std::process::id())).unwrap();
        let rt = module_runtime(&dir, "demo");
        assert!(!rt.running, "unproven identity is not \"running\"");
        assert!(rt.unknown, "unproven identity must stay unknown");
        assert_eq!(rt.pid, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dead_pid_with_starttime_is_exited_not_unknown() {
        if !Path::new("/proc/self/stat").is_file() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("pr-mod-runtime-dead-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let module = dir.join("demo");
        fs::create_dir_all(module.join("run")).unwrap();
        fs::write(module.join("module.prop"), "id=demo\nname=demo\n").unwrap();
        fs::write(module.join("run/pid"), "4194300\n").unwrap();
        fs::write(module.join("run/starttime"), "7894245\n").unwrap();
        let rt = module_runtime(&dir, "demo");
        assert!(!rt.running);
        assert!(
            !rt.unknown,
            "gone process with recorded starttime must not be unknown"
        );
        assert_eq!(rt.pid, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn avc_allow_manifest_parses_and_validates() {
        let meta = parse_module_prop(
            "id=teesim\navc_allow=u:r:keystore:s0->u:object_r:adb_data_file:s0, u:r:keystore:s0->u:object_r:shell_data_file:s0",
            "teesim",
            true,
        )
        .unwrap();
        assert_eq!(
            meta.avc_allow,
            vec![
                (
                    "u:r:keystore:s0".to_string(),
                    "u:object_r:adb_data_file:s0".to_string()
                ),
                (
                    "u:r:keystore:s0".to_string(),
                    "u:object_r:shell_data_file:s0".to_string()
                ),
            ]
        );
        assert!(meta
            .to_json()
            .contains("\"avc_allow\":[\"u:r:keystore:s0->u:object_r:adb_data_file:s0\""));
        assert!(parse_module_prop("id=bad\navc_allow=u:r:keystore:s0", "bad", true).is_err());
        assert!(parse_module_prop("id=bad\navc_allow=bad->u:r:keystore:s0", "bad", true).is_err());
    }

    #[test]
    fn observable_surfaces_are_restricted_to_private_and_tee_channels() {
        let ok = parse_module_prop(
            "id=demo\nobservable_surfaces=module-private,tee-attestation",
            "demo",
            true,
        )
        .unwrap();
        assert_eq!(
            ok.observable_surfaces,
            ["module-private", "tee-attestation"]
        );
        assert!(ok
            .to_json()
            .contains("\"observable_surfaces\":[\"module-private\",\"tee-attestation\"]"));
        for forbidden in [
            "system-tools",
            "kgsl-capability",
            "package-visibility",
            "global-props",
            "public-path",
            "public-socket",
            "PATH",
        ] {
            let err = parse_module_prop(
                &format!("id=demo\nobservable_surfaces={forbidden}"),
                "demo",
                true,
            )
            .expect_err("PASS_THROUGH surface must be rejected");
            assert!(err.contains("observable surface"), "{err}");
        }
    }

    #[test]
    fn update_json_and_version_code_are_optional_and_validated() {
        let plain = parse_module_prop("id=foo\nname=Foo\nversion=1.0.0\n", "foo", true).unwrap();
        assert_eq!(plain.version_code, None);
        assert_eq!(plain.update_json, None);
        assert!(plain.to_json().contains("\"version_code\":null"));
        assert!(plain.to_json().contains("\"update_json\":null"));

        let with_update = parse_module_prop(
            "id=phasetee\nname=PhaseTEE\nversion=1.0.1\nversionCode=101\nupdateJson=https://raw.githubusercontent.com/basic409/PhaseTEE/main/update.json\n",
            "phasetee",
            true,
        )
        .unwrap();
        assert_eq!(with_update.version_code, Some(101));
        assert_eq!(
            with_update.update_json.as_deref(),
            Some("https://raw.githubusercontent.com/basic409/PhaseTEE/main/update.json")
        );
        let json = with_update.to_json();
        assert!(json.contains("\"version_code\":101"));
        assert!(json.contains(
            "\"update_json\":\"https://raw.githubusercontent.com/basic409/PhaseTEE/main/update.json\""
        ));

        assert!(
            parse_module_prop("id=bad\nupdateJson=ftp://example.com/u.json\n", "bad", true)
                .is_err()
        );
        assert!(
            parse_module_prop("id=bad\nupdateJson=https://example.com/a b\n", "bad", true).is_err()
        );
        assert!(parse_module_prop("id=bad\nversionCode=abc\n", "bad", true).is_err());
    }

    #[test]
    fn write_avc_allow_file_filters_enabled_modules() {
        let root = std::env::temp_dir().join(format!("pr-avc-allow-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mods = root.join("modules");
        let m1 = mods.join("m1");
        let m2 = mods.join("m2");
        fs::create_dir_all(&m1).unwrap();
        fs::create_dir_all(&m2).unwrap();
        fs::write(
            m1.join("module.prop"),
            "id=m1\nname=m1\navc_allow=u:r:keystore:s0->u:object_r:adb_data_file:s0\n",
        )
        .unwrap();
        fs::write(
            m2.join("module.prop"),
            "id=m2\nname=m2\navc_allow=u:r:system_server:s0->u:object_r:adb_data_file:s0\n",
        )
        .unwrap();
        fs::write(m2.join("disable"), "").unwrap();

        let n = write_avc_allow_file(&mods, &root).unwrap();
        assert_eq!(n, 1);
        let written = fs::read_to_string(root.join("avc.allow")).unwrap();
        assert_eq!(written, "u:r:keystore:s0 u:object_r:adb_data_file:s0\n");

        // Disabling all modules leaves avc.allow empty so kernel reloads 0 rules.
        fs::write(m1.join("disable"), "").unwrap();
        let n2 = write_avc_allow_file(&mods, &root).unwrap();
        assert_eq!(n2, 0);
        assert_eq!(fs::read_to_string(root.join("avc.allow")).unwrap(), "");
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn android_user0_prefix_normalization_is_conservative() {
        // Non-Android and arbitrary paths must remain untouched so symlink checks still reject them.
        assert_eq!(
            normalize_android_user0_prefix(Path::new("/tmp/cache/webui/mod")),
            PathBuf::from("/tmp/cache/webui/mod")
        );
        assert_eq!(
            normalize_android_user0_prefix(Path::new("/data/user/10/pkg/cache")),
            PathBuf::from("/data/user/10/pkg/cache")
        );
        assert_eq!(
            normalize_android_user0_prefix(Path::new("/data/user/0")),
            PathBuf::from("/data/user/0")
        );
    }
}
