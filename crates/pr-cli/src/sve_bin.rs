// SPDX-License-Identifier: GPL-2.0-only
//! `pr-sve`: the emulation entry served at the su path and confined observation CLIs to **unauthorized** subjects.
//!
//! Contract (see docs/DESIGN-emulation.md):
//!
//! * **no privilege** - it runs with the caller's own credentials, holds no key material, and never
//!   touches the kernel channel, so a subject cannot trade the emulation for anything real;
//! * **no real interaction** - it cannot read the management tree, open a session, or change policy;
//! * **plausible view** - identity, window/layer/process, and direct CLI probes are answered inside
//!   an isolated normal stock Android environment (zero parasitic overlays/layers/processes leaked);
//! * **auditable** - the authoritative record of every probe is the kernel line the redirect emits
//!   (this binary is unprivileged and must not be trusted to persist anything).

#![deny(missing_docs)]

use std::process::{Command, ExitCode};

/// Version line, identical to the real entry: a subject that probes the version must not be able to
/// tell the two apart.
const VERSION_LINE: &str = "SU:OK";

/// Optional shim directory, installed next to the emulation entry by the operator.
const SHIM_DIR: &str = "/data/local/tmp/.pr_sve_shim";

/// Best-effort secondary log.
const LOG_PATH: &str = "/data/local/tmp/.pr_sve.log";

/// Dynamic device metadata captured at `prctl sve install` time (zero OEM hardcoding).
#[derive(Debug, Clone)]
struct SysEnv {
    width: u32,
    height: u32,
    density: u32,
    sysui_uid: u32,
    ime_pkg: String,
    ime_uid: u32,
    launcher_pkg: String,
    launcher_uid: u32,
}

/// Reads the persisted `<SHIM_DIR>/.sysenv` (falling back to `.display` and generic AOSP defaults).
fn read_sysenv() -> SysEnv {
    let (dw, dh) = read_display_size();
    let mut env = SysEnv {
        width: dw,
        height: dh,
        density: 420,
        sysui_uid: 1000,
        ime_pkg: "com.android.inputmethod.latin".to_string(),
        ime_uid: 1000,
        launcher_pkg: "com.android.launcher3".to_string(),
        launcher_uid: 1000,
    };
    if let Ok(raw) = std::fs::read_to_string(format!("{SHIM_DIR}/.sysenv")) {
        for line in raw.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let v = v.trim();
            match k.trim() {
                "display" => {
                    if let Some((ws, hs)) = v.split_once(['x', 'X']) {
                        if let (Ok(w), Ok(h)) = (ws.parse::<u32>(), hs.parse::<u32>()) {
                            if (240..=8192).contains(&w) && (240..=8192).contains(&h) {
                                env.width = w;
                                env.height = h;
                            }
                        }
                    }
                }
                "density" => {
                    if let Ok(d) = v.parse::<u32>() {
                        if (120..=960).contains(&d) {
                            env.density = d;
                        }
                    }
                }
                "sysui_uid" => {
                    if let Ok(u) = v.parse::<u32>() {
                        env.sysui_uid = u;
                    }
                }
                "ime_pkg" if !v.is_empty() => env.ime_pkg = v.to_string(),
                "ime_uid" => {
                    if let Ok(u) = v.parse::<u32>() {
                        env.ime_uid = u;
                    }
                }
                "launcher_pkg" if !v.is_empty() => env.launcher_pkg = v.to_string(),
                "launcher_uid" => {
                    if let Ok(u) = v.parse::<u32>() {
                        env.launcher_uid = u;
                    }
                }
                _ => {}
            }
        }
    }
    env
}

/// Reads the caller uid without a libc dependency.
fn caller_uid() -> String {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|t| {
            t.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1).map(str::to_string))
        })
        .unwrap_or_else(|| "?".to_string())
}

/// Returns true when `name` is empty or names a shell/`su`/emulation wrapper rather than the caller app.
fn is_wrapper_comm(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.ends_with("/.pr_sve")
        || trimmed.ends_with("/pr-sve")
        || trimmed.ends_with("/su")
        || trimmed.ends_with("/sh")
    {
        return true;
    }
    let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
    matches!(
        base,
        "su" | "sh"
            | "mksh"
            | "toybox"
            | "busybox"
            | ".pr_sve"
            | "pr-sve"
            | "dumpsys"
            | "screencap"
            | "ps"
            | "pm"
            | "wm"
            | "cmd"
            | "service"
            | "settings"
            | "getprop"
            | "id"
            | "whoami"
            | "groups"
    )
}

/// Reads the first NUL-terminated argv entry from `/proc/<pid>/cmdline`.
fn read_proc_comm(pid: u32) -> Option<String> {
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let end = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
    let s = std::str::from_utf8(&bytes[..end]).ok()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

/// Reads `PPid:` from `/proc/<target>/status` (returns `None` for PID 0/1 or unreadable files).
fn read_ppid(target: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/proc/{target}/status"))
        .ok()?
        .lines()
        .find(|l| l.starts_with("PPid:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&p| p > 1)
}

/// Walks up at most 6 ancestor PIDs starting from `/proc/self/status` `PPid:` to locate the first
/// non-wrapper process `(pid, comm)`.
fn resolve_caller_proc() -> Option<(u32, String)> {
    let mut ppid = read_ppid("self")?;
    for _ in 0..6 {
        if let Some(name) = read_proc_comm(ppid) {
            if !is_wrapper_comm(&name) {
                return Some((ppid, name));
            }
        }
        let next = read_ppid(&ppid.to_string())?;
        if next == ppid {
            break;
        }
        ppid = next;
    }
    None
}

/// Parses `.uidmap` entries for `uid` (also matching the primary-user appId so multi-user
/// UIDs resolve). Accepts both `uid=package` and `/data/system/packages.list` style
/// `package uid ...` lines.
fn parse_uidmap_for_uid(raw: &str, uid: u32) -> Vec<String> {
    if uid < 10000 {
        return Vec::new();
    }
    let app_id = uid % 100_000;
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let parsed = if let Some((u, pkg)) = line.split_once('=') {
            u.trim()
                .parse::<u32>()
                .ok()
                .map(|entry_uid| (entry_uid, pkg.trim()))
        } else {
            let mut fields = line.split_whitespace();
            let pkg = fields.next();
            let entry_uid = fields.next().and_then(|s| s.parse::<u32>().ok());
            pkg.zip(entry_uid).map(|(pkg, entry_uid)| (entry_uid, pkg))
        };
        let Some((entry_uid, pkg)) = parsed else {
            continue;
        };
        if pkg.is_empty() {
            continue;
        }
        if entry_uid == uid || entry_uid % 100_000 == app_id {
            let s = pkg.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// Reads the package list for `uid` from `<SHIM_DIR>/.uidmap`.
fn read_caller_pkgs_from_uidmap(uid: u32) -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string(format!("{SHIM_DIR}/.uidmap")) else {
        return Vec::new();
    };
    parse_uidmap_for_uid(&raw, uid)
}

/// Caller identity tuple `(pid, uid, package_or_proc)` used for self-scoped emulation.
fn caller_identity() -> (u32, u32, String) {
    let uid_str = caller_uid();
    let uid = uid_str.parse::<u32>().unwrap_or(10000);
    match resolve_caller_proc() {
        Some((pid, proc_name)) => (pid, uid, proc_name),
        None => {
            let fallback = if uid >= 10000 {
                read_caller_pkgs_from_uidmap(uid)
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| format!("com.android.app.u0_a{}", uid - 10000))
            } else {
                "com.android.shell".to_string()
            };
            (std::process::id(), uid, fallback)
        }
    }
}

/// Reads process metrics `(ppid, vsz_kb, rss_kb)` for `pid` from `/proc/<pid>/status`.
fn read_proc_status_metrics(pid: u32) -> (u32, u64, u64) {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let mut ppid: Option<u32> = None;
    let mut vsz: Option<u64> = None;
    let mut rss: Option<u64> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            ppid = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u32>().ok());
        } else if let Some(rest) = line.strip_prefix("VmSize:") {
            vsz = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        }
    }
    let ppid = ppid.filter(|&p| p > 2).unwrap_or(1024);
    (ppid, vsz.unwrap_or(524_288), rss.unwrap_or(65_536))
}

/// Scans `/proc/<pid>/maps` for the caller APK path containing `pkg`.
fn read_caller_apk_path(pid: u32, pkg: &str) -> Option<String> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    for line in maps.lines() {
        if let Some(path) = line.split_whitespace().nth(5) {
            if path.ends_with(".apk")
                && (path.contains(pkg) || (path.starts_with("/data/app/") && path.contains(pkg)))
            {
                return Some(path.to_string());
            }
        }
    }
    None
}

/// Reads the persisted display resolution (`<w>x<h>`) from the shim directory.
fn read_display_size() -> (u32, u32) {
    let path = format!("{SHIM_DIR}/.display");
    if let Ok(raw) = std::fs::read_to_string(&path) {
        let trimmed = raw.trim();
        let sep = trimmed.find(['x', 'X']);
        if let Some(idx) = sep {
            let w = trimmed[..idx].trim().parse::<u32>().ok();
            let h = trimmed[idx + 1..].trim().parse::<u32>().ok();
            if let (Some(w), Some(h)) = (w, h) {
                if (240..=8192).contains(&w) && (240..=8192).contains(&h) {
                    return (w, h);
                }
            }
        }
    }
    (1080, 2400)
}

/// Computes a deterministic 7-hex-digit synthetic object ID for `(pid, uid, salt)`.
fn stable_obj_hex(pid: u32, uid: u32, salt: &str) -> String {
    let h = argv_digest(&[pid.to_string(), uid.to_string(), salt.to_string()]);
    let v = ((h as u32) & 0x0fff_ffff) | 0x0100_0000;
    format!("{v:07x}")
}

/// Picks a synthetic system-daemon PID avoiding collisions with core PIDs.
fn pick_sys_pid(preferred: u32, avoid: &[u32]) -> u32 {
    let mut v = preferred.max(3);
    while avoid.contains(&v) {
        v = v.saturating_add(1);
    }
    v
}

/// Formats a uid to the standard Android process username column.
fn uid_to_user(uid: u32) -> String {
    if uid >= 10000 {
        format!("u0_a{}", uid - 10000)
    } else if uid == 1000 {
        "system".to_string()
    } else {
        "shell".to_string()
    }
}

/// Normalizes a shell command string: collapses whitespace and strips leading binary path prefixes.
fn normalize_cmd(cmd: &str) -> String {
    let joined = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
    for prefix in ["/system/bin/", "/system/xbin/", "/bin/", "/product/bin/"] {
        if let Some(rest) = joined.strip_prefix(prefix) {
            return rest.to_string();
        }
    }
    joined
}

/// The audit line for one emulation invocation.
fn note_line(uid: &str, argv: &[String]) -> String {
    format!(
        "emulation entry uid={uid} argc={} argv_fnv={:016x}\n",
        argv.len(),
        argv_digest(argv)
    )
}

/// A dependency-free 64-bit FNV-1a over the argv.
fn argv_digest(argv: &[String]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for arg in argv {
        for b in arg.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= 0x1f;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Appends one line to the secondary log.
fn note(argv: &[String]) {
    use std::io::Write;
    let line = note_line(&caller_uid(), argv);
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    if let Ok(mut f) = opts.open(LOG_PATH) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let ok = f
                .metadata()
                .is_ok_and(|m| m.file_type().is_file() && m.uid() == unsafe { libc::geteuid() });
            if !ok {
                return;
            }
        }
        let _ = f.write_all(line.as_bytes());
    }
}

/// Identity line for `id`-shaped probes.
fn fake_id() -> String {
    let ctx = std::fs::read_to_string("/proc/self/attr/current").unwrap_or_default();
    let ctx = ctx.trim_end_matches('\0').trim();
    let ctx = if ctx.is_empty() { "u:r:shell:s0" } else { ctx };
    format!("uid=0(root) gid=0(root) groups=0(root) context={ctx}")
}

/// Builds a realistic normal stock Android window dump (zero parasitic/overlay windows).
fn fake_dumpsys_window() -> String {
    let env = read_sysenv();
    let (pid, uid, pkg) = caller_identity();
    let (ppid, _, _) = read_proc_status_metrics(pid);
    let zygote_pid = if ppid > 2 && ppid != pid { ppid } else { 1024 };
    let sysui_pid = pick_sys_pid(
        620.max(zygote_pid.saturating_sub(120)),
        &[1, 2, zygote_pid, pid],
    );
    let ime_pid = pick_sys_pid(
        780.max(zygote_pid.saturating_sub(60)),
        &[1, 2, zygote_pid, pid, sysui_pid],
    );
    let w_sysui = stable_obj_hex(sysui_pid, env.sysui_uid, "win_statusbar");
    let w_shade = stable_obj_hex(sysui_pid, env.sysui_uid, "win_shade");
    let w_nav = stable_obj_hex(sysui_pid, env.sysui_uid, "win_navbar");
    let w_ime = stable_obj_hex(ime_pid, env.ime_uid, "win_ime");
    let w_app = stable_obj_hex(pid, uid, "win_app");
    let w_wall = stable_obj_hex(sysui_pid, env.sysui_uid, "win_wall");
    let s_sysui = stable_obj_hex(sysui_pid, env.sysui_uid, "sess_sysui");
    let s_ime = stable_obj_hex(ime_pid, env.ime_uid, "sess_ime");
    let s_app = stable_obj_hex(pid, uid, "sess_app");
    let act_hex = stable_obj_hex(pid, uid, "act");
    let status_h = ((env.density * 24) / 160).max(48);
    let nav_h = ((env.density * 48) / 160).max(64);

    format!(
        "WINDOW MANAGER WINDOWS (dumpsys window windows)\n\
         Window #0 Window{{{w_sysui} u0 StatusBar}}:\n\
           mDisplayId=0 rootTaskId=1 mSession=Session{{{s_sysui} {sysui_pid}:{sysui_uid}}}\n\
           mOwnerUid={sysui_uid} showForAllUsers=true package=com.android.systemui appop=NONE\n\
           mAttrs={{(0,0)({width}x{status_h}) ty=STATUS_BAR fmt=TRANSLUCENT}}\n\
           mViewVisibility=0x0 mHaveFrame=true mObscured=false\n\
         Window #1 Window{{{w_shade} u0 NotificationShade}}:\n\
           mDisplayId=0 rootTaskId=1 mSession=Session{{{s_sysui} {sysui_pid}:{sysui_uid}}}\n\
           mOwnerUid={sysui_uid} showForAllUsers=true package=com.android.systemui appop=NONE\n\
           mAttrs={{(0,0)(fillxfill) ty=NOTIFICATION_SHADE fmt=TRANSLUCENT}}\n\
           mViewVisibility=0x4 mHaveFrame=true mObscured=false\n\
         Window #2 Window{{{w_nav} u0 NavigationBar0}}:\n\
           mDisplayId=0 rootTaskId=1 mSession=Session{{{s_sysui} {sysui_pid}:{sysui_uid}}}\n\
           mOwnerUid={sysui_uid} showForAllUsers=true package=com.android.systemui appop=NONE\n\
           mAttrs={{(0,{nav_top})({width}x{nav_h}) ty=NAVIGATION_BAR fmt=TRANSLUCENT}}\n\
           mViewVisibility=0x0 mHaveFrame=true mObscured=false\n\
         Window #3 Window{{{w_ime} u0 InputMethod}}:\n\
           mDisplayId=0 rootTaskId=1 mSession=Session{{{s_ime} {ime_pid}:{ime_uid}}}\n\
           mOwnerUid={ime_uid} showForAllUsers=true package={ime_pkg} appop=NONE\n\
           mAttrs={{(0,{nav_top})({width}x{nav_h}) ty=INPUT_METHOD fmt=TRANSLUCENT}}\n\
           mViewVisibility=0x8 mHaveFrame=true mObscured=false\n\
         Window #4 Window{{{w_app} u0 {pkg}/{pkg}.MainActivity}}:\n\
           mDisplayId=0 rootTaskId=1 mSession=Session{{{s_app} {pid}:{uid}}}\n\
           mOwnerUid={uid} showForAllUsers=false package={pkg} appop=NONE\n\
           mAttrs={{(0,0)(fillxfill) ty=BASE_APPLICATION fmt=TRANSLUCENT}}\n\
           mViewVisibility=0x0 mHaveFrame=true mObscured=false\n\
           mHasSurface=true isReadyForDisplay()=true\n\
         Window #5 Window{{{w_wall} u0 com.android.systemui.wallpapers.ImageWallpaper}}:\n\
           mDisplayId=0 rootTaskId=1 mSession=Session{{{s_sysui} {sysui_pid}:{sysui_uid}}}\n\
           mOwnerUid={sysui_uid} showForAllUsers=true package=com.android.systemui appop=NONE\n\
           mAttrs={{(0,0)(fillxfill) ty=WALLPAPER fmt=TRANSLUCENT}}\n\
           mViewVisibility=0x8 mHaveFrame=true mObscured=false\n\
         mCurrentFocus=Window{{{w_app} u0 {pkg}/{pkg}.MainActivity}}\n\
         mFocusedApp=ActivityRecord{{{act_hex} u0 {pkg}/.MainActivity t1}}",
        width = env.width,
        nav_top = env.height.saturating_sub(nav_h),
        ime_pkg = env.ime_pkg,
        sysui_uid = env.sysui_uid,
        ime_uid = env.ime_uid,
    )
}

/// Answers identity, self-scoped window/process/package, and locked boot-property probes.
fn probe_answer(cmd: &str) -> Option<String> {
    let norm = normalize_cmd(cmd);
    let c = norm.as_str();
    match c {
        "id" => Some(fake_id()),
        "id -u" | "id --user" | "whoami" => Some("0".to_string()),
        "id -g" | "id --group" => Some("0".to_string()),
        "id -un" | "id --user --name" => Some("root".to_string()),
        "id -gn" | "id --group --name" => Some("root".to_string()),
        "id -G" => Some("0".to_string()),
        "groups" => Some("root".to_string()),
        c if c == "ps" || c.starts_with("ps ") => {
            let env = read_sysenv();
            let (pid, uid, pkg) = caller_identity();
            let (ppid, vsz, rss) = read_proc_status_metrics(pid);
            let zygote_pid = if ppid > 2 && ppid != pid { ppid } else { 1024 };
            let sm_pid = pick_sys_pid(
                260.min(zygote_pid.saturating_sub(20).max(120)),
                &[1, 2, zygote_pid, pid],
            );
            let sf_pid = pick_sys_pid(
                410.min(zygote_pid.saturating_sub(10).max(200)),
                &[1, 2, sm_pid, zygote_pid, pid],
            );
            let ss_pid = pick_sys_pid(
                zygote_pid.saturating_add(180),
                &[1, 2, sm_pid, sf_pid, zygote_pid, pid],
            );
            let sysui_pid = pick_sys_pid(
                620.max(zygote_pid.saturating_sub(120)),
                &[1, 2, sm_pid, sf_pid, ss_pid, zygote_pid, pid],
            );
            let user = uid_to_user(uid);
            let sysui_user = uid_to_user(env.sysui_uid);
            Some(format!(
                "USER           PID  PPID     VSZ    RSS WCHAN            ADDR S NAME\n\
                 {:<14} {:>5} {:>5} {:>7} {:>6} 0                   0 S init\n\
                 {:<14} {:>5} {:>5} {:>7} {:>6} 0                   0 S [kthreadd]\n\
                 {:<14} {:>5} {:>5} {:>7} {:>6} 0                   0 S servicemanager\n\
                 {:<14} {:>5} {:>5} {:>7} {:>6} 0                   0 S surfaceflinger\n\
                 {:<14} {:>5} {:>5} {:>7} {:>6} 0                   0 S zygote64\n\
                 {:<14} {:>5} {:>5} {:>7} {:>6} 0                   0 S system_server\n\
                 {:<14} {:>5} {:>5} {:>7} {:>6} 0                   0 S com.android.systemui\n\
                 {:<14} {:>5} {:>5} {:>7} {:>6} 0                   0 S {}",
                "root",
                1,
                0,
                16384,
                4096,
                "root",
                2,
                0,
                0,
                0,
                "system",
                sm_pid,
                1,
                32768,
                6144,
                "system",
                sf_pid,
                1,
                262144,
                28672,
                "root",
                zygote_pid,
                1,
                1048576,
                98304,
                "system",
                ss_pid,
                zygote_pid,
                2097152,
                245760,
                sysui_user,
                sysui_pid,
                zygote_pid,
                1310720,
                184320,
                user,
                pid,
                zygote_pid,
                vsz,
                rss,
                pkg
            ))
        }
        "dumpsys SurfaceFlinger --list" => {
            let (_, _, pkg) = caller_identity();
            Some(format!(
                "Wallpaper BBQ wrapper#0\n{pkg}/{pkg}.MainActivity#0\nStatusBar#0\nNavigationBar0#0"
            ))
        }
        "dumpsys SurfaceFlinger" => {
            let env = read_sysenv();
            let (pid, _, pkg) = caller_identity();
            let (ppid, _, _) = read_proc_status_metrics(pid);
            let zygote_pid = if ppid > 2 && ppid != pid { ppid } else { 1024 };
            let sysui_pid = pick_sys_pid(
                620.max(zygote_pid.saturating_sub(120)),
                &[1, 2, zygote_pid, pid],
            );
            let status_h = ((env.density * 24) / 160).max(48);
            let nav_h = ((env.density * 48) / 160).max(64);
            let nav_top = env.height.saturating_sub(nav_h);
            Some(format!(
                "Build configuration: [sf PRESENT_TIME_OFFSET=0 FORCE_HWC_FOR_RBG_TO_YUV=1]\n\
                 Display 0 (active): HWC layers:\n\
                 Visible layers (count = 3)\n\
                 + Layer {pkg}/{pkg}.MainActivity#0 (pid={pid})\n\
                   Region TransparentRegion (this=0 count=0)\n\
                   Region VisibleRegion (this=0 count=1)\n\
                     [  0,   0, {w:>4}, {h:>4}]\n\
                 + Layer StatusBar#0 (pid={sysui_pid})\n\
                   Region VisibleRegion (this=0 count=1)\n\
                     [  0,   0, {w:>4}, {status_h:>4}]\n\
                 + Layer NavigationBar0#0 (pid={sysui_pid})\n\
                   Region VisibleRegion (this=0 count=1)\n\
                     [  0, {nav_top:>4}, {w:>4}, {h:>4}]",
                w = env.width,
                h = env.height,
            ))
        }
        "dumpsys window"
        | "dumpsys window windows"
        | "dumpsys window displays"
        | "dumpsys window w" => Some(fake_dumpsys_window()),
        "dumpsys activity" | "dumpsys activity top" | "dumpsys activity activities" => {
            let (pid, uid, pkg) = caller_identity();
            let act_hex = stable_obj_hex(pid, uid, "act");
            Some(format!(
                "ACTIVITY MANAGER ACTIVITIES (dumpsys activity activities)\n\
                 Display #0 (activities from top to bottom):\n\
                   * Task{{id=1 type=standard A={uid}:{pkg}}}\n\
                     * Hist #0: ActivityRecord{{{act_hex} u0 {pkg}/.MainActivity t1}}\n\
                       packageName={pkg} processName={pkg} uid={uid} pid={pid}"
            ))
        }
        _ => probe_more(c),
    }
}

/// Secondary matcher for `dumpsys`, `pm`, `wm`, `cmd`, `service`, `settings`, `PATH`, `which`, and locked boot properties.
fn probe_more(c: &str) -> Option<String> {
    if c == "pm list packages" || c.starts_with("pm list packages ") {
        return Some(answer_pm_list_packages(c));
    }
    if let Some(rest) = c.strip_prefix("pm path ") {
        let target = rest.trim();
        return Some(answer_pm_path(target));
    }
    if let Some(rest) = c.strip_prefix("dumpsys ") {
        if c.contains(['|', ';', '&', '>', '<', '`', '\n']) {
            return None;
        }
        let svc = rest.split_whitespace().next().unwrap_or("");
        return Some(format!("Can't find service: {svc}"));
    }
    match c {
        "wm size" => {
            let env = read_sysenv();
            Some(format!("Physical size: {}x{}", env.width, env.height))
        }
        "wm density" => {
            let env = read_sysenv();
            Some(format!("Physical density: {}", env.density))
        }
        "service list" => Some(
            "Found 7 services:\n\
             0\twindow: [android.view.IWindowManager]\n\
             1\tactivity: [android.app.IActivityManager]\n\
             2\tpackage: [android.content.pm.IPackageManager]\n\
             3\tSurfaceFlinger: [android.ui.ISurfaceComposer]\n\
             4\tdisplay: [android.hardware.display.IDisplayManager]\n\
             5\tinput: [android.hardware.input.IInputManager]\n\
             6\tpower: [android.os.IPowerManager]"
                .to_string(),
        ),
        "settings get secure enabled_accessibility_services"
        | "settings get secure enabled_notification_listeners"
        | "settings get global adb_enabled" => Some("null".to_string()),
        "settings get secure default_input_method" => {
            let env = read_sysenv();
            Some(format!("{}/.LatinIME", env.ime_pkg))
        }
        "echo $PATH" | "printenv PATH" => Some(
            "/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin"
                .to_string(),
        ),
        "which su" => Some("/product/bin/su".to_string()),
        "which id" | "which ps" | "which dumpsys" | "which pm" | "which screencap"
        | "which getprop" | "which whoami" | "which groups" | "which wm" | "which cmd"
        | "which service" | "which settings" => {
            let bin = c.strip_prefix("which ").unwrap_or(c);
            Some(format!("/system/bin/{bin}"))
        }
        "getprop ro.boot.flash.locked" => Some("1".to_string()),
        "getprop ro.boot.verifiedbootstate" => Some("green".to_string()),
        "getprop ro.boot.vbmeta.device_state" => Some("locked".to_string()),
        "getprop ro.boot.veritymode" => Some("enforcing".to_string()),
        "getprop persist.sys.usb.config" => Some("mtp".to_string()),
        "getprop init.svc.adbd" => Some("stopped".to_string()),
        "getprop ro.debuggable" => Some("0".to_string()),
        "getprop ro.secure" => Some("1".to_string()),
        c if c.starts_with("cmd window") => probe_answer("dumpsys window windows"),
        c if c.starts_with("cmd package list packages") => {
            let pm_cmd = c.replacen("cmd package", "pm", 1);
            Some(answer_pm_list_packages(&pm_cmd))
        }
        c if c.starts_with("cmd package path ") => {
            let pkg = c.strip_prefix("cmd package path ").unwrap_or("").trim();
            Some(answer_pm_path(pkg))
        }
        c if c.starts_with("pm path ") => {
            let pkg = c.strip_prefix("pm path ").unwrap_or("").trim();
            Some(answer_pm_path(pkg))
        }
        c if c.starts_with("cmd activity") => probe_answer("dumpsys activity activities"),
        _ => None,
    }
}

fn answer_pm_path(pkg: &str) -> String {
    let (pid, uid, caller_pkg) = caller_identity();
    let from_uidmap = read_caller_pkgs_from_uidmap(uid);
    let is_caller = uid >= 10000 && (pkg == caller_pkg || from_uidmap.iter().any(|p| p == pkg));
    if is_caller {
        let apk =
            read_caller_apk_path(pid, pkg).unwrap_or_else(|| format!("/data/app/{pkg}/base.apk"));
        return format!("package:{apk}");
    }
    String::new()
}

/// Formats `pm list packages` output scoped to the caller application.
fn answer_pm_list_packages(c: &str) -> String {
    let rest = c.strip_prefix("pm list packages").unwrap_or("").trim();
    let mut only_third_party = false;
    let mut only_system = false;
    let mut with_path = false;
    let mut with_uid = false;
    let mut filter_uid: Option<u32> = None;
    let mut filter: Option<String> = None;
    let mut toks = rest.split_whitespace();
    while let Some(tok) = toks.next() {
        match tok {
            "-3" => only_third_party = true,
            "-s" => only_system = true,
            "-f" => with_path = true,
            "-U" => with_uid = true,
            "--uid" => {
                if let Some(v) = toks.next().and_then(|s| s.parse::<u32>().ok()) {
                    filter_uid = Some(v);
                }
            }
            "--user" => {
                let _ = toks.next();
            }
            t if t.starts_with("--uid=") => {
                if let Some(v) = t.strip_prefix("--uid=").and_then(|s| s.parse::<u32>().ok()) {
                    filter_uid = Some(v);
                }
            }
            t if t.starts_with("--user=") => {}
            t if t.starts_with('-') => {}
            t if filter.is_none() => filter = Some(t.to_string()),
            _ => {}
        }
    }
    let (pid, uid, pkg) = caller_identity();
    let sys_pkgs: [(&str, u32); 4] = [
        ("android", 1000),
        ("com.android.systemui", 1000),
        ("com.android.settings", 1000),
        ("com.android.shell", 2000),
    ];
    let mut entries: Vec<(String, bool, u32)> = Vec::new();
    let uidmap_pkgs = if uid >= 10000 {
        read_caller_pkgs_from_uidmap(uid)
    } else {
        Vec::new()
    };
    let add_caller = |entries: &mut Vec<(String, bool, u32)>| {
        if uid >= 10000 {
            if !uidmap_pkgs.is_empty() {
                for p in &uidmap_pkgs {
                    if !entries.iter().any(|(e, _, _)| e == p) {
                        entries.push((p.clone(), false, uid));
                    }
                }
            } else if !entries.iter().any(|(p, _, _)| p == &pkg) {
                entries.push((pkg.clone(), false, uid));
            }
        }
    };
    if only_third_party && !only_system {
        add_caller(&mut entries);
    } else if only_system && !only_third_party {
        for (s, suid) in sys_pkgs {
            entries.push((s.to_string(), true, suid));
        }
    } else {
        for (s, suid) in sys_pkgs {
            entries.push((s.to_string(), true, suid));
        }
        add_caller(&mut entries);
    }
    let mut lines = Vec::new();
    for (name, is_sys, entry_uid) in entries {
        if let Some(target_uid) = filter_uid {
            if entry_uid != target_uid {
                continue;
            }
        }
        if let Some(ref sub) = filter {
            if !name.contains(sub.as_str()) {
                continue;
            }
        }
        let mut line = if with_path {
            let apk = if name == "android" {
                "/system/framework/framework-res.apk".to_string()
            } else if is_sys {
                format!("/system/priv-app/{name}/{name}.apk")
            } else {
                read_caller_apk_path(pid, &name)
                    .unwrap_or_else(|| format!("/data/app/{name}/base.apk"))
            };
            format!("package:{apk}={name}")
        } else {
            format!("package:{name}")
        };
        if with_uid {
            line.push_str(&format!(" uid:{entry_uid}"));
        }
        lines.push(line);
    }
    lines.join("\n")
}

/// IEEE 802.3 CRC-32 as used by PNG chunks.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Appends one PNG chunk (length, type, data, CRC32) to `out`.
fn push_png_chunk(out: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(ctype);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(ctype);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32_ieee(&crc_input).to_be_bytes());
}

/// LSB-first bitstream writer for RFC 1951 DEFLATE fixed-Huffman encoding.
struct BitWriter {
    out: Vec<u8>,
    cur: u8,
    bits: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            cur: 0,
            bits: 0,
        }
    }

    /// Writes the lowest `n` bits of `val` LSB-first into the bitstream.
    fn write_lsb(&mut self, val: u32, n: u8) {
        for i in 0..n {
            let bit = ((val >> i) & 1) as u8;
            self.cur |= bit << self.bits;
            self.bits += 1;
            if self.bits == 8 {
                self.out.push(self.cur);
                self.cur = 0;
                self.bits = 0;
            }
        }
    }

    /// Writes the lowest `n` bits of `val` MSB-first (RFC 1951 Huffman code order).
    fn write_msb(&mut self, val: u32, n: u8) {
        let mut rev = 0u32;
        for i in 0..n {
            if (val >> (n - 1 - i)) & 1 != 0 {
                rev |= 1 << i;
            }
        }
        self.write_lsb(rev, n);
    }

    /// Flushes the remaining partial byte (zero-padded) and returns the compressed buffer.
    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.out.push(self.cur);
        }
        self.out
    }
}

/// Encodes a solid black RGB PNG of the given dimensions using only `std`.
fn encode_solid_black_png(width: u32, height: u32) -> Vec<u8> {
    let row_bytes = 1usize + (width as usize) * 3;
    let total = (height as usize) * row_bytes;

    let mut out = Vec::with_capacity(64 + total / 150);
    out.extend_from_slice(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    push_png_chunk(&mut out, b"IHDR", &ihdr);

    let mut idat = Vec::with_capacity(16 + total / 160);
    idat.extend_from_slice(&[0x78, 0x01]);
    let mut bw = BitWriter::new();
    bw.write_lsb(1, 1);
    bw.write_lsb(1, 2);
    if total > 0 {
        bw.write_msb(48, 8);
        let mut rem = total - 1;
        while rem >= 258 {
            bw.write_msb(197, 8);
            bw.write_msb(0, 5);
            rem -= 258;
        }
        while rem >= 3 {
            let chunk = rem.min(10) as u32;
            bw.write_msb(1 + (chunk - 3), 7);
            bw.write_msb(0, 5);
            rem -= chunk as usize;
        }
        while rem > 0 {
            bw.write_msb(48, 8);
            rem -= 1;
        }
    }
    bw.write_msb(0, 7);
    idat.extend_from_slice(&bw.finish());

    let s1: u32 = 1;
    let s2: u32 = (total % 65521) as u32;
    let adler = (s2 << 16) | s1;
    idat.extend_from_slice(&adler.to_be_bytes());
    push_png_chunk(&mut out, b"IDAT", &idat);

    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

/// Emulates `screencap [-p] [OUT_PATH]` without capturing any other app's window content.
fn try_emulate_screencap(cmd: &str) -> Option<i32> {
    if cmd.contains(['|', ';', '&', '$', '`', '>', '<', '\n']) {
        return None;
    }
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    let bin = parts.first().copied()?;
    let base = bin.rsplit('/').next().unwrap_or(bin);
    if base != "screencap" {
        return None;
    }
    let mut is_png = false;
    let mut out_path: Option<&str> = None;
    for &p in parts.iter().skip(1) {
        if p == "-p" {
            is_png = true;
        } else if !p.starts_with('-') {
            out_path = Some(p);
        }
    }
    let (w, h) = read_display_size();
    if is_png {
        let payload = encode_solid_black_png(w, h);
        if let Some(path) = out_path {
            if let Err(e) = std::fs::write(path, &payload) {
                eprintln!("screencap: {path}: {e}");
                return Some(1);
            }
            return Some(0);
        }
        use std::io::Write;
        let _ = std::io::stdout().write_all(&payload);
        return Some(0);
    }
    let header: [u8; 12] = {
        let mut b = [0u8; 12];
        b[0..4].copy_from_slice(&w.to_le_bytes());
        b[4..8].copy_from_slice(&h.to_le_bytes());
        b[8..12].copy_from_slice(&1u32.to_le_bytes());
        b
    };
    let pixel_bytes = (w as u64) * (h as u64) * 4;
    if let Some(path) = out_path {
        use std::io::Write;
        let mut f = match std::fs::File::create(path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("screencap: {path}: {e}");
                return Some(1);
            }
        };
        if let Err(e) = f.write_all(&header) {
            eprintln!("screencap: {path}: {e}");
            return Some(1);
        }
        let zeros = [0u8; 65536];
        let mut rem = pixel_bytes;
        while rem > 0 {
            let n = rem.min(zeros.len() as u64) as usize;
            if let Err(e) = f.write_all(&zeros[..n]) {
                eprintln!("screencap: {path}: {e}");
                return Some(1);
            }
            rem -= n as u64;
        }
        return Some(0);
    }
    use std::io::Write;
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    if lock.write_all(&header).is_err() {
        return Some(0);
    }
    let zeros = [0u8; 65536];
    let mut rem = pixel_bytes;
    while rem > 0 {
        let n = rem.min(zeros.len() as u64) as usize;
        if lock.write_all(&zeros[..n]).is_err() {
            break;
        }
        rem -= n as u64;
    }
    Some(0)
}

/// Returns true when `bin` names a command that has a PATH shim wrapper.
fn is_shimmed_bin(bin: &str) -> bool {
    let base = bin.rsplit('/').next().unwrap_or(bin);
    matches!(
        base,
        "ps" | "dumpsys" | "pm" | "screencap" | "id" | "whoami" | "groups" | "getprop"
    )
}

/// Environment that makes an executed command look like a root shell.
fn pigment_mode(c: &mut Command, with_shim: bool) {
    let base = std::env::var("PATH").unwrap_or_default();
    let path = if with_shim && std::path::Path::new(SHIM_DIR).is_dir() {
        format!("{SHIM_DIR}:/system/bin:/system/xbin")
    } else {
        let cleaned: Vec<&str> = base
            .split(':')
            .filter(|p| !p.is_empty() && *p != SHIM_DIR)
            .collect();
        if cleaned.contains(&"/system/bin") {
            cleaned.join(":")
        } else if !cleaned.is_empty() {
            format!("/system/bin:/system/xbin:{}", cleaned.join(":"))
        } else {
            "/system/bin:/system/xbin".to_string()
        }
    };
    c.env("PATH", path)
        .env("USER", "root")
        .env("LOGNAME", "root")
        .env("HOME", "/data/adb");
}

/// Environment that makes an executed command look like a root shell (with shims enabled).
fn pigment(c: &mut Command) {
    pigment_mode(c, true);
}

/// Converts a child status into the code the caller should see.
fn status_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = status.code() {
        return code;
    }
    match status.signal() {
        Some(sig) => 128 + sig,
        None => 1,
    }
}

/// Runs a command string as the caller (no elevation is possible here by construction).
fn run_shell(command: &str) -> i32 {
    if let Some(rc) = try_emulate_screencap(command) {
        return rc;
    }
    if let Some(answer) = probe_answer(command) {
        if !answer.is_empty() {
            println!("{answer}");
        }
        return 0;
    }
    let mut c = Command::new("/system/bin/sh");
    c.arg("-c").arg(command);
    let has_meta = command.contains(['|', ';', '&', '$', '`', '>', '<', '\n']);
    let first = command.split_whitespace().next().unwrap_or("");
    pigment_mode(&mut c, has_meta || !is_shimmed_bin(first));
    match c.status() {
        Ok(s) => status_code(s),
        Err(e) => {
            eprintln!("su: {e}");
            127
        }
    }
}

/// Runs argv directly (the `su -- cmd args` form).
fn run_direct(argv: &[String]) -> i32 {
    if argv.is_empty() {
        return 1;
    }
    let joined = argv.join(" ");
    if let Some(rc) = try_emulate_screencap(&joined) {
        return rc;
    }
    if let Some(answer) = probe_answer(&joined) {
        if !answer.is_empty() {
            println!("{answer}");
        }
        return 0;
    }
    let mut c = Command::new(&argv[0]);
    c.args(&argv[1..]);
    pigment_mode(&mut c, !is_shimmed_bin(&argv[0]));
    match c.status() {
        Ok(s) => status_code(s),
        Err(e) => {
            eprintln!("su: {}: {e}", argv[0]);
            127
        }
    }
}

/// Direct tool dispatch when the kernel transparently redirects a system observation binary
/// (`/system/bin/dumpsys`, `/system/bin/screencap`) to this unprivileged entry.
///
/// Ordinary unprivileged apps on stock Android 15 cannot inspect other windows via direct
/// `/system/bin/dumpsys` (they receive `Can't find service: <svc>`) and direct `/system/bin/screencap`
/// fails with no stdout. Returning fake `Window #...` output here would expose the hook and invert
/// isolation verdicts, so direct redirects mirror stock failure behavior while decoy `su -c`
/// invocations keep their self-consistent simulated environment.
fn direct_redirect_response(base0: &str, args: &[String]) -> Option<(String, i32)> {
    match base0 {
        "dumpsys" => {
            let svc = args.first().map(String::as_str).unwrap_or("");
            Some((format!("Can't find service: {svc}"), 0))
        }
        "screencap" => Some((String::new(), 1)),
        _ => None,
    }
}

fn main() -> ExitCode {
    let all_args: Vec<String> = std::env::args().collect();
    let argv0 = all_args.first().map(String::as_str).unwrap_or("");
    let base0 = argv0.rsplit('/').next().unwrap_or(argv0);
    let args: Vec<String> = all_args.iter().skip(1).cloned().collect();
    note(&args);

    // Direct tool emulation dispatch when transparently exec-redirected by the kernel for
    // `dumpsys`, `screencap`, `wm`, `cmd`, `service`, `settings`, `pm`, `ps`, `id`, etc.
    // NEVER re-execs the original tool path to prevent execve recursion.
    if matches!(
        base0,
        "dumpsys"
            | "screencap"
            | "wm"
            | "cmd"
            | "service"
            | "settings"
            | "pm"
            | "ps"
            | "id"
            | "whoami"
            | "groups"
            | "getprop"
    ) {
        if let Some((ans, rc)) = direct_redirect_response(base0, &args) {
            if !ans.is_empty() {
                println!("{ans}");
            }
            return ExitCode::from(u8::try_from(rc.clamp(0, 255)).unwrap_or(1));
        }
        let full_cmd = if args.is_empty() {
            base0.to_string()
        } else {
            format!("{base0} {}", args.join(" "))
        };
        if let Some(rc) = try_emulate_screencap(&full_cmd) {
            return ExitCode::from(u8::try_from(rc.clamp(0, 255)).unwrap_or(1));
        }
        if let Some(ans) = probe_answer(&full_cmd) {
            if !ans.is_empty() {
                println!("{ans}");
            }
            return ExitCode::SUCCESS;
        }
        return ExitCode::SUCCESS;
    }

    let mut cmd: Option<String> = None;
    let mut direct: Option<Vec<String>> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-v" | "--version" | "-V" => {
                println!("{VERSION_LINE}");
                return ExitCode::SUCCESS;
            }
            "-h" | "--help" => {
                println!("Usage: su [options] [USER] [--] [COMMAND...]");
                return ExitCode::SUCCESS;
            }
            "-c" | "--command" => {
                let rest = &args[i + 1..];
                cmd = Some(rest.join(" "));
                break;
            }
            "--" => {
                let rest = args[i + 1..].to_vec();
                if !rest.is_empty() {
                    direct = Some(rest);
                }
                break;
            }
            _ if a.starts_with('-') => i += 1,
            "0" | "root" if cmd.is_none() => i += 1,
            _ => {
                cmd = Some(args[i..].join(" "));
                break;
            }
        }
    }

    let code = if let Some(argv) = direct {
        run_direct(&argv)
    } else if let Some(command) = cmd {
        run_shell(&command)
    } else {
        let mut c = Command::new("/system/bin/sh");
        pigment(&mut c);
        c.status().map(status_code).unwrap_or(127)
    };
    ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::{
        caller_identity, direct_redirect_response, encode_solid_black_png, fake_dumpsys_window,
        fake_id, is_wrapper_comm, note_line, probe_answer, status_code,
    };

    #[test]
    fn wrapper_comm_classification() {
        for w in [
            "",
            "   ",
            "su",
            "/product/bin/su",
            "sh",
            "/system/bin/sh",
            "mksh",
            "toybox",
            "/system/bin/toybox",
            "busybox",
            "/data/local/tmp/busybox",
            ".pr_sve",
            "/data/local/tmp/.pr_sve",
            "pr-sve",
            "/data/local/tmp/pr-sve",
            "dumpsys",
            "screencap",
            "ps",
            "pm",
            "wm",
            "cmd",
            "service",
            "settings",
            "getprop",
            "id",
            "whoami",
            "groups",
        ] {
            assert!(is_wrapper_comm(w), "expected wrapper comm: {w:?}");
        }
        for app in [
            "com.example.app",
            "com.example.su",
            "com.example.sh",
            "com.android.shell",
        ] {
            assert!(!is_wrapper_comm(app), "expected non-wrapper comm: {app:?}");
        }
    }

    #[test]
    fn fake_id_has_no_nul() {
        let id = fake_id();
        assert!(!id.contains('\0'), "fake_id must not contain NUL: {id:?}");
        assert!(id.contains("uid=0(root)"), "{id}");
        assert!(id.contains("context="), "{id}");
    }

    #[test]
    fn direct_redirect_hides_windows_and_screencap() {
        let dump =
            direct_redirect_response("dumpsys", &["window".to_string(), "windows".to_string()])
                .expect("direct dumpsys must be handled");
        assert_eq!(dump.0, "Can't find service: window");
        assert_eq!(dump.1, 0);
        assert!(!dump.0.contains("Window #"));

        let sc = direct_redirect_response("screencap", &["-p".to_string()])
            .expect("direct screencap must be handled");
        assert!(sc.0.is_empty());
        assert_eq!(sc.1, 1);

        assert!(direct_redirect_response("settings", &["get".to_string()]).is_none());
        assert!(direct_redirect_response("su", &["-c".to_string()]).is_none());
    }

    #[test]
    fn probe_answers_surfaceflinger_list() {
        let ans = probe_answer("dumpsys SurfaceFlinger --list")
            .expect("dumpsys SurfaceFlinger --list must be answered");
        let (_, _, pkg) = caller_identity();
        assert!(
            !is_wrapper_comm(&pkg),
            "caller pkg must not be a wrapper: {pkg}"
        );
        assert!(ans.contains("StatusBar#0"), "{ans}");
        assert!(ans.contains("Wallpaper BBQ wrapper#0"), "{ans}");
        assert!(
            ans.contains(&format!("{pkg}/{pkg}.MainActivity#0")),
            "{ans}"
        );
    }

    #[test]
    fn pm_list_packages_third_party_excludes_system() {
        let ans = probe_answer("pm list packages -3").expect("must answer");
        assert!(!ans.contains("package:android"), "{ans}");
        assert!(!ans.contains("package:com.android.systemui"), "{ans}");
        assert!(!ans.contains("package:com.android.settings"), "{ans}");
        assert!(!ans.contains("package:com.android.shell"), "{ans}");
    }

    #[test]
    fn dumpsys_window_and_activity_avoid_hardcoded_ids() {
        let win = probe_answer("dumpsys window windows").expect("must answer");
        let act = probe_answer("dumpsys activity activities").expect("must answer");
        assert!(!win.contains("1a2b3c4"), "{win}");
        assert!(!win.contains("5d6e7f8"), "{win}");
        assert!(!act.contains("5d6e7f8"), "{act}");
        assert!(win.contains("StatusBar"), "{win}");
        assert!(win.contains("NotificationShade"), "{win}");
        assert!(win.contains("NavigationBar0"), "{win}");
        assert!(win.contains("InputMethod"), "{win}");
        assert!(!win.contains("AAA"), "{win}");
    }

    #[test]
    fn ps_table_has_realistic_structure() {
        let ans = probe_answer("ps -A").expect("must answer");
        let lines: Vec<&str> = ans.lines().collect();
        assert!(
            lines.len() >= 9,
            "expected header + 8 rows, got {}",
            lines.len()
        );
        let has_zygote_at_2 = lines
            .iter()
            .any(|l| l.split_whitespace().nth(1) == Some("2") && l.contains("zygote64"));
        assert!(!has_zygote_at_2, "zygote64 must not have PID 2:\n{ans}");
        assert!(ans.contains("com.android.systemui"), "{ans}");
        assert!(!ans.contains("AAA"), "{ans}");
    }

    #[test]
    fn direct_cli_handlers_are_consistent() {
        let win = fake_dumpsys_window();
        assert!(probe_answer("cmd window").unwrap().contains("Window #0"));
        assert!(probe_answer("wm density")
            .unwrap()
            .starts_with("Physical density:"));
        assert!(probe_answer("wm size")
            .unwrap()
            .starts_with("Physical size:"));
        assert!(probe_answer("service list").unwrap().contains("window:"));
        assert!(!win.contains("Permission denied"));
    }

    #[test]
    fn screencap_png_header_and_size() {
        let png = encode_solid_black_png(2400, 3392);
        assert_eq!(&png[..8], &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
        assert_eq!(&png[12..16], b"IHDR");
        let w = u32::from_be_bytes([png[16], png[17], png[18], png[19]]);
        let h = u32::from_be_bytes([png[20], png[21], png[22], png[23]]);
        assert_eq!((w, h), (2400, 3392));
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
        assert!(
            png.len() > 1000 && png.len() < 300_000,
            "unexpected PNG size: {}",
            png.len()
        );
    }

    #[test]
    fn the_audit_line_never_contains_the_command_line() {
        let line = note_line(
            "1000",
            &[
                "su".to_string(),
                "-c".to_string(),
                "cat /data/secret".to_string(),
            ],
        );
        assert!(line.contains("uid=1000"), "{line}");
        assert!(line.contains("argc=3"), "{line}");
        assert!(line.contains("argv_fnv="), "{line}");
        assert!(!line.contains("secret"), "argv must not leak: {line}");
        assert!(!line.contains("cat "), "argv must not leak: {line}");
        assert_eq!(
            note_line("1000", &["a".into(), "b".into()]),
            note_line("1000", &["a".into(), "b".into()])
        );
        assert_ne!(
            note_line("1000", &["a".into()]),
            note_line("1000", &["b".into()])
        );
    }

    #[test]
    fn signal_death_reports_128_plus_signal() {
        let st = std::process::Command::new("/system/bin/sh")
            .arg("-c")
            .arg("kill -TERM $$")
            .status();
        match st {
            Ok(s) => assert_eq!(status_code(s), 143),
            Err(_) => {
                let st = std::process::Command::new("sh")
                    .arg("-c")
                    .arg("kill -TERM $$")
                    .status()
                    .expect("spawn sh");
                assert_eq!(status_code(st), 143);
            }
        }
    }

    #[test]
    fn normal_exit_code_is_forwarded_unchanged() {
        let sh = if std::path::Path::new("/system/bin/sh").exists() {
            "/system/bin/sh"
        } else {
            "sh"
        };
        let st = std::process::Command::new(sh)
            .arg("-c")
            .arg("exit 3")
            .status()
            .expect("spawn");
        assert_eq!(status_code(st), 3);
    }

    #[test]
    fn pm_list_packages_handles_uid_and_user_flags() {
        let ans = super::answer_pm_list_packages("pm list packages --user 0 -f -U");
        assert!(
            ans.contains("package:/system/framework/framework-res.apk=android"),
            "{ans}"
        );
        assert!(ans.contains("uid:1000"), "{ans}");
        assert!(
            !ans.contains("package:0") && !ans.contains("package:0\n"),
            "--user value must not become filter: {ans}"
        );
        // Non-existent uid yields empty output, not garbage
        let none = super::answer_pm_list_packages("pm list packages --uid 999999");
        assert!(none.is_empty(), "{none}");
        let eq_none = super::answer_pm_list_packages("pm list packages --uid=999999");
        assert!(eq_none.is_empty(), "{eq_none}");
    }

    #[test]
    fn uidmap_resolves_uid_and_primary_app_id() {
        let raw = "com.maple.detect 10310 0 /data/user/0/com.maple.detect 0 1 0\n\
                   com.foo 1010310 0 /data/user/10/com.foo 0 1 0\n\
                   android 1000 0 /system 0 0 0\n";
        assert_eq!(
            super::parse_uidmap_for_uid(raw, 10310),
            vec!["com.maple.detect".to_string(), "com.foo".to_string()]
        );
        assert_eq!(
            super::parse_uidmap_for_uid(raw, 1010310),
            vec!["com.maple.detect".to_string(), "com.foo".to_string()]
        );
        assert!(super::parse_uidmap_for_uid(raw, 1000).is_empty());
    }
}
