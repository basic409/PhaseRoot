// SPDX-License-Identifier: GPL-2.0-only
//! Real-device PhaseRoot protocol, root capability, and SELinux adaptation verification.

use std::fs::{self, File};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::sha256::Sha256State;
use shared_abi::ioctl::{StubIoctl, MOD_PROC_KERNEL_SID, MOD_PROC_TRUSTED_AVC};

use crate::client::{
    compute_response, current_egid, current_euid, current_gid, current_uid, phase_su_elevate,
    raw_syscall6, read_kmsg, PhaseRootSession, Secrets, CLONE_NEWNS, SYS_CLONE, SYS_EXIT_GROUP,
    SYS_IOCTL, SYS_MOUNT, SYS_UMOUNT2, SYS_UNSHARE, SYS_WAIT4,
};

fn read_proc_attr_current() -> Result<String, String> {
    let raw = fs::read_to_string("/proc/self/attr/current")
        .map_err(|e| format!("read /proc/self/attr/current: {e}"))?;
    Ok(raw.trim_end_matches('\0').trim().to_string())
}

fn read_proc_status_field(key: &str) -> Result<String, String> {
    let raw = fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("read /proc/self/status: {e}"))?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return Ok(rest.trim().to_string());
        }
    }
    Err(format!("missing {key} in /proc/self/status"))
}

pub fn sha256_file(path: &str) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("open {path}: {e}"))?;
    let mut hasher = Sha256State::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read {path}: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex char: {}", b as char)),
    }
}

pub fn run_verify(
    secrets: Secrets,
    check_mod_proc: bool,
    expected: Option<&str>,
) -> Result<(), String> {
    let sys_nr = secrets.syscall_nr();
    let key = secrets.fast_fail_key as usize;

    // 1. Protocol & security checks
    let miss = unsafe { raw_syscall6(sys_nr, 0x1234, 0, 0, 0, 0, 0) };
    if miss >= 0 {
        return Err(format!("miss passthrough unexpected ret={miss}"));
    }
    println!("MISS_OK (ret={miss})");

    let ch1 = unsafe { raw_syscall6(sys_nr, key, 0, 0, 0, 0, 0) };
    if ch1 <= 0 {
        return Err(format!("phase1 failed: {ch1}"));
    }
    let bad = unsafe { raw_syscall6(sys_nr, key, 1, 0xDEAD, 0, 0, 0) };
    if bad != -1 {
        return Err(format!("bad HMAC expected -1, got {bad}"));
    }
    let uid_before = current_uid();
    let tag1 = compute_response(&secrets.verify_key, ch1 as u64, uid_before);
    let replay = unsafe {
        raw_syscall6(
            sys_nr,
            key,
            1,
            u64::from_le_bytes(tag1[0..8].try_into().unwrap()) as usize,
            u64::from_le_bytes(tag1[8..16].try_into().unwrap()) as usize,
            u64::from_le_bytes(tag1[16..24].try_into().unwrap()) as usize,
            u64::from_le_bytes(tag1[24..32].try_into().unwrap()) as usize,
        )
    };
    if replay != -1 {
        return Err(format!("single-use nonce expected -1, got {replay}"));
    }
    println!("NEG_SINGLE_USE_OK");

    let sess = PhaseRootSession::open(&secrets)?;
    let sid = sess
        .grant_session()
        .map_err(|e| format!("GrantSession failed: {e}"))?;
    let unk = sess.ioctl_raw(0x9999, 0);
    if unk != -25 {
        return Err(format!("unknown ioctl expected -25, got {unk}"));
    }
    println!(
        "HANDSHAKE_FD_OK (fd={} sid={sid}) IOCTL_ENOTTY_OK",
        sess.raw_fd()
    );

    // AC-17 fork check
    let pid = unsafe { raw_syscall6(SYS_CLONE, 17, 0, 0, 0, 0, 0) };
    if pid < 0 {
        return Err(format!("clone failed: {pid}"));
    }
    if pid == 0 {
        let r = unsafe {
            raw_syscall6(
                SYS_IOCTL,
                sess.raw_fd() as usize,
                StubIoctl::GrantSession as usize,
                0,
                0,
                0,
                0,
            )
        };
        unsafe { raw_syscall6(SYS_EXIT_GROUP, if r == -1 { 0 } else { 1 }, 0, 0, 0, 0, 0) };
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
    if w != pid || status != 0 {
        return Err(format!(
            "AC-17 fork check failed: w={w} status=0x{status:x}"
        ));
    }
    println!("AC17_FORK_OK");

    // 20-cycle leak check
    for i in 0..20 {
        let s = PhaseRootSession::open(&secrets)?;
        s.grant_session()
            .map_err(|e| format!("leak loop {i} failed: {e}"))?;
    }
    println!("LEAK_LOOP_20_OK");

    // 2. Unprivileged baseline
    let ctx_before = read_proc_attr_current()?;
    let active_slot = crate::boot_flash::detect_active_slot();
    let active_boot_dev = crate::boot_flash::resolve_partition("boot", &active_slot);
    if File::open(&active_boot_dev).is_ok() {
        return Err(format!(
            "unprivileged open {} unexpectedly succeeded",
            active_boot_dev.display()
        ));
    }
    if fs::read_dir("/data/adb").is_ok() {
        return Err("unprivileged read_dir /data/adb unexpectedly succeeded".into());
    }
    println!("UNPRIV_BASELINE_OK (uid={uid_before} ctx={ctx_before})");

    // 3. Elevate via ExecTransientSu(0): preserve caller SELinux domain (do not switch to u:r:kernel:s0);
    //    kernel-side denials are bypassed in the avc_denied hook via the trusted marker on cred->securebits.
    sess.elevate()
        .map_err(|e| format!("ExecTransientSu(0) failed: {e}"))?;

    let mut report: Vec<String> = Vec::new();
    let elevated_res: Result<(), String> = (|| {
        let (u, eu, g, eg) = (current_uid(), current_euid(), current_gid(), current_egid());
        if u != 0 || eu != 0 || g != 0 || eg != 0 {
            return Err(format!("elevated ids not zero: {u}/{eu}/{g}/{eg}"));
        }
        let ctx_elev = read_proc_attr_current()?;
        if ctx_elev != ctx_before {
            return Err(format!(
                "elevate must preserve caller SELinux domain: before={ctx_before} after={ctx_elev}"
            ));
        }
        let cap_eff = read_proc_status_field("CapEff:")?;
        if cap_eff != "000001ffffffffff" {
            return Err(format!("unexpected CapEff: {cap_eff}"));
        }
        let enforce = fs::read_to_string("/sys/fs/selinux/enforce")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".into());
        report.push(format!(
            "ELEVATE_OK (uid=0 ctx={ctx_elev} CapEff={cap_eff} selinux_enforce={enforce})"
        ));

        // 3a. Partition SHA-256 reads (current active slot)
        for base in ["boot", "init_boot"] {
            let part = format!("{base}{active_slot}");
            let req_path = crate::boot_flash::resolve_partition(base, &active_slot);
            let required = expected.filter(|_| base == "init_boot");
            match sha256_file(req_path.to_string_lossy().as_ref()) {
                Ok(actual) => {
                    if required.is_some_and(|hash| !actual.eq_ignore_ascii_case(hash)) {
                        return Err(format!("{part} sha256 mismatch: observed {actual}"));
                    }
                    report.push(format!(
                        "PARTITION_SHA256 ({part}={actual} baseline_checked={})",
                        required.is_some()
                    ));
                }
                Err(e) if required.is_some() => return Err(e),
                Err(e) => report.push(format!("PARTITIONS_WARN ({part}: {e})")),
            }
        }

        // 3b. Restricted system files
        match (
            fs::read_to_string("/data/system/packages.list"),
            fs::read_dir("/data/adb"),
        ) {
            (Ok(pkg_list), Ok(adb_dir)) => {
                let pkg_lines = pkg_list.lines().count();
                let adb_entries = adb_dir.count();
                report.push(format!(
                    "RESTRICTED_FS_OK (packages_list_lines={pkg_lines} data_adb_entries={adb_entries})"
                ));
            }
            (Err(e), _) | (_, Err(e)) => {
                report.push(format!("RESTRICTED_FS_WARN (err={e})"));
            }
        }

        // 3c. Kernel log audit (uses regs[0]=3 so it takes miss/passthrough)
        let mut kbuf = vec![0u8; 256 * 1024];
        let kn = read_kmsg(&mut kbuf);
        if kn < 0 {
            report.push(format!("DMESG_AUDIT_WARN (klogctl={kn})"));
        } else {
            // Clamped: the length comes from a syscall return value, and a slice past the buffer
            // would panic instead of reporting a bad audit result.
            let end = (kn as usize).min(kbuf.len());
            let klog = String::from_utf8_lossy(&kbuf[..end]);
            let ksu_hits = klog
                .lines()
                .filter(|l| l.contains("ksuinit") || l.contains("KernelSU"))
                .count();
            if ksu_hits != 0 {
                return Err(format!(
                    "KernelSU still present in dmesg ({ksu_hits} lines)"
                ));
            }
            let avc_hits = klog
                .lines()
                .filter(|l| {
                    l.contains("avc: denied") && (l.contains("prctl") || l.contains("phaseroot"))
                })
                .count();
            report.push(format!(
                "DMESG_AUDIT_OK (ksu_hits=0 pr_avc_denied={avc_hits})"
            ));
        }

        // 3d. Root child shell
        match Command::new("/system/bin/sh")
            .args(["-c", "id; cat /proc/self/attr/current; ls -ld /data/adb"])
            .stdin(Stdio::null())
            .output()
        {
            Ok(sh_out) => {
                let sh_stdout = String::from_utf8_lossy(&sh_out.stdout);
                if sh_out.status.success()
                    && sh_stdout.contains("uid=0(root)")
                    && sh_stdout.contains(&ctx_before)
                {
                    report.push("CHILD_SHELL_OK".into());
                } else {
                    report.push(format!(
                        "CHILD_SHELL_WARN (rc={:?} stderr={})",
                        sh_out.status.code(),
                        String::from_utf8_lossy(&sh_out.stderr).trim()
                    ));
                }
            }
            Err(e) => {
                report.push(format!("CHILD_SHELL_WARN (err={e})"));
            }
        }

        // 3e. Root file create/chmod/stat/remove
        let tmp_probe = "/data/local/tmp/.pr_sve_view_verify";
        match fs::write(tmp_probe, b"phaseroot\n") {
            Ok(()) => {
                #[cfg(unix)]
                let _ = fs::set_permissions(tmp_probe, fs::Permissions::from_mode(0o600));
                let _ = fs::remove_file(tmp_probe);
                report.push("ROOT_FILE_OPS_OK".into());
            }
            Err(e) => {
                report.push(format!("ROOT_FILE_OPS_WARN (err={e})"));
            }
        }

        // 3f. Private mount-namespace capability probe in forked child
        let mnt_dir = "/data/local/tmp/.pr_mnt_test";
        let _ = fs::create_dir_all(mnt_dir);
        let mpid = unsafe { raw_syscall6(SYS_CLONE, 17, 0, 0, 0, 0, 0) };
        if mpid < 0 {
            let _ = fs::remove_dir(mnt_dir);
            return Err(format!("clone mount probe failed: {mpid}"));
        }
        if mpid == 0 {
            let ok = (|| -> bool {
                if unsafe { raw_syscall6(SYS_UNSHARE, CLONE_NEWNS, 0, 0, 0, 0, 0) } != 0 {
                    return false;
                }
                let src = b"tmpfs\0";
                let tgt = b"/data/local/tmp/.pr_mnt_test\0";
                let fstype = b"tmpfs\0";
                let mrc = unsafe {
                    raw_syscall6(
                        SYS_MOUNT,
                        src.as_ptr() as usize,
                        tgt.as_ptr() as usize,
                        fstype.as_ptr() as usize,
                        0,
                        0,
                        0,
                    )
                };
                if mrc != 0 {
                    return false;
                }
                let _ = unsafe { raw_syscall6(SYS_UMOUNT2, tgt.as_ptr() as usize, 0, 0, 0, 0, 0) };
                true
            })();
            unsafe { raw_syscall6(SYS_EXIT_GROUP, if ok { 0 } else { 1 }, 0, 0, 0, 0, 0) };
        }
        let mut mst: i32 = 0;
        let mw = unsafe {
            raw_syscall6(
                SYS_WAIT4,
                mpid as usize,
                (&mut mst as *mut i32) as usize,
                0,
                0,
                0,
                0,
            )
        };
        let _ = fs::remove_dir(mnt_dir);
        if mw != mpid || mst != 0 {
            report.push(format!("MOUNT_NS_PROBE_WARN (w={mw} status=0x{mst:x})"));
        } else {
            report.push("MOUNT_NS_PROBE_OK".into());
        }

        // 3g. Executable-in-/data/adb/phaseroot SELinux probe
        let _ = fs::create_dir_all("/data/adb/phaseroot");
        let exec_probe = "/data/adb/phaseroot/.pr_exec_probe.sh";
        match fs::write(exec_probe, b"#!/system/bin/sh\necho EXEC_PROBE_OK\n") {
            Ok(()) => {
                #[cfg(unix)]
                let _ = fs::set_permissions(exec_probe, fs::Permissions::from_mode(0o755));
                let exec_res = Command::new(exec_probe).stdin(Stdio::null()).output();
                let _ = fs::remove_file(exec_probe);
                match exec_res {
                    Ok(o)
                        if o.status.success()
                            && String::from_utf8_lossy(&o.stdout).contains("EXEC_PROBE_OK") =>
                    {
                        report.push("DATA_ADB_EXEC_OK".into());
                    }
                    Ok(o) => {
                        report.push(format!(
                            "DATA_ADB_EXEC_WARN (rc={:?} stderr={})",
                            o.status.code(),
                            String::from_utf8_lossy(&o.stderr).trim()
                        ));
                    }
                    Err(e) => {
                        report.push(format!("DATA_ADB_EXEC_WARN (err={e})"));
                    }
                }
            }
            Err(e) => {
                report.push(format!("DATA_ADB_EXEC_WARN (write err={e})"));
            }
        }

        // 3h. Mountinfo must have zero /product/bin overlay or /dev/.pr_su_stage leaks
        let mountinfo = fs::read_to_string("/proc/self/mountinfo")
            .map_err(|e| format!("read /proc/self/mountinfo: {e}"))?;
        let has_su_mount = mountinfo.lines().any(|l| {
            let mp = l.split_whitespace().nth(4).unwrap_or("");
            mp == "/product/bin" || mp == "/dev/.pr_su_stage"
        });
        if has_su_mount {
            return Err("legacy /product/bin or /dev/.pr_su_stage mount still present".into());
        }
        report.push("MOUNTINFO_CLEAN_OK".into());

        Ok(())
    })();

    // 4. Always revert before printing any buffered output
    sess.revert()
        .map_err(|e| format!("ExecTransientSu(1) failed: {e}"))?;
    for line in &report {
        println!("{line}");
    }
    elevated_res?;
    let ctx_rev = read_proc_attr_current()?;
    if current_uid() != uid_before || ctx_rev != ctx_before {
        return Err(format!(
            "revert mismatch: uid={} ctx={ctx_rev}",
            current_uid()
        ));
    }
    if File::open(&active_boot_dev).is_ok() {
        return Err(format!(
            "reverted process still able to open {}",
            active_boot_dev.display()
        ));
    }
    println!("REVERT_OK (uid={uid_before} ctx={ctx_rev})");

    // 5. Optional M3 RegisterModProc (0x4B03) check
    if check_mod_proc {
        let cpid = unsafe { raw_syscall6(SYS_CLONE, 17, 0, 0, 0, 0, 0) };
        if cpid < 0 {
            return Err(format!("clone mod_proc failed: {cpid}"));
        }
        if cpid == 0 {
            let ok = (|| -> Result<(), String> {
                let csess = PhaseRootSession::open(&secrets)?;
                if csess.register_mod_proc(0) != Err(-22) {
                    return Err("RegisterModProc(0) did not return -22".into());
                }
                let caps = (1u64 << 1) | (1u64 << 21) | MOD_PROC_KERNEL_SID;
                csess
                    .register_mod_proc(caps)
                    .map_err(|e| format!("RegisterModProc(valid) failed: {e}"))?;
                if current_uid() != 0 {
                    return Err("mod_proc uid != 0".into());
                }
                let ceff = read_proc_status_field("CapEff:")?;
                let cbnd = read_proc_status_field("CapBnd:")?;
                let mctx = read_proc_attr_current()?;
                if ceff != "0000000000200002"
                    || cbnd != "0000000000200002"
                    || mctx != "u:r:kernel:s0"
                {
                    return Err(format!(
                        "mod_proc mismatch ceff={ceff} cbnd={cbnd} ctx={mctx}"
                    ));
                }
                csess
                    .revert()
                    .map_err(|e| format!("mod_proc revert failed: {e}"))?;
                if current_uid() != uid_before || read_proc_attr_current()? != ctx_before {
                    return Err("mod_proc revert identity mismatch".into());
                }
                Ok(())
            })();
            let err_code = if ok.is_err() { 1usize } else { 0usize };
            unsafe { raw_syscall6(SYS_EXIT_GROUP, err_code, 0, 0, 0, 0, 0) };
        }
        let mut cst: i32 = 0;
        let cw = unsafe {
            raw_syscall6(
                SYS_WAIT4,
                cpid as usize,
                (&mut cst as *mut i32) as usize,
                0,
                0,
                0,
                0,
            )
        };
        if cw != cpid || cst != 0 {
            return Err(format!(
                "RegisterModProc check failed: w={cw} status=0x{cst:x}"
            ));
        }
        println!("MOD_PROC_OK (CapEff=0000000000200002 CapBnd=0000000000200002)");

        // 5a-bis. RegisterModProc with MOD_PROC_TRUSTED_AVC keeps caller domain & uid while bypassing AVC
        let tpid = unsafe { raw_syscall6(SYS_CLONE, 17, 0, 0, 0, 0, 0) };
        if tpid < 0 {
            return Err(format!("clone trusted_avc failed: {tpid}"));
        }
        if tpid == 0 {
            let ok = (|| -> Result<(), String> {
                let tsess = PhaseRootSession::open(&secrets)?;
                let arg = (1u64 << 1) | MOD_PROC_TRUSTED_AVC;
                tsess
                    .register_mod_proc(arg)
                    .map_err(|e| format!("RegisterModProc(TRUSTED_AVC) failed: {e}"))?;
                if current_uid() != 0 {
                    return Err("trusted_avc uid != 0".into());
                }
                if read_proc_attr_current()? != ctx_before {
                    return Err("trusted_avc unexpectedly mutated SELinux context".into());
                }
                if fs::read_dir("/data/adb").is_err() {
                    return Err("trusted_avc could not read /data/adb".into());
                }
                // Regression: the marker lives on cred and must be inherited across fork+execve by child processes.
                // The old State::trusted_tgids tracked by tgid, so forked children got a new tgid and lost trust—
                // which is exactly what happens when pr-su elevates and execs a shell.
                let child = Command::new("/system/bin/sh")
                    .args(["-c", "ls /data/adb >/dev/null 2>&1"])
                    .stdin(Stdio::null())
                    .output()
                    .map_err(|e| format!("spawn inheritance probe: {e}"))?;
                if !child.status.success() {
                    return Err(format!(
                        "trusted_avc marker not inherited across fork+execve (rc={:?})",
                        child.status.code()
                    ));
                }
                Ok(())
            })();
            let err_code = if ok.is_err() { 1usize } else { 0usize };
            unsafe { raw_syscall6(SYS_EXIT_GROUP, err_code, 0, 0, 0, 0, 0) };
        }
        let mut tst: i32 = 0;
        let tw = unsafe {
            raw_syscall6(
                SYS_WAIT4,
                tpid as usize,
                (&mut tst as *mut i32) as usize,
                0,
                0,
                0,
                0,
            )
        };
        if tw != tpid || tst != 0 {
            return Err(format!(
                "MOD_PROC_TRUSTED_AVC check failed: w={tw} status=0x{tst:x}"
            ));
        }
        println!("MOD_PROC_TRUSTED_AVC_OK (ctx preserved, /data/adb readable, marker inherited by child)");
    }

    // 5b. Policy-gated /product/bin/su virtualization + PHASE_SU (0x4B08 + phase=3) check
    if uid_before != 0 && Path::new("/product/bin/su").exists() {
        return Err("unauthorized UID saw /product/bin/su before SetPolicyUid".into());
    }
    if phase_su_elevate(&secrets) != Err(-1) {
        return Err("PHASE_SU unexpectedly succeeded before SetPolicyUid".into());
    }
    sess.set_policy_uid(uid_before, true)
        .map_err(|e| format!("SetPolicyUid(allow) failed: {e}"))?;
    let su_virt_res = (|| -> Result<(), String> {
        if Path::new("/data/adb/phaseroot/bin/su").exists() {
            if !Path::new("/product/bin/su").exists() {
                return Err("authorized UID could not stat /product/bin/su".into());
            }
            let out = Command::new("/product/bin/su")
                .arg("--version")
                .stdin(Stdio::null())
                .output()
                .map_err(|e| format!("exec /product/bin/su --version: {e}"))?;
            let ver = String::from_utf8_lossy(&out.stdout);
            if !out.status.success() || !ver.contains("SU:OK") {
                return Err(format!(
                    "/product/bin/su --version failed: rc={:?} out={ver}",
                    out.status.code()
                ));
            }
        }
        Ok(())
    })();
    let spid = unsafe { raw_syscall6(SYS_CLONE, 17, 0, 0, 0, 0, 0) };
    if spid < 0 {
        let _ = sess.set_policy_uid(uid_before, false);
        return Err(format!("clone phase_su failed: {spid}"));
    }
    if spid == 0 {
        let rc = if phase_su_elevate(&secrets).is_ok() && current_uid() == 0 {
            0usize
        } else {
            1usize
        };
        unsafe { raw_syscall6(SYS_EXIT_GROUP, rc, 0, 0, 0, 0, 0) };
    }
    let mut sst: i32 = 0;
    let sw = unsafe {
        raw_syscall6(
            SYS_WAIT4,
            spid as usize,
            (&mut sst as *mut i32) as usize,
            0,
            0,
            0,
            0,
        )
    };
    let _ = sess.set_policy_uid(uid_before, false);
    su_virt_res?;
    if sw != spid || sst != 0 {
        return Err(format!(
            "PHASE_SU positive check failed: w={sw} status=0x{sst:x}"
        ));
    }
    if uid_before != 0 && Path::new("/product/bin/su").exists() {
        return Err("unauthorized UID still saw /product/bin/su after SetPolicyUid(false)".into());
    }
    if phase_su_elevate(&secrets) != Err(-1) {
        return Err("PHASE_SU unexpectedly succeeded after revoke".into());
    }
    println!("POLICY_SU_OK (deny->virtualized /product/bin/su & uid=0->deny)");

    // 6. RevokeSession + RevokeAll
    sess.revoke_session(0)
        .map_err(|e| format!("RevokeSession failed: {e}"))?;
    let s2 = PhaseRootSession::open(&secrets)?;
    s2.revoke_all()
        .map_err(|e| format!("RevokeAll failed: {e}"))?;
    println!("REVOKE_OK");
    println!("PR_VERIFY_PASS");
    Ok(())
}
