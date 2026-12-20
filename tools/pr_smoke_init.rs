// SPDX-License-Identifier: GPL-2.0-only
//! Static AArch64 Linux `/init` smoke test for PhaseRoot QEMU `-cpu max` verification.

use std::io::Write;

const PR_MAGIC: u32 = 0x5052_4B31;
const PR_IOCTL_GRANT_SESSION: usize = 0x4B01;
const PR_IOCTL_EXEC_TRANSIENT_SU: usize = 0x4B02;
const PR_IOCTL_REGISTER_MOD_PROC: usize = 0x4B03;
const PR_IOCTL_REVOKE_ALL: usize = 0x4B06;
const PR_IOCTL_REVOKE_SESSION: usize = 0x4B07;

const SYS_IOCTL: usize = 29;
const SYS_CLOSE: usize = 57;
const SYS_EXIT_GROUP: usize = 94;
const SYS_SYSLOG: usize = 116;
const SYS_REBOOT: usize = 142;
const SYS_SETRESUID: usize = 147;
const SYS_SETRESGID: usize = 149;
const SYS_GETPID: usize = 172;
const SYS_GETUID: usize = 174;
const SYS_GETEUID: usize = 175;
const SYS_GETGID: usize = 176;
const SYS_GETEGID: usize = 177;
const SYS_CLONE: usize = 220;
const SYS_WAIT4: usize = 260;

const EPERM: isize = -1;
const ENOTTY: isize = -25;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(h: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for t in 0..16 {
        w[t] = u32::from_be_bytes([
            block[t * 4],
            block[t * 4 + 1],
            block[t * 4 + 2],
            block[t * 4 + 3],
        ]);
    }
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for t in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[t])
            .wrapping_add(w[t]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = [
        0x6a09e667u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut i = 0;
    while i + 64 <= data.len() {
        sha256_compress(&mut h, &data[i..i + 64]);
        i += 64;
    }
    let mut block = [0u8; 64];
    let rem = data.len() - i;
    block[..rem].copy_from_slice(&data[i..]);
    block[rem] = 0x80;
    if rem >= 56 {
        sha256_compress(&mut h, &block);
        block = [0u8; 64];
    }
    let bits = (data.len() as u64) * 8;
    block[56..64].copy_from_slice(&bits.to_be_bytes());
    sha256_compress(&mut h, &block);
    let mut out = [0u8; 32];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn compute_response(verify_key: &[u8; 32], challenge: u64, uid: u32) -> [u8; 32] {
    let domain = b"phaseroot/response/v1";
    let mut ipad = [0x36u8; 64 + 21 + 8 + 4];
    let mut opad = [0x5cu8; 64 + 32];
    for i in 0..32 {
        ipad[i] ^= verify_key[i];
        opad[i] ^= verify_key[i];
    }
    ipad[64..85].copy_from_slice(domain);
    ipad[85..93].copy_from_slice(&challenge.to_le_bytes());
    ipad[93..97].copy_from_slice(&uid.to_le_bytes());
    let inner = sha256(&ipad);
    opad[64..96].copy_from_slice(&inner);
    sha256(&opad)
}

#[cfg(target_arch = "aarch64")]
unsafe fn raw_syscall6(
    nr: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> isize {
    let ret: isize;
    core::arch::asm!(
        "svc #0",
        in("x8") nr,
        inlateout("x0") a0 as isize => ret,
        in("x1") a1,
        in("x2") a2,
        in("x3") a3,
        in("x4") a4,
        in("x5") a5,
        options(nostack)
    );
    ret
}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn raw_syscall6(
    _nr: usize,
    _a0: usize,
    _a1: usize,
    _a2: usize,
    _a3: usize,
    _a4: usize,
    _a5: usize,
) -> isize {
    -38
}

fn poweroff() -> ! {
    let _ = std::io::stdout().flush();
    unsafe {
        let _ = raw_syscall6(SYS_REBOOT, 0xfee1_dead, 0x2812_1969, 0x4321_fedc, 0, 0, 0);
        let _ = raw_syscall6(SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0);
    }
    loop {}
}

/// Probes the in-kernel one-shot entry-mode repair (present only in boot-recoverN images).
///
/// Creates /data/local/tmp/.pr_su at 0600 and opens it: that open fires the boot trigger, whose
/// recovery branch rewrites the mode to 0755 on a recovery image and leaves it alone otherwise.
/// Informational only - it must print a mode either way and never fails the smoke.
fn recovery_mode_probe() {
    use std::os::unix::fs::PermissionsExt;
    let dir = "/data/local/tmp";
    let path = "/data/local/tmp/.pr_su";
    let flush = |s: String| {
        println!("{s}");
        use std::io::Write as _;
        let _ = std::io::stdout().flush();
    };
    let _ = dir;
    // The file is shipped in the initramfs at 0600; opening it here is the trigger. Creating it first
    // is pointless: that create is itself a /data open, so the trigger would fire before the file
    // exists and the one-shot repair would never run again.
    if let Err(e) = std::fs::File::open(path) {
        flush(format!("RECOVERY_MODE=open_failed({e})"));
        return;
    }
    // The open is the trigger.
    let _ = std::fs::File::open(path);
    let mode = std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0);
    flush(format!("RECOVERY_MODE={mode:03o}"));
    let _ = std::fs::remove_file(path);
}

/// Probes whether a non-root caller can reach the served entry via a `./` padded path.
///
/// With normalized path matching the variant must be denied just like the exact path (both -ENOENT).
/// Reports PATHVARIANT=<10 opened via ./, 11 opened exact, 12 both denied>.
fn path_variant_probe() {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions("/data/local/tmp/.pr_su", std::fs::Permissions::from_mode(0o755));
    let pid = unsafe { raw_syscall6(SYS_CLONE, 17, 0, 0, 0, 0, 0) };
    if pid < 0 { println!("PATHVARIANT=clone_fail"); return; }
    if pid == 0 {
        let _ = unsafe { raw_syscall6(SYS_SETRESGID, 12345, 12345, 12345, 0, 0, 0) };
        if unsafe { raw_syscall6(SYS_SETRESUID, 12345, 12345, 12345, 0, 0, 0) } != 0 {
            std::process::exit(20);
        }
        let variant = std::fs::File::open("/data/local/tmp/./.pr_su").is_ok();
        let exact = std::fs::File::open("/data/local/tmp/.pr_su").is_ok();
        std::process::exit(if variant { 10 } else if exact { 11 } else { 12 });
    }
    let mut st: i32 = 0;
    unsafe {
        raw_syscall6(SYS_WAIT4, pid as usize, (&mut st as *mut i32) as usize, 0, 0, 0, 0)
    };
    use std::io::Write as _;
    println!("PATHVARIANT={}", (st >> 8) & 0xff);
    let _ = std::io::stdout().flush();
}


fn run_smoke(secrets_path: &str) -> Result<(), String> {
    recovery_mode_probe();
    path_variant_probe();
    // 1. Self-test known-answer vector
    let want: [u8; 32] = [
        0x1e, 0x28, 0x74, 0x72, 0xe7, 0xeb, 0x89, 0x24, 0x24, 0x3e, 0x97, 0x27, 0xfc, 0x15, 0x89,
        0xd0, 0x5f, 0xc4, 0x60, 0xda, 0x4d, 0xa3, 0x8c, 0xca, 0xe9, 0x0a, 0xb6, 0x1f, 0x16, 0x12,
        0x62, 0x0e,
    ];
    if compute_response(&[0x11u8; 32], 0x0123_4567_89AB_CDEF, 1000) != want {
        return Err("SELF_TEST mismatch".into());
    }
    println!("SELF_TEST_OK");

    let cfg = std::fs::read(secrets_path).map_err(|e| format!("read {secrets_path}: {e}"))?;
    if cfg.len() != 512 {
        return Err(format!("bad secrets len {}", cfg.len()));
    }
    let magic = u32::from_le_bytes(cfg[0..4].try_into().unwrap());
    if magic != PR_MAGIC {
        return Err(format!("bad magic 0x{magic:08x}"));
    }
    let entry_id = u16::from_le_bytes(cfg[0x0C..0x0E].try_into().unwrap());
    let key = u64::from_le_bytes(cfg[0x10..0x18].try_into().unwrap()) as usize;
    let verify_key: [u8; 32] = cfg[0x18..0x38].try_into().unwrap();
    let sys_nr = match entry_id {
        10 => 232, // mincore
        11 => 227, // msync
        12 => 90,  // capget
        13 => 141, // getpriority
        1 | 3 => SYS_SYSLOG,
        _ => SYS_REBOOT,
    };

    // 2. Miss path (passthrough)
    let miss_ret = unsafe { raw_syscall6(sys_nr, 0x1234, 0, 0, 0, 0, 0) };
    if miss_ret >= 0 {
        return Err(format!("miss_ret unexpected {miss_ret}"));
    }
    println!("MISS_OK (ret={miss_ret})");

    // 3. Bad HMAC + single-use consumption
    let ch1 = unsafe { raw_syscall6(sys_nr, key, 0, 0, 0, 0, 0) };
    if ch1 <= 0 {
        return Err(format!("phase1 (neg) failed: {ch1}"));
    }
    let bad_ret = unsafe { raw_syscall6(sys_nr, key, 1, 0xDEAD, 0, 0, 0) };
    if bad_ret != EPERM {
        return Err(format!("bad HMAC expected -1, got {bad_ret}"));
    }
    let uid = unsafe { raw_syscall6(SYS_GETUID, 0, 0, 0, 0, 0, 0) } as u32;
    let tag1 = compute_response(&verify_key, ch1 as u64, uid);
    let replay_ret = unsafe {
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
    if replay_ret != EPERM {
        return Err(format!("single-use expected -1, got {replay_ret}"));
    }
    println!("NEG_SINGLE_USE_OK");

    // 4. Positive handshake -> fd
    let ch2 = unsafe { raw_syscall6(sys_nr, key, 0, 0, 0, 0, 0) };
    if ch2 <= 0 {
        return Err(format!("phase1 failed: {ch2}"));
    }
    let tag2 = compute_response(&verify_key, ch2 as u64, uid);
    let fd = unsafe {
        raw_syscall6(
            sys_nr,
            key,
            1,
            u64::from_le_bytes(tag2[0..8].try_into().unwrap()) as usize,
            u64::from_le_bytes(tag2[8..16].try_into().unwrap()) as usize,
            u64::from_le_bytes(tag2[16..24].try_into().unwrap()) as usize,
            u64::from_le_bytes(tag2[24..32].try_into().unwrap()) as usize,
        )
    };
    if fd < 0 {
        return Err(format!("phase2 failed: {fd}"));
    }
    println!("HANDSHAKE_FD_OK (fd={fd})");

    // 5. GrantSession + unknown ioctl
    let sid = unsafe { raw_syscall6(SYS_IOCTL, fd as usize, PR_IOCTL_GRANT_SESSION, 0, 0, 0, 0) };
    if sid < 1 {
        return Err(format!("GrantSession failed: {sid}"));
    }
    let unk = unsafe { raw_syscall6(SYS_IOCTL, fd as usize, 0x9999, 0, 0, 0, 0) };
    if unk != ENOTTY {
        return Err(format!("unknown ioctl expected -25, got {unk}"));
    }
    println!("IOCTL_GRANT_OK (sid={sid}) IOCTL_ENOTTY_OK");

    // 6. AC-17 fork binding check via raw clone(SIGCHLD=17)
    let pid = unsafe { raw_syscall6(SYS_CLONE, 17, 0, 0, 0, 0, 0) };
    if pid < 0 {
        return Err(format!("clone failed: {pid}"));
    }
    if pid == 0 {
        let r = unsafe { raw_syscall6(SYS_IOCTL, fd as usize, PR_IOCTL_GRANT_SESSION, 0, 0, 0, 0) };
        let code = if r == EPERM { 0 } else { 1 };
        unsafe { raw_syscall6(SYS_EXIT_GROUP, code, 0, 0, 0, 0, 0) };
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
        return Err(format!("AC-17 fork check failed: w={w} status=0x{status:x}"));
    }
    unsafe { raw_syscall6(SYS_CLOSE, fd as usize, 0, 0, 0, 0, 0) };
    println!("AC17_FORK_OK");

    // 7. 20-cycle leak check
    for i in 0..20 {
        let ch = unsafe { raw_syscall6(sys_nr, key, 0, 0, 0, 0, 0) };
        if ch <= 0 {
            return Err(format!("leak loop {i} phase1={ch}"));
        }
        let tag = compute_response(&verify_key, ch as u64, uid);
        let lfd = unsafe {
            raw_syscall6(
                sys_nr,
                key,
                1,
                u64::from_le_bytes(tag[0..8].try_into().unwrap()) as usize,
                u64::from_le_bytes(tag[8..16].try_into().unwrap()) as usize,
                u64::from_le_bytes(tag[16..24].try_into().unwrap()) as usize,
                u64::from_le_bytes(tag[24..32].try_into().unwrap()) as usize,
            )
        };
        if lfd < 0 {
            return Err(format!("leak loop {i} phase2={lfd}"));
        }
        let lsid = unsafe {
            raw_syscall6(
                SYS_IOCTL,
                lfd as usize,
                PR_IOCTL_GRANT_SESSION,
                0,
                0,
                0,
                0,
            )
        };
        unsafe { raw_syscall6(SYS_CLOSE, lfd as usize, 0, 0, 0, 0, 0) };
        if lsid < 1 {
            return Err(format!("leak loop {i} ioctl={lsid}"));
        }
    }
    println!("LEAK_LOOP_20_OK");

    // 8. ExecTransientSu (0x4B02): 100-cycle elevate (2000 -> 0) and revert (0 -> 2000)
    let pid_su = unsafe { raw_syscall6(SYS_CLONE, 17, 0, 0, 0, 0, 0) };
    if pid_su < 0 {
        return Err(format!("clone su failed: {pid_su}"));
    }
    if pid_su == 0 {
        let code = (|| -> Result<(), ()> {
            let cur_uid = unsafe { raw_syscall6(SYS_GETUID, 0, 0, 0, 0, 0, 0) };
            if cur_uid == 0 {
                if unsafe { raw_syscall6(SYS_SETRESGID, 2000, 2000, 2000, 0, 0, 0) } != 0 {
                    return Err(());
                }
                if unsafe { raw_syscall6(SYS_SETRESUID, 2000, 2000, 2000, 0, 0, 0) } != 0 {
                    return Err(());
                }
            }
            let c_uid = unsafe { raw_syscall6(SYS_GETUID, 0, 0, 0, 0, 0, 0) };
            let c_euid = unsafe { raw_syscall6(SYS_GETEUID, 0, 0, 0, 0, 0, 0) };
            if c_uid != 2000 || c_euid != 2000 {
                return Err(());
            }
            let ch = unsafe { raw_syscall6(sys_nr, key, 0, 0, 0, 0, 0) };
            if ch <= 0 {
                return Err(());
            }
            let tag = compute_response(&verify_key, ch as u64, 2000);
            let sfd = unsafe {
                raw_syscall6(
                    sys_nr,
                    key,
                    1,
                    u64::from_le_bytes(tag[0..8].try_into().unwrap()) as usize,
                    u64::from_le_bytes(tag[8..16].try_into().unwrap()) as usize,
                    u64::from_le_bytes(tag[16..24].try_into().unwrap()) as usize,
                    u64::from_le_bytes(tag[24..32].try_into().unwrap()) as usize,
                )
            };
            if sfd < 0 {
                return Err(());
            }
            let sfd_sid = unsafe {
                raw_syscall6(SYS_IOCTL, sfd as usize, PR_IOCTL_GRANT_SESSION, 0, 0, 0, 0)
            };
            if sfd_sid < 1 {
                return Err(());
            }
            for iter_su in 0..100 {
                let ctx_before = if iter_su == 0 {
                    std::fs::read_to_string("/proc/self/attr/current").ok()
                } else {
                    None
                };
                let r_elev = unsafe {
                    raw_syscall6(
                        sys_nr,
                        key,
                        2,
                        sfd_sid as usize,
                        PR_IOCTL_EXEC_TRANSIENT_SU,
                        0,
                        0,
                    )
                };
                if r_elev != 0 {
                    println!("SU_ERR iter={iter_su} r_elev={r_elev}");
                    return Err(());
                }
                if unsafe { raw_syscall6(SYS_GETUID, 0, 0, 0, 0, 0, 0) } != 0
                    || unsafe { raw_syscall6(SYS_GETEUID, 0, 0, 0, 0, 0, 0) } != 0
                    || unsafe { raw_syscall6(SYS_GETGID, 0, 0, 0, 0, 0, 0) } != 0
                    || unsafe { raw_syscall6(SYS_GETEGID, 0, 0, 0, 0, 0, 0) } != 0
                {
                    return Err(());
                }
                let ctx_elev = if iter_su == 0 {
                    std::fs::read_to_string("/proc/self/attr/current").ok()
                } else {
                    None
                };
                if unsafe {
                    raw_syscall6(
                        sys_nr,
                        key,
                        2,
                        sfd_sid as usize,
                        PR_IOCTL_EXEC_TRANSIENT_SU,
                        1,
                        0,
                    )
                } != 0
                {
                    return Err(());
                }
                if unsafe { raw_syscall6(SYS_GETUID, 0, 0, 0, 0, 0, 0) } != 2000
                    || unsafe { raw_syscall6(SYS_GETEUID, 0, 0, 0, 0, 0, 0) } != 2000
                    || unsafe { raw_syscall6(SYS_GETGID, 0, 0, 0, 0, 0, 0) } != 2000
                    || unsafe { raw_syscall6(SYS_GETEGID, 0, 0, 0, 0, 0, 0) } != 2000
                {
                    return Err(());
                }
                if let (Some(c0), Some(c1)) = (ctx_before, ctx_elev) {
                    let c2 = std::fs::read_to_string("/proc/self/attr/current").unwrap_or_default();
                    let s0 = c0.trim_end_matches('\0').trim();
                    let s1 = c1.trim_end_matches('\0').trim();
                    let s2 = c2.trim_end_matches('\0').trim();
                    println!("SELINUX_CTX before={s0} elevated={s1} reverted={s2}");
                    if s1 == s0 || s2 != s0 {
                        return Err(());
                    }
                }
            }
            // M3 RegisterModProc (0x4B03) via PHASE_DISPATCH = 2
            let r_inv = unsafe {
                raw_syscall6(
                    sys_nr,
                    key,
                    2,
                    sfd_sid as usize,
                    PR_IOCTL_REGISTER_MOD_PROC,
                    0,
                    0,
                )
            };
            if r_inv != -22 {
                println!("MOD_PROC_ERR inv={r_inv}");
                return Err(());
            }
            let mod_arg: usize = (1usize << 1) | (1usize << 21) | (1usize << 63);
            let r_mod = unsafe {
                raw_syscall6(
                    sys_nr,
                    key,
                    2,
                    sfd_sid as usize,
                    PR_IOCTL_REGISTER_MOD_PROC,
                    mod_arg,
                    0,
                )
            };
            if r_mod != 0 {
                println!("MOD_PROC_ERR mod={r_mod}");
                return Err(());
            }
            if unsafe { raw_syscall6(SYS_GETUID, 0, 0, 0, 0, 0, 0) } != 0 {
                return Err(());
            }
            let st_txt = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
            if !st_txt.is_empty()
                && !st_txt
                    .lines()
                    .any(|l| l.starts_with("CapEff:") && l.trim().ends_with("0000000000200002"))
            {
                println!(
                    "MOD_PROC_CAP_ERR: {}",
                    st_txt.lines().find(|l| l.starts_with("CapEff:")).unwrap_or("none")
                );
                return Err(());
            }
            if unsafe {
                raw_syscall6(
                    sys_nr,
                    key,
                    2,
                    sfd_sid as usize,
                    PR_IOCTL_EXEC_TRANSIENT_SU,
                    1,
                    0,
                )
            } != 0
            {
                return Err(());
            }
            if unsafe { raw_syscall6(SYS_GETUID, 0, 0, 0, 0, 0, 0) } != 2000 {
                return Err(());
            }
            unsafe { raw_syscall6(SYS_CLOSE, sfd as usize, 0, 0, 0, 0, 0) };
            Ok(())
        })();
        unsafe { raw_syscall6(SYS_EXIT_GROUP, if code.is_ok() { 0 } else { 1 }, 0, 0, 0, 0, 0) };
    }
    let mut st_su: i32 = 0;
    let w_su = unsafe {
        raw_syscall6(
            SYS_WAIT4,
            pid_su as usize,
            (&mut st_su as *mut i32) as usize,
            0,
            0,
            0,
            0,
        )
    };
    if w_su != pid_su || st_su != 0 {
        return Err(format!("ExecTransientSu 100-cycle failed: w={w_su} status=0x{st_su:x}"));
    }
    println!("SU_ELEVATE_REVERT_100_OK (2000->0->2000)");

    // 9. RevokeSession (0x4B07) & RevokeAll (0x4B06)
    let open_fd = |u: u32| -> Result<usize, String> {
        let ch = unsafe { raw_syscall6(sys_nr, key, 0, 0, 0, 0, 0) };
        if ch <= 0 {
            return Err(format!("revoke phase1={ch}"));
        }
        let t = compute_response(&verify_key, ch as u64, u);
        let f = unsafe {
            raw_syscall6(
                sys_nr,
                key,
                1,
                u64::from_le_bytes(t[0..8].try_into().unwrap()) as usize,
                u64::from_le_bytes(t[8..16].try_into().unwrap()) as usize,
                u64::from_le_bytes(t[16..24].try_into().unwrap()) as usize,
                u64::from_le_bytes(t[24..32].try_into().unwrap()) as usize,
            )
        };
        if f < 0 {
            return Err(format!("revoke phase2={f}"));
        }
        Ok(f as usize)
    };

    let fd1 = open_fd(uid)?;
    if unsafe { raw_syscall6(SYS_IOCTL, fd1, PR_IOCTL_REVOKE_SESSION, 0, 0, 0, 0) } != 0 {
        return Err("RevokeSession failed".into());
    }
    if unsafe { raw_syscall6(SYS_IOCTL, fd1, PR_IOCTL_GRANT_SESSION, 0, 0, 0, 0) } != EPERM {
        return Err("RevokeSession did not invalidate fd1".into());
    }
    unsafe { raw_syscall6(SYS_CLOSE, fd1, 0, 0, 0, 0, 0) };

    let fd2 = open_fd(uid)?;
    let fd3 = open_fd(uid)?;
    if unsafe { raw_syscall6(SYS_IOCTL, fd2, PR_IOCTL_REVOKE_ALL, 0, 0, 0, 0) } != 0 {
        return Err("RevokeAll failed".into());
    }
    if unsafe { raw_syscall6(SYS_IOCTL, fd2, PR_IOCTL_GRANT_SESSION, 0, 0, 0, 0) } != EPERM
        || unsafe { raw_syscall6(SYS_IOCTL, fd3, PR_IOCTL_GRANT_SESSION, 0, 0, 0, 0) } != EPERM
    {
        return Err("RevokeAll did not invalidate fd2/fd3".into());
    }
    unsafe {
        raw_syscall6(SYS_CLOSE, fd2, 0, 0, 0, 0, 0);
        raw_syscall6(SYS_CLOSE, fd3, 0, 0, 0, 0, 0);
    }
    println!("REVOKE_OK");

    println!("PR_SMOKE_PASS (entry_id={entry_id} sys={sys_nr} sid={sid})");
    Ok(())
}

fn main() {
    let mut secrets_path = String::from("/etc/pr-secrets.bin");
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--secrets" {
            if let Some(p) = args.next() {
                secrets_path = p;
            }
        }
    }
    let res = run_smoke(&secrets_path);
    if let Err(ref e) = res {
        println!("PR_SMOKE_FAIL: {e}");
    }
    let pid = unsafe { raw_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) };
    if pid == 1 {
        poweroff();
    }
    std::process::exit(if res.is_ok() { 0 } else { 1 });
}
