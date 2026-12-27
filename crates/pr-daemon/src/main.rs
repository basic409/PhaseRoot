// SPDX-License-Identifier: GPL-2.0-only
// PhaseRoot's local policy service signs decisions for entry requests.
// The response authenticates the service decision. Owner approval requires separate evidence.
//
// Startup can use stdin or a file. The legacy daemon vault stores a plaintext copy.
// Socket peer credentials describe the connected process. The original app identity is
// supplied by the request. Missing or unreadable policy is treated as a denial.
// The response carries the decision and signature without the signing key.
// Keep startup credentials separate from the protocol's trust claims.

// `raw_syscall6` inside `imp` uses `svc #0` with x0/x8 registers, which is valid only on aarch64,
// and also uses `std::os::unix`. Host builds (x86_64 Linux / Windows) compile the stub `main`
// below; the real daemon runs only on device.
#[cfg(all(unix, target_arch = "aarch64"))]
mod imp {
    // SPDX-License-Identifier: GPL-2.0-only

    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;

    use pr_daemon::admin_auth::{self, AdminSecrets};
    use pr_daemon::{fresh_nonce, Authorizer, Challenge, PROTOCOL_VERSION};
    use zeroize::{Zeroize, Zeroizing};

    const DEFAULT_SOCKET: &str = "/data/adb/phaseroot/run/core.sock";

    /// Opens a root-owned, non-symlink regular file with `O_NOFOLLOW` and verifies `fstat` trust
    /// (regular file, uid == 0, no group/other permission bits, bounded size).
    pub fn read_trusted_root_file(path: &Path, max_bytes: u64) -> Result<String, String> {
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| format!("open {}: {e}", path.display()))?;
        let meta = f
            .metadata()
            .map_err(|e| format!("fstat {}: {e}", path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        if meta.uid() != 0 || (meta.mode() & 0o077) != 0 {
            return Err(format!(
                "{} untrusted metadata (uid={} mode={:o})",
                path.display(),
                meta.uid(),
                meta.mode() & 0o777
            ));
        }
        if meta.len() > max_bytes {
            return Err(format!(
                "{} exceeds size limit ({})",
                path.display(),
                max_bytes
            ));
        }
        let mut buf = String::new();
        std::io::Read::by_ref(&mut f)
            .take(max_bytes + 1)
            .read_to_string(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if buf.len() as u64 > max_bytes {
            return Err(format!("{} grew past size limit", path.display()));
        }
        Ok(buf)
    }

    /// Zero-overwrites a file in place before unlinking it so no plaintext credential survives.
    fn wipe_and_remove(path: &Path) {
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
            if len > 0 && len <= 1024 * 1024 {
                let zeros = vec![0u8; len as usize];
                let _ = f.write_all(&zeros);
                let _ = f.sync_all();
            }
        }
        let _ = std::fs::remove_file(path);
    }

    /// Random 16-hex suffix for temp files written by the daemon.
    fn rand_suffix() -> String {
        let mut buf = [0u8; 8];
        if getrandom::getrandom(&mut buf).is_ok() {
            return buf.iter().map(|b| format!("{b:02x}")).collect();
        }
        format!("{:x}", std::process::id())
    }

    /// RAII slot guard limiting concurrent connection handler threads.
    struct ConnGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for ConnGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }

    #[allow(dead_code)]
    pub fn main() {
        if let Err(e) = run() {
            eprintln!("pr-daemon: {e}");
            std::process::exit(1);
        }
    }

    pub fn run() -> Result<(), String> {
        let args = load_args();
        // A daemon must not share the launcher's process group: the usual launcher is an su session,
        // and su's watchdog kills the whole group the moment that session ends - a boot-time start
        // would lose the daemon seconds later. A new session puts it outside that group.
        detach_session();
        // Moving out of the launcher's cgroup is what actually keeps the daemon alive: Android's
        // libprocessgroup removes /sys/fs/cgroup/uid_<uid>/pid_<pid> (killing its members) as soon as
        // the launching group exits - an init oneshot service, or an app the user swipes away.
        escape_process_cgroup();

        // Passphrase source: --pass-file (deleted right after reading) or stdin.
        //
        // A "persist the passphrase to a root-only 0600 file for unattended boot" mode was
        // removed on purpose: that is plaintext credential persistence, and its lifecycle
        // (clear, upgrade, rollback, copies in flash/backups) cannot be closed. Unattended
        // startup has to wait for a proper service-identity key design.
        let mut passphrase: Zeroizing<String> = if let Some(path) = take(&args, "--pass-file") {
            let text = Zeroizing::new(
                read_trusted_root_file(Path::new(&path), 4096)
                    .map_err(|e| format!("read pass-file: {e}"))?,
            );
            wipe_and_remove(Path::new(&path));
            Zeroizing::new(text.trim_end_matches(['\n', '\r']).to_string())
        } else {
            let mut s = Zeroizing::new(String::new());
            std::io::stdin()
                .read_to_string(&mut s)
                .map_err(|e| format!("read stdin: {e}"))?;
            let trimmed = Zeroizing::new(s.trim_end_matches(['\n', '\r']).to_string());
            s.zeroize();
            trimmed
        };
        if passphrase.is_empty() {
            return Err("empty passphrase".into());
        }
        let salt_path = take(&args, "--salt").ok_or("missing --salt <path>")?;
        let salt =
            Zeroizing::new(std::fs::read(&salt_path).map_err(|e| format!("read salt: {e}"))?);
        let key = pr_keys::KeyMaterial::derive(passphrase.as_bytes(), &salt)
            .map_err(|e| format!("derive: {e}"))?;
        passphrase.zeroize();
        let pk = key.public_key_bytes();
        println!(
            "{{\"public_key\":\"{}\",\"fingerprint\":\"{}\"}}",
            hex(&pk),
            key.fingerprint()
        );
        // ADMIN auth key: only from the PatchConfig file --secrets points at. Without it ADMIN is always refused;
        // a file that exists but fails the trust conditions (owner/mode/CRC) also leaves ADMIN disabled, with
        // only one log line, so a fixable file attribute never takes the whole daemon down.
        let secrets: Option<std::sync::Arc<AdminSecrets>> = match take(&args, "--secrets") {
            Some(path) => {
                let path = Path::new(&path);
                match admin_auth::check_secrets_trust(path)
                    .and_then(|_| AdminSecrets::from_file(path))
                {
                    Ok(s) => Some(std::sync::Arc::new(s)),
                    Err(e) => {
                        eprintln!("pr-daemon: --secrets unusable (ADMIN disabled): {e}");
                        None
                    }
                }
            }
            None => None,
        };
        if secrets.is_none() {
            eprintln!("pr-daemon: no --secrets given: ADMIN writes disabled (fail closed)");
        }

        let socket_path = take(&args, "--socket").unwrap_or_else(|| DEFAULT_SOCKET.to_string());
        let policy_path = take(&args, "--policy");
        // Neutral, plausible OEM daemon name: the process name is visible to every app via ps.
        let name = take(&args, "--name").unwrap_or_else(|| "hwmon".to_string());

        if !take_singleton_lock(&socket_path) {
            eprintln!("pr-daemon: another instance is running");
            std::process::exit(0);
        }
        set_process_name(&name);
        // Publish the service identity only after this instance won the singleton lock:
        // writing it first lets a losing instance overwrite the live instance's identity.
        if let Some(path) = take(&args, "--pub-out") {
            let p = Path::new(&path);
            if let Some(dir) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::create_dir_all(dir)
                    .map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
            }
            let tmp = p.with_file_name(format!(".pr-pub-{}.tmp", rand_suffix()));
            {
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o644)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&tmp)
                    .map_err(|e| format!("write pub-out: {e}"))?;
                f.write_all(format!("{}\n", hex(&pk)).as_bytes())
                    .map_err(|e| format!("write pub-out: {e}"))?;
                f.sync_all().map_err(|e| format!("fsync pub-out: {e}"))?;
            }
            std::fs::rename(&tmp, p).map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                format!("commit pub-out: {e}")
            })?;
        }

        // Restrict newly created sockets, lock files, and PID files to owner-only from the start.
        unsafe {
            libc::umask(0o077);
        }
        let sock = Path::new(&socket_path);
        if let Some(dir) = sock.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;

            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let _ = std::fs::remove_file(sock);
        // The framework phase needs the package service, which on this platform answers minutes after
        // sys.boot_completed, while the boot hook runs inside a oneshot init service that init tears down
        // as soon as it exits. This process outlives that service (own session, escaped cgroup), so the
        // work is handed to a child that inherits both and therefore survives the service exit.
        if !args.iter().any(|a| a == "--no-late-phase") {
            spawn_late_phase(&socket_path);
        }

        // A second, independent safety net: even when the boot phase cannot see the framework, a
        // minute-by-minute retry from fresh processes reaches it eventually.
        // `spawn_late_phase` is the single Boot FSM driver (no parallel reconcile retry thread).
        let listener = UnixListener::bind(sock).map_err(|e| format!("bind: {e}"))?;
        // 0600: root-only socket. The entry binary connects after elevating (see su_bin ordering),
        // so the peer is always root and reports the real caller UID captured before elevation.
        std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod sock: {e}"))?;
        {
            let pid_path = format!("{socket_path}.pid");
            let _ = std::fs::write(&pid_path, std::process::id().to_string());
            let _ = std::fs::set_permissions(&pid_path, std::fs::Permissions::from_mode(0o600));
        }

        let auth = std::sync::Arc::new(std::sync::Mutex::new(Authorizer::new(key)));
        // The daemon owns the authorization state: it loads the rules once and only re-reads
        // when the persisted file changes.
        //
        // Reconcile the derived kernel-replay table with the document we just loaded: a policy
        // written by an older build (or by a path that did not republish) must not survive as a
        // stale grant set across the next boot. The publish runs inside `load` so there is no path
        // that loads a snapshot without it; a failure is reported here instead of being swallowed.
        // The daemon keeps serving either way: an untrusted document or an untrusted ledger denies
        // every request, and exiting would remove the ADMIN recovery path as well.
        let (loaded, published) = PolicyCache::load(Path::new(
            policy_path
                .as_deref()
                .unwrap_or("/data/adb/phaseroot/policy.json"),
        ));
        if let Err(e) = published {
            eprintln!("pr-daemon: failed to sync the kernel allow table at startup: {e}");
        }
        let cache = std::sync::Arc::new(std::sync::Mutex::new(loaded));
        // The last ADMIN transaction stays findable across restarts: rules carry txn and last_txn is filled on load.
        if let Some(txn) = cache
            .lock()
            .ok()
            .and_then(|c| c.last_txn().map(str::to_string))
        {
            eprintln!("pr-daemon: policy loaded, last txn={txn}");
        }
        const MAX_CONCURRENT_CONNS: usize = 32;
        let active_conns = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for conn in listener.incoming() {
            let Ok(stream) = conn else { continue };
            // Atomically claim a connection slot; reject immediately when saturated.
            let claimed = loop {
                let cur = active_conns.load(std::sync::atomic::Ordering::Acquire);
                if cur >= MAX_CONCURRENT_CONNS {
                    break false;
                }
                if active_conns
                    .compare_exchange_weak(
                        cur,
                        cur + 1,
                        std::sync::atomic::Ordering::AcqRel,
                        std::sync::atomic::Ordering::Acquire,
                    )
                    .is_ok()
                {
                    break true;
                }
            };
            if !claimed {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                continue;
            }
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
            let shared = std::sync::Arc::clone(&auth);
            let rules = std::sync::Arc::clone(&cache);
            let keys = secrets.clone();
            let guard = ConnGuard(std::sync::Arc::clone(&active_conns));
            std::thread::spawn(move || {
                let _guard = guard;
                let _ = serve(stream, &shared, &rules, &keys);
            });
        }
        Ok(())
    }

    /// Takes the same exclusive policy lock the CLI uses for a direct write.
    fn lock_policy(policy_path: &std::path::Path) -> Result<std::fs::File, String> {
        let dir = policy_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        let path = dir.join("policy.lock");
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).custom_flags(libc::O_NOFOLLOW);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&path)
            .map_err(|e| format!("open {}: {e}", path.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("stat {}: {e}", path.display()))?;
        if !meta.file_type().is_file() || meta.uid() != 0 || (meta.mode() & 0o077) != 0 {
            return Err(format!("untrusted lock file {}", path.display()));
        }
        file.lock()
            .map_err(|e| format!("lock {}: {e}", path.display()))?;
        Ok(file)
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct PolicyMeta {
        mtime: Option<std::time::SystemTime>,
        size: u64,
        dev: u64,
        ino: u64,
        ctime: i64,
        ctime_nsec: i64,
    }

    impl PolicyMeta {
        fn from_meta(m: &std::fs::Metadata) -> Self {
            Self {
                mtime: m.modified().ok(),
                size: m.len(),
                dev: m.dev(),
                ino: m.ino(),
                ctime: m.ctime(),
                ctime_nsec: m.ctime_nsec(),
            }
        }
    }

    /// Authorization state owned by the daemon.
    ///
    /// The daemon keeps the parsed rules in memory and is the only component that turns them
    /// into decisions. The file is a persistence detail: it is re-read only when its metadata
    /// (mtime, size, dev/ino, ctime) changes, so callers cannot race a decision with a half-written file.
    pub struct PolicyCache {
        path: std::path::PathBuf,
        meta: Option<PolicyMeta>,
        /// Monotonic commit counter for this process; echoed to ADMIN callers so a receipt can
        /// be tied to one mutation instead of only a UID, and written into the derived table's
        /// header line (`#pr-table v1 gen=<n>`) so the published set names the commit it came from.
        generation: u64,
        /// Transaction id of the last committed `ADMIN` mutation (client-supplied, strictly
        /// validated). Reloaded from the document on refresh so a restart keeps the last value
        /// observable instead of forgetting it.
        last_txn: Option<String>,
        /// Set when a trust failure cleared the snapshot; the next trusted read must reload
        /// even if metadata is unchanged (a chmod does not move mtime/size).
        stale: bool,
        /// Whether the snapshot in memory came from a document this process read and validated.
        ///
        /// Publishing the derived kernel-replay table is only allowed from a verified snapshot: an
        /// unreadable or untrusted document leaves the cache empty, and republishing that emptiness
        /// (or a stale set) would change the boot replay on the strength of a read failure.
        verified: bool,
        rules: Vec<pr_daemon::rules::RuleView>,
        last_error: Option<String>,
    }

    type ReceiptRecord = (String, u32, bool, u64, String, u64);

    impl PolicyCache {
        /// Loads the document and republishes the derived kernel table in the same step.
        ///
        /// Loading and publishing are one operation on purpose: a caller that loads a snapshot and
        /// forgets to publish leaves the next boot replaying a set the document no longer describes.
        /// The publish outcome is returned next to the cache instead of being swallowed, and the
        /// cache stays usable for decisions either way (an untrusted document denies everything).
        pub fn load(path: &Path) -> (Self, Result<(), String>) {
            let mut cache = Self {
                path: path.to_path_buf(),
                meta: None,
                generation: 0,
                last_txn: None,
                stale: false,
                verified: false,
                rules: Vec::new(),
                last_error: None,
            };
            cache.refresh(true);
            let published = cache.publish_allow_uids();
            (cache, published)
        }

        fn refresh(&mut self, force: bool) {
            // Read through a single opened handle with O_NOFOLLOW and validate *that* handle:
            // ownership, permissions, regular-file type and size must all hold for the bytes we trust.
            use std::io::Read;
            let opened = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&self.path);
            let meta = match &opened {
                Ok(f) => f.metadata().ok().map(|m| PolicyMeta::from_meta(&m)),
                Err(_) => None,
            };
            if !force && meta.is_some() && meta == self.meta {
                return;
            }
            // Cleared after the unchanged-metadata early return: every path below either sets it
            // again after a successful validation or leaves it false, and a snapshot is never
            // inherited across reads.
            self.verified = false;
            self.meta = meta;
            let mut f = match opened {
                Ok(f) => f,
                Err(e) => {
                    self.rules.clear();
                    self.last_error = Some(format!("policy_unreadable: {e}"));
                    return;
                }
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let Ok(meta) = f.metadata() else {
                    self.rules.clear();
                    self.last_error = Some("policy_metadata_failed".to_string());
                    return;
                };
                if !meta.file_type().is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
                    self.rules.clear();
                    self.last_error = Some("policy_untrusted_owner".to_string());
                    return;
                }
                if meta.len() > pr_daemon::rules::MAX_DOC_BYTES as u64 {
                    self.rules.clear();
                    self.last_error = Some("policy_too_large".to_string());
                    return;
                }
            }
            let mut raw = String::new();
            let limit = pr_daemon::rules::MAX_DOC_BYTES as u64 + 1;
            if let Err(e) = std::io::Read::by_ref(&mut f)
                .take(limit)
                .read_to_string(&mut raw)
            {
                self.rules.clear();
                self.last_error = Some(format!("policy_read_failed: {e}"));
                return;
            }
            match pr_daemon::rules::parse_policy(&raw) {
                Ok(rules) => {
                    // The newest rule's transaction id is the closest thing the file has to a
                    // commit marker; older rules may have been written by a direct file writer.
                    if let Some(txn) = rules.iter().rev().find_map(|r| r.txn.clone()) {
                        self.last_txn = Some(txn);
                    }
                    self.rules = rules;
                    self.last_error = None;
                    self.verified = true;
                }
                Err(e) => {
                    // A corrupt document must not keep serving stale grants.
                    self.rules.clear();
                    self.last_error = Some(format!("policy_invalid: {e}"));
                }
            }
        }

        /// Cheap metadata gate evaluated on every decision: a permission or owner change must
        /// revoke cached grants immediately, not only when the content mtime moves.
        fn trust_ok(&self) -> bool {
            let Ok(meta) = std::fs::symlink_metadata(&self.path) else {
                return false;
            };
            if !meta.file_type().is_file() {
                return false;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.uid() != 0 || meta.mode() & 0o077 != 0 {
                    return false;
                }
            }
            meta.len() <= pr_daemon::rules::MAX_DOC_BYTES as u64
        }

        pub fn matching_rule(&mut self, uid: u32) -> Option<pr_daemon::rules::RuleView> {
            if !self.trust_ok() {
                self.rules.clear();
                self.stale = true;
                self.verified = false;
                self.last_error = Some("policy_untrusted_metadata".to_string());
                return None;
            }
            let force = self.stale;
            self.refresh(force);
            if force {
                self.stale = false;
            }
            self.rules
                .iter()
                .find(|r| r.uid == uid && r.allowed && r.identity_bound())
                .cloned()
        }

        #[allow(dead_code)]
        pub fn allows(&mut self, uid: u32) -> bool {
            self.matching_rule(uid).is_some()
        }

        /// Replace one subject and persist atomically; the cache is only updated after the
        /// durable write succeeded, so a failed write cannot leave memory ahead of disk.
        #[allow(clippy::too_many_arguments)]
        pub fn set_rule(
            &mut self,
            uid: u32,
            allowed: bool,
            kind: &str,
            certs: Option<&str>,
            package: &str,
            txn: &str,
            req_ts: u64,
        ) -> Result<(), String> {
            // The transaction id must be the one the caller already authenticated: re-checked here so an
            // unauthenticated write path cannot smuggle an arbitrary string through the same entry point.
            if !admin_auth::valid_txn(txn) {
                return Err("invalid txn".to_string());
            }
            let op_digest = Self::compute_op_digest(uid, allowed, kind, certs, package);
            // Idempotent retry: if this exact txn already committed with the SAME operation, return
            // its recorded generation; if the operation differs, fail with txn_conflict (P2-7).
            if let Some((prev_uid, prev_allowed, prev_gen, prev_digest)) = self.query_txn_full(txn)
            {
                let same = if !prev_digest.is_empty() {
                    prev_digest == op_digest
                } else {
                    prev_uid == uid && prev_allowed == allowed
                };
                if !same {
                    return Err("txn_conflict".to_string());
                }
                self.generation = prev_gen;
                self.last_txn = Some(txn.to_string());
                return Ok(());
            }
            let (_, min_evicted_ts) = self.load_receipts();
            if min_evicted_ts != 0 && req_ts <= min_evicted_ts {
                return Err("stale_txn".to_string());
            }
            // Single-writer guard, taken before the read: the snapshot this mutation is based on and
            // the document it writes must belong to the same locked window, or a concurrent direct
            // writer's change can be silently dropped by the read-modify-write below.
            let _policy_guard = lock_policy(&self.path)?;
            // The existing snapshot must be readable and trustworthy. Only a genuinely absent
            // file may be treated as the first initialization; anything else (unreadable,
            // untrusted owner, oversize, corrupt) refuses the mutation instead of silently
            // rewriting the document from an empty base.
            let raw = match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&self.path)
            {
                Ok(mut f) => {
                    // Same trust contract as the read path: owner root, no group/other bits,
                    // bounded size, and the bytes come from the handle we just validated.
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        let meta = f.metadata().map_err(|e| format!("policy_stat: {e}"))?;
                        if !meta.file_type().is_file()
                            || meta.uid() != 0
                            || meta.mode() & 0o077 != 0
                        {
                            return Err("policy_untrusted_owner".to_string());
                        }
                        if meta.len() > pr_daemon::rules::MAX_DOC_BYTES as u64 {
                            return Err("policy_too_large".to_string());
                        }
                    }
                    let mut buf = String::new();
                    let limit = pr_daemon::rules::MAX_DOC_BYTES as u64 + 1;
                    std::io::Read::by_ref(&mut f)
                        .take(limit)
                        .read_to_string(&mut buf)
                        .map_err(|e| format!("policy_read_failed: {e}"))?;
                    buf
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => "[]".to_string(),
                Err(e) => return Err(format!("policy_unreadable: {e}")),
            };
            // Validate the base document before touching it.
            pr_daemon::rules::parse_policy(&raw).map_err(|e| format!("policy_invalid: {e}"))?;
            let mut list: Vec<serde_json::Value> =
                serde_json::from_str(&raw).map_err(|e| format!("policy_invalid: {e}"))?;
            list.retain(|v| v.get("uid").and_then(|u| u.as_u64()) != Some(uid as u64));
            let mut obj = serde_json::json!({
                "uid": uid,
                "package": package,
                "allowed": allowed,
                "caps_mask": 2199023255551u64,
                "updated_at": std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
                "user_id": 0,
                "kind": kind,
                "txn": txn,
            });
            if let Some(c) = certs {
                obj["sig_certs"] = serde_json::Value::String(c.to_string());
            }
            list.push(obj);
            let body = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
            // The candidate must satisfy the same contract as a document read from disk;
            // otherwise a bad ADMIN request could publish a snapshot the daemon then rejects.
            pr_daemon::rules::parse_policy(&body).map_err(|e| format!("candidate_invalid: {e}"))?;
            let tmp = self
                .path
                .with_file_name(format!("policy.{}.tmp", rand_suffix()));
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&tmp)
                    .map_err(|e| format!("write policy: {e}"))?;
                f.write_all(body.as_bytes())
                    .map_err(|e| format!("write policy: {e}"))?;
                f.sync_all().map_err(|e| format!("fsync policy: {e}"))?;
            }
            #[cfg(not(unix))]
            {
                std::fs::write(&tmp, body).map_err(|e| format!("write policy: {e}"))?;
            }
            std::fs::rename(&tmp, &self.path).map_err(|e| format!("commit policy: {e}"))?;
            // Persist the directory entry so the rename survives a crash.
            if let Some(dir) = self.path.parent() {
                match std::fs::File::open(dir) {
                    Ok(d) => d.sync_all().map_err(|e| format!("fsync dir: {e}"))?,
                    Err(e) => return Err(format!("open dir for fsync: {e}")),
                }
            }
            self.refresh(true);
            if let Some(e) = &self.last_error {
                return Err(e.clone());
            }
            // The generation is bumped before publishing: the document is already on disk, so the derived
            // table header must point at this commit. A failed publish does not roll the generation back.
            self.generation += 1;
            // Same commit: the kernel-replay table is a pure function of the document just written,
            // minus whatever the CLI ledgers still have unresolved. A failure here must be reported -
            // a stale table would replay an outdated grant set, and an unreadable ledger must not be
            // published as if it were empty.
            self.publish_allow_uids_exempting(&[uid])?;
            self.last_txn = Some(txn.to_string());
            self.record_receipt(txn, uid, allowed, self.generation, &op_digest, req_ts);
            Ok(())
        }

        fn compute_op_digest(
            uid: u32,
            allowed: bool,
            kind: &str,
            certs: Option<&str>,
            package: &str,
        ) -> String {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            let msg = format!(
                "{uid}|{}|{kind}|{}|{package}",
                u8::from(allowed),
                certs.unwrap_or("-")
            );
            h.update(msg.as_bytes());
            h.finalize().iter().map(|b| format!("{b:02x}")).collect()
        }

        fn receipts_path(&self) -> std::path::PathBuf {
            self.path.with_file_name("admin-receipts.log")
        }

        fn load_receipts(&self) -> (Vec<ReceiptRecord>, u64) {
            let raw = match read_trusted_root_file(&self.receipts_path(), 256 * 1024) {
                Ok(r) => r,
                Err(e) => {
                    if std::path::Path::new(&self.receipts_path()).exists() {
                        eprintln!("pr-daemon: admin-receipts untrusted ({e:?})");
                    }
                    return (Vec::new(), 0);
                }
            };
            let mut min_evicted_ts = 0u64;
            let mut out = Vec::new();
            for line in raw.lines() {
                if let Some(rest) = line.strip_prefix("#min_ts=") {
                    if let Ok(v) = rest.parse::<u64>() {
                        min_evicted_ts = min_evicted_ts.max(v);
                    }
                    continue;
                }
                let parts: Vec<&str> = line.trim().split('|').collect();
                if parts.len() >= 4 {
                    if let (Ok(uid), Ok(gen)) = (parts[1].parse::<u32>(), parts[3].parse::<u64>()) {
                        let digest = parts.get(4).copied().unwrap_or("").to_string();
                        let ts = parts
                            .get(5)
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0);
                        out.push((parts[0].to_string(), uid, parts[2] == "1", gen, digest, ts));
                    }
                }
            }
            (out, min_evicted_ts)
        }

        fn record_receipt(
            &self,
            txn: &str,
            uid: u32,
            allowed: bool,
            gen: u64,
            op_digest: &str,
            ts: u64,
        ) {
            const MAX_RECEIPTS: usize = 512;
            let (mut list, mut min_ts) = self.load_receipts();
            list.retain(|(t, _, _, _, _, _)| t != txn);
            list.push((
                txn.to_string(),
                uid,
                allowed,
                gen,
                op_digest.to_string(),
                ts,
            ));
            if list.len() > MAX_RECEIPTS {
                let drain = list.len() - MAX_RECEIPTS;
                for (_, _, _, _, _, evicted_ts) in list.drain(0..drain) {
                    min_ts = min_ts.max(evicted_ts);
                }
            }
            let mut body = String::new();
            if min_ts != 0 {
                body.push_str(&format!("#min_ts={min_ts}\n"));
            }
            for (t, u, a, g, d, tsv) in &list {
                body.push_str(&format!("{t}|{u}|{}|{g}|{d}|{tsv}\n", u8::from(*a)));
            }
            let p = self.receipts_path();
            let tmp = p.with_file_name(format!("admin-receipts.{}.tmp", rand_suffix()));
            #[cfg(unix)]
            let wrote = (|| -> std::io::Result<()> {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&tmp)?;
                f.write_all(body.as_bytes())?;
                f.sync_all()
            })()
            .is_ok();
            #[cfg(not(unix))]
            let wrote = std::fs::write(&tmp, body.as_bytes()).is_ok();
            if wrote {
                let _ = std::fs::rename(&tmp, &p);
            } else {
                let _ = std::fs::remove_file(&tmp);
            }
        }

        pub fn query_txn_full(&self, txn: &str) -> Option<(u32, bool, u64, String)> {
            self.load_receipts()
                .0
                .into_iter()
                .rev()
                .find(|(t, _, _, _, _, _)| t == txn)
                .map(|(_, u, a, g, d, _)| (u, a, g, d))
        }

        pub fn query_txn(&self, txn: &str) -> Option<(u32, bool, u64)> {
            self.query_txn_full(txn).map(|(u, a, g, _)| (u, a, g))
        }

        /// Transaction id of the last committed mutation (for diagnostics and receipts).
        pub fn last_txn(&self) -> Option<&str> {
            self.last_txn.as_deref()
        }

        /// Republishes the derived kernel-replay allowlist from the cached rules.
        ///
        /// policy.json is only half of a commit: the kernel boot replay reads the derived UID list,
        /// and the daemon is the single writer of the policy document. Updating only the JSON leaves
        /// the next boot replaying a stale grant set, so an app the owner just allowed would lose su
        /// until the Manager happens to push the table again by hand.
        ///
        /// The rules are not the whole story either: `pr_daemon::ledger` binds this publish to the
        /// CLI's pending set, mutation journal and subject intents (see the note at the call site),
        /// and the table's header line carries `self.generation`.
        pub fn publish_allow_uids(&self) -> Result<(), String> {
            self.publish_allow_uids_exempting(&[])
        }

        /// Publishes the derived table while exempting the subjects this commit decides.
        pub fn publish_allow_uids_exempting(&self, exempt: &[u32]) -> Result<(), String> {
            if !self.verified {
                // Report the state instead of publishing it: the previous derived table stays in
                // place (it is the last confirmed one) and the boot stage decides what to do with
                // the document, which is exactly where a corrupted policy belongs.
                return Err(format!(
                    "policy_not_verified ({}): not rewriting the kernel allow table, keeping the last confirmed content",
                    self.last_error.as_deref().unwrap_or("no snapshot")
                ));
            }
            // `verified` only says this process accepted the document. The document is not a commit:
            // the CLI keeps the pending set, the mutation journal and the subject two-phase intents
            // beside it, and a UID in any of them has an unresolved state change. Publishing from
            // the rules alone would replay a grant the writer has not confirmed. `publish_allow_uids`
            // therefore reads those ledgers first: unreadable or unparsable = untrusted = refuse to
            // publish (the previous table stays), readable = subtract the recorded UIDs.
            pr_daemon::ledger::publish_allow_uids_exempt(
                &self.path,
                self.generation,
                &self.rules,
                exempt,
            )
        }
    }

    /// Handle one `ADMIN` request (the fields after the leading `ADMIN`).
    ///
    /// Authentication runs before the operation is parsed: a request without a valid MAC never
    /// reaches the policy cache, and every authentication failure reports the single string
    /// `admin_auth`, so a caller cannot probe which check rejected it.
    fn handle_admin(
        tail: &[&str],
        secrets: Option<&AdminSecrets>,
        policy: &std::sync::Arc<std::sync::Mutex<PolicyCache>>,
    ) -> Result<String, String> {
        // Parsing and authentication happen in the library (host-testable); this only persists and replies.
        let req = admin_auth::parse_admin_request(secrets, tail).map_err(|e| match e {
            admin_auth::AdminError::Auth(a) => {
                eprintln!("pr-daemon: ADMIN denied ({})", a.as_str());
                "admin_auth".to_string()
            }
            admin_auth::AdminError::Args(m) => m.to_string(),
        })?;
        let mut c = policy.lock().map_err(|_| "cache poisoned")?;
        match &req.op {
            admin_auth::AdminOp::Set {
                uid,
                allowed,
                kind,
                certs,
                package,
            } => {
                c.set_rule(
                    *uid,
                    *allowed,
                    kind,
                    certs.as_deref(),
                    package,
                    &req.txn,
                    req.ts,
                )?;
                Ok(admin_auth::ok_receipt(*uid, c.generation, &req.txn))
            }
            admin_auth::AdminOp::Del { uid } => {
                c.set_rule(*uid, false, "system", None, "(removed)", &req.txn, req.ts)?;
                Ok(admin_auth::ok_receipt(*uid, c.generation, &req.txn))
            }
            admin_auth::AdminOp::Query => {
                let (q_uid, q_allowed, q_gen) = c
                    .query_txn(&req.txn)
                    .ok_or_else(|| "txn_not_found".to_string())?;
                Ok(format!(
                    "OK_QUERY uid={q_uid} allowed={} gen={q_gen} txn={}",
                    u8::from(q_allowed),
                    req.txn
                ))
            }
        }
    }

    pub fn serve(
        mut stream: UnixStream,
        auth: &std::sync::Arc<std::sync::Mutex<Authorizer>>,
        policy: &std::sync::Arc<std::sync::Mutex<PolicyCache>>,
        secrets: &Option<std::sync::Arc<AdminSecrets>>,
    ) -> Result<(), String> {
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(std::time::Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;
        const MAX_LINE: u64 = 4096;
        let mut reader = BufReader::new(
            stream
                .try_clone()
                .map_err(|e| e.to_string())?
                .take(MAX_LINE),
        );
        let mut line = String::new();
        if reader.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            return Ok(());
        }
        let fields: Vec<&str> = line.trim().split(' ').collect();
        // ADMIN <txn> <SET|DEL> ... mac=<hex> : mutations go through the daemon, not through a
        // shared file. Two independent gates: the peer must be root (0600 socket, the entry
        // elevates first) *and* the request must carry a MAC over txn/op/args derived from
        // --secrets. Without --secrets every ADMIN request fails closed.
        if fields.first() == Some(&"ADMIN") {
            let peer = peer_uid_of(&stream);
            if peer != Some(0) {
                let _ = stream.write_all(b"ERR peer-not-root\n");
                return Ok(());
            }
            match handle_admin(&fields[1..], secrets.as_deref(), policy) {
                Ok(reply) => {
                    let _ = stream.write_all(format!("{reply}\n").as_bytes());
                }
                Err(e) => {
                    // Never leak internal OS error strings back over the socket.
                    eprintln!("pr-daemon: ADMIN request failed: {e}");
                    let code = e
                        .strip_prefix("pr-daemon: ")
                        .unwrap_or(e.as_str())
                        .split_whitespace()
                        .next()
                        .unwrap_or("internal_error");
                    let _ = stream.write_all(format!("ERR {code}\n").as_bytes());
                }
            }
            return Ok(());
        }
        // HELLO <ver> <ts_ms> <nonce_c> <uid> <argv_digest>
        if fields.len() != 6 || fields[0] != "HELLO" || fields[1] != PROTOCOL_VERSION.to_string() {
            let _ = stream.write_all(b"ERR bad-request\n");
            return Ok(());
        }
        let ts_ms: u128 = fields[2].parse().map_err(|_| "bad ts")?;
        let claimed_uid: u32 = fields[4].parse().map_err(|_| "bad uid")?;
        // Check the credentials of the connected process. It supplies the earlier caller UID
        // in the message, so this check establishes the socket peer's current identity only.
        // A verified original caller would require a separate binding.
        let peer_uid = match peer_uid_of(&stream) {
            Some(u) => u,
            None => {
                let _ = stream.write_all(b"ERR peer-cred\n");
                return Ok(());
            }
        };
        if peer_uid != 0 {
            let _ = stream.write_all(b"ERR peer-not-root\n");
            return Ok(());
        }
        let challenge = Challenge {
            uid: claimed_uid,
            ts_ms,
            nonce_c: fields[3].to_string(),
            argv_digest: fields[5].to_string(),
        };
        // Missing or unreadable policy defaults to deny; live package identity verification runs
        // outside the policy lock on every request to prevent same-boot UID reuse inheritance.
        let matched_rule = policy
            .lock()
            .ok()
            .and_then(|mut c| c.matching_rule(claimed_uid));
        let allow = match matched_rule {
            Some(rule) => {
                match pr_daemon::identity::verify_rule_live(
                    &rule,
                    &pr_daemon::identity::CmdPackageOracle::default(),
                ) {
                    Ok(()) => true,
                    Err(reason) => {
                        eprintln!(
                            "pr-daemon: live identity check denied uid={} pkg={}: {}",
                            rule.uid, rule.package, reason
                        );
                        false
                    }
                }
            }
            None => false,
        };
        let nonce_s = fresh_nonce()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let (decision, ns, sig) = {
            let mut guard = auth.lock().map_err(|e| e.to_string())?;
            let (d, ns, sig) = guard.respond(&challenge, &nonce_s, now, allow);
            (d, ns, sig)
        };
        let reply = format!("AUTH {} {} {} {}\n", now, ns, decision.as_str(), hex(&sig));
        stream
            .write_all(reply.as_bytes())
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Read the real peer UID from the Unix socket (`SO_PEERCRED`).
    pub fn peer_uid_of(stream: &UnixStream) -> Option<u32> {
        use std::os::unix::io::AsRawFd;
        // AArch64 Linux `__NR_getsockopt` is 209 (55 is `fchownat`).
        const SYS_GETSOCKOPT: usize = pr_daemon::AARCH64_SYS_GETSOCKOPT;
        const SOL_SOCKET: usize = 1;
        const SO_PEERCRED: usize = 17;
        #[repr(C)]
        struct UCred {
            pid: i32,
            uid: u32,
            gid: u32,
        }
        let mut cred = UCred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = core::mem::size_of::<UCred>() as u32;
        let rc = unsafe {
            raw_syscall6(
                SYS_GETSOCKOPT,
                stream.as_raw_fd() as usize,
                SOL_SOCKET,
                SO_PEERCRED,
                &mut cred as *mut UCred as usize,
                &mut len as *mut u32 as usize,
                0,
            )
        };
        if rc == 0 && len as usize == core::mem::size_of::<UCred>() {
            Some(cred.uid)
        } else {
            None
        }
    }

    /// Check whether the policy allows `uid` using structured parsing (formatting-independent;
    /// invalid or ambiguous documents are always rejected).
    ///
    /// The metadata check rejects files already over the limit. The subsequent path read
    /// remains a separate operation, and the parser checks the length of the returned bytes.
    #[allow(dead_code)]
    pub fn uid_allowed(policy: &Path, uid: u32) -> bool {
        let Ok(meta) = std::fs::metadata(policy) else {
            return false;
        };
        // The policy file is the trust root for every decision here: it must be root-owned and
        // not writable by anyone else, otherwise a world-writable policy would let any app grant
        // itself access.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != 0 || meta.mode() & 0o077 != 0 {
                eprintln!("policy_invalid: ownership/permissions rejected");
                return false;
            }
        }
        if meta.len() > pr_daemon::rules::MAX_DOC_BYTES as u64 {
            eprintln!("policy_invalid: document too large ({} bytes)", meta.len());
            return false;
        }
        let Ok(raw) = std::fs::read_to_string(policy) else {
            eprintln!("policy_invalid: unreadable");
            return false;
        };
        pr_daemon::policy_allows(&raw, uid)
    }

    pub fn take_singleton_lock(socket: &str) -> bool {
        use std::os::unix::fs::OpenOptionsExt;
        let path = format!("{socket}.lock");
        if let Some(dir) = Path::new(&path).parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let Ok(file) = opts.open(&path) else {
            return false;
        };
        let Ok(meta) = file.metadata() else {
            return false;
        };
        if !meta.file_type().is_file() || meta.uid() != 0 || (meta.mode() & 0o077) != 0 {
            return false;
        }
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        const SYS_FLOCK: usize = 32;
        const LOCK_EX: usize = 2;
        const LOCK_NB: usize = 4;
        let rc = syscall2(SYS_FLOCK, fd as usize, LOCK_EX | LOCK_NB);
        if rc != 0 {
            return false;
        }
        std::mem::forget(file);
        true
    }

    pub fn set_process_name(name: &str) {
        const PR_SET_NAME: usize = 15;
        const SYS_PRCTL: usize = 167;
        let mut buf = [0u8; 16];
        let bytes = name.as_bytes();
        let n = bytes.len().min(15);
        buf[..n].copy_from_slice(&bytes[..n]);
        let _ = syscall2(SYS_PRCTL, PR_SET_NAME, buf.as_ptr() as usize);
    }

    pub fn syscall2(nr: usize, a1: usize, a2: usize) -> i64 {
        unsafe { raw_syscall6(nr, a1, a2, 0, 0, 0, 0) }
    }

    #[inline(never)]
    pub unsafe fn raw_syscall6(
        nr: usize,
        a0: usize,
        a1: usize,
        a2: usize,
        a3: usize,
        a4: usize,
        a5: usize,
    ) -> i64 {
        let ret: i64;
        unsafe {
            std::arch::asm!(
                "svc #0",
                inlateout("x0") a0 as i64 => ret,
                in("x1") a1,
                in("x2") a2,
                in("x3") a3,
                in("x4") a4,
                in("x5") a5,
                in("x8") nr,
                options(nostack)
            );
        }
        ret
    }

    /// Launches the deferred framework phase once, detached from this process's stdio.
    ///
    /// Failure is not fatal: the daemon's job is authorization; a device whose state directory is not
    /// installed yet simply has no late phase to run.
    pub fn spawn_late_phase(socket_path: &str) {
        let dir = std::path::Path::new(socket_path)
            .parent()
            .and_then(|parent| parent.parent())
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "/data/adb/phaseroot".to_string());
        let log = format!("{dir}/boot-ran.log");
        let log = std::path::Path::new(&log);
        let secrets = format!("{dir}/secrets");
        if !std::path::Path::new(&secrets).exists() {
            return;
        }
        let argv = pr_daemon::late::argv(&dir, &secrets);
        let sink = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(log);
        let Ok(sink) = sink else { return };
        let sink_err = match sink.try_clone() {
            Ok(handle) => handle,
            Err(_) => return,
        };
        let _ = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            // The daemon itself starts from an init service, whose environment is minimal; `pm` is a
            // shell script that needs these and silently fails without them (measured: the phase
            // probed 180 times while the same command from adb succeeded). Set the three that matter
            // and leave the rest alone.
            .env(
                "PATH",
                "/system/bin:/system/xbin:/system_ext/bin:/vendor/bin:/odm/bin",
            )
            .env("ANDROID_ROOT", "/system")
            .env("ANDROID_DATA", "/data")
            .stdin(std::process::Stdio::null())
            .stdout(sink)
            .stderr(sink_err)
            .spawn();
    }

    pub fn escape_process_cgroup() {
        let pid = std::process::id().to_string();
        for path in [
            "/sys/fs/cgroup/cgroup.procs",
            "/dev/freezer/cgroup.procs",
            "/dev/cpuset/cgroup.procs",
            "/dev/cpuctl/cgroup.procs",
            "/dev/blkio/cgroup.procs",
            "/dev/memcg/cgroup.procs",
        ] {
            let _ = std::fs::write(path, &pid);
        }
        // Clear PR_SET_PDEATHSIG (SYS_PRCTL = 167, PR_SET_PDEATHSIG = 1, sig = 0).
        let _ = syscall2(167, 1, 0);
        // Protect daemon from Android lmkd / OEM background killer when Manager is swiped away.
        let _ = std::fs::write("/proc/self/oom_score_adj", "-900");
    }

    /// Moves the daemon into its own session (SYS_setsid is 157 on arm64).
    ///
    /// Failure is tolerated: a process that is already a session leader keeps its own session, and
    /// single-instance is still enforced by the socket lock.
    pub fn detach_session() {
        let _ = unsafe { raw_syscall6(157, 0, 0, 0, 0, 0, 0) };
    }

    pub fn take(args: &[String], name: &str) -> Option<String> {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1).cloned())
    }

    pub fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// When invoked with no CLI args, read `/data/adb/phaseroot/daemon.conf` (root 0600) so `ps` shows only argv[0].
    pub fn load_args() -> Vec<String> {
        let mut args: Vec<String> = std::env::args().skip(1).collect();
        if !args.is_empty() {
            return args;
        }
        let Ok(raw) =
            read_trusted_root_file(Path::new("/data/adb/phaseroot/daemon.conf"), 16 * 1024)
        else {
            return args;
        };
        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k.trim() {
                "salt" => args.extend(["--salt".into(), v.trim().to_string()]),
                "socket" => args.extend(["--socket".into(), v.trim().to_string()]),
                "policy" => args.extend(["--policy".into(), v.trim().to_string()]),
                "secrets" => args.extend(["--secrets".into(), v.trim().to_string()]),
                "pub_out" => args.extend(["--pub-out".into(), v.trim().to_string()]),
                "pass_file" => {
                    if !v.trim().is_empty() {
                        args.extend(["--pass-file".into(), v.trim().to_string()])
                    }
                }
                "name" => args.extend(["--name".into(), v.trim().to_string()]),
                _ => {}
            }
        }
        args
    }
}

#[cfg(all(unix, target_arch = "aarch64"))]
fn main() {
    if let Err(e) = imp::run() {
        eprintln!("pr-daemon: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(all(unix, target_arch = "aarch64")))]
fn main() {
    eprintln!("pr-daemon: built for aarch64 only (host build cannot run the daemon)");
    std::process::exit(1);
}
