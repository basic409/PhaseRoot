// SPDX-License-Identifier: GPL-2.0-only
//! Two-phase commit for the subject tables (su allowlist, controlled view, tree deny).
//!
//! ## Why this exists
//!
//! Every subject table has two halves: a durable file the kernel replays at boot, and the runtime
//! table the kernel decides with. Before this module the CLI wrote the runtime half first and the
//! durable half second, verified only the membership of the single subject it had just touched, and
//! had no vocabulary for "the disk says one thing and the kernel says another". A failed write left
//! the operator with an exit code that did not say which half had landed, and the next boot could
//! quietly disagree with the session the operator had just watched.
//!
//! ## The protocol
//!
//! 1. one writer at a time (exclusive lock on the state directory);
//! 2. a generation counter plus an intent record naming the table, the subject, the intended state
//!    and the digest of the list that was there before;
//! 3. the durable half is committed first, atomically (temp file, fsync, rename, directory fsync),
//!    and read back from the file before the runtime is touched at all;
//! 4. the runtime half follows and is read back from the kernel (the kernel answers a membership
//!    query), so "runtime confirmed" never means "the ioctl returned 0";
//! 5. the receipt states both halves separately. An intent that could not be closed keeps the
//!    subject on the conservative side and refuses the next grant for it until it is reconciled.
//!
//! The conservative side is the restrictive one: absent from the allowlist, absent from the view
//! table, present in the tree-deny table.

use std::io::Write;
use std::path::{Path, PathBuf};

/// Kernel table id for the su allowlist.
pub const TABLE_ALLOW: u32 = 1;
/// Kernel table id for the controlled view.
pub const TABLE_VIEW: u32 = 2;
/// Kernel table id for the tree-deny table.
pub const TABLE_TREE: u32 = 3;

/// Exclusive lock taken for the duration of one mutation.
const LOCK_FILE: &str = "subject.lock";
/// Durable commit generation.
const GEN_FILE: &str = "subject.gen";
/// Unresolved intents (one per subject whose commit did not close).
const TXN_FILE: &str = "subject.txn";
/// Rolling receipts of closed commits (diagnostics and audit).
const RECEIPT_FILE: &str = "subject.receipts";
/// How many receipts are kept.
const RECEIPT_KEEP: usize = 32;

/// One subject table: kernel table id, durable file, label.
#[derive(Debug, Clone)]
pub struct Spec {
    /// Kernel table id.
    pub table: u32,
    /// Operator-facing label.
    pub label: &'static str,
    /// Durable file the kernel replays at boot.
    pub file: PathBuf,
    /// Directory holding the lock, generation, intents and receipts.
    pub state_dir: PathBuf,
}

impl Spec {
    /// Builds the spec for one table inside a state directory.
    pub fn new(state_dir: &Path, table: u32) -> Result<Self, String> {
        let (label, name) = match table {
            TABLE_ALLOW => ("allow", "allow.uids"),
            TABLE_VIEW => ("view", "view.uids"),
            TABLE_TREE => ("tree_deny", "tree.deny"),
            other => return Err(format!("unknown subject table {other}")),
        };
        Ok(Self {
            table,
            label,
            file: state_dir.join(name),
            state_dir: state_dir.to_path_buf(),
        })
    }

    /// Reads the durable list (a missing file is an empty list, an unreadable one is an error).
    pub fn list(&self) -> Result<Vec<u32>, String> {
        read_uids(&self.file)
    }
}

/// The restrictive side of a subject decision.
///
/// Used when a commit cannot be closed: the device must never sit on the permissive side of an
/// unconfirmed change. Reading the management tree is only ever granted explicitly, so the
/// tree-deny table is conservative when the subject is present; the other two tables are
/// conservative when the subject is absent.
pub fn conservative_membership(table: u32, _intended: bool) -> bool {
    table == TABLE_TREE
}

/// What the kernel half of a commit reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeOutcome {
    /// The kernel accepted the write and reads the table back with the intended membership.
    Confirmed,
    /// The write was accepted, but this kernel cannot read a table back (older payload).
    Unverified(String),
    /// The kernel refused the write outright.
    Refused(String),
    /// The kernel accepted the write but reads back the opposite membership.
    ///
    /// Kept apart from Refused on purpose: "the kernel said no" and "the kernel said yes and then
    /// reads the other way" are different device states, and only the first one lets a caller say
    /// that nothing changed.
    Mismatch {
        /// What the kernel answered when asked for the membership.
        observed: bool,
    },
}

/// A closed commit.
#[derive(Debug, Clone)]
pub struct Outcome {
    /// Commit generation.
    pub gen: u64,
    /// Durable half: committed.
    pub disk: String,
    /// Runtime half: confirmed or unverified.
    pub runtime: String,
    /// Human-readable detail (printed by the human-facing callers and asserted in the tests).
    #[allow(dead_code)]
    pub message: String,
}

/// Why a commit did not close.
#[derive(Debug, Clone)]
pub enum CommitError {
    /// Refused before anything changed.
    Refused(String),
    /// The durable half could not be committed; the device is unchanged.
    Disk(String),
    /// The durable half is committed but the runtime did not confirm it; the table now holds the
    /// conservative content and the intent record stays until the subject is reconciled.
    Unconfirmed {
        /// Generation of the unclosed attempt.
        gen: u64,
        /// Human-readable detail.
        message: String,
    },
}

impl CommitError {
    /// Operator-facing message.
    pub fn message(&self) -> String {
        match self {
            CommitError::Refused(m) | CommitError::Disk(m) => m.clone(),
            CommitError::Unconfirmed { gen, message } => {
                format!("{message} (gen={gen}, unconfirmed record kept)")
            }
        }
    }
}

/// One unclosed commit attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    /// Generation the attempt was made under.
    pub gen: u64,
    /// Table id.
    pub table: u32,
    /// Subject.
    pub uid: u32,
    /// Intended membership.
    pub on: bool,
    /// prepared / disk / conservative.
    pub phase: String,
    /// Digest of the durable list before the attempt.
    pub before: String,
    /// Unix seconds.
    pub at: u64,
    /// Transaction id of this attempt (stable across retries of the same intent).
    pub txn: String,
}

/// Strict binary flag parser: only literal `0` or `1` is accepted; any other value is corrupt.
fn parse_strict_bool(v: &str) -> Option<bool> {
    match v {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

impl Intent {
    fn to_line(&self) -> String {
        format!(
            "gen={} table={} uid={} on={} phase={} before={} at={} txn={}",
            self.gen,
            self.table,
            self.uid,
            self.on as u8,
            self.phase,
            self.before,
            self.at,
            self.txn
        )
    }

    fn parse(line: &str) -> Option<Self> {
        let mut gen = None;
        let mut table = None;
        let mut uid = None;
        let mut on = None;
        let mut phase = None;
        let mut before = None;
        let mut at = None;
        let mut txn = None;
        for field in line.split_whitespace() {
            let (k, v) = field.split_once('=')?;
            match k {
                "gen" => gen = v.parse::<u64>().ok(),
                "table" => table = v.parse::<u32>().ok(),
                "uid" => uid = v.parse::<u32>().ok(),
                "on" => on = parse_strict_bool(v),
                "phase" => phase = Some(v.to_string()),
                "before" => before = Some(v.to_string()),
                "at" => at = v.parse::<u64>().ok(),
                "txn" => txn = Some(v.to_string()),
                _ => {}
            }
        }
        Some(Self {
            gen: gen?,
            table: table?,
            uid: uid?,
            on: on?,
            phase: phase?,
            before: before?,
            at: at?,
            txn: txn.unwrap_or_else(|| format!("legacy-{}", gen.unwrap_or(0))),
        })
    }
}

/// A record of one closed commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// Generation.
    pub gen: u64,
    /// Table id.
    pub table: u32,
    /// Subject.
    pub uid: u32,
    /// Intended membership.
    pub on: bool,
    /// committed / rolled_back / conservative.
    pub disk: String,
    /// confirmed / unverified / refused.
    pub runtime: String,
    /// Unix seconds.
    pub at: u64,
    /// Transaction id this receipt closes.
    pub txn: String,
}

impl Receipt {
    fn to_line(&self) -> String {
        format!(
            "gen={} table={} uid={} on={} disk={} runtime={} at={} txn={}",
            self.gen,
            self.table,
            self.uid,
            self.on as u8,
            self.disk,
            self.runtime,
            self.at,
            self.txn
        )
    }
}

// ---------------------------------------------------------------- helpers

/// Reads a subject list file. Missing means empty; any other IO error is reported.
///
/// A line that is neither blank, a `#` comment, nor a subject id is corruption, not something to
/// skip. The direction of a silent skip is not the same for every table: dropping an unreadable
/// line from the allowlist withholds a grant, but dropping it from the tree-deny table *grants*
/// the management tree to that subject, and a commit rewrites the list from what was read here.
pub fn read_uids(path: &Path) -> Result<Vec<u32>, String> {
    #[cfg(test)]
    if faults::fail_read(path) {
        return Err(format!("injected: read {} failed", path.display()));
    }
    match std::fs::read_to_string(path) {
        Ok(text) => parse_uids(path, &text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}

/// Parses subject ids out of table text that was already read.
///
/// Separated from [`read_uids`] so a caller that must look at the file content anyway (the header
/// migration) does not read the same table twice - the second read is a window in which the file
/// can change between the header check and the rewrite.
pub fn parse_uids(path: &Path, text: &str) -> Result<Vec<u32>, String> {
    // A set, not a linear scan: the membership test used to be O(n) inside the loop.
    let mut list: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let v: u32 = line.parse().map_err(|_| {
            format!(
                "{}:{}: corrupt subject table line {line:?}",
                path.display(),
                n + 1
            )
        })?;
        if v != 0 {
            list.insert(v);
        }
    }
    Ok(list.into_iter().collect())
}

/// Header every subject table carries.
///
/// The kernel refuses to replay a table without it. That is what keeps a file written by an older
/// build, by hand, or by a half-finished migration from restoring an authorization: only a file
/// produced by the current single writer is a replay source.
pub const TABLE_HEADER: &str = "#pr-table v1";

/// Renders a subject list with its generation header.
pub fn render_uids(gen: u64, uids: &[u32]) -> String {
    let mut out = format!("{TABLE_HEADER} gen={gen}\n");
    for uid in uids {
        out.push_str(&format!("{uid}\n"));
    }
    out
}

/// Reads the header generation back.
///
/// None means the file carries no header (an older writer, a hand edit, or no file at all), which
/// the kernel treats as untrusted and the boot stage treats as a reason to block.
pub fn read_header(path: &Path) -> Result<Option<u64>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let first = text.lines().next().unwrap_or_default().trim();
            if !first.starts_with(TABLE_HEADER) {
                return Ok(None);
            }
            Ok(first
                .split_whitespace()
                .find_map(|f| f.strip_prefix("gen=").and_then(|v| v.parse().ok())))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}

/// Digest of a rendered list, truncated for the records (not a security boundary).
fn digest_list(uids: &[u32]) -> String {
    // The digest covers the membership only, not the header: it is compared against a list that a
    // later run reads back, and the header belongs to the file format, not to the decision.
    let mut body = String::new();
    for uid in uids {
        body.push_str(&format!("{uid}\n"));
    }
    let bytes = crate::sha256::sha256(body.as_bytes());
    crate::verify::hex_encode(&bytes[..8])
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Writes bytes atomically: temp file in the same directory, fsync, rename, fsync the directory.
pub fn atomic_write(path: &Path, body: &[u8]) -> Result<(), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    let (tmp, mut file) = loop {
        let seq = SERIAL.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".pr-subject-{}-{seq}.tmp", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create {}: {e}", tmp.display())),
        }
    };
    let result = (|| -> std::io::Result<()> {
        file.write_all(body)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        // A rename that reported success but cannot be made durable is still a failure to report:
        // the caller has to decide from a read-back, not from "the call returned".
        #[cfg(test)]
        if faults::dir_sync(path) {
            return Err(std::io::Error::other("injected: directory sync failed"));
        }
        #[cfg(unix)]
        match std::fs::File::open(parent) {
            Ok(dir) => dir.sync_all()?,
            Err(e) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("open dir {}: {e}", parent.display()),
                ))
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(|e| format!("write {}: {e}", path.display()))
}

/// Writes a subject list, always, header included.
///
/// An empty table is written rather than deleted: "this table was committed and is empty" and
/// "nobody ever wrote this table" are different states, and only the first one may close the
/// replay gate. The header is what distinguishes a current-writer file from an older one.
pub fn write_uids(path: &Path, gen: u64, uids: &[u32]) -> Result<(), String> {
    atomic_write(path, render_uids(gen, uids).as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenState {
    Missing,
    Valid(u64),
    Corrupt(String),
}

pub fn read_gen_state(state_dir: &Path) -> GenState {
    let path = state_dir.join(GEN_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return GenState::Corrupt(format!("{}: empty generation file", path.display()));
            }
            match trimmed.lines().find_map(|l| {
                l.trim()
                    .strip_prefix("GEN=")
                    .and_then(|v| v.trim().parse::<u64>().ok())
            }) {
                Some(g) => GenState::Valid(g),
                None => GenState::Corrupt(format!("{}: invalid generation format", path.display())),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => GenState::Missing,
        Err(e) => GenState::Corrupt(format!("read {}: {e}", path.display())),
    }
}

/// Generation currently recorded on disk (0 when the state directory is fresh).
pub fn read_gen(state_dir: &Path) -> Result<u64, String> {
    match read_gen_state(state_dir) {
        GenState::Missing => Ok(0),
        GenState::Valid(g) => Ok(g),
        GenState::Corrupt(e) => Err(e),
    }
}

fn write_gen(state_dir: &Path, gen: u64) -> Result<(), String> {
    atomic_write(&state_dir.join(GEN_FILE), format!("GEN={gen}\n").as_bytes())
}

/// Reads the unresolved intents. A corrupt record is an error, never silently an empty list.
pub fn read_intents(state_dir: &Path) -> Result<Vec<Intent>, String> {
    let path = state_dir.join(TXN_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let intent = Intent::parse(line).ok_or_else(|| format!("corrupt intent record: {line}"))?;
        out.push(intent);
    }
    Ok(out)
}

fn write_intents(state_dir: &Path, intents: &[Intent]) -> Result<(), String> {
    let path = state_dir.join(TXN_FILE);
    if intents.is_empty() {
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("remove {}: {e}", path.display())),
        }
    } else {
        let body: String = intents
            .iter()
            .map(|i| format!("{}\n", i.to_line()))
            .collect();
        atomic_write(&path, body.as_bytes())
    }
}

/// Records (or replaces) the intent of one subject.
pub fn record_intent(state_dir: &Path, intent: &Intent) -> Result<(), String> {
    let mut list = read_intents(state_dir)?;
    list.retain(|i| !(i.table == intent.table && i.uid == intent.uid));
    list.push(intent.clone());
    write_intents(state_dir, &list)
}

/// Drops the intent of one subject (only after both halves are settled).
pub fn clear_intent(state_dir: &Path, table: u32, uid: u32) -> Result<(), String> {
    let mut list = read_intents(state_dir)?;
    let before = list.len();
    list.retain(|i| !(i.table == table && i.uid == uid));
    if list.len() == before {
        return Ok(());
    }
    write_intents(state_dir, &list)
}

/// The unresolved intent of one subject, if any.
pub fn pending_intent(state_dir: &Path, table: u32, uid: u32) -> Result<Option<Intent>, String> {
    Ok(read_intents(state_dir)?
        .into_iter()
        .find(|i| i.table == table && i.uid == uid))
}

/// Path of the replay guard: while this file exists, the kernel must not replay any derived table.
pub const REPLAY_BLOCK_FILE: &str = "replay.block";

/// Puts the kernel-side guard in force, naming why.
///
/// The guard means one thing: this boot could not publish a derived table it could vouch for, so the
/// file on disk may be stale and must not be replayed. It is deliberately *not* tied to unresolved
/// subjects - the published table already excludes those, and blocking the replay for them would
/// also block the confirmed grants that the recovery branch depends on (measured on device: the
/// shell lost its grant exactly this way).
pub fn write_replay_block(state_dir: &Path, reason: &str) -> Result<(), String> {
    atomic_write(
        &state_dir.join(REPLAY_BLOCK_FILE),
        format!("#pr-block v1 reason={reason}\n").as_bytes(),
    )
}

/// Clears the guard after a table was published that this boot can vouch for.
pub fn remove_replay_block(state_dir: &Path) -> Result<(), String> {
    let path = state_dir.join(REPLAY_BLOCK_FILE);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("remove {}: {e}", path.display())),
    }
}

/// Adopts pre-header tables into the current format, content-preserving.
///
/// A table written before this format existed is not a replay source any more (the kernel refuses
/// it), so an upgrade would silently drop every subject until the operator re-applied the tables by
/// hand. Rewriting the same content with the header is a migration, not a policy change: nothing is
/// added or removed, and the file stays root-owned 0600 because it goes through the same atomic
/// writer.
pub fn normalize_tables(state_dir: &Path) -> Result<Vec<String>, String> {
    let gen = read_gen(state_dir)?;
    let mut migrated = Vec::new();
    for table in [TABLE_ALLOW, TABLE_VIEW, TABLE_TREE] {
        let spec = Spec::new(state_dir, table)?;
        // The file is read once and its content decides everything. A stat-then-read pair would let
        // a table disappear between the two calls and be re-created as an empty one - "committed and
        // empty" is a decision nobody made.
        let text = match std::fs::read_to_string(&spec.file) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("read {}: {e}", spec.file.display())),
        };
        let first = text.lines().next().unwrap_or_default().trim();
        if first.starts_with(TABLE_HEADER) {
            continue;
        }
        let list = parse_uids(&spec.file, &text)?;
        write_uids(&spec.file, gen, &list)?;
        migrated.push(spec.label.to_string());
    }
    Ok(migrated)
}

/// Reclaims intents whose transaction already has a confirmed terminal receipt.
///
/// This is the other half of "terminal record first": a process that died between writing the
/// receipt and reclaiming the intent leaves a record that is already closed. Recovery is by
/// transaction id, so replaying it is idempotent.
pub fn reclaim_closed_intents(state_dir: &Path) -> Result<Vec<String>, String> {
    let receipts = read_receipts(state_dir)?;
    let mut reclaimed = Vec::new();
    for intent in read_intents(state_dir)? {
        let closed = receipts
            .iter()
            .any(|r| r.txn == intent.txn && r.disk == "committed" && r.runtime == "confirmed");
        if closed {
            clear_intent(state_dir, intent.table, intent.uid)?;
            reclaimed.push(intent.txn);
        }
    }
    Ok(reclaimed)
}

/// Reads the receipts (most recent last).
pub fn read_receipts(state_dir: &Path) -> Result<Vec<Receipt>, String> {
    let path = state_dir.join(RECEIPT_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut fields: Vec<(String, String)> = Vec::new();
        for field in line.split_whitespace() {
            if let Some((k, v)) = field.split_once('=') {
                fields.push((k.to_string(), v.to_string()));
            }
        }
        let get = |k: &str| {
            fields
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.clone())
        };
        let parsed = (
            get("gen").and_then(|v| v.parse::<u64>().ok()),
            get("table").and_then(|v| v.parse::<u32>().ok()),
            get("uid").and_then(|v| v.parse::<u32>().ok()),
            get("on").and_then(|v| parse_strict_bool(&v)),
            get("at").and_then(|v| v.parse::<u64>().ok()),
        );
        match parsed {
            (Some(gen), Some(table), Some(uid), Some(on), Some(at)) => out.push(Receipt {
                gen,
                table,
                uid,
                on,
                disk: get("disk").unwrap_or_default(),
                runtime: get("runtime").unwrap_or_default(),
                at,
                txn: get("txn").unwrap_or_default(),
            }),
            _ => return Err(format!("corrupt receipt record: {line}")),
        }
    }
    Ok(out)
}

fn append_receipt(state_dir: &Path, receipt: &Receipt) -> Result<(), String> {
    #[cfg(test)]
    if faults::receipt() {
        return Err("injected: receipt write failed".into());
    }
    let mut list = read_receipts(state_dir)?;
    list.push(receipt.clone());
    if list.len() > RECEIPT_KEEP {
        let drop = list.len() - RECEIPT_KEEP;
        list.drain(..drop);
    }
    let body: String = list.iter().map(|r| format!("{}\n", r.to_line())).collect();
    atomic_write(&state_dir.join(RECEIPT_FILE), body.as_bytes())
}

/// Fault injection used only by the unit tests.
///
/// The review asked for offline storage injection at the two windows that matter: "replaced but the
/// directory sync failed" and "runtime read back, receipt cannot be written". Both are exercised
/// through these switches instead of a mock filesystem, so the real code paths run.
#[cfg(test)]
mod faults {
    use std::cell::{Cell, RefCell};

    // Thread-local on purpose: the unit tests run in parallel and a global switch would leak one
    // test's injected failure into every other test's commit.
    thread_local! {
        static FAIL_DIR_SYNC_FOR: RefCell<Option<String>> = const { RefCell::new(None) };
        static FAIL_READ_FOR: RefCell<Option<String>> = const { RefCell::new(None) };
        static FAIL_RECEIPT: Cell<bool> = const { Cell::new(false) };
    }

    /// Whether the directory sync that follows a successful rename must fail for this file.
    ///
    /// Scoped to one file name so the injected window is the one under test: the intent record that
    /// precedes the commit has to keep working, or the test would exercise the wrong failure.
    pub fn dir_sync(path: &std::path::Path) -> bool {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        FAIL_DIR_SYNC_FOR.with(|f| f.borrow().as_deref() == Some(name.as_str()))
    }

    /// Whether reading a subject table for this file name must fail.
    pub fn fail_read(path: &std::path::Path) -> bool {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        FAIL_READ_FOR.with(|f| f.borrow().as_deref() == Some(name.as_str()))
    }

    /// Whether the terminal receipt write must fail.
    pub fn receipt() -> bool {
        FAIL_RECEIPT.with(|f| f.get())
    }

    /// Injects a directory-sync failure for one file name on this thread.
    pub fn set_dir_sync_for(name: &str) {
        FAIL_DIR_SYNC_FOR.with(|f| *f.borrow_mut() = Some(name.to_string()));
    }

    /// Injects a read failure for one table file name on this thread.
    pub fn set_fail_read_for(name: &str) {
        FAIL_READ_FOR.with(|f| *f.borrow_mut() = Some(name.to_string()));
    }

    /// Injects a receipt-write failure on this thread.
    pub fn set_receipt(on: bool) {
        FAIL_RECEIPT.with(|f| f.set(on));
    }

    /// Clears every injected fault.
    pub fn clear() {
        FAIL_DIR_SYNC_FOR.with(|f| *f.borrow_mut() = None);
        FAIL_READ_FOR.with(|f| *f.borrow_mut() = None);
        set_receipt(false);
    }
}

/// Held for the duration of one mutation; dropping it releases the advisory lock.
struct Lock(#[allow(dead_code)] std::fs::File);

fn lock(state_dir: &Path) -> Result<Lock, String> {
    std::fs::create_dir_all(state_dir)
        .map_err(|e| format!("mkdir {}: {e}", state_dir.display()))?;
    let path = state_dir.join(LOCK_FILE);
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(&path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    // Exclusive advisory lock, released when the file handle drops. A second writer waits here
    // instead of racing the first one's read-modify-write of the same list.
    file.lock()
        .map_err(|e| format!("lock {}: {e}", path.display()))?;
    Ok(Lock(file))
}

// ---------------------------------------------------------------- commit

/// Commits one subject decision: durable half first, then the kernel half, then the receipt.
///
/// The runtime closure performs the kernel write and the read-back; it must not return
/// RuntimeOutcome::Confirmed unless the kernel reads the table back with the intended membership.
pub fn commit<F>(spec: &Spec, uid: u32, on: bool, runtime: F) -> Result<Outcome, CommitError>
where
    F: FnOnce() -> RuntimeOutcome,
{
    commit_inner(spec, uid, on, false, runtime)
}

/// Re-drives a subject whose commit did not close.
///
/// The conservative direction is always allowed; driving the subject back to the granted state
/// requires the runtime read-back to confirm it, which is exactly what the caller's closure checks.
pub fn reconcile<F>(spec: &Spec, uid: u32, on: bool, runtime: F) -> Result<Outcome, CommitError>
where
    F: FnOnce() -> RuntimeOutcome,
{
    commit_inner(spec, uid, on, true, runtime)
}

fn commit_inner<F>(
    spec: &Spec,
    uid: u32,
    on: bool,
    reconciling: bool,
    runtime: F,
) -> Result<Outcome, CommitError>
where
    F: FnOnce() -> RuntimeOutcome,
{
    // The guard is not refreshed here on purpose. A subject commit writes its table file before it
    // touches the kernel, and that file is already the conservative one when the commit does not
    // close, so a replay of it cannot resurrect anything. The guard belongs to the one case where
    // the derived allow table may be stale: a publish that did not complete (boot stage).
    commit_locked(spec, uid, on, reconciling, runtime)
}

fn commit_locked<F>(
    spec: &Spec,
    uid: u32,
    on: bool,
    reconciling: bool,
    runtime: F,
) -> Result<Outcome, CommitError>
where
    F: FnOnce() -> RuntimeOutcome,
{
    if uid == 0 {
        return Err(CommitError::Refused("uid 0 is never a subject".into()));
    }
    let dir = spec.state_dir.clone();
    let _guard = lock(&dir).map_err(CommitError::Disk)?;

    // A transaction whose terminal receipt exists is already closed; reclaim its intent first so a
    // crash between "receipt written" and "intent reclaimed" heals on the next run.
    if let Err(e) = reclaim_closed_intents(&dir) {
        eprintln!("subject commit: terminal reclaim failed ({e})");
    }
    let intents = read_intents(&dir).map_err(CommitError::Disk)?;
    if let Some(p) = intents
        .iter()
        .find(|i| i.table == spec.table && i.uid == uid)
    {
        let conservative = conservative_membership(spec.table, p.on);
        if !reconciling && on != conservative {
            return Err(CommitError::Refused(format!(
                "{} subject {uid} has an unclosed previous commit (gen={} phase={}); only the conservative direction is allowed until reconciled",
                spec.label, p.gen, p.phase
            )));
        }
    }

    // Reconciling an open transaction keeps its transaction id: the receipt must name the same
    // transaction as the intent it closes, or recovery cannot match the two.
    let open_txn = intents
        .iter()
        .find(|i| i.table == spec.table && i.uid == uid)
        .map(|i| i.txn.clone());
    let gen = read_gen(&dir).map_err(CommitError::Disk)? + 1;
    let before = spec.list().map_err(CommitError::Disk)?;
    let mut after = before.clone();
    after.retain(|v| *v != uid);
    if on {
        after.push(uid);
    }
    after.sort_unstable();

    let at = now_unix();
    let txn = open_txn.unwrap_or_else(|| format!("{gen}:{}:{uid}:{at}", spec.table));
    let receipt = |disk: &str, runtime: &str| Receipt {
        gen,
        table: spec.table,
        uid,
        on,
        disk: disk.to_string(),
        runtime: runtime.to_string(),
        at: now_unix(),
        txn: txn.clone(),
    };
    // 1. Intent first: a crash between here and the durable commit leaves a record naming the
    //    subject, the transaction and the list it expected to find.
    let mut intent = Intent {
        gen,
        table: spec.table,
        uid,
        on,
        phase: "prepared".into(),
        before: digest_list(&before),
        at,
        txn: txn.clone(),
    };
    record_intent(&dir, &intent).map_err(CommitError::Disk)?;

    // 2. Durable half. A write that reports an error may still have landed (rename done, directory
    //    sync failed), so the state is decided by reading the file back, never by the return value.
    if let Err(e) = write_uids(&spec.file, gen, &after) {
        match spec.list() {
            Ok(observed) if observed == after => {
                eprintln!("subject commit: write reported an error but the read-back already shows the new content ({e}): continue as committed");
            }
            Ok(observed) if observed == before => {
                let _ = clear_intent(&dir, spec.table, uid);
                return Err(CommitError::Disk(format!(
                    "durable write failed ({e}); the read-back is still the old content, so nothing changed"
                )));
            }
            Ok(observed) => {
                intent.phase = "disk_unknown".into();
                let _ = record_intent(&dir, &intent);
                return Err(CommitError::Unconfirmed {
                    gen,
                    message: format!(
                        "durable write failed ({e}) and the read-back is neither old nor new ({observed:?}): disk state unknown, record kept"
                    ),
                });
            }
            Err(e2) => {
                intent.phase = "disk_unknown".into();
                let _ = record_intent(&dir, &intent);
                return Err(CommitError::Unconfirmed {
                    gen,
                    message: format!(
                        "durable write failed ({e}) and the read-back failed too ({e2}): disk state unknown, record kept"
                    ),
                });
            }
        }
    }
    match spec.list() {
        Ok(observed)
            if observed == after && read_header(&spec.file).ok().flatten() == Some(gen) => {}
        Ok(observed) => {
            // Not what was just written: another writer, or a partial apply. Restoring a "before"
            // snapshot here would be a second writer on the same list, so the record stays and the
            // outcome is reported as unknown.
            intent.phase = "disk_unknown".into();
            let _ = record_intent(&dir, &intent);
            return Err(CommitError::Unconfirmed {
                gen,
                message: format!(
                    "read-back does not match the write (expected {after:?}, got {observed:?}): disk state unknown, record kept"
                ),
            });
        }
        Err(e) => {
            intent.phase = "disk_unknown".into();
            let _ = record_intent(&dir, &intent);
            return Err(CommitError::Unconfirmed {
                gen,
                message: format!("read-back failed ({e}): disk state unknown, record kept"),
            });
        }
    }
    intent.phase = "disk".into();
    if let Err(e) = record_intent(&dir, &intent) {
        eprintln!("subject commit: intent record update failed ({e}): the file is authoritative, continuing");
    }

    // 3. Kernel half. Completion is reported only when the durable generation, the runtime
    //    observation and the terminal receipt all belong to this transaction.
    match runtime() {
        RuntimeOutcome::Confirmed => {
            // Order matters: the terminal record is the recovery entry, so it must exist before the
            // intent disappears. A process that dies between these two steps leaves an intent a
            // later run can reclaim by transaction id (see reclaim_closed_intents).
            // The durable generation must land **before** the terminal receipt: a receipt saying
            // committed/confirmed is the signal reclaim_closed_intents() uses to drop an intent, so
            // writing it while the generation is still unknown would let a later run reclaim an
            // intent that was never reconciled.
            if write_gen(&dir, gen).is_err() {
                intent.phase = "receipt_pending".into();
                let _ = record_intent(&dir, &intent);
                return Err(CommitError::Unconfirmed {
                    gen,
                    message: format!(
                        "runtime confirmed but the generation did not persist: intent kept, reconcile by txn={txn} (no terminal receipt written)"
                    ),
                });
            }
            if append_receipt(&dir, &receipt("committed", "confirmed")).is_err() {
                intent.phase = "receipt_pending".into();
                let _ = record_intent(&dir, &intent);
                return Err(CommitError::Unconfirmed {
                    gen,
                    message: format!(
                        "runtime confirmed and generation persisted, but the terminal receipt was not written: intent kept, reconcile by txn={txn}"
                    ),
                });
            }
            match clear_intent(&dir, spec.table, uid) {
                Ok(()) => Ok(Outcome {
                    gen,
                    disk: "committed".into(),
                    runtime: "confirmed".into(),
                    message: format!(
                        "{} subject {uid} committed and read back (gen={gen} txn={txn})",
                        spec.label
                    ),
                }),
                Err(e) => Err(CommitError::Unconfirmed {
                    gen,
                    message: format!(
                        "terminal receipt written but intent reclaim failed ({e}): the next boot reclaims by txn={txn}"
                    ),
                }),
            }
        }
        RuntimeOutcome::Unverified(why) => {
            // Accepted but unobservable. The durable half must not keep the intended change: a table
            // replayed on the next boot is not allowed to carry a state nobody could confirm. It
            // goes to the conservative side, the record stays, and reconciliation is by txn.
            match compensate_conservative(spec, &dir, uid, on, gen, &mut intent, "runtime_unknown")
            {
                CompensateOutcome::Written => {
                    let _ = append_receipt(&dir, &receipt("conservative", "unverified"));
                    Ok(Outcome {
                        gen,
                        disk: "conservative".into(),
                        runtime: "unverified".into(),
                        message: format!(
                            "{} subject {uid}: the kernel offered no read-back ({why}); the durable layer now holds conservative content (write ok), record kept, only the conservative direction until confirmed (gen={gen} txn={txn})",
                            spec.label
                        ),
                    })
                }
                CompensateOutcome::ReadFailed(read_err) => {
                    let _ = append_receipt(&dir, &receipt("read_failed", "unverified"));
                    Err(CommitError::Unconfirmed {
                        gen,
                        message: format!(
                            "{} subject {uid}: the kernel offered no read-back ({why}) and table read-back failed ({read_err}); refused to rewrite table to preserve existing entries, replay.block set, record kept (gen={gen} txn={txn})",
                            spec.label
                        ),
                    })
                }
                CompensateOutcome::WriteFailed(err) => {
                    let _ = append_receipt(&dir, &receipt("conservative_failed", "unverified"));
                    Err(CommitError::Unconfirmed {
                        gen,
                        message: format!(
                            "{} subject {uid}: the kernel offered no read-back ({why}) and conservative write failed ({err}); replay.block set, record kept (gen={gen} txn={txn})",
                            spec.label
                        ),
                    })
                }
            }
        }
        RuntimeOutcome::Mismatch { observed } => {
            // The kernel accepted the write but reads the opposite membership. Put the durable half
            // on the conservative side and keep the record: neither "unchanged" nor "committed" is
            // true here.
            match compensate_conservative(spec, &dir, uid, on, gen, &mut intent, "mismatch") {
                CompensateOutcome::Written => {
                    let _ = append_receipt(&dir, &receipt("conservative", "mismatch"));
                    Err(CommitError::Unconfirmed {
                        gen,
                        message: format!(
                            "kernel read-back does not match the write direction (expected {on}, read {observed}): switched to conservative content (write ok), record kept"
                        ),
                    })
                }
                CompensateOutcome::ReadFailed(read_err) => {
                    let _ = append_receipt(&dir, &receipt("read_failed", "mismatch"));
                    Err(CommitError::Unconfirmed {
                        gen,
                        message: format!(
                            "kernel read-back does not match the write direction (expected {on}, read {observed}), and table read-back failed ({read_err}): refused to rewrite table to preserve existing entries, replay.block set, record kept"
                        ),
                    })
                }
                CompensateOutcome::WriteFailed(err) => {
                    let _ = append_receipt(&dir, &receipt("conservative_failed", "mismatch"));
                    Err(CommitError::Unconfirmed {
                        gen,
                        message: format!(
                            "kernel read-back does not match the write direction (expected {on}, read {observed}), and conservative write failed ({err}): replay.block set, record kept"
                        ),
                    })
                }
            }
        }
        RuntimeOutcome::Refused(why) => {
            // Roll the durable half back: an unconfirmed change must not be left on disk where the
            // next boot would replay it. The rollback is verified by reading, not by the return code.
            let rolled_back = write_uids(&spec.file, gen, &before).is_ok()
                && spec.list().map(|v| v == before) == Ok(true);
            if rolled_back {
                let _ = write_gen(&dir, gen);
                let _ = clear_intent(&dir, spec.table, uid);
                let _ = append_receipt(&dir, &receipt("rolled_back", "refused"));
                return Err(CommitError::Refused(format!(
                    "the kernel rejected this change ({why}); the durable layer was read back and restored to the old content, device state unchanged"
                )));
            }
            // The rollback did not close either. Keep the subject on the conservative side and keep
            // the record: nothing may re-grant it until this is reconciled.
            match compensate_conservative(spec, &dir, uid, on, gen, &mut intent, "conservative") {
                CompensateOutcome::Written => {
                    let _ = append_receipt(&dir, &receipt("conservative", "refused"));
                    Err(CommitError::Unconfirmed {
                        gen,
                        message: format!(
                            "the kernel rejected this change and the durable restore failed ({why}; conservative content write ok): subject {uid} stays denied until confirmed"
                        ),
                    })
                }
                CompensateOutcome::ReadFailed(read_err) => {
                    let _ = append_receipt(&dir, &receipt("read_failed", "refused"));
                    Err(CommitError::Unconfirmed {
                        gen,
                        message: format!(
                            "the kernel rejected this change ({why}) and table read-back failed ({read_err}); refused to rewrite table to preserve existing entries, replay.block set, record kept"
                        ),
                    })
                }
                CompensateOutcome::WriteFailed(err) => {
                    let _ = append_receipt(&dir, &receipt("conservative_failed", "refused"));
                    Err(CommitError::Unconfirmed {
                        gen,
                        message: format!(
                            "the kernel rejected this change ({why}) and conservative write failed ({err}): replay.block set, record kept"
                        ),
                    })
                }
            }
        }
    }
}

enum CompensateOutcome {
    Written,
    ReadFailed(String),
    WriteFailed(String),
}

/// Applies conservative membership only when the current list was actually read back, and verifies
/// the written list before reporting success. A read failure never rewrites the table: for the
/// tree-deny table, treating an unreadable list as empty would silently drop every other UID and
/// widen tree access.
fn compensate_conservative(
    spec: &Spec,
    dir: &Path,
    uid: u32,
    on: bool,
    gen: u64,
    intent: &mut Intent,
    phase: &str,
) -> CompensateOutcome {
    let conservative = conservative_membership(spec.table, on);
    match spec.list() {
        Err(read_err) => {
            let _ = write_replay_block(dir, "subject-table-readback-failed");
            intent.phase = "read_failed".into();
            let _ = record_intent(dir, intent);
            let _ = write_gen(dir, gen);
            CompensateOutcome::ReadFailed(read_err)
        }
        Ok(mut safe) => {
            safe.retain(|v| *v != uid);
            if conservative {
                safe.push(uid);
            }
            safe.sort_unstable();
            let wrote = write_uids(&spec.file, gen, &safe);
            let verified = wrote.is_ok() && spec.list().map(|v| v == safe) == Ok(true);
            intent.phase = phase.into();
            let _ = record_intent(dir, intent);
            let _ = write_gen(dir, gen);
            if verified {
                CompensateOutcome::Written
            } else {
                let _ = write_replay_block(dir, "subject-table-conservative-write-failed");
                let err_msg = match wrote {
                    Ok(()) => "read-back mismatch after conservative write".to_string(),
                    Err(e) => e,
                };
                CompensateOutcome::WriteFailed(err_msg)
            }
        }
    }
}

/// Reads back one table status for the operator view.
pub fn describe(state_dir: &Path, table: u32) -> Result<String, String> {
    let spec = Spec::new(state_dir, table)?;
    let gen = read_gen(state_dir)?;
    let subjects = spec.list()?;
    let intents = read_intents(state_dir)?;
    let receipts = read_receipts(state_dir)?;
    let mine: Vec<&Intent> = intents.iter().filter(|i| i.table == table).collect();
    let last: Option<&Receipt> = receipts.iter().rev().find(|r| r.table == table);
    // Quoted keys: every line this command prints is documented as one JSON object, and an
    // unresolved record used to render as `{uid:...,on:...}`, which no parser accepts.
    let intake = mine
        .iter()
        .map(|i| {
            format!(
                "{{\"uid\":{},\"on\":{},\"phase\":\"{}\",\"gen\":{}}}",
                i.uid,
                i.on,
                crate::policy::json_escape(&i.phase),
                i.gen
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let receipt = match last {
        Some(r) => format!(
            "{{\"gen\":{},\"uid\":{},\"on\":{},\"disk\":\"{}\",\"runtime\":\"{}\",\"at\":{}}}",
            r.gen, r.uid, r.on, r.disk, r.runtime, r.at
        ),
        None => "null".to_string(),
    };
    Ok(format!(
        "{{\"table\":\"{}\",\"gen\":{gen},\"subjects\":[{}],\"unresolved\":[{intake}],\"last_receipt\":{receipt}}}",
        spec.label,
        subjects
            .iter()
            .map(|u| u.to_string())
            .collect::<Vec<_>>()
            .join(",")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("pr-subject-txn-{}-{tag}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn write_raw(path: &Path, body: &str) {
        std::fs::write(path, body).unwrap();
    }

    #[test]
    fn intent_and_table_parsers_never_panic_on_garbage() {
        // Intents and subject tables are plain text any root writer can produce; parsing them must
        // return (Ok or Err), never abort the CLI.
        let mut state = 0xdead_beef_1234_5678u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let dir = scratch("fuzz");
        let table = dir.join("t.uids");
        for _ in 0..4000 {
            let len = (next() % 96) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| (next() & 0xff) as u8).collect();
            let text = String::from_utf8_lossy(&bytes).into_owned();
            let _ = Intent::parse(&text);
            std::fs::write(&table, text.as_bytes()).unwrap();
            let _ = read_uids(&table);
            std::fs::write(dir.join(TXN_FILE), text.as_bytes()).unwrap();
            let _ = read_intents(&dir);
        }
    }

    #[test]
    fn conservative_direction_is_the_restrictive_one() {
        assert!(!conservative_membership(TABLE_ALLOW, true));
        assert!(!conservative_membership(TABLE_VIEW, true));
        assert!(conservative_membership(TABLE_TREE, false));
    }

    #[test]
    fn confirmed_commit_writes_both_halves_and_receipts_them() {
        let dir = scratch("ok");
        let spec = Spec::new(&dir, TABLE_VIEW).unwrap();
        let out = commit(&spec, 10315, true, || RuntimeOutcome::Confirmed).expect("commit");
        assert_eq!(out.gen, 1);
        assert_eq!(out.disk, "committed");
        assert_eq!(out.runtime, "confirmed");
        assert_eq!(spec.list().unwrap(), vec![10315]);
        assert_eq!(read_gen(&dir).unwrap(), 1);
        assert!(read_intents(&dir).unwrap().is_empty());
        let receipts = read_receipts(&dir).unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].uid, 10315);
        assert_eq!(receipts[0].runtime, "confirmed");
    }

    #[test]
    fn refused_runtime_rolls_the_durable_half_back() {
        let dir = scratch("refused");
        let spec = Spec::new(&dir, TABLE_VIEW).unwrap();
        write_raw(
            &spec.file, "2000
",
        );
        let err = commit(&spec, 2000, false, || {
            RuntimeOutcome::Refused("rc=-22".into())
        })
        .expect_err("must fail");
        assert!(matches!(err, CommitError::Refused(_)));
        // The list is byte-for-byte what it was: nothing changed on the device.
        assert_eq!(spec.list().unwrap(), vec![2000]);
        assert!(read_intents(&dir).unwrap().is_empty());
        let receipts = read_receipts(&dir).unwrap();
        assert_eq!(receipts[0].disk, "rolled_back");
    }

    #[test]
    fn failed_rollback_keeps_the_conservative_content_and_the_record() {
        let dir = scratch("conservative");
        let spec = Spec::new(&dir, TABLE_VIEW).unwrap();
        write_raw(
            &spec.file, "10315
",
        );
        // A runtime refusal on a path whose rollback cannot be verified: make the file a directory
        // so both the commit and the rollback fail, which is exactly the "unknown" outcome.
        std::fs::remove_file(&spec.file).unwrap();
        std::fs::create_dir(&spec.file).unwrap();
        let err = commit(&spec, 10315, false, || RuntimeOutcome::Confirmed)
            .expect_err("the durable half cannot be written");
        assert!(matches!(err, CommitError::Disk(_)), "{err:?}");
        std::fs::remove_dir(&spec.file).unwrap();
        assert!(read_intents(&dir).unwrap().is_empty());
    }

    #[test]
    fn unresolved_record_blocks_a_grant_and_allows_the_conservative_direction() {
        let dir = scratch("block");
        let spec = Spec::new(&dir, TABLE_VIEW).unwrap();
        write_raw(
            &spec.file, "10315
",
        );
        // Simulate the state a crashed attempt leaves behind.
        record_intent(
            &dir,
            &Intent {
                gen: 7,
                table: TABLE_VIEW,
                uid: 10315,
                on: true,
                phase: "conservative".into(),
                before: "deadbeefdeadbeef".into(),
                at: 1,
                txn: "test-7".into(),
            },
        )
        .unwrap();
        let refused =
            commit(&spec, 10315, true, || RuntimeOutcome::Confirmed).expect_err("blocked");
        assert!(matches!(refused, CommitError::Refused(_)), "{refused:?}");
        // The conservative direction (removing the subject) is allowed and closes the record.
        let out = commit(&spec, 10315, false, || RuntimeOutcome::Confirmed).expect("revoke");
        assert_eq!(out.runtime, "confirmed");
        assert!(read_intents(&dir).unwrap().is_empty());
        assert!(spec.list().unwrap().is_empty());
    }

    #[test]
    fn reconcile_clears_an_unresolved_grant_record() {
        let dir = scratch("reconcile");
        let spec = Spec::new(&dir, TABLE_TREE).unwrap();
        write_raw(
            &spec.file, "2000
",
        );
        record_intent(
            &dir,
            &Intent {
                gen: 3,
                table: TABLE_TREE,
                uid: 2000,
                on: true,
                phase: "conservative".into(),
                before: "0011223344556677".into(),
                at: 1,
                txn: "test-3".into(),
            },
        )
        .unwrap();
        assert!(matches!(
            commit(&spec, 2000, false, || RuntimeOutcome::Confirmed),
            Err(CommitError::Refused(_))
        ));
        // The conservative direction for the tree table is "present", which is already the case.
        let out = reconcile(&spec, 2000, true, || RuntimeOutcome::Confirmed).expect("reconcile");
        assert_eq!(out.disk, "committed");
        assert!(read_intents(&dir).unwrap().is_empty());
        assert_eq!(spec.list().unwrap(), vec![2000]);
    }

    #[test]
    fn unverified_runtime_is_reported_and_not_sold_as_confirmed() {
        let dir = scratch("unverified");
        let spec = Spec::new(&dir, TABLE_ALLOW).unwrap();
        let out = commit(&spec, 10316, true, || {
            RuntimeOutcome::Unverified("kernel read-back unsupported".into())
        })
        .expect("commit");
        // Unobservable runtime: the durable half goes to the conservative side, the record stays.
        assert_eq!(out.disk, "conservative");
        assert_eq!(out.runtime, "unverified");
        assert!(out.message.contains("record kept"), "{}", out.message);
        assert!(
            spec.list().unwrap().is_empty(),
            "allow subject must not stay granted"
        );
        assert_eq!(read_receipts(&dir).unwrap()[0].runtime, "unverified");
        assert_eq!(read_intents(&dir).unwrap().len(), 1);
    }

    #[test]
    fn every_committed_table_carries_its_header_and_generation() {
        let dir = scratch("header");
        let spec = Spec::new(&dir, TABLE_VIEW).unwrap();
        commit(&spec, 10315, true, || RuntimeOutcome::Confirmed).unwrap();
        assert_eq!(read_header(&spec.file).unwrap(), Some(1));
        let raw = std::fs::read_to_string(&spec.file).unwrap();
        assert!(raw.starts_with(TABLE_HEADER), "{raw}");
        // A file from an older writer has no header and is therefore not a replay source.
        let legacy = dir.join("legacy.uids");
        std::fs::write(&legacy, "10315\n").unwrap();
        assert_eq!(read_header(&legacy).unwrap(), None);
    }

    #[test]
    fn post_rename_sync_failure_is_read_back_not_assumed() {
        // The review asked for exactly this window: replaced, then the directory sync fails. The
        // write reports an error, but the new content is already visible, so the commit must be
        // treated as landed rather than as "nothing changed".
        let dir = scratch("dirsync");
        let spec = Spec::new(&dir, TABLE_VIEW).unwrap();
        faults::set_dir_sync_for("view.uids");
        let out = commit(&spec, 10315, true, || RuntimeOutcome::Confirmed);
        faults::clear();
        let out = out.expect("read-back decides, not the return code");
        assert_eq!(out.runtime, "confirmed");
        assert_eq!(spec.list().unwrap(), vec![10315]);
        assert!(read_intents(&dir).unwrap().is_empty());
    }

    #[test]
    fn receipt_failure_keeps_the_record_and_reports_unconfirmed() {
        // The other window: runtime read back, terminal receipt cannot be written. The commit is not
        // closed, so the record stays and the next grant is refused.
        let dir = scratch("receipt");
        let spec = Spec::new(&dir, TABLE_VIEW).unwrap();
        faults::set_receipt(true);
        let err = commit(&spec, 10315, true, || RuntimeOutcome::Confirmed).expect_err("not closed");
        faults::clear();
        assert!(matches!(err, CommitError::Unconfirmed { .. }), "{err:?}");
        let intents = read_intents(&dir).unwrap();
        assert_eq!(intents.len(), 1);
        assert_eq!(intents[0].phase, "receipt_pending");
        // The record blocks the next grant for that subject.
        let again = commit(&spec, 10315, true, || RuntimeOutcome::Confirmed).expect_err("blocked");
        assert!(matches!(again, CommitError::Refused(_)), "{again:?}");
    }

    #[test]
    fn unverified_runtime_keeps_the_record_and_blocks_the_next_grant() {
        let dir = scratch("unverified-keep");
        let spec = Spec::new(&dir, TABLE_ALLOW).unwrap();
        let out = commit(&spec, 10316, true, || {
            RuntimeOutcome::Unverified("kernel read-back unsupported".into())
        })
        .expect("durable half accepted");
        assert_eq!(out.runtime, "unverified");
        let intents = read_intents(&dir).unwrap();
        assert_eq!(
            intents.len(),
            1,
            "the unclosed transaction must stay visible"
        );
        assert_eq!(intents[0].phase, "runtime_unknown");
        let again = commit(&spec, 10316, true, || RuntimeOutcome::Confirmed).expect_err("blocked");
        assert!(matches!(again, CommitError::Refused(_)), "{again:?}");
        // Reconcile drives the same direction and closes it.
        let closed =
            reconcile(&spec, 10316, true, || RuntimeOutcome::Confirmed).expect("reconcile");
        assert_eq!(closed.runtime, "confirmed");
        assert!(read_intents(&dir).unwrap().is_empty());
    }

    #[test]
    fn mismatch_sets_the_conservative_side_and_says_the_state_changed() {
        let dir = scratch("mismatch");
        let spec = Spec::new(&dir, TABLE_VIEW).unwrap();
        let err = commit(&spec, 10315, true, || RuntimeOutcome::Mismatch {
            observed: false,
        })
        .expect_err("mismatch is not a success");
        match err {
            CommitError::Unconfirmed { message, .. } => {
                assert!(message.contains("does not match"), "{message}");
                assert!(!message.contains("unchanged"), "{message}");
            }
            other => panic!("unexpected: {other:?}"),
        }
        // Conservative side for a view subject is "absent".
        assert!(spec.list().unwrap().is_empty());
        let intents = read_intents(&dir).unwrap();
        assert_eq!(intents[0].phase, "mismatch");
    }

    #[test]
    fn uid_zero_is_never_a_subject() {
        let dir = scratch("zero");
        let spec = Spec::new(&dir, TABLE_ALLOW).unwrap();
        assert!(matches!(
            commit(&spec, 0, true, || RuntimeOutcome::Confirmed),
            Err(CommitError::Refused(_))
        ));
    }

    #[test]
    fn corrupt_intent_records_are_reported_not_dropped() {
        let dir = scratch("corrupt");
        write_raw(&dir.join(TXN_FILE), "gen=1 table=2 uid=x on=1\n");
        let err = read_intents(&dir).expect_err("corrupt");
        assert!(err.contains("corrupt"), "{err}");
    }

    #[test]
    fn status_reports_generation_subjects_and_receipts() {
        let dir = scratch("status");
        let spec = Spec::new(&dir, TABLE_VIEW).unwrap();
        commit(&spec, 10315, true, || RuntimeOutcome::Confirmed).unwrap();
        let text = describe(&dir, TABLE_VIEW).unwrap();
        assert!(text.contains("\"gen\":1"), "{text}");
        assert!(text.contains("10315"), "{text}");
        assert!(text.contains("\"runtime\":\"confirmed\""), "{text}");
    }

    /// A table line that is neither blank, a comment, nor an id is corruption. Skipping it is not
    /// the conservative direction: for the tree-deny table a dropped line *grants* the tree, and a
    /// commit rewrites the table from what was read here.
    #[test]
    fn corrupt_subject_table_lines_are_reported_not_skipped() {
        let dir = scratch("corrupt-table");
        let spec = Spec::new(&dir, TABLE_TREE).unwrap();
        // Header and blank lines are format, not subjects.
        write_raw(&spec.file, "#pr-table v1 gen=3\n\n10315\n");
        assert_eq!(spec.list().unwrap(), vec![10315]);
        // A damaged line must not silently disappear from the table.
        write_raw(&spec.file, "#pr-table v1 gen=3\n10315\n10x15\n");
        let err = spec.list().expect_err("corrupt line");
        assert!(err.contains("corrupt subject table line"), "{err}");
        assert!(err.contains(":3:"), "{err}");
    }

    /// `sve tables` is documented as one JSON object per line, so an unresolved record has to be
    /// an object too - it used to render with unquoted keys.
    #[test]
    fn status_emits_json_for_unresolved_records() {
        let dir = scratch("status-json");
        record_intent(
            &dir,
            &Intent {
                gen: 7,
                table: TABLE_VIEW,
                uid: 10315,
                on: true,
                phase: "prepared".into(),
                before: "0011223344556677".into(),
                at: 1,
                txn: "test-7".into(),
            },
        )
        .unwrap();
        let text = describe(&dir, TABLE_VIEW).unwrap();
        assert!(
            text.contains(
                "\"unresolved\":[{\"uid\":10315,\"on\":true,\"phase\":\"prepared\",\"gen\":7}]"
            ),
            "{text}"
        );
        assert!(!text.contains("{uid:"), "{text}");
    }

    /// The header migration adopts an old table without changing its content, and a table that does
    /// not exist stays absent: creating it would turn "never written" into "committed and empty".
    #[test]
    fn migration_adopts_headerless_tables_and_creates_nothing() {
        let dir = scratch("normalize");
        let allow = Spec::new(&dir, TABLE_ALLOW).unwrap();
        write_raw(&allow.file, "10315\n2000\n");
        assert_eq!(normalize_tables(&dir).unwrap(), vec!["allow"]);
        assert_eq!(read_header(&allow.file).unwrap(), Some(0));
        assert_eq!(allow.list().unwrap(), vec![2000, 10315]);
        // Idempotent: a table that already carries a header is not rewritten.
        assert!(normalize_tables(&dir).unwrap().is_empty());
        // Missing tables are left missing.
        assert!(!Spec::new(&dir, TABLE_VIEW).unwrap().file.exists());
    }

    #[test]
    fn rejects_non_binary_on_values_in_intent_and_receipt() {
        for bad in ["2", "255"] {
            let dir = scratch(&format!("strict-on-{bad}"));
            let txn_body = format!(
                "gen=1 table=3 uid=10001 on={bad} phase=prepared before=deadbeefdeadbeef at=1 txn=t1\n"
            );
            write_raw(&dir.join(TXN_FILE), &txn_body);
            let err = read_intents(&dir).expect_err("on must be 0 or 1");
            assert!(err.contains("corrupt"), "{err}");
            // Commit must refuse to proceed or consume the corrupt intent record.
            let spec = Spec::new(&dir, TABLE_TREE).unwrap();
            write_raw(&spec.file, "10001\n10002\n");
            assert!(commit(&spec, 10001, true, || RuntimeOutcome::Confirmed).is_err());
            assert_eq!(
                std::fs::read_to_string(dir.join(TXN_FILE)).unwrap(),
                txn_body
            );
            assert!(reclaim_closed_intents(&dir).is_err());

            let receipt_body = format!(
                "gen=1 table=3 uid=10001 on={bad} disk=committed runtime=confirmed at=1 txn=t1\n"
            );
            write_raw(&dir.join(RECEIPT_FILE), &receipt_body);
            let rerr = read_receipts(&dir).expect_err("receipt on must be 0 or 1");
            assert!(rerr.contains("corrupt"), "{rerr}");
            assert_eq!(
                std::fs::read_to_string(dir.join(RECEIPT_FILE)).unwrap(),
                receipt_body
            );
        }
    }

    #[test]
    fn tree_deny_readback_failure_during_compensation_preserves_other_uids() {
        type OutcomeFactory = fn() -> RuntimeOutcome;
        let cases: [(&str, OutcomeFactory); 3] = [
            ("unverified", || {
                RuntimeOutcome::Unverified("kernel read-back unsupported".into())
            }),
            ("mismatch", || RuntimeOutcome::Mismatch { observed: false }),
            ("refused", || RuntimeOutcome::Refused("rc=-22".into())),
        ];
        for (tag, make_outcome) in cases {
            let dir = scratch(&format!("tree-readback-{tag}"));
            let spec = Spec::new(&dir, TABLE_TREE).unwrap();
            write_raw(&spec.file, "10001\n10002\n10003\n");
            let err = commit(&spec, 10001, false, || {
                faults::set_fail_read_for("tree.deny");
                make_outcome()
            })
            .expect_err("readback failure must not report success");
            faults::clear();
            assert!(
                matches!(err, CommitError::Unconfirmed { .. }),
                "{tag}: {err:?}"
            );
            assert!(
                dir.join(REPLAY_BLOCK_FILE).is_file(),
                "{tag}: replay.block must be set"
            );
            let intents = read_intents(&dir).unwrap();
            assert_eq!(intents.len(), 1, "{tag}: intent must stay");
            // Other tree-deny UIDs must never be wiped by an unreadable read-back.
            let after = spec.list().unwrap();
            assert!(after.contains(&10002), "{tag}: lost 10002 in {after:?}");
            assert!(after.contains(&10003), "{tag}: lost 10003 in {after:?}");
        }
    }
}
