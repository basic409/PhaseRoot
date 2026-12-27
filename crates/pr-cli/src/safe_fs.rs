// SPDX-License-Identifier: GPL-2.0-only
//! Race-resistant, symlink-safe filesystem primitives for privileged CLI paths.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Returns a 16-hex-char unpredictable suffix for temp files (`getrandom`, falling back to pid+seq).
pub fn random_suffix() -> String {
    let mut buf = [0u8; 8];
    if getrandom::getrandom(&mut buf).is_ok() {
        return buf.iter().map(|b| format!("{b:02x}")).collect();
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{:x}{:x}", std::process::id(), seq)
}

/// Writes `bytes` to `path` with mode `0600` atomically, refusing symlinks at `path` or temp path.
#[cfg(unix)]
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write through symlink: {}",
                path.display()
            ));
        }
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("private");
    let tmp = parent.join(format!(".tmp.{file_name}.{}", random_suffix()));

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| format!("create temp {}: {e}", tmp.display()))?;

    let write_res = (|| -> Result<(), String> {
        file.write_all(bytes)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        file.sync_all()
            .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
        Ok(())
    })();
    drop(file);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    // Re-check destination immediately before rename to narrow any race window.
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            let _ = fs::remove_file(&tmp);
            return Err(format!("refusing to replace symlink: {}", path.display()));
        }
    }

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "rename {} -> {}: {e}",
            tmp.display(),
            path.display()
        ));
    }

    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write through symlink: {}",
                path.display()
            ));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("private");
    let tmp = parent.join(format!(".tmp.{file_name}.{}", random_suffix()));
    fs::write(&tmp, bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "rename {} -> {}: {e}",
            tmp.display(),
            path.display()
        ));
    }
    Ok(())
}

/// Ensures `path` is a real directory (not a symlink) and applies `mode`.
#[cfg(unix)]
pub fn ensure_real_dir(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let mut cur = std::path::PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing symlink directory component: {}",
                        cur.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "path component is not a directory: {}",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|err| format!("mkdir {}: {err}", cur.display()))?;
            }
            Err(e) => return Err(format!("stat {}: {e}", cur.display())),
        }
    }

    let dir_file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open dir {}: {e}", path.display()))?;
    if unsafe { libc::fchmod(dir_file.as_raw_fd(), mode as libc::mode_t) } != 0 {
        return Err(format!(
            "fchmod {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn ensure_real_dir(path: &Path, _mode: u32) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "refusing non-directory or symlink: {}",
                path.display()
            ));
        }
        return Ok(());
    }
    fs::create_dir_all(path).map_err(|e| format!("mkdir {}: {e}", path.display()))
}

/// Atomically writes `bytes` to `path` with `mode`, invoking `before_rename` on the staged temp
/// file (e.g. for SELinux labelling) and refusing symlinks at both destination and parent.
#[cfg(unix)]
pub fn write_atomic_with_mode_and_hook<F>(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    before_rename: F,
) -> Result<(), String>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write through symlink: {}",
                path.display()
            ));
        }
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("stat parent {}: {e}", parent.display()))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(format!(
            "refusing symlink or non-dir parent: {}",
            parent.display()
        ));
    }
    let parent_dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)
        .map_err(|e| format!("open parent {}: {e}", parent.display()))?;

    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = parent.join(format!(".tmp.{file_name}.{}", random_suffix()));

    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| format!("create temp {}: {e}", tmp.display()))?;

    let write_res = (|| -> Result<(), String> {
        let mut f = file;
        f.write_all(bytes)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
        if unsafe { libc::fchmod(f.as_raw_fd(), mode as libc::mode_t) } != 0 {
            return Err(format!(
                "fchmod {}: {}",
                tmp.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = before_rename(&tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            let _ = fs::remove_file(&tmp);
            return Err(format!("refusing to replace symlink: {}", path.display()));
        }
    }

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "rename {} -> {}: {e}",
            tmp.display(),
            path.display()
        ));
    }

    let _ = parent_dir.sync_all();
    Ok(())
}

/// Same as [`write_atomic_with_mode_and_hook`], but passes the open temp file descriptor to
/// `before_rename` so callers can `fsetxattr` / `fchmod` strictly on the fd with zero path TOCTOU.
#[cfg(unix)]
pub fn write_atomic_with_mode_and_fd_hook<F>(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    before_rename: F,
) -> Result<(), String>
where
    F: FnOnce(std::os::unix::io::RawFd) -> Result<(), String>,
{
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write through symlink: {}",
                path.display()
            ));
        }
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("stat parent {}: {e}", parent.display()))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(format!(
            "refusing symlink or non-dir parent: {}",
            parent.display()
        ));
    }
    let parent_dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)
        .map_err(|e| format!("open parent {}: {e}", parent.display()))?;

    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = parent.join(format!(".tmp.{file_name}.{}", random_suffix()));

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| format!("create temp {}: {e}", tmp.display()))?;

    let write_res = (|| -> Result<(), String> {
        file.write_all(bytes)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        file.sync_all()
            .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
        if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
            return Err(format!(
                "fchmod {}: {}",
                tmp.display(),
                std::io::Error::last_os_error()
            ));
        }
        before_rename(file.as_raw_fd())?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            let _ = fs::remove_file(&tmp);
            return Err(format!("refusing to replace symlink: {}", path.display()));
        }
    }

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "rename {} -> {}: {e}",
            tmp.display(),
            path.display()
        ));
    }

    let _ = parent_dir.sync_all();
    Ok(())
}

#[cfg(not(unix))]
pub fn write_atomic_with_mode_and_fd_hook<F>(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    before_rename: F,
) -> Result<(), String>
where
    F: FnOnce(i32) -> Result<(), String>,
{
    write_atomic_with_mode_and_hook(path, bytes, mode, |_| before_rename(-1))
}

#[cfg(not(unix))]
pub fn write_atomic_with_mode_and_hook<F>(
    path: &Path,
    bytes: &[u8],
    _mode: u32,
    before_rename: F,
) -> Result<(), String>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write through symlink: {}",
                path.display()
            ));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = parent.join(format!(".tmp.{file_name}.{}", random_suffix()));
    fs::write(&tmp, bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    if let Err(e) = before_rename(&tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "rename {} -> {}: {e}",
            tmp.display(),
            path.display()
        ));
    }
    Ok(())
}

/// Removes `child_name` directly beneath `root` using `dirfd`-anchored `openat`/`unlinkat`
/// (`O_NOFOLLOW`), preventing symlink traversal races outside `root`.
#[cfg(unix)]
pub fn remove_entry_beneath_dirfd(root: &Path, child_name: &str) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::fs::OpenOptionsExt;

    if child_name.is_empty()
        || child_name == "."
        || child_name == ".."
        || child_name == "phaseroot"
        || child_name.contains('/')
        || child_name.contains('\0')
    {
        return Err(format!("refused invalid child name: {child_name}"));
    }

    let root_dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(root)
        .map_err(|e| format!("open root {}: {e}", root.display()))?;

    use std::os::unix::io::AsRawFd;
    let root_fd = root_dir.as_raw_fd();
    verify_fd_is_dir(root_fd, &root.display().to_string())?;
    let cname = CString::new(child_name.as_bytes()).map_err(|_| "invalid child name")?;
    remove_at_fd(root_fd, &cname)
}

#[cfg(unix)]
fn verify_fd_is_dir(fd: i32, label: &str) -> Result<(), String> {
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(format!(
            "fstat {label}: {}",
            std::io::Error::last_os_error()
        ));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(format!("refusing non-directory fd for {label}"));
    }
    Ok(())
}

#[cfg(unix)]
fn remove_at_fd(parent_fd: i32, name: &std::ffi::CStr) -> Result<(), String> {
    let rc = unsafe { libc::unlinkat(parent_fd, name.as_ptr(), 0) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    let errno = err.raw_os_error().unwrap_or(0);
    if errno != libc::EISDIR && errno != libc::EPERM {
        return Err(format!("unlinkat {:?}: {err}", name));
    }

    let child_fd = unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
    };
    if child_fd < 0 {
        let open_err = std::io::Error::last_os_error();
        return Err(format!("openat {:?}: {open_err}", name));
    }

    let rec_res = (|| -> Result<(), String> {
        verify_fd_is_dir(child_fd, &format!("{name:?}"))?;
        remove_dir_contents_fd(child_fd)
    })();
    unsafe {
        libc::close(child_fd);
    }
    rec_res?;

    let rmdir_rc = unsafe { libc::unlinkat(parent_fd, name.as_ptr(), libc::AT_REMOVEDIR) };
    if rmdir_rc != 0 {
        let rmdir_err = std::io::Error::last_os_error();
        return Err(format!("unlinkat(AT_REMOVEDIR) {:?}: {rmdir_err}", name));
    }
    Ok(())
}

#[cfg(unix)]
fn remove_dir_contents_fd(dir_fd: i32) -> Result<(), String> {
    use std::ffi::CStr;
    use std::os::unix::io::FromRawFd;

    let dup_fd = unsafe { libc::dup(dir_fd) };
    if dup_fd < 0 {
        return Err(format!("dup dir_fd: {}", std::io::Error::last_os_error()));
    }
    // Use `/proc/self/fd/<dup_fd>` to enumerate names safely without touching external paths,
    // while every unlinkat/openat still executes strictly relative to `dir_fd`.
    let proc_path = format!("/proc/self/fd/{dup_fd}");
    let names: Result<Vec<std::ffi::CString>, String> = (|| {
        let mut out = Vec::new();
        for ent in fs::read_dir(&proc_path).map_err(|e| format!("read_dir {proc_path}: {e}"))? {
            let ent = ent.map_err(|e| format!("dir entry: {e}"))?;
            let os = ent.file_name();
            let bytes = std::os::unix::ffi::OsStrExt::as_bytes(os.as_os_str());
            if bytes == b"." || bytes == b".." {
                continue;
            }
            let c = std::ffi::CString::new(bytes).map_err(|_| "NUL in filename".to_string())?;
            out.push(c);
        }
        Ok(out)
    })();
    // Close dup_fd after enumeration.
    let _ = unsafe { fs::File::from_raw_fd(dup_fd) };

    for cname in names? {
        remove_at_fd(
            dir_fd,
            CStr::from_bytes_with_nul(cname.as_bytes_with_nul()).unwrap(),
        )?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn remove_entry_beneath_dirfd(root: &Path, child_name: &str) -> Result<(), String> {
    if child_name.is_empty()
        || child_name == "."
        || child_name == ".."
        || child_name == "phaseroot"
        || child_name.contains('/')
        || child_name.contains('\\')
    {
        return Err(format!("refused invalid child name: {child_name}"));
    }
    let target = root.join(child_name);
    let meta = fs::symlink_metadata(&target).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to remove symlink: {}", target.display()));
    }
    if meta.is_dir() {
        fs::remove_dir_all(&target).map_err(|e| e.to_string())
    } else {
        fs::remove_file(&target).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_private_atomic_refuses_symlink_and_preserves_target() {
        let dir = std::env::temp_dir().join(format!("pr-safefs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        #[cfg(unix)]
        let link = dir.join("out.bin");
        fs::write(&victim, b"untouched-secret").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        #[cfg(unix)]
        {
            let res = write_private_atomic(&link, b"overwritten");
            assert!(res.is_err(), "must refuse symlink destination");
            assert_eq!(fs::read(&victim).unwrap(), b"untouched-secret");
        }

        let clean = dir.join("clean.bin");
        write_private_atomic(&clean, b"hello").unwrap();
        assert_eq!(fs::read(&clean).unwrap(), b"hello");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&clean).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_entry_beneath_dirfd_removes_tree_and_refuses_symlink_root() {
        let dir = std::env::temp_dir().join(format!("pr-dirfd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("ksu").join("sub")).unwrap();
        fs::write(dir.join("ksu").join("sub").join("a"), b"1").unwrap();

        remove_entry_beneath_dirfd(&dir, "ksu").unwrap();
        assert!(!dir.join("ksu").exists());

        assert!(remove_entry_beneath_dirfd(&dir, "phaseroot").is_err());
        assert!(remove_entry_beneath_dirfd(&dir, "../escape").is_err());

        #[cfg(unix)]
        {
            let outside = std::env::temp_dir().join(format!("pr-dirfd-out-{}", std::process::id()));
            let _ = fs::remove_dir_all(&outside);
            fs::create_dir_all(&outside).unwrap();
            let sentinel = outside.join("sentinel.txt");
            fs::write(&sentinel, b"keep-me").unwrap();
            std::os::unix::fs::symlink(&outside, dir.join("sym")).unwrap();
            // Unlinking a symlink child removes only the link itself, never traversing into `outside`.
            remove_entry_beneath_dirfd(&dir, "sym").unwrap();
            assert_eq!(fs::read(&sentinel).unwrap(), b"keep-me");
            // Symlink root must be refused by O_NOFOLLOW.
            let sym_root = dir.join("sym_root");
            std::os::unix::fs::symlink(&outside, &sym_root).unwrap();
            assert!(remove_entry_beneath_dirfd(&sym_root, "sentinel.txt").is_err());
            assert_eq!(fs::read(&sentinel).unwrap(), b"keep-me");
            let _ = fs::remove_dir_all(&outside);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
