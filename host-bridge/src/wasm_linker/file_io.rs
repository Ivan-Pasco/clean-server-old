//! File I/O Host Functions
//!
//! Provides file system operations for WASM modules:
//! - file_read: Read file contents
//! - file_write: Write to a file
//! - file_exists: Check if file exists
//! - file_delete: Delete a file
//! - file_append: Append to a file
//!
//! String parameters use raw (ptr, len) pairs via expand_strings convention.
//! All functions are generic over `WasmStateCore` to work with any runtime.

use super::helpers::{read_raw_string, write_bytes_to_caller, write_string_to_caller};
use super::state::WasmStateCore;
use crate::error::BridgeResult;
use base64::Engine as _;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use tracing::{debug, error, warn};
use wasmtime::{Caller, Linker};

/// `_fs_write_bytes` return codes (see foundation/spec/platform/HOST_BRIDGE.md).
///
/// The registry declares `returns = "i32"`; values live in 0..=7. The frame.storage
/// helper reads `_fs_last_error` right after the call to get the case and detail.
const FS_WRITE_OK: i32 = 0;
const FS_WRITE_ERR_PERMISSION: i32 = 1;
const FS_WRITE_ERR_DISK_FULL: i32 = 2;
const FS_WRITE_ERR_INVALID_PATH: i32 = 3;
const FS_WRITE_ERR_PARENT_NOT_DIR: i32 = 4;
const FS_WRITE_ERR_IO: i32 = 5;
const FS_WRITE_ERR_UNAVAILABLE: i32 = 6;
const FS_WRITE_ERR_TOO_LARGE: i32 = 7;

/// Failure cases of the `_fs_*` storage bridges (decisions STO-02/06/07/09).
/// The `Display` text is the exact case word the plugin raises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FsCase {
    InvalidPath,
    NotFound,
    TooLarge,
    NotADirectory,
    PermissionDenied,
    NoSpace,
    Unavailable,
    Io,
}

impl FsCase {
    fn word(self) -> &'static str {
        match self {
            FsCase::InvalidPath => "invalidPath",
            FsCase::NotFound => "notFound",
            FsCase::TooLarge => "tooLarge",
            FsCase::NotADirectory => "notADirectory",
            FsCase::PermissionDenied => "permissionDenied",
            FsCase::NoSpace => "noSpace",
            FsCase::Unavailable => "unavailable",
            FsCase::Io => "io",
        }
    }
}

/// A storage failure: a case plus short human text.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FsError {
    case: FsCase,
    detail: String,
}

impl FsError {
    fn new(case: FsCase, detail: impl Into<String>) -> Self {
        Self {
            case,
            detail: detail.into(),
        }
    }

    /// `<case>: <detail>`, the text `_fs_last_error` returns.
    fn text(&self) -> String {
        format!("{}: {}", self.case.word(), self.detail)
    }

    /// The `_fs_write_bytes` i32 return code for this failure.
    fn write_code(&self) -> i32 {
        match self.case {
            FsCase::PermissionDenied => FS_WRITE_ERR_PERMISSION,
            FsCase::NoSpace => FS_WRITE_ERR_DISK_FULL,
            FsCase::InvalidPath => FS_WRITE_ERR_INVALID_PATH,
            FsCase::NotADirectory => FS_WRITE_ERR_PARENT_NOT_DIR,
            FsCase::Unavailable => FS_WRITE_ERR_UNAVAILABLE,
            FsCase::TooLarge => FS_WRITE_ERR_TOO_LARGE,
            FsCase::Io | FsCase::NotFound => FS_WRITE_ERR_IO,
        }
    }
}

thread_local! {
    /// Failure of the most recent `_fs_*` call on this thread ("" = it succeeded).
    /// The plugin helper reads it synchronously right after the call, on the same
    /// thread, so a thread-local is race free.
    static FS_LAST_ERROR: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// Reset the last-error slot; every `_fs_*` call starts with this.
fn fs_error_reset() {
    FS_LAST_ERROR.with(|e| e.borrow_mut().clear());
}

/// Record the failure of the current `_fs_*` call.
fn fs_error_set(err: &FsError) {
    FS_LAST_ERROR.with(|e| *e.borrow_mut() = err.text());
}

/// Current last-error text ("" when the last call succeeded).
fn fs_error_get() -> String {
    FS_LAST_ERROR.with(|e| e.borrow().clone())
}

/// Env var holding the per-call write-size cap in megabytes (STORAGE-H003).
pub const STORAGE_MAX_WRITE_MB_ENV: &str = "FRAME_STORAGE_MAX_WRITE_MB";

/// Default per-call write-size cap: 200 MB (STORAGE-H003).
pub const DEFAULT_STORAGE_MAX_WRITE_BYTES: usize = 200 * 1024 * 1024;

/// The per-call write-size cap in bytes: `FRAME_STORAGE_MAX_WRITE_MB` when it
/// holds a positive whole number, else 200 MB.
pub fn storage_max_write_bytes() -> usize {
    std::env::var(STORAGE_MAX_WRITE_MB_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|mb| *mb > 0)
        .map(|mb| mb.saturating_mul(1024 * 1024))
        .unwrap_or(DEFAULT_STORAGE_MAX_WRITE_BYTES)
}

/// Hard-blocked path prefixes — refused regardless of the storage root.
const FS_WRITE_BLOCKED_PREFIXES: &[&str] = &["/proc", "/sys", "/dev"];

/// Classify a `std::io::Error` for `path` into a storage failure.
fn classify_io_error(e: &std::io::Error, path: &str) -> FsError {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::PermissionDenied => {
            FsError::new(FsCase::PermissionDenied, format!("permission denied for {}", path))
        }
        ErrorKind::NotFound => FsError::new(FsCase::NotFound, format!("no file at {}", path)),
        _ => {
            #[cfg(unix)]
            {
                match e.raw_os_error() {
                    // ENOSPC = 28 on linux/macos.
                    Some(28) => {
                        return FsError::new(
                            FsCase::NoSpace,
                            format!("no space left on the device writing {}", path),
                        )
                    }
                    // ENOTDIR = 20: a parent of the path is a file.
                    Some(20) => {
                        return FsError::new(
                            FsCase::NotADirectory,
                            format!("a parent of {} is a file, not a folder", path),
                        )
                    }
                    _ => {}
                }
            }
            FsError::new(FsCase::Io, e.to_string())
        }
    }
}

/// True when the error means "nothing is at this path" (missing, or a parent
/// is a file so the path cannot exist).
fn io_error_is_absent(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::NotFound {
        return true;
    }
    #[cfg(unix)]
    {
        if e.raw_os_error() == Some(20) {
            return true;
        }
    }
    false
}

/// Does `path` have a Windows prefix or a root, or start with a separator?
fn path_is_absolute_like(path: &str) -> bool {
    if path.starts_with('/') || path.starts_with('\\') {
        return true;
    }
    let p = Path::new(path);
    p.is_absolute()
        || p.components()
            .next()
            .is_some_and(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
}

/// Syntax checks run BEFORE canonicalization so a symlink can't sneak a `..`
/// past us. Empty, absolute, `..` segment and NUL byte are `invalidPath`
/// (logged SRV009).
fn check_path_syntax(path: &str) -> Result<(), FsError> {
    let reason = if path.is_empty() {
        Some("empty path".to_string())
    } else if path.contains('\0') {
        Some("path contains a NUL byte".to_string())
    } else if path_is_absolute_like(path) {
        Some(format!(
            "absolute path {} (paths are relative to the storage root)",
            path
        ))
    } else if Path::new(path)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        Some(format!("path {} contains a '..' segment", path))
    } else {
        None
    };
    match reason {
        Some(r) => {
            warn!("SRV009: storage path refused: {}", r.replace('\0', "\\0"));
            Err(FsError::new(FsCase::InvalidPath, r.replace('\0', "\\0")))
        }
        None => Ok(()),
    }
}

fn under_blocked_system_prefix(path: &Path) -> bool {
    let s = path.to_string_lossy();
    FS_WRITE_BLOCKED_PREFIXES
        .iter()
        .any(|p| s == *p || s.starts_with(&format!("{}/", p)))
}

/// Environment variable naming the storage root (frame-storage STORAGE-H001).
const STORAGE_ROOT_ENV: &str = "FRAME_STORAGE_ROOT";
/// Earlier name of the storage root variable, still honored when
/// `FRAME_STORAGE_ROOT` is not set.
const LEGACY_STORAGE_ROOT_ENV: &str = "CLEAN_FS_WRITE_ROOT";

/// Resolve the storage root: `FRAME_STORAGE_ROOT`, else `CLEAN_FS_WRITE_ROOT`.
/// Returns `None` when neither is set (or both are empty).
fn fs_write_root() -> Option<PathBuf> {
    [STORAGE_ROOT_ENV, LEGACY_STORAGE_ROOT_ENV]
        .iter()
        .find_map(|name| std::env::var_os(name).filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

/// Canonical form of `p` that also works when `p` (and some of its ancestors)
/// do not yet exist. Walks up until an existing ancestor is found, canonicalizes
/// it, then re-appends the trailing components. Returns None if no ancestor
/// exists (e.g. bare relative filename with no cwd).
fn canonicalize_lenient(p: &Path) -> Option<PathBuf> {
    if let Ok(c) = p.canonicalize() {
        return Some(c);
    }
    let mut trailing: Vec<&std::ffi::OsStr> = Vec::new();
    let mut cursor: &Path = p;
    loop {
        if let Ok(c) = cursor.canonicalize() {
            let mut out = c;
            for seg in trailing.iter().rev() {
                out.push(seg);
            }
            return Some(out);
        }
        let leaf = cursor.file_name()?;
        trailing.push(leaf);
        cursor = cursor.parent()?;
        if cursor.as_os_str().is_empty() {
            // Relative path with no existing prefix — try cwd.
            let base = Path::new(".").canonicalize().ok()?;
            let mut out = base;
            for seg in trailing.iter().rev() {
                out.push(seg);
            }
            return Some(out);
        }
    }
}

/// Validate `path` (relative to the storage root) and return the canonical
/// target. Failures: `invalidPath` (syntax SRV009, escape SRV010) and
/// `unavailable` (no root configured, or the root cannot be used).
fn resolve_allowlisted_path(path: &str) -> Result<PathBuf, FsError> {
    check_path_syntax(path)?;

    let root = fs_write_root().ok_or_else(|| {
        FsError::new(
            FsCase::Unavailable,
            "no storage root configured (set FRAME_STORAGE_ROOT)",
        )
    })?;
    let canonical_root = root.canonicalize().map_err(|e| {
        FsError::new(
            FsCase::Unavailable,
            format!("storage root {} cannot be used: {}", root.display(), e),
        )
    })?;

    // Paths resolve against the storage root (STORAGE-H001), never against the
    // process working directory. Absolute paths never get here (STO-04).
    let requested = canonical_root.join(path);
    let canonical_target = canonicalize_lenient(&requested)
        .ok_or_else(|| FsError::new(FsCase::Io, format!("cannot resolve {}", path)))?;

    if !canonical_target.starts_with(&canonical_root)
        || under_blocked_system_prefix(&canonical_target)
    {
        warn!("SRV010: storage path {} resolves outside the storage root", path);
        return Err(FsError::new(
            FsCase::InvalidPath,
            format!("path {} resolves outside the storage root", path),
        ));
    }

    Ok(canonical_target)
}

/// Atomic write of `bytes` to `target`: write to `<target>.tmp` then rename.
/// `shown` is the path named in failure details.
///
/// Rename is atomic on POSIX when source and destination live on the same
/// filesystem. On Windows the rename is not atomic across drives; both hosts
/// document the caveat (see HOST_BRIDGE.md).
fn atomic_write_bytes_named(target: &Path, shown: &str, bytes: &[u8]) -> Result<(), FsError> {
    // Parent directory: create if missing; reject if it exists as a file.
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            if parent.exists() && !parent.is_dir() {
                return Err(FsError::new(
                    FsCase::NotADirectory,
                    format!("a parent of {} is a file, not a folder", shown),
                ));
            }
            if let Err(e) = fs::create_dir_all(parent) {
                return Err(classify_io_error(&e, shown));
            }
        }
    }

    let mut tmp = target.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);

    if let Err(e) = fs::write(&tmp, bytes) {
        // Best-effort cleanup; ignore result.
        let _ = fs::remove_file(&tmp);
        return Err(classify_io_error(&e, shown));
    }

    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(classify_io_error(&e, shown));
    }

    Ok(())
}

/// [`atomic_write_bytes_named`] naming the full target path in failures.
#[cfg(test)]
fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<(), FsError> {
    atomic_write_bytes_named(target, &target.display().to_string(), bytes)
}

/// Read the file at the (already resolved) `target`. A missing file, or a
/// folder at the path, is `notFound`.
fn read_target(target: &Path, shown: &str) -> Result<Vec<u8>, FsError> {
    match fs::metadata(target) {
        Ok(md) if !md.is_file() => {
            return Err(FsError::new(FsCase::NotFound, format!("no file at {}", shown)))
        }
        Ok(_) => {}
        Err(e) if io_error_is_absent(&e) => {
            return Err(FsError::new(FsCase::NotFound, format!("no file at {}", shown)))
        }
        Err(e) => return Err(classify_io_error(&e, shown)),
    }
    fs::read(target).map_err(|e| {
        if io_error_is_absent(&e) {
            FsError::new(FsCase::NotFound, format!("no file at {}", shown))
        } else {
            classify_io_error(&e, shown)
        }
    })
}

/// Is the (already resolved) `target` a regular file? A missing path or a
/// folder is `Ok(false)`; only real failures are errors.
fn exists_target(target: &Path, shown: &str) -> Result<bool, FsError> {
    match fs::metadata(target) {
        Ok(md) => Ok(md.is_file()),
        Err(e) if io_error_is_absent(&e) => Ok(false),
        Err(e) => Err(classify_io_error(&e, shown)),
    }
}

/// Remove the (already resolved) `target`. `Ok(true)` removed; a missing path
/// or a folder is `Ok(false)`.
fn delete_target(target: &Path, shown: &str) -> Result<bool, FsError> {
    match fs::metadata(target) {
        Ok(md) if !md.is_file() => return Ok(false),
        Ok(_) => {}
        Err(e) if io_error_is_absent(&e) => return Ok(false),
        Err(e) => return Err(classify_io_error(&e, shown)),
    }
    match fs::remove_file(target) {
        Ok(()) => Ok(true),
        Err(e) if io_error_is_absent(&e) => Ok(false),
        Err(e) => Err(classify_io_error(&e, shown)),
    }
}

/// Ensure the parent directory of `path` exists, creating it (and any missing
/// ancestors) if necessary. Returns Ok on success or if `path` has no parent
/// component (e.g. a bare filename). Returns Err if directory creation fails.
fn ensure_parent_dir(path: &str) -> std::io::Result<()> {
    if let Some(parent) = Path::new(path).parent() {
        // Path::parent() returns Some("") for bare filenames like "foo.md";
        // skip the call in that case so we don't attempt to create an empty path.
        if !parent.as_os_str().is_empty() {
            return fs::create_dir_all(parent);
        }
    }
    Ok(())
}

/// Write `content` to `path`, creating intermediate parent directories as
/// needed. Returns 1 on success, 0 on failure.
fn write_file_with_parents(path: &str, content: &str) -> i32 {
    if let Err(e) = ensure_parent_dir(path) {
        error!(
            "file_write: Failed to create parent directories for '{}': {}",
            path, e
        );
        return 0;
    }
    match fs::write(path, content) {
        Ok(_) => 1,
        Err(e) => {
            error!("file_write: Failed to write file '{}': {}", path, e);
            0
        }
    }
}

/// Append `content` to `path`, creating intermediate parent directories and
/// the file itself if needed. Returns 1 on success, 0 on failure.
fn append_file_with_parents(path: &str, content: &str) -> i32 {
    if let Err(e) = ensure_parent_dir(path) {
        error!(
            "file_append: Failed to create parent directories for '{}': {}",
            path, e
        );
        return 0;
    }
    match fs::OpenOptions::new().append(true).create(true).open(path) {
        Ok(mut file) => match file.write_all(content.as_bytes()) {
            Ok(_) => 1,
            Err(e) => {
                error!("file_append: Failed to write to file '{}': {}", path, e);
                0
            }
        },
        Err(e) => {
            error!("file_append: Failed to open file '{}': {}", path, e);
            0
        }
    }
}

/// The text of the file at `path`, or `None` (logged) when it is missing,
/// unreadable or not UTF-8 — `file_read` then returns the null pointer.
fn read_text_file(path: &str) -> Option<String> {
    match fs::read_to_string(path) {
        Ok(contents) => Some(contents),
        Err(e) => {
            error!("file_read: Failed to read file '{}': {}", path, e);
            None
        }
    }
}

/// Delete the file at `path`: 1 when it is gone afterwards (deleted, or no
/// file was there), 0 (logged) on any other failure.
fn delete_file(path: &str) -> i32 {
    match fs::remove_file(path) {
        Ok(_) => 1,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            debug!("file_delete: no file at '{}', nothing to do", path);
            1
        }
        Err(e) => {
            error!("file_delete: Failed to delete file '{}': {}", path, e);
            0
        }
    }
}

/// Register all file I/O functions with the linker
pub fn register_functions<S: WasmStateCore>(linker: &mut Linker<S>) -> BridgeResult<()> {
    // =========================================
    // FILE READ
    // =========================================

    // file_read - Read file contents
    // Signature: (path_ptr: i32, path_len: i32, _mode: i32) -> i32
    // Returns: pointer to the contents as a length-prefixed string, or the
    // null pointer 0 when the file cannot be read (decision ERR-13): the
    // compiled code raises the failure. An existing empty file reads as "".
    linker.func_wrap(
        "env",
        "file_read",
        |mut caller: Caller<'_, S>, path_ptr: i32, path_len: i32, _mode: i32| -> i32 {
            let path = match read_raw_string(&mut caller, path_ptr, path_len) {
                Some(s) => s,
                None => {
                    error!("file_read: Failed to read path");
                    return 0;
                }
            };

            debug!("file_read: path={}", path);

            match read_text_file(&path) {
                Some(contents) => write_string_to_caller(&mut caller, &contents),
                None => 0,
            }
        },
    )?;

    // =========================================
    // FILE WRITE
    // =========================================

    // file_write - Write to a file (overwrites if exists)
    // Signature: (path_ptr: i32, path_len: i32, content_ptr: i32, content_len: i32) -> i32 (boolean)
    // Returns: 1 on success, 0 on failure
    linker.func_wrap(
        "env",
        "file_write",
        |mut caller: Caller<'_, S>,
         path_ptr: i32,
         path_len: i32,
         content_ptr: i32,
         content_len: i32|
         -> i32 {
            let path = match read_raw_string(&mut caller, path_ptr, path_len) {
                Some(s) => s,
                None => {
                    error!("file_write: Failed to read path");
                    return 0;
                }
            };

            let content = match read_raw_string(&mut caller, content_ptr, content_len) {
                Some(s) => s,
                None => {
                    error!("file_write: Failed to read content");
                    return 0;
                }
            };

            debug!("file_write: path={}, content_len={}", path, content.len());

            write_file_with_parents(&path, &content)
        },
    )?;

    // =========================================
    // FILE EXISTS
    // =========================================

    // file_exists - Check if file exists
    // Signature: (path_ptr: i32, path_len: i32) -> i32
    // Returns: 1 if exists, 0 if not
    linker.func_wrap(
        "env",
        "file_exists",
        |mut caller: Caller<'_, S>, path_ptr: i32, path_len: i32| -> i32 {
            let path = match read_raw_string(&mut caller, path_ptr, path_len) {
                Some(s) => s,
                None => {
                    error!("file_exists: Failed to read path");
                    return 0;
                }
            };

            debug!("file_exists: path={}", path);

            if std::path::Path::new(&path).exists() {
                1
            } else {
                0
            }
        },
    )?;

    // =========================================
    // FILE DELETE
    // =========================================

    // file_delete - Delete a file
    // Signature: (path_ptr: i32, path_len: i32) -> i32 (boolean)
    // Returns: 1 on success or when no file exists at the path (it does
    // nothing then, decisions STD-24 / ERR-13), 0 on any other failure
    linker.func_wrap(
        "env",
        "file_delete",
        |mut caller: Caller<'_, S>, path_ptr: i32, path_len: i32| -> i32 {
            let path = match read_raw_string(&mut caller, path_ptr, path_len) {
                Some(s) => s,
                None => {
                    error!("file_delete: Failed to read path");
                    return 0;
                }
            };

            debug!("file_delete: path={}", path);

            delete_file(&path)
        },
    )?;

    // =========================================
    // FILE APPEND
    // =========================================

    // file_append - Append to a file
    // Signature: (path_ptr: i32, path_len: i32, content_ptr: i32, content_len: i32) -> i32 (boolean)
    // Returns: 1 on success, 0 on failure
    linker.func_wrap(
        "env",
        "file_append",
        |mut caller: Caller<'_, S>,
         path_ptr: i32,
         path_len: i32,
         content_ptr: i32,
         content_len: i32|
         -> i32 {
            let path = match read_raw_string(&mut caller, path_ptr, path_len) {
                Some(s) => s,
                None => {
                    error!("file_append: Failed to read path");
                    return 0;
                }
            };

            let content = match read_raw_string(&mut caller, content_ptr, content_len) {
                Some(s) => s,
                None => {
                    error!("file_append: Failed to read content");
                    return 0;
                }
            };

            debug!("file_append: path={}, content_len={}", path, content.len());

            append_file_with_parents(&path, &content)
        },
    )?;

    // =========================================
    // FILE EXTRAS (registry hosts = ["server"])
    // =========================================

    // file_size(string) -> i32 — bytes, -1 on error
    linker.func_wrap(
        "env",
        "file_size",
        |mut caller: Caller<'_, S>, p: i32, l: i32| -> i32 {
            let path = match read_raw_string(&mut caller, p, l) {
                Some(s) => s,
                None => return -1,
            };
            match fs::metadata(&path) {
                Ok(m) => m.len() as i32,
                Err(_) => -1,
            }
        },
    )?;

    // file_list_dir(string) -> ptr (LP string with JSON array of names)
    linker.func_wrap(
        "env",
        "file_list_dir",
        |mut caller: Caller<'_, S>, p: i32, l: i32| -> i32 {
            let path = match read_raw_string(&mut caller, p, l) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, "[]"),
            };
            let names: Vec<String> = match fs::read_dir(&path) {
                Ok(rd) => rd
                    .filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect(),
                Err(_) => Vec::new(),
            };
            let json = serde_json::to_string(&names).unwrap_or_else(|_| "[]".to_string());
            write_string_to_caller(&mut caller, &json)
        },
    )?;

    // file_mkdir(string) -> i32 (1 on success, 0 on failure) — creates intermediates
    linker.func_wrap(
        "env",
        "file_mkdir",
        |mut caller: Caller<'_, S>, p: i32, l: i32| -> i32 {
            let path = match read_raw_string(&mut caller, p, l) {
                Some(s) => s,
                None => return 0,
            };
            if fs::create_dir_all(&path).is_ok() {
                1
            } else {
                0
            }
        },
    )?;

    // file_copy(string, string) -> i32
    linker.func_wrap(
        "env",
        "file_copy",
        |mut caller: Caller<'_, S>, sp: i32, sl: i32, dp: i32, dl: i32| -> i32 {
            let src = match read_raw_string(&mut caller, sp, sl) {
                Some(s) => s,
                None => return 0,
            };
            let dst = match read_raw_string(&mut caller, dp, dl) {
                Some(s) => s,
                None => return 0,
            };
            if let Err(e) = ensure_parent_dir(&dst) {
                error!("file_copy: parent dir for '{}': {}", dst, e);
                return 0;
            }
            if fs::copy(&src, &dst).is_ok() {
                1
            } else {
                0
            }
        },
    )?;

    // file_rename(string, string) -> i32
    linker.func_wrap(
        "env",
        "file_rename",
        |mut caller: Caller<'_, S>, sp: i32, sl: i32, dp: i32, dl: i32| -> i32 {
            let src = match read_raw_string(&mut caller, sp, sl) {
                Some(s) => s,
                None => return 0,
            };
            let dst = match read_raw_string(&mut caller, dp, dl) {
                Some(s) => s,
                None => return 0,
            };
            if let Err(e) = ensure_parent_dir(&dst) {
                error!("file_rename: parent dir for '{}': {}", dst, e);
                return 0;
            }
            if fs::rename(&src, &dst).is_ok() {
                1
            } else {
                0
            }
        },
    )?;

    // file_is_directory(string) -> boolean
    linker.func_wrap(
        "env",
        "file_is_directory",
        |mut caller: Caller<'_, S>, p: i32, l: i32| -> i32 {
            let path = match read_raw_string(&mut caller, p, l) {
                Some(s) => s,
                None => return 0,
            };
            if Path::new(&path).is_dir() {
                1
            } else {
                0
            }
        },
    )?;

    // file_read_binary(string) -> ptr — base64-encoded file contents in an LP string
    linker.func_wrap(
        "env",
        "file_read_binary",
        |mut caller: Caller<'_, S>, p: i32, l: i32| -> i32 {
            let path = match read_raw_string(&mut caller, p, l) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };
            let bytes = match fs::read(&path) {
                Ok(b) => b,
                Err(e) => {
                    error!("file_read_binary: '{}': {}", path, e);
                    return write_string_to_caller(&mut caller, "");
                }
            };
            let encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);
            write_string_to_caller(&mut caller, &encoded)
        },
    )?;

    // file_write_binary(string, string) -> i32 — second string is base64 of bytes to write
    linker.func_wrap(
        "env",
        "file_write_binary",
        |mut caller: Caller<'_, S>, pp: i32, pl: i32, bp: i32, bl: i32| -> i32 {
            let path = match read_raw_string(&mut caller, pp, pl) {
                Some(s) => s,
                None => return 0,
            };
            let b64 = match read_raw_string(&mut caller, bp, bl) {
                Some(s) => s,
                None => return 0,
            };
            let bytes = match base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()) {
                Ok(b) => b,
                Err(e) => {
                    error!(
                        "file_write_binary: base64 decode failed for '{}': {}",
                        path, e
                    );
                    return 0;
                }
            };
            if let Err(e) = ensure_parent_dir(&path) {
                error!("file_write_binary: parent for '{}': {}", path, e);
                return 0;
            }
            if fs::write(&path, &bytes).is_ok() {
                1
            } else {
                0
            }
        },
    )?;

    // file_rmdir(string) -> i32 — recursive removal
    linker.func_wrap(
        "env",
        "file_rmdir",
        |mut caller: Caller<'_, S>, p: i32, l: i32| -> i32 {
            let path = match read_raw_string(&mut caller, p, l) {
                Some(s) => s,
                None => return 0,
            };
            if fs::remove_dir_all(&path).is_ok() {
                1
            } else {
                0
            }
        },
    )?;

    // =========================================
    // _fs_write_bytes — binary-safe atomic write under the storage root
    // =========================================
    //
    // Signature: (path_ptr: i32, path_len: i32, bytes_ptr: i32) -> i32
    // - `path`  is (ptr, len) — a raw UTF-8 path, relative to the storage root.
    // - `bytes` is a pointer to a length-prefixed byte buffer
    //   ([4-byte LE length][bytes]) — the exact layout produced by
    //   `_req_body_bytes`, so binary payloads flow request → hash → disk
    //   verbatim without a UTF-8 detour.
    //
    // Returns 0 on success; non-zero on failure (codes at the top of this file;
    // 3 invalid path, 6 unavailable, 7 too large). `_fs_last_error` carries the
    // case and detail of the failure.
    linker.func_wrap(
        "env",
        "_fs_write_bytes",
        |mut caller: Caller<'_, S>, path_ptr: i32, path_len: i32, bytes_ptr: i32| -> i32 {
            fs_error_reset();
            let fail = |err: FsError| -> i32 {
                fs_error_set(&err);
                err.write_code()
            };
            let path = match read_raw_string(&mut caller, path_ptr, path_len) {
                Some(s) => s,
                None => {
                    error!("_fs_write_bytes: failed to read path");
                    return fail(FsError::new(FsCase::InvalidPath, "path is not readable text"));
                }
            };

            let target = match resolve_allowlisted_path(&path) {
                Ok(p) => p,
                Err(err) => {
                    debug!("_fs_write_bytes: rejected path '{}': {}", path, err.text());
                    return fail(err);
                }
            };

            // Read the [4-byte LE length][bytes] buffer at bytes_ptr from
            // linear memory. We must resolve `memory` here rather than call
            // `read_length_prefixed_bytes` on a borrowed slice returned from
            // `caller`, because that would tie up the caller borrow.
            let memory = match caller.get_export("memory").and_then(|e| e.into_memory()) {
                Some(m) => m,
                None => {
                    error!("_fs_write_bytes: no exported 'memory'");
                    return fail(FsError::new(FsCase::Io, "module exports no memory"));
                }
            };
            let data = memory.data(&caller);
            let base = bytes_ptr as usize;
            if base + 4 > data.len() {
                error!("_fs_write_bytes: bytes_ptr out of bounds");
                return fail(FsError::new(FsCase::Io, "content buffer out of bounds"));
            }
            let len_bytes: [u8; 4] = match data[base..base + 4].try_into() {
                Ok(b) => b,
                Err(_) => return fail(FsError::new(FsCase::Io, "content buffer out of bounds")),
            };
            let payload_len = u32::from_le_bytes(len_bytes) as usize;
            let cap = storage_max_write_bytes();
            if payload_len > cap {
                error!(
                    "SRV011: _fs_write_bytes: refused {} bytes for '{}': over the {} byte write \
                     cap ({})",
                    payload_len, path, cap, STORAGE_MAX_WRITE_MB_ENV
                );
                return fail(FsError::new(
                    FsCase::TooLarge,
                    format!(
                        "{} bytes for {} is over the {} byte write limit",
                        payload_len, path, cap
                    ),
                ));
            }
            let start = base + 4;
            let end = start + payload_len;
            if end > data.len() {
                error!(
                    "_fs_write_bytes: payload out of bounds: {}..{} (memory size: {})",
                    start,
                    end,
                    data.len()
                );
                return fail(FsError::new(FsCase::Io, "content buffer out of bounds"));
            }
            let payload = data[start..end].to_vec();

            debug!(
                "_fs_write_bytes: path='{}' target='{}' bytes={}",
                path,
                target.display(),
                payload.len()
            );

            match atomic_write_bytes_named(&target, &path, &payload) {
                Ok(()) => FS_WRITE_OK,
                Err(err) => fail(err),
            }
        },
    )?;
    // Dot-notation alias (compiler >= 0.30.120 emits both forms).
    linker.alias("env", "_fs_write_bytes", "env", "fs.write_bytes")?;
    // frame.storage plugin surface (registry entry lists storage.write alias).
    linker.alias("env", "_fs_write_bytes", "env", "storage.write")?;

    // =========================================
    // _fs_read_bytes — binary-safe read under the storage root
    // =========================================
    //
    // Signature: (path_ptr: i32, path_len: i32) -> i32
    // Returns a pointer to a [4-byte LE length][bytes] buffer — same layout
    // as `_fs_write_bytes` accepts and `_crypto_sha256_bytes` returns.
    //
    // On failure (including a missing file) the buffer is empty and
    // `_fs_last_error` carries the case; on success it is "".
    linker.func_wrap(
        "env",
        "_fs_read_bytes",
        |mut caller: Caller<'_, S>, path_ptr: i32, path_len: i32| -> i32 {
            fs_error_reset();
            let path = match read_raw_string(&mut caller, path_ptr, path_len) {
                Some(s) => s,
                None => {
                    error!("_fs_read_bytes: failed to read path");
                    fs_error_set(&FsError::new(
                        FsCase::InvalidPath,
                        "path is not readable text",
                    ));
                    return write_bytes_to_caller(&mut caller, &[]);
                }
            };

            let result = resolve_allowlisted_path(&path).and_then(|t| read_target(&t, &path));
            match result {
                Ok(bytes) => {
                    debug!("_fs_read_bytes: path='{}' bytes={}", path, bytes.len());
                    write_bytes_to_caller(&mut caller, &bytes)
                }
                Err(err) => {
                    debug!("_fs_read_bytes: '{}' failed: {}", path, err.text());
                    fs_error_set(&err);
                    write_bytes_to_caller(&mut caller, &[])
                }
            }
        },
    )?;
    linker.alias("env", "_fs_read_bytes", "env", "fs.read_bytes")?;
    linker.alias("env", "_fs_read_bytes", "env", "storage.read")?;

    // =========================================
    // _fs_exists — regular-file existence probe
    // =========================================
    //
    // Signature: (path_ptr: i32, path_len: i32) -> i32
    // Returns 1 iff the path is a regular file. A missing path or a folder is
    // 0 with no error; refused paths and real failures are 0 with an error in
    // `_fs_last_error`.
    linker.func_wrap(
        "env",
        "_fs_exists",
        |mut caller: Caller<'_, S>, path_ptr: i32, path_len: i32| -> i32 {
            fs_error_reset();
            let path = match read_raw_string(&mut caller, path_ptr, path_len) {
                Some(s) => s,
                None => {
                    fs_error_set(&FsError::new(
                        FsCase::InvalidPath,
                        "path is not readable text",
                    ));
                    return 0;
                }
            };
            match resolve_allowlisted_path(&path).and_then(|t| exists_target(&t, &path)) {
                Ok(true) => 1,
                Ok(false) => 0,
                Err(err) => {
                    fs_error_set(&err);
                    0
                }
            }
        },
    )?;
    linker.alias("env", "_fs_exists", "env", "fs.exists")?;
    linker.alias("env", "_fs_exists", "env", "storage.exists")?;

    // =========================================
    // _fs_delete — file removal under the storage root
    // =========================================
    //
    // Signature: (path_ptr: i32, path_len: i32) -> i32
    // Returns 1 when a file was removed. A missing path or a folder is 0 with
    // no error; refused paths and real failures are 0 with an error in
    // `_fs_last_error`.
    linker.func_wrap(
        "env",
        "_fs_delete",
        |mut caller: Caller<'_, S>, path_ptr: i32, path_len: i32| -> i32 {
            fs_error_reset();
            let path = match read_raw_string(&mut caller, path_ptr, path_len) {
                Some(s) => s,
                None => {
                    fs_error_set(&FsError::new(
                        FsCase::InvalidPath,
                        "path is not readable text",
                    ));
                    return 0;
                }
            };
            match resolve_allowlisted_path(&path).and_then(|t| delete_target(&t, &path)) {
                Ok(true) => {
                    debug!("_fs_delete: removed '{}'", path);
                    1
                }
                Ok(false) => 0,
                Err(err) => {
                    debug!("_fs_delete: '{}' failed: {}", path, err.text());
                    fs_error_set(&err);
                    0
                }
            }
        },
    )?;
    linker.alias("env", "_fs_delete", "env", "fs.delete")?;
    linker.alias("env", "_fs_delete", "env", "storage.delete")?;

    // =========================================
    // _fs_last_error — failure of the last _fs_* call on this thread
    // =========================================
    //
    // Signature: () -> i32 (length-prefixed string pointer)
    // "<case>: <detail>", or "" when the last `_fs_*` call succeeded.
    linker.func_wrap(
        "env",
        "_fs_last_error",
        |mut caller: Caller<'_, S>| -> i32 {
            let text = fs_error_get();
            write_string_to_caller(&mut caller, &text)
        },
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    // ---------- file_write ----------

    #[test]
    fn file_write_creates_parent_dirs() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("a/b/c/file.md");
        let result = write_file_with_parents(path.to_str().unwrap(), "hello");
        assert_eq!(result, 1, "write_file_with_parents should return 1");
        assert!(path.exists(), "file should exist on disk");
        assert_eq!(fs::read_to_string(&path).unwrap(), "hello");
    }

    #[test]
    fn file_write_existing_parent_still_works() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("file.md");
        let result = write_file_with_parents(path.to_str().unwrap(), "hi");
        assert_eq!(result, 1);
        assert!(path.exists());
        assert_eq!(fs::read_to_string(&path).unwrap(), "hi");
    }

    #[test]
    fn file_write_overwrites_existing_file() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("nested/file.md");
        assert_eq!(write_file_with_parents(path.to_str().unwrap(), "first"), 1);
        assert_eq!(write_file_with_parents(path.to_str().unwrap(), "second"), 1);
        assert_eq!(fs::read_to_string(&path).unwrap(), "second");
    }

    #[test]
    fn file_write_invalid_path_returns_zero() {
        // Create a regular file, then try to use it AS a parent directory for
        // another write. create_dir_all should fail because the "parent" is a file.
        let tmp = TempDir::new().unwrap();
        let blocker = tmp.path().join("blocker");
        fs::write(&blocker, "i am a file").unwrap();
        let bad_path = blocker.join("child/file.md");
        let result = write_file_with_parents(bad_path.to_str().unwrap(), "data");
        assert_eq!(result, 0, "should return 0 when parent cannot be created");
    }

    #[test]
    fn file_write_bare_filename_no_parent_component() {
        // ensure_parent_dir should be a no-op for bare filenames; the actual
        // write happens in the current directory of the test process. Use a
        // tempdir as cwd via path joining instead so we don't pollute cwd.
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("just-a-name.txt");
        assert_eq!(write_file_with_parents(path.to_str().unwrap(), "x"), 1);
        assert!(path.exists());
    }

    // ---------- file_append ----------

    #[test]
    fn file_append_creates_parent_dirs() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("a/b/c/log.txt");
        let result = append_file_with_parents(path.to_str().unwrap(), "line1\n");
        assert_eq!(result, 1);
        assert!(path.exists());
        assert_eq!(fs::read_to_string(&path).unwrap(), "line1\n");
    }

    #[test]
    fn file_append_existing_parent_still_works() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("log.txt");
        assert_eq!(append_file_with_parents(path.to_str().unwrap(), "a"), 1);
        assert_eq!(append_file_with_parents(path.to_str().unwrap(), "b"), 1);
        assert_eq!(fs::read_to_string(&path).unwrap(), "ab");
    }

    #[test]
    fn file_append_invalid_path_returns_zero() {
        let tmp = TempDir::new().unwrap();
        let blocker = tmp.path().join("blocker");
        fs::write(&blocker, "i am a file").unwrap();
        let bad_path = blocker.join("child/log.txt");
        let result = append_file_with_parents(bad_path.to_str().unwrap(), "data");
        assert_eq!(result, 0);
    }

    // ---------- file_read / file_delete (decisions ERR-13, STD-24, STD-25) ----------

    #[test]
    fn file_read_missing_file_is_a_failure() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("missing.txt");
        assert_eq!(read_text_file(path.to_str().unwrap()), None);
    }

    #[test]
    fn file_read_existing_empty_file_is_empty_text() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("empty.txt");
        fs::write(&path, "").unwrap();
        assert_eq!(read_text_file(path.to_str().unwrap()), Some(String::new()));
    }

    #[test]
    fn file_read_non_utf8_or_directory_is_a_failure() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("bin.dat");
        fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
        assert_eq!(read_text_file(path.to_str().unwrap()), None);
        assert_eq!(read_text_file(tmp.path().to_str().unwrap()), None);
    }

    #[test]
    fn file_delete_missing_file_does_nothing_and_succeeds() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("missing.txt");
        assert_eq!(delete_file(path.to_str().unwrap()), 1);
    }

    #[test]
    fn file_delete_removes_an_existing_file() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("f.txt");
        fs::write(&path, "x").unwrap();
        assert_eq!(delete_file(path.to_str().unwrap()), 1);
        assert!(!path.exists());
    }

    #[test]
    fn file_delete_other_failures_return_zero() {
        // A directory is not a file: remove_file fails, and not with NotFound.
        let tmp = TempDir::new().unwrap();
        assert_eq!(delete_file(tmp.path().to_str().unwrap()), 0);
    }

    // ---------- _fs_write_bytes ----------
    //
    // These tests target the Rust helpers directly (`resolve_allowlisted_path`
    // + `atomic_write_bytes`). The WASM linker entry point is covered by
    // `test_spec_compliance` in wasm_linker/mod.rs, which validates the
    // function signature matches the registry.
    //
    // Env-var access is serialized via `ENV_LOCK` because the storage-root
    // variables are process-global and cargo runs tests in parallel by default.

    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Saves both storage-root variables and restores them on drop.
    struct EnvGuard {
        prev: [Option<std::ffi::OsString>; 2],
    }
    impl EnvGuard {
        fn capture() -> Self {
            Self {
                prev: [
                    std::env::var_os(STORAGE_ROOT_ENV),
                    std::env::var_os(LEGACY_STORAGE_ROOT_ENV),
                ],
            }
        }
        /// Root set through the legacy variable only.
        fn set(root: &Path) -> Self {
            let g = Self::capture();
            std::env::remove_var(STORAGE_ROOT_ENV);
            std::env::set_var(LEGACY_STORAGE_ROOT_ENV, root);
            g
        }
        /// Root set through `FRAME_STORAGE_ROOT` (and optionally a different
        /// legacy root, to check precedence).
        fn set_storage_root(root: &Path, legacy: Option<&Path>) -> Self {
            let g = Self::capture();
            std::env::set_var(STORAGE_ROOT_ENV, root);
            match legacy {
                Some(l) => std::env::set_var(LEGACY_STORAGE_ROOT_ENV, l),
                None => std::env::remove_var(LEGACY_STORAGE_ROOT_ENV),
            }
            g
        }
        fn unset() -> Self {
            let g = Self::capture();
            std::env::remove_var(STORAGE_ROOT_ENV);
            std::env::remove_var(LEGACY_STORAGE_ROOT_ENV);
            g
        }
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (name, prev) in [STORAGE_ROOT_ENV, LEGACY_STORAGE_ROOT_ENV]
                .iter()
                .zip(self.prev.iter())
            {
                match prev {
                    Some(v) => std::env::set_var(name, v),
                    None => std::env::remove_var(name),
                }
            }
        }
    }

    #[test]
    fn storage_root_env_resolves_relative_paths_inside_root() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = TempDir::new().unwrap();
        let _env = EnvGuard::set_storage_root(root.path(), None);

        // A relative path lands under the root, whatever the cwd is.
        let target = resolve_allowlisted_path("artifacts/a.txt").unwrap();
        assert_eq!(
            target,
            root.path().canonicalize().unwrap().join("artifacts/a.txt")
        );
        atomic_write_bytes(&target, b"hello").unwrap();
        assert_eq!(
            std::fs::read(root.path().join("artifacts/a.txt")).unwrap(),
            b"hello"
        );
    }

    #[test]
    fn storage_root_env_takes_precedence_over_legacy_root() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = TempDir::new().unwrap();
        let legacy = TempDir::new().unwrap();
        let _env = EnvGuard::set_storage_root(root.path(), Some(legacy.path()));

        let target = resolve_allowlisted_path("x.bin").unwrap();
        assert!(target.starts_with(root.path().canonicalize().unwrap()));
        // An absolute path inside the legacy root is outside the storage root.
        let outside = legacy.path().canonicalize().unwrap().join("x.bin");
        assert_eq!(
            resolve_allowlisted_path(outside.to_str().unwrap())
                .unwrap_err()
                .write_code(),
            FS_WRITE_ERR_INVALID_PATH
        );
    }

    /// Full round-trip: resolve path via allowlist, then atomically write.
    /// Panics if the allowlist rejects the path. Returns whatever
    /// `atomic_write_bytes` returned.
    // Updated: convergence decision lib-storage STO-04 — absolute paths are always
    // refused, so the helper passes the path relative to the root.
    fn write_bytes_within_root(rel: &str, _root: &Path, bytes: &[u8]) -> Result<PathBuf, FsError> {
        let target = resolve_allowlisted_path(rel)?;
        atomic_write_bytes(&target, bytes)?;
        Ok(target)
    }

    #[test]
    fn fs_write_bytes_preserves_null_bytes() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let _env = EnvGuard::set(&root);

        let payload = b"before\x00middle\x00after";
        let written = write_bytes_within_root("null.bin", &root, payload).unwrap();
        let on_disk = fs::read(&written).unwrap();
        assert_eq!(on_disk, payload);
    }

    #[test]
    fn fs_write_bytes_preserves_high_bytes() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let _env = EnvGuard::set(&root);

        let payload: Vec<u8> = (0u8..=255).collect();
        let mut with_ff = payload.clone();
        with_ff.extend_from_slice(&[0xFF; 32]);

        let written = write_bytes_within_root("all_bytes.bin", &root, &with_ff).unwrap();
        let on_disk = fs::read(&written).unwrap();
        assert_eq!(on_disk, with_ff);
    }

    #[test]
    fn fs_write_bytes_preserves_gzip_magic() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let _env = EnvGuard::set(&root);

        // gzip magic (1f 8b) + deflate method (08) + FLG (00) + MTIME (0000) + XFL/OS.
        let payload = &[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03];
        let written = write_bytes_within_root("payload.tar.gz", &root, payload).unwrap();
        let on_disk = fs::read(&written).unwrap();
        assert_eq!(on_disk, payload);
        assert_eq!(&on_disk[..2], &[0x1f, 0x8b]);
    }

    #[test]
    fn fs_write_bytes_zero_length_succeeds() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let _env = EnvGuard::set(&root);

        let written = write_bytes_within_root("empty.bin", &root, &[]).unwrap();
        assert!(written.exists());
        assert_eq!(fs::metadata(&written).unwrap().len(), 0);
    }

    #[test]
    fn fs_write_bytes_rejects_path_outside_root() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root_tmp = TempDir::new().unwrap();
        let outside_tmp = TempDir::new().unwrap();
        let root = root_tmp.path().canonicalize().unwrap();
        let _env = EnvGuard::set(&root);

        let outside = outside_tmp.path().canonicalize().unwrap().join("bad.bin");
        let err = resolve_allowlisted_path(outside.to_str().unwrap()).unwrap_err();
        assert_eq!(err.write_code(), FS_WRITE_ERR_INVALID_PATH);
    }

    #[test]
    fn fs_write_bytes_rejects_when_root_unset() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let _env = EnvGuard::unset();

        // Updated: convergence decision lib-storage STO-06 — no root is
        // `unavailable` (code 6), not an invalid path.
        let _ = tmp;
        let err = resolve_allowlisted_path("anywhere.bin").unwrap_err();
        assert_eq!(err.write_code(), FS_WRITE_ERR_UNAVAILABLE);
        assert_eq!(err.case, FsCase::Unavailable);
    }

    #[test]
    fn fs_write_bytes_rejects_dotdot() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let _env = EnvGuard::set(&root);

        // The `..` component alone is enough to reject regardless of where it
        // canonicalizes — path_has_forbidden_syntax runs before canonicalization.
        let err = resolve_allowlisted_path("sub/../escape.bin").unwrap_err();
        assert_eq!(err.write_code(), FS_WRITE_ERR_INVALID_PATH);
    }

    #[test]
    fn fs_write_bytes_rejects_null_byte_in_path() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let _env = EnvGuard::set(&root);

        let err = resolve_allowlisted_path("sub/bad\0.bin").unwrap_err();
        assert_eq!(err.write_code(), FS_WRITE_ERR_INVALID_PATH);
    }

    #[test]
    fn fs_write_bytes_no_tmp_leftover_on_success() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let _env = EnvGuard::set(&root);

        let written = write_bytes_within_root("atomic.bin", &root, b"payload").unwrap();
        // The transient .tmp file must be gone after a successful rename.
        let tmp_leftover = {
            let mut s = written.as_os_str().to_owned();
            s.push(".tmp");
            PathBuf::from(s)
        };
        assert!(written.exists());
        assert!(!tmp_leftover.exists());
        assert_eq!(fs::read(&written).unwrap(), b"payload");
    }

    #[test]
    fn fs_write_bytes_creates_parent_directory() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let _env = EnvGuard::set(&root);

        let written = write_bytes_within_root("deeply/nested/dir/f.bin", &root, b"hi").unwrap();
        assert!(written.exists());
        assert!(written.parent().unwrap().is_dir());
    }

    #[test]
    fn fs_write_bytes_overwrites_existing() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let _env = EnvGuard::set(&root);

        let first = write_bytes_within_root("dup.bin", &root, b"first").unwrap();
        assert_eq!(fs::read(&first).unwrap(), b"first");
        let second = write_bytes_within_root("dup.bin", &root, b"second").unwrap();
        assert_eq!(first, second);
        assert_eq!(fs::read(&second).unwrap(), b"second");
    }

    #[test]
    fn fs_write_bytes_content_length_parity() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let _env = EnvGuard::set(&root);

        for len in [1usize, 100, 4096, 65_537] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 256) as u8).collect();
            let name = format!("len_{}.bin", len);
            let written = write_bytes_within_root(&name, &root, &payload).unwrap();
            assert_eq!(
                fs::metadata(&written).unwrap().len() as usize,
                payload.len()
            );
            assert_eq!(fs::read(&written).unwrap(), payload);
        }
    }

    #[test]
    fn fs_write_bytes_parent_is_file_returns_code_4() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let _env = EnvGuard::set(&root);

        // Create a regular file, then try to write "underneath" it.
        let blocker = root.join("blocker");
        fs::write(&blocker, b"i am a file").unwrap();
        // resolve_allowlisted_path uses canonicalize_lenient; since the leaf
        // doesn't exist, it canonicalizes the parent — which IS an existing
        // file. That resolves under the root, so allowlist passes; the failure
        // then surfaces from atomic_write_bytes.
        let target = resolve_allowlisted_path("blocker/child.bin").unwrap();
        let err = atomic_write_bytes(&target, b"data").unwrap_err();
        assert_eq!(err.write_code(), FS_WRITE_ERR_PARENT_NOT_DIR);
        assert_eq!(err.case, FsCase::NotADirectory);
    }

    #[test]
    fn fs_write_bytes_rejects_blocked_system_prefix() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Set root to `/` so the target path passes the allowlist prefix check;
        // the blocked-prefix guard must still refuse `/proc/self/mem`.
        let _env = EnvGuard::set(Path::new("/"));

        // Updated: convergence decision lib-storage STO-04 — the path is
        // relative to the root (`/`), the blocked-prefix guard still refuses it.
        let err = resolve_allowlisted_path("proc/self/mem").unwrap_err();
        assert_eq!(err.write_code(), FS_WRITE_ERR_INVALID_PATH);
    }

    // ---------- STO-02..09: failure cases and `_fs_last_error` text ----------

    /// Run `f` with a fresh temp root set and the env lock held.
    fn with_root<T>(f: impl FnOnce(&Path) -> T) -> T {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let _env = EnvGuard::set_storage_root(&root, None);
        f(&root)
    }

    fn refused(path: &str) -> FsError {
        resolve_allowlisted_path(path).unwrap_err()
    }

    #[test]
    fn invalid_path_empty_absolute_dotdot_nul() {
        with_root(|_| {
            for p in ["", "/etc/x", "\\share\\x", "a/../b", "..", "a\0b"] {
                let e = refused(p);
                assert_eq!(e.case, FsCase::InvalidPath, "path {:?}", p);
                assert_eq!(e.write_code(), FS_WRITE_ERR_INVALID_PATH);
                assert!(e.text().starts_with("invalidPath: "), "{}", e.text());
            }
            assert_eq!(
                refused("/etc/x").text(),
                "invalidPath: absolute path /etc/x (paths are relative to the storage root)"
            );
        });
    }

    #[test]
    fn absolute_path_inside_root_is_refused() {
        // Updated: convergence decision lib-storage STO-04 (was accepted inside the root).
        with_root(|root| {
            let inside = root.join("a.txt");
            assert_eq!(refused(inside.to_str().unwrap()).case, FsCase::InvalidPath);
        });
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_is_invalid_path() {
        with_root(|root| {
            let outside = TempDir::new().unwrap();
            std::os::unix::fs::symlink(outside.path(), root.join("link")).unwrap();
            let e = refused("link/secret.txt");
            assert_eq!(e.case, FsCase::InvalidPath);
            assert!(e.detail.contains("outside the storage root"), "{}", e.detail);
        });
    }

    #[test]
    fn no_root_configured_is_unavailable() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::unset();
        let e = refused("a.txt");
        assert_eq!(e.case, FsCase::Unavailable);
        assert_eq!(
            e.text(),
            "unavailable: no storage root configured (set FRAME_STORAGE_ROOT)"
        );
        assert_eq!(e.write_code(), FS_WRITE_ERR_UNAVAILABLE);
    }

    #[test]
    fn empty_root_variable_is_unavailable() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::capture();
        std::env::set_var(STORAGE_ROOT_ENV, "");
        std::env::remove_var(LEGACY_STORAGE_ROOT_ENV);
        assert_eq!(refused("a.txt").case, FsCase::Unavailable);
    }

    #[test]
    fn missing_root_folder_is_unavailable() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let _env = EnvGuard::set_storage_root(&tmp.path().join("does-not-exist"), None);
        let e = refused("a.txt");
        assert_eq!(e.case, FsCase::Unavailable);
        assert!(e.detail.starts_with("storage root "), "{}", e.detail);
    }

    #[test]
    fn read_missing_file_is_not_found() {
        with_root(|_| {
            let t = resolve_allowlisted_path("uploads/a.txt").unwrap();
            let e = read_target(&t, "uploads/a.txt").unwrap_err();
            assert_eq!(e.text(), "notFound: no file at uploads/a.txt");
        });
    }

    #[test]
    fn read_folder_is_not_found_and_read_success_has_bytes() {
        with_root(|root| {
            fs::create_dir_all(root.join("d")).unwrap();
            let t = resolve_allowlisted_path("d").unwrap();
            assert_eq!(read_target(&t, "d").unwrap_err().case, FsCase::NotFound);

            let t = resolve_allowlisted_path("f.bin").unwrap();
            atomic_write_bytes_named(&t, "f.bin", &[0, 1, 255]).unwrap();
            assert_eq!(read_target(&t, "f.bin").unwrap(), vec![0, 1, 255]);
        });
    }

    #[test]
    fn read_through_a_file_parent_is_not_found() {
        with_root(|root| {
            fs::write(root.join("blocker"), b"x").unwrap();
            let t = resolve_allowlisted_path("blocker/child").unwrap();
            assert_eq!(read_target(&t, "blocker/child").unwrap_err().case, FsCase::NotFound);
        });
    }

    #[cfg(unix)]
    #[test]
    fn read_unreadable_file_is_permission_denied() {
        use std::os::unix::fs::PermissionsExt;
        with_root(|root| {
            let f = root.join("secret.bin");
            fs::write(&f, b"x").unwrap();
            fs::set_permissions(&f, fs::Permissions::from_mode(0o000)).unwrap();
            // Root can read anything; only assert when the OS enforces the mode.
            if fs::read(&f).is_err() {
                let t = resolve_allowlisted_path("secret.bin").unwrap();
                let e = read_target(&t, "secret.bin").unwrap_err();
                assert_eq!(e.case, FsCase::PermissionDenied);
                assert_eq!(e.text(), "permissionDenied: permission denied for secret.bin");
            }
            fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        });
    }

    #[test]
    fn exists_file_folder_and_missing() {
        with_root(|root| {
            fs::write(root.join("f"), b"x").unwrap();
            fs::create_dir_all(root.join("d")).unwrap();
            let t = |p: &str| resolve_allowlisted_path(p).unwrap();
            assert!(exists_target(&t("f"), "f").unwrap());
            assert!(!exists_target(&t("d"), "d").unwrap());
            assert!(!exists_target(&t("nope"), "nope").unwrap());
            assert!(!exists_target(&t("f/under"), "f/under").unwrap());
        });
    }

    #[cfg(unix)]
    #[test]
    fn exists_in_unsearchable_folder_is_permission_denied() {
        use std::os::unix::fs::PermissionsExt;
        with_root(|root| {
            let d = root.join("locked");
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("f"), b"x").unwrap();
            fs::set_permissions(&d, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::metadata(d.join("f")).is_err() {
                let t = d.join("f");
                let e = exists_target(&t, "locked/f").unwrap_err();
                assert_eq!(e.case, FsCase::PermissionDenied);
            }
            fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        });
    }

    #[test]
    fn delete_removes_file_and_ignores_missing_and_folder() {
        with_root(|root| {
            fs::write(root.join("f"), b"x").unwrap();
            fs::create_dir_all(root.join("d")).unwrap();
            let t = |p: &str| resolve_allowlisted_path(p).unwrap();
            assert!(delete_target(&t("f"), "f").unwrap());
            assert!(!root.join("f").exists());
            assert!(!delete_target(&t("f"), "f").unwrap());
            assert!(!delete_target(&t("d"), "d").unwrap());
            assert!(root.join("d").is_dir());
        });
    }

    #[cfg(unix)]
    #[test]
    fn delete_in_read_only_folder_is_permission_denied() {
        use std::os::unix::fs::PermissionsExt;
        with_root(|root| {
            let d = root.join("ro");
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("f"), b"x").unwrap();
            fs::set_permissions(&d, fs::Permissions::from_mode(0o555)).unwrap();
            let probe = d.join("probe");
            if fs::write(&probe, b"x").is_err() {
                let t = resolve_allowlisted_path("ro/f").unwrap();
                let e = delete_target(&t, "ro/f").unwrap_err();
                assert_eq!(e.case, FsCase::PermissionDenied);
            }
            fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        });
    }

    #[test]
    fn write_parent_is_file_is_not_a_directory() {
        with_root(|root| {
            fs::write(root.join("blocker"), b"x").unwrap();
            let t = resolve_allowlisted_path("blocker/c.bin").unwrap();
            let e = atomic_write_bytes_named(&t, "blocker/c.bin", b"d").unwrap_err();
            assert_eq!(
                e.text(),
                "notADirectory: a parent of blocker/c.bin is a file, not a folder"
            );
            assert_eq!(e.write_code(), 4);
        });
    }

    #[test]
    fn write_into_read_only_folder_is_permission_denied() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            with_root(|root| {
                let d = root.join("ro");
                fs::create_dir_all(&d).unwrap();
                fs::set_permissions(&d, fs::Permissions::from_mode(0o555)).unwrap();
                if fs::write(d.join("probe"), b"x").is_err() {
                    let t = resolve_allowlisted_path("ro/f.bin").unwrap();
                    let e = atomic_write_bytes_named(&t, "ro/f.bin", b"d").unwrap_err();
                    assert_eq!(e.case, FsCase::PermissionDenied);
                    assert_eq!(e.write_code(), FS_WRITE_ERR_PERMISSION);
                }
                fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
            });
        }
    }

    #[cfg(unix)]
    #[test]
    fn classify_maps_errno() {
        let nospace = std::io::Error::from_raw_os_error(28);
        let e = classify_io_error(&nospace, "a");
        assert_eq!(e.case, FsCase::NoSpace);
        assert_eq!(e.write_code(), FS_WRITE_ERR_DISK_FULL);
        let notdir = std::io::Error::from_raw_os_error(20);
        assert_eq!(classify_io_error(&notdir, "a").case, FsCase::NotADirectory);
        let other = std::io::Error::from_raw_os_error(5);
        let e = classify_io_error(&other, "a");
        assert_eq!(e.case, FsCase::Io);
        assert!(e.text().starts_with("io: "), "{}", e.text());
        assert_eq!(e.write_code(), FS_WRITE_ERR_IO);
    }

    #[test]
    fn too_large_has_its_own_code() {
        let e = FsError::new(FsCase::TooLarge, "x");
        assert_eq!(e.write_code(), 7);
        assert_eq!(e.text(), "tooLarge: x");
    }

    #[test]
    fn last_error_slot_resets_and_holds_text() {
        fs_error_reset();
        assert_eq!(fs_error_get(), "");
        fs_error_set(&FsError::new(FsCase::NotFound, "no file at a"));
        assert_eq!(fs_error_get(), "notFound: no file at a");
        fs_error_reset();
        assert_eq!(fs_error_get(), "");
    }
}
