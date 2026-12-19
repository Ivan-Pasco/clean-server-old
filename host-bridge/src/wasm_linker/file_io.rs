//! File I/O Host Functions
//!
//! Provides file system operations for WASM modules (decision 05, named
//! folders). EVERY path a module passes is `<folder>/<rest>`: `<folder>` must
//! be a folder in the module's folder table (`clean:folders` section, see
//! [`crate::folders`]) and `<rest>` is resolved inside that folder only.
//!
//! - file_read / file_write / file_append / file_exists / file_delete
//! - file_read_bytes / file_write_bytes (binary-safe, same shape as `_fs_*`)
//! - file_last_error: why the last `file_*` call on this thread failed
//! - file_size, file_list_dir, file_mkdir, file_copy, file_rename,
//!   file_is_directory, file_read_binary, file_write_binary, file_rmdir
//! - `_fs_*` (frame.storage, deprecated): paths resolve inside the `data` folder
//!
//! String parameters use raw (ptr, len) pairs via expand_strings convention.
//! All functions are generic over `WasmStateCore` to work with any runtime.

use super::helpers::{read_raw_string, write_bytes_to_caller, write_string_to_caller};
use super::state::WasmStateCore;
use crate::error::BridgeResult;
use crate::folders::{Folder, FolderTable, DEFAULT_FOLDER_NAME};
use base64::Engine as _;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use tracing::{debug, error, warn};
use wasmtime::{Caller, Linker};

#[cfg(test)]
use crate::folders::{LEGACY_STORAGE_ROOT_ENV, STORAGE_ROOT_ENV};

/// `_fs_write_bytes` / `file_write_bytes` return codes (see
/// foundation/spec/platform/HOST_BRIDGE.md).
///
/// The registry declares `returns = "i32"`; values live in 0..=7. The helper
/// reads `_fs_last_error` / `file_last_error` right after the call to get the
/// reason.
const FS_WRITE_OK: i32 = 0;
const FS_WRITE_ERR_PERMISSION: i32 = 1;
const FS_WRITE_ERR_DISK_FULL: i32 = 2;
const FS_WRITE_ERR_INVALID_PATH: i32 = 3;
const FS_WRITE_ERR_PARENT_NOT_DIR: i32 = 4;
const FS_WRITE_ERR_IO: i32 = 5;
const FS_WRITE_ERR_UNAVAILABLE: i32 = 6;
const FS_WRITE_ERR_TOO_LARGE: i32 = 7;

/// Failure cases of the file bridges.
///
/// The `_fs_*` surface reports them with [`FsCase::word`] (decisions
/// STO-02/06/07/09); the `file_*` surface with [`FsError::file_text`]
/// (decision 05, C4).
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
    /// The path does not start with a folder of the module's table, climbs
    /// out with `..`, is absolute, or resolves (symlinks followed) outside
    /// its folder.
    OutsideFolders,
    /// A write to a read-only folder; the detail is the folder name.
    ReadOnly,
    /// A text read of a file that is not UTF-8.
    NotText,
}

impl FsCase {
    /// The case word of `_fs_last_error`.
    fn word(self) -> &'static str {
        match self {
            FsCase::InvalidPath | FsCase::OutsideFolders => "invalidPath",
            FsCase::NotFound => "notFound",
            FsCase::TooLarge => "tooLarge",
            FsCase::NotADirectory => "notADirectory",
            FsCase::PermissionDenied | FsCase::ReadOnly => "permissionDenied",
            FsCase::NoSpace => "noSpace",
            FsCase::Unavailable => "unavailable",
            FsCase::Io | FsCase::NotText => "io",
        }
    }
}

/// A file failure: a case plus short human text.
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

    /// The short reason `file_last_error` returns (decision 05, C4).
    fn file_text(&self) -> String {
        match self.case {
            FsCase::OutsideFolders => "not inside a named folder".to_string(),
            FsCase::ReadOnly => format!("folder {} is read-only", self.detail),
            FsCase::NotFound => "no file".to_string(),
            FsCase::PermissionDenied => "permission denied".to_string(),
            FsCase::NoSpace => "disk full".to_string(),
            FsCase::NotADirectory => "not a folder".to_string(),
            FsCase::InvalidPath => "invalid path".to_string(),
            FsCase::NotText => "not text".to_string(),
            FsCase::TooLarge => "too large".to_string(),
            FsCase::Unavailable | FsCase::Io => format!("io: {}", self.detail),
        }
    }

    /// The `file_write_bytes` / `_fs_write_bytes` i32 return code.
    fn write_code(&self) -> i32 {
        match self.case {
            FsCase::PermissionDenied | FsCase::ReadOnly => FS_WRITE_ERR_PERMISSION,
            FsCase::NoSpace => FS_WRITE_ERR_DISK_FULL,
            FsCase::InvalidPath | FsCase::OutsideFolders => FS_WRITE_ERR_INVALID_PATH,
            FsCase::NotADirectory => FS_WRITE_ERR_PARENT_NOT_DIR,
            FsCase::Unavailable => FS_WRITE_ERR_UNAVAILABLE,
            FsCase::TooLarge => FS_WRITE_ERR_TOO_LARGE,
            FsCase::Io | FsCase::NotFound | FsCase::NotText => FS_WRITE_ERR_IO,
        }
    }
}

thread_local! {
    /// Failure of the most recent `_fs_*` call on this thread ("" = it succeeded).
    /// The plugin helper reads it synchronously right after the call, on the same
    /// thread, so a thread-local is race free.
    static FS_LAST_ERROR: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    /// Failure of the most recent `file_*` call on this thread ("" = it succeeded).
    static FILE_LAST_ERROR: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// Reset the `_fs_*` last-error slot; every `_fs_*` call starts with this.
fn fs_error_reset() {
    FS_LAST_ERROR.with(|e| e.borrow_mut().clear());
}

/// Record the failure of the current `_fs_*` call.
fn fs_error_set(err: &FsError) {
    FS_LAST_ERROR.with(|e| *e.borrow_mut() = err.text());
}

/// Current `_fs_*` last-error text ("" when the last call succeeded).
fn fs_error_get() -> String {
    FS_LAST_ERROR.with(|e| e.borrow().clone())
}

/// Reset the `file_last_error` slot; every `file_*` call starts with this.
fn file_error_reset() {
    FILE_LAST_ERROR.with(|e| e.borrow_mut().clear());
}

/// Record the failure of the current `file_*` call.
fn file_error_set(err: &FsError) {
    FILE_LAST_ERROR.with(|e| *e.borrow_mut() = err.file_text());
}

/// Current `file_last_error` text ("" when the last call succeeded).
fn file_error_get() -> String {
    FILE_LAST_ERROR.with(|e| e.borrow().clone())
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

/// Hard-blocked path prefixes — refused regardless of the folder location.
const FS_WRITE_BLOCKED_PREFIXES: &[&str] = &["/proc", "/sys", "/dev"];

/// Classify a `std::io::Error` for `path` into a file failure.
fn classify_io_error(e: &std::io::Error, path: &str) -> FsError {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::PermissionDenied => FsError::new(
            FsCase::PermissionDenied,
            format!("permission denied for {}", path),
        ),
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

/// Syntax checks of the `_fs_*` surface, run BEFORE canonicalization so a
/// symlink can't sneak a `..` past us. Empty, absolute, `..` segment and NUL
/// byte are `invalidPath` (logged SRV009).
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

/// What a file call does to its target. Writing creates the folder on the
/// first use and is refused in a read-only folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
}

/// Whether the part after the folder name may be empty (a call on the folder
/// itself: list, mkdir, is-directory, exists).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rest {
    Required,
    Optional,
}

/// Resolve `rest` (already checked: relative, normal components only) inside
/// `folder`, per decision 05 C2/C3.
///
/// - a write to a read-only folder is `ReadOnly`;
/// - the folder is created on the first write; a missing folder on a read is
///   `NotFound` (`no file`);
/// - the canonical target (symlinks followed) must stay inside the canonical
///   folder, else `OutsideFolders`. A dangling symlink on the way counts as
///   an escape (writing through it would create a file at its target).
fn resolve_in_folder(folder: &Folder, rest: &Path, access: Access) -> Result<PathBuf, FsError> {
    if access == Access::Write && folder.read_only {
        return Err(FsError::new(FsCase::ReadOnly, folder.name.clone()));
    }

    let root = FolderTable::location(folder);
    if access == Access::Write {
        if let Err(e) = fs::create_dir_all(&root) {
            return Err(classify_io_error(&e, &folder.name));
        }
    }
    let canonical_root = match root.canonicalize() {
        Ok(c) => c,
        Err(e) if io_error_is_absent(&e) => {
            return Err(FsError::new(
                FsCase::NotFound,
                format!("folder {} does not exist", folder.name),
            ))
        }
        Err(e) => return Err(classify_io_error(&e, &folder.name)),
    };

    let outside = |what: &str| {
        warn!(
            "SRV010: file path {} resolves outside the folder {}",
            what, folder.name
        );
        FsError::new(
            FsCase::OutsideFolders,
            format!("path {} resolves outside the folder {}", what, folder.name),
        )
    };

    // A dangling symlink on the way cannot be canonicalized, so the lenient
    // walk below would keep it as a plain name and the write would land at
    // the link's target. Refuse it.
    let mut walked = canonical_root.clone();
    for comp in rest.components() {
        walked.push(comp);
        if let Ok(md) = fs::symlink_metadata(&walked) {
            if md.file_type().is_symlink() && walked.canonicalize().is_err() {
                return Err(outside(&rest.display().to_string()));
            }
        }
    }

    let requested = canonical_root.join(rest);
    let canonical_target = canonicalize_lenient(&requested)
        .ok_or_else(|| FsError::new(FsCase::Io, format!("cannot resolve {}", rest.display())))?;
    if !canonical_target.starts_with(&canonical_root)
        || under_blocked_system_prefix(&canonical_target)
    {
        return Err(outside(&rest.display().to_string()));
    }
    Ok(canonical_target)
}

/// Split a `file_*` path into its folder and the part inside it (decision 05
/// C3). `..` anywhere, an absolute path, or a first part that is not a folder
/// of the table are `OutsideFolders`; an empty path, a NUL byte, or (when
/// required) an empty rest are `InvalidPath`.
fn parse_file_path<'t>(
    table: &'t FolderTable,
    path: &str,
    rule: Rest,
) -> Result<(&'t Folder, PathBuf), FsError> {
    if path.contains('\0') {
        return Err(FsError::new(
            FsCase::InvalidPath,
            "path contains a NUL byte",
        ));
    }
    if path.is_empty() {
        return Err(FsError::new(FsCase::InvalidPath, "empty path"));
    }
    let outside = || FsError::new(FsCase::OutsideFolders, "not inside a named folder");
    if path_is_absolute_like(path) {
        return Err(outside());
    }
    let mut parts = path.split(['/', '\\']);
    let name = parts.next().unwrap_or("");
    let mut rest = PathBuf::new();
    let mut climbs = false;
    for seg in parts {
        match seg {
            "" | "." => {}
            ".." => climbs = true,
            other => rest.push(other),
        }
    }
    if name == ".." {
        climbs = true;
    }
    if climbs {
        return Err(outside());
    }
    let folder = table.get(name).ok_or_else(outside)?;
    if rule == Rest::Required && rest.as_os_str().is_empty() {
        return Err(FsError::new(
            FsCase::InvalidPath,
            format!("{} names a folder, not a file", name),
        ));
    }
    Ok((folder, rest))
}

/// Resolve a `file_*` path: `<folder>/<rest>` inside the module's folders.
fn resolve_file_path(
    table: &FolderTable,
    path: &str,
    access: Access,
    rule: Rest,
) -> Result<PathBuf, FsError> {
    let (folder, rest) = parse_file_path(table, path, rule)?;
    resolve_in_folder(folder, &rest, access)
}

/// Resolve a `_fs_*` (frame.storage, deprecated) path: relative to the `data`
/// folder, with the storage syntax rules (`invalidPath` for empty, absolute,
/// `..`, NUL and for an escape).
fn resolve_storage_path(
    table: &FolderTable,
    path: &str,
    access: Access,
) -> Result<PathBuf, FsError> {
    check_path_syntax(path)?;
    let folder = table.get(DEFAULT_FOLDER_NAME).ok_or_else(|| {
        FsError::new(
            FsCase::Unavailable,
            "this app has no data folder (list one under folders:)",
        )
    })?;
    resolve_in_folder(folder, Path::new(path), access).map_err(|e| match e.case {
        FsCase::OutsideFolders => FsError::new(
            FsCase::InvalidPath,
            format!("path {} resolves outside the storage root", path),
        ),
        _ => e,
    })
}

/// Test helper: the `_fs_*` resolver on the default folder table (the `data`
/// folder as the environment configures it), read access.
#[cfg(test)]
fn resolve_allowlisted_path(path: &str) -> Result<PathBuf, FsError> {
    resolve_storage_path(crate::folders::default_folder_table(), path, Access::Read)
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
            return Err(FsError::new(
                FsCase::NotFound,
                format!("no file at {}", shown),
            ))
        }
        Ok(_) => {}
        Err(e) if io_error_is_absent(&e) => {
            return Err(FsError::new(
                FsCase::NotFound,
                format!("no file at {}", shown),
            ))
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

/// Create the parent folder of `target` (and its ancestors) when missing;
/// refuse when a parent exists as a file.
fn ensure_parent(target: &Path, shown: &str) -> Result<(), FsError> {
    if let Some(parent) = target.parent() {
        if parent.as_os_str().is_empty() {
            return Ok(());
        }
        if parent.exists() && !parent.is_dir() {
            return Err(FsError::new(
                FsCase::NotADirectory,
                format!("a parent of {} is a file, not a folder", shown),
            ));
        }
        fs::create_dir_all(parent).map_err(|e| classify_io_error(&e, shown))?;
    }
    Ok(())
}

/// Refuse a text write over the per-call write cap.
fn check_write_size(len: usize, shown: &str) -> Result<(), FsError> {
    let cap = storage_max_write_bytes();
    if len > cap {
        error!(
            "SRV011: refused {} bytes for '{}': over the {} byte write cap ({})",
            len, shown, cap, STORAGE_MAX_WRITE_MB_ENV
        );
        return Err(FsError::new(
            FsCase::TooLarge,
            format!(
                "{} bytes for {} is over the {} byte write limit",
                len, shown, cap
            ),
        ));
    }
    Ok(())
}

/// Write `content` to the resolved `target`, creating parent folders.
fn write_text_target(target: &Path, shown: &str, content: &str) -> Result<(), FsError> {
    check_write_size(content.len(), shown)?;
    ensure_parent(target, shown)?;
    fs::write(target, content).map_err(|e| classify_io_error(&e, shown))
}

/// Append `content` to the resolved `target`, creating parent folders and the
/// file itself.
fn append_text_target(target: &Path, shown: &str, content: &str) -> Result<(), FsError> {
    check_write_size(content.len(), shown)?;
    ensure_parent(target, shown)?;
    let mut file = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(target)
        .map_err(|e| classify_io_error(&e, shown))?;
    file.write_all(content.as_bytes())
        .map_err(|e| classify_io_error(&e, shown))
}

/// The text of the resolved `target`; a non-UTF-8 file is `NotText`.
fn read_text_target(target: &Path, shown: &str) -> Result<String, FsError> {
    let bytes = read_target(target, shown)?;
    String::from_utf8(bytes)
        .map_err(|_| FsError::new(FsCase::NotText, format!("{} is not UTF-8 text", shown)))
}

/// Delete the resolved `target` for `file_delete`: `Ok(())` when it is gone
/// afterwards (deleted, or no file was there); a folder at the path is a
/// failure.
fn delete_text_target(target: &Path, shown: &str) -> Result<(), FsError> {
    match fs::metadata(target) {
        Ok(md) if !md.is_file() => Err(FsError::new(
            FsCase::Io,
            format!("{} is a folder, not a file", shown),
        )),
        Ok(_) => match fs::remove_file(target) {
            Ok(()) => Ok(()),
            Err(e) if io_error_is_absent(&e) => Ok(()),
            Err(e) => Err(classify_io_error(&e, shown)),
        },
        Err(e) if io_error_is_absent(&e) => {
            debug!("file_delete: no file at '{}', nothing to do", shown);
            Ok(())
        }
        Err(e) => Err(classify_io_error(&e, shown)),
    }
}

/// Test helper: write `content` to `path`, creating parents. 1 / 0.
#[cfg(test)]
fn write_file_with_parents(path: &str, content: &str) -> i32 {
    write_text_target(Path::new(path), path, content).is_ok() as i32
}

/// Test helper: append `content` to `path`, creating parents. 1 / 0.
#[cfg(test)]
fn append_file_with_parents(path: &str, content: &str) -> i32 {
    append_text_target(Path::new(path), path, content).is_ok() as i32
}

/// Test helper: the text of `path`, or `None`.
#[cfg(test)]
fn read_text_file(path: &str) -> Option<String> {
    read_text_target(Path::new(path), path).ok()
}

/// Test helper: delete `path`; 1 when it is gone afterwards, else 0.
#[cfg(test)]
fn delete_file(path: &str) -> i32 {
    delete_text_target(Path::new(path), path).is_ok() as i32
}

/// Which import family a shared byte routine serves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Api {
    /// `file_*` (named folders, `file_last_error`)
    File,
    /// `_fs_*` (frame.storage, `data` folder, `_fs_last_error`)
    Storage,
}

impl Api {
    fn name_write(self) -> &'static str {
        match self {
            Api::File => "file_write_bytes",
            Api::Storage => "_fs_write_bytes",
        }
    }
    fn name_read(self) -> &'static str {
        match self {
            Api::File => "file_read_bytes",
            Api::Storage => "_fs_read_bytes",
        }
    }
    fn reset(self) {
        match self {
            Api::File => file_error_reset(),
            Api::Storage => fs_error_reset(),
        }
    }
    fn set(self, err: &FsError) {
        match self {
            Api::File => file_error_set(err),
            Api::Storage => fs_error_set(err),
        }
    }
    fn resolve(&self, table: &FolderTable, path: &str, access: Access) -> Result<PathBuf, FsError> {
        match self {
            Api::File => resolve_file_path(table, path, access, Rest::Required),
            Api::Storage => resolve_storage_path(table, path, access),
        }
    }
}

/// Shared body of `file_write_bytes` and `_fs_write_bytes`:
/// `(path_ptr, path_len, bytes_ptr) -> code`; 0 on success.
fn write_bytes_call<S: WasmStateCore>(
    caller: &mut Caller<'_, S>,
    api: Api,
    path_ptr: i32,
    path_len: i32,
    bytes_ptr: i32,
) -> i32 {
    let name = api.name_write();
    api.reset();
    let fail = |err: FsError| -> i32 {
        api.set(&err);
        err.write_code()
    };
    let path = match read_raw_string(caller, path_ptr, path_len) {
        Some(s) => s,
        None => {
            error!("{}: failed to read path", name);
            return fail(FsError::new(
                FsCase::InvalidPath,
                "path is not readable text",
            ));
        }
    };

    let target = match api.resolve(caller.data().folders(), &path, Access::Write) {
        Ok(p) => p,
        Err(err) => {
            debug!("{}: rejected path '{}': {}", name, path, err.text());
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
            error!("{}: no exported 'memory'", name);
            return fail(FsError::new(FsCase::Io, "module exports no memory"));
        }
    };
    let data = memory.data(&*caller);
    let base = bytes_ptr as usize;
    if base + 4 > data.len() {
        error!("{}: bytes_ptr out of bounds", name);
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
            "SRV011: {}: refused {} bytes for '{}': over the {} byte write cap ({})",
            name, payload_len, path, cap, STORAGE_MAX_WRITE_MB_ENV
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
            "{}: payload out of bounds: {}..{} (memory size: {})",
            name,
            start,
            end,
            data.len()
        );
        return fail(FsError::new(FsCase::Io, "content buffer out of bounds"));
    }
    let payload = data[start..end].to_vec();

    debug!(
        "{}: path='{}' target='{}' bytes={}",
        name,
        path,
        target.display(),
        payload.len()
    );

    match atomic_write_bytes_named(&target, &path, &payload) {
        Ok(()) => FS_WRITE_OK,
        Err(err) => fail(err),
    }
}

/// Shared body of `file_read_bytes` and `_fs_read_bytes`:
/// `(path_ptr, path_len) -> pointer to [4-byte LE length][bytes]`; empty
/// buffer on failure.
fn read_bytes_call<S: WasmStateCore>(
    caller: &mut Caller<'_, S>,
    api: Api,
    path_ptr: i32,
    path_len: i32,
) -> i32 {
    let name = api.name_read();
    api.reset();
    let path = match read_raw_string(caller, path_ptr, path_len) {
        Some(s) => s,
        None => {
            error!("{}: failed to read path", name);
            api.set(&FsError::new(
                FsCase::InvalidPath,
                "path is not readable text",
            ));
            return write_bytes_to_caller(caller, &[]);
        }
    };

    let result = api
        .resolve(caller.data().folders(), &path, Access::Read)
        .and_then(|t| read_target(&t, &path));
    match result {
        Ok(bytes) => {
            debug!("{}: path='{}' bytes={}", name, path, bytes.len());
            write_bytes_to_caller(caller, &bytes)
        }
        Err(err) => {
            debug!("{}: '{}' failed: {}", name, path, err.text());
            api.set(&err);
            write_bytes_to_caller(caller, &[])
        }
    }
}

/// Read a path argument for a `file_*` call, recording the failure.
fn file_path_arg<S: WasmStateCore>(
    caller: &mut Caller<'_, S>,
    name: &str,
    ptr: i32,
    len: i32,
) -> Option<String> {
    match read_raw_string(caller, ptr, len) {
        Some(s) => Some(s),
        None => {
            error!("{}: failed to read path", name);
            file_error_set(&FsError::new(
                FsCase::InvalidPath,
                "path is not readable text",
            ));
            None
        }
    }
}

/// Resolve `path` for a `file_*` call, recording a refusal.
fn file_resolve<S: WasmStateCore>(
    caller: &Caller<'_, S>,
    name: &str,
    path: &str,
    access: Access,
    rule: Rest,
) -> Option<PathBuf> {
    match resolve_file_path(caller.data().folders(), path, access, rule) {
        Ok(t) => Some(t),
        Err(err) => {
            debug!("{}: rejected path '{}': {}", name, path, err.text());
            file_error_set(&err);
            None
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
    // compiled code raises the failure, with the reason from `file_last_error`.
    // An existing empty file reads as "".
    linker.func_wrap(
        "env",
        "file_read",
        |mut caller: Caller<'_, S>, path_ptr: i32, path_len: i32, _mode: i32| -> i32 {
            file_error_reset();
            let Some(path) = file_path_arg(&mut caller, "file_read", path_ptr, path_len) else {
                return 0;
            };
            debug!("file_read: path={}", path);
            let Some(target) =
                file_resolve(&caller, "file_read", &path, Access::Read, Rest::Required)
            else {
                return 0;
            };
            match read_text_target(&target, &path) {
                Ok(contents) => write_string_to_caller(&mut caller, &contents),
                Err(err) => {
                    error!("file_read: '{}': {}", path, err.text());
                    file_error_set(&err);
                    0
                }
            }
        },
    )?;

    // =========================================
    // FILE WRITE
    // =========================================

    // file_write - Write to a file (overwrites if exists)
    // Signature: (path_ptr: i32, path_len: i32, content_ptr: i32, content_len: i32) -> i32 (boolean)
    // Returns: 1 on success, 0 on failure (reason in `file_last_error`)
    linker.func_wrap(
        "env",
        "file_write",
        |mut caller: Caller<'_, S>,
         path_ptr: i32,
         path_len: i32,
         content_ptr: i32,
         content_len: i32|
         -> i32 {
            file_error_reset();
            let Some(path) = file_path_arg(&mut caller, "file_write", path_ptr, path_len) else {
                return 0;
            };
            let Some(content) = read_raw_string(&mut caller, content_ptr, content_len) else {
                error!("file_write: Failed to read content");
                file_error_set(&FsError::new(FsCase::Io, "content is not readable text"));
                return 0;
            };
            debug!("file_write: path={}, content_len={}", path, content.len());
            let Some(target) =
                file_resolve(&caller, "file_write", &path, Access::Write, Rest::Required)
            else {
                return 0;
            };
            match write_text_target(&target, &path, &content) {
                Ok(()) => 1,
                Err(err) => {
                    error!("file_write: '{}': {}", path, err.text());
                    file_error_set(&err);
                    0
                }
            }
        },
    )?;

    // =========================================
    // FILE EXISTS
    // =========================================

    // file_exists - Check if a regular file exists
    // Signature: (path_ptr: i32, path_len: i32) -> i32
    // Returns: 1 if the file exists, 0 if not, -1 when the path is refused or
    // the check failed (reason in `file_last_error`)
    linker.func_wrap(
        "env",
        "file_exists",
        |mut caller: Caller<'_, S>, path_ptr: i32, path_len: i32| -> i32 {
            file_error_reset();
            let Some(path) = file_path_arg(&mut caller, "file_exists", path_ptr, path_len) else {
                return -1;
            };
            debug!("file_exists: path={}", path);
            match resolve_file_path(caller.data().folders(), &path, Access::Read, Rest::Optional) {
                // A folder that does not exist yet holds no files.
                Err(err) if err.case == FsCase::NotFound => 0,
                Err(err) => {
                    file_error_set(&err);
                    -1
                }
                Ok(target) => match exists_target(&target, &path) {
                    Ok(true) => 1,
                    Ok(false) => 0,
                    Err(err) => {
                        file_error_set(&err);
                        -1
                    }
                },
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
    // (reason in `file_last_error`)
    linker.func_wrap(
        "env",
        "file_delete",
        |mut caller: Caller<'_, S>, path_ptr: i32, path_len: i32| -> i32 {
            file_error_reset();
            let Some(path) = file_path_arg(&mut caller, "file_delete", path_ptr, path_len) else {
                return 0;
            };
            debug!("file_delete: path={}", path);
            let target = match resolve_file_path(
                caller.data().folders(),
                &path,
                Access::Write,
                Rest::Required,
            ) {
                Ok(t) => t,
                // Writable folder missing cannot happen (created); a missing
                // read-only folder is refused earlier as read-only.
                Err(err) => {
                    file_error_set(&err);
                    return 0;
                }
            };
            match delete_text_target(&target, &path) {
                Ok(()) => 1,
                Err(err) => {
                    error!("file_delete: '{}': {}", path, err.text());
                    file_error_set(&err);
                    0
                }
            }
        },
    )?;

    // =========================================
    // FILE APPEND
    // =========================================

    // file_append - Append to a file
    // Signature: (path_ptr: i32, path_len: i32, content_ptr: i32, content_len: i32) -> i32 (boolean)
    // Returns: 1 on success, 0 on failure (reason in `file_last_error`)
    linker.func_wrap(
        "env",
        "file_append",
        |mut caller: Caller<'_, S>,
         path_ptr: i32,
         path_len: i32,
         content_ptr: i32,
         content_len: i32|
         -> i32 {
            file_error_reset();
            let Some(path) = file_path_arg(&mut caller, "file_append", path_ptr, path_len) else {
                return 0;
            };
            let Some(content) = read_raw_string(&mut caller, content_ptr, content_len) else {
                error!("file_append: Failed to read content");
                file_error_set(&FsError::new(FsCase::Io, "content is not readable text"));
                return 0;
            };
            debug!("file_append: path={}, content_len={}", path, content.len());
            let Some(target) =
                file_resolve(&caller, "file_append", &path, Access::Write, Rest::Required)
            else {
                return 0;
            };
            match append_text_target(&target, &path, &content) {
                Ok(()) => 1,
                Err(err) => {
                    error!("file_append: '{}': {}", path, err.text());
                    file_error_set(&err);
                    0
                }
            }
        },
    )?;

    // =========================================
    // file_write_bytes / file_read_bytes — binary-safe, same shape as _fs_*
    // =========================================
    //
    // file_write_bytes: (path_ptr: i32, path_len: i32, bytes_ptr: i32) -> i32
    //   `bytes` is a pointer to a length-prefixed byte buffer
    //   ([4-byte LE length][bytes]); 0 on success, else the code of
    //   `_fs_write_bytes` (1 permission / read-only, 2 disk full, 3 invalid
    //   path or not inside a named folder, 4 parent not a folder, 5 I/O,
    //   7 too large); the reason is in `file_last_error`.
    // file_read_bytes: (path_ptr: i32, path_len: i32) -> i32
    //   pointer to a [4-byte LE length][bytes] buffer; empty on failure, with
    //   the reason in `file_last_error`.
    linker.func_wrap(
        "env",
        "file_write_bytes",
        |mut caller: Caller<'_, S>, path_ptr: i32, path_len: i32, bytes_ptr: i32| -> i32 {
            write_bytes_call(&mut caller, Api::File, path_ptr, path_len, bytes_ptr)
        },
    )?;
    linker.func_wrap(
        "env",
        "file_read_bytes",
        |mut caller: Caller<'_, S>, path_ptr: i32, path_len: i32| -> i32 {
            read_bytes_call(&mut caller, Api::File, path_ptr, path_len)
        },
    )?;

    // file_last_error() -> i32 (length-prefixed string pointer)
    // The reason the last failed `file_*` call on this thread gave, or ""
    // when the last file call succeeded.
    linker.func_wrap(
        "env",
        "file_last_error",
        |mut caller: Caller<'_, S>| -> i32 {
            let text = file_error_get();
            write_string_to_caller(&mut caller, &text)
        },
    )?;

    // =========================================
    // FILE EXTRAS (registry hosts = ["server"]); every path is
    // `<folder>/<rest>` like the calls above.
    // =========================================

    // file_size(string) -> i64 — bytes, -1 on error (decision 06: i64, so a
    // file past 2 GB keeps its size)
    linker.func_wrap(
        "env",
        "file_size",
        |mut caller: Caller<'_, S>, p: i32, l: i32| -> i64 {
            file_error_reset();
            let Some(path) = file_path_arg(&mut caller, "file_size", p, l) else {
                return -1;
            };
            let Some(target) =
                file_resolve(&caller, "file_size", &path, Access::Read, Rest::Required)
            else {
                return -1;
            };
            match fs::metadata(&target) {
                Ok(m) => i64::try_from(m.len()).unwrap_or(i64::MAX),
                Err(e) => {
                    file_error_set(&classify_io_error(&e, &path));
                    -1
                }
            }
        },
    )?;

    // file_list_dir(string) -> ptr (LP string with JSON array of names,
    // sorted by byte order so every host and run gives the same list;
    // decision 06)
    linker.func_wrap(
        "env",
        "file_list_dir",
        |mut caller: Caller<'_, S>, p: i32, l: i32| -> i32 {
            file_error_reset();
            let Some(path) = file_path_arg(&mut caller, "file_list_dir", p, l) else {
                return write_string_to_caller(&mut caller, "[]");
            };
            let Some(target) = file_resolve(
                &caller,
                "file_list_dir",
                &path,
                Access::Read,
                Rest::Optional,
            ) else {
                return write_string_to_caller(&mut caller, "[]");
            };
            let names: Vec<String> = match fs::read_dir(&target) {
                Ok(rd) => rd
                    .filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect::<Vec<String>>(),
                Err(e) => {
                    file_error_set(&classify_io_error(&e, &path));
                    Vec::new()
                }
            };
            let mut names = names;
            names.sort();
            let json = serde_json::to_string(&names).unwrap_or_else(|_| "[]".to_string());
            write_string_to_caller(&mut caller, &json)
        },
    )?;

    // file_mkdir(string) -> i32 (1 on success, 0 on failure) — creates intermediates
    linker.func_wrap(
        "env",
        "file_mkdir",
        |mut caller: Caller<'_, S>, p: i32, l: i32| -> i32 {
            file_error_reset();
            let Some(path) = file_path_arg(&mut caller, "file_mkdir", p, l) else {
                return 0;
            };
            let Some(target) =
                file_resolve(&caller, "file_mkdir", &path, Access::Write, Rest::Optional)
            else {
                return 0;
            };
            match fs::create_dir_all(&target) {
                Ok(()) => 1,
                Err(e) => {
                    file_error_set(&classify_io_error(&e, &path));
                    0
                }
            }
        },
    )?;

    // file_copy(string, string) -> i32
    linker.func_wrap(
        "env",
        "file_copy",
        |mut caller: Caller<'_, S>, sp: i32, sl: i32, dp: i32, dl: i32| -> i32 {
            file_error_reset();
            let Some(src) = file_path_arg(&mut caller, "file_copy", sp, sl) else {
                return 0;
            };
            let Some(dst) = file_path_arg(&mut caller, "file_copy", dp, dl) else {
                return 0;
            };
            let Some(from) = file_resolve(&caller, "file_copy", &src, Access::Read, Rest::Required)
            else {
                return 0;
            };
            let Some(to) = file_resolve(&caller, "file_copy", &dst, Access::Write, Rest::Required)
            else {
                return 0;
            };
            if let Err(err) = ensure_parent(&to, &dst) {
                error!("file_copy: parent dir for '{}': {}", dst, err.text());
                file_error_set(&err);
                return 0;
            }
            match fs::copy(&from, &to) {
                Ok(_) => 1,
                Err(e) => {
                    file_error_set(&classify_io_error(&e, &src));
                    0
                }
            }
        },
    )?;

    // file_rename(string, string) -> i32
    linker.func_wrap(
        "env",
        "file_rename",
        |mut caller: Caller<'_, S>, sp: i32, sl: i32, dp: i32, dl: i32| -> i32 {
            file_error_reset();
            let Some(src) = file_path_arg(&mut caller, "file_rename", sp, sl) else {
                return 0;
            };
            let Some(dst) = file_path_arg(&mut caller, "file_rename", dp, dl) else {
                return 0;
            };
            // A rename removes the source, so both sides are writes.
            let Some(from) =
                file_resolve(&caller, "file_rename", &src, Access::Write, Rest::Required)
            else {
                return 0;
            };
            let Some(to) =
                file_resolve(&caller, "file_rename", &dst, Access::Write, Rest::Required)
            else {
                return 0;
            };
            if let Err(err) = ensure_parent(&to, &dst) {
                error!("file_rename: parent dir for '{}': {}", dst, err.text());
                file_error_set(&err);
                return 0;
            }
            match fs::rename(&from, &to) {
                Ok(()) => 1,
                Err(e) => {
                    file_error_set(&classify_io_error(&e, &src));
                    0
                }
            }
        },
    )?;

    // file_is_directory(string) -> i32: 1 a folder, 0 a file or nothing,
    // -1 a refused path (reason in file_last_error; decision 06)
    linker.func_wrap(
        "env",
        "file_is_directory",
        |mut caller: Caller<'_, S>, p: i32, l: i32| -> i32 {
            file_error_reset();
            let Some(path) = file_path_arg(&mut caller, "file_is_directory", p, l) else {
                return -1;
            };
            let Some(target) = file_resolve(
                &caller,
                "file_is_directory",
                &path,
                Access::Read,
                Rest::Optional,
            ) else {
                return -1;
            };
            target.is_dir() as i32
        },
    )?;

    // file_read_binary(string) -> ptr — base64-encoded file contents in an LP string
    linker.func_wrap(
        "env",
        "file_read_binary",
        |mut caller: Caller<'_, S>, p: i32, l: i32| -> i32 {
            file_error_reset();
            let Some(path) = file_path_arg(&mut caller, "file_read_binary", p, l) else {
                return write_string_to_caller(&mut caller, "");
            };
            let Some(target) = file_resolve(
                &caller,
                "file_read_binary",
                &path,
                Access::Read,
                Rest::Required,
            ) else {
                return write_string_to_caller(&mut caller, "");
            };
            let bytes = match read_target(&target, &path) {
                Ok(b) => b,
                Err(err) => {
                    error!("file_read_binary: '{}': {}", path, err.text());
                    file_error_set(&err);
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
            file_error_reset();
            let Some(path) = file_path_arg(&mut caller, "file_write_binary", pp, pl) else {
                return 0;
            };
            let Some(b64) = read_raw_string(&mut caller, bp, bl) else {
                file_error_set(&FsError::new(FsCase::Io, "content is not readable text"));
                return 0;
            };
            let bytes = match base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()) {
                Ok(b) => b,
                Err(e) => {
                    error!(
                        "file_write_binary: base64 decode failed for '{}': {}",
                        path, e
                    );
                    file_error_set(&FsError::new(FsCase::Io, format!("bad base64: {}", e)));
                    return 0;
                }
            };
            let Some(target) = file_resolve(
                &caller,
                "file_write_binary",
                &path,
                Access::Write,
                Rest::Required,
            ) else {
                return 0;
            };
            if let Err(err) = check_write_size(bytes.len(), &path) {
                file_error_set(&err);
                return 0;
            }
            let result = ensure_parent(&target, &path)
                .and_then(|_| fs::write(&target, &bytes).map_err(|e| classify_io_error(&e, &path)));
            match result {
                Ok(()) => 1,
                Err(err) => {
                    error!("file_write_binary: '{}': {}", path, err.text());
                    file_error_set(&err);
                    0
                }
            }
        },
    )?;

    // file_rmdir(string) -> i32 — recursive removal (never the folder itself)
    linker.func_wrap(
        "env",
        "file_rmdir",
        |mut caller: Caller<'_, S>, p: i32, l: i32| -> i32 {
            file_error_reset();
            let Some(path) = file_path_arg(&mut caller, "file_rmdir", p, l) else {
                return 0;
            };
            let Some(target) =
                file_resolve(&caller, "file_rmdir", &path, Access::Write, Rest::Required)
            else {
                return 0;
            };
            match fs::remove_dir_all(&target) {
                Ok(()) => 1,
                Err(e) => {
                    file_error_set(&classify_io_error(&e, &path));
                    0
                }
            }
        },
    )?;

    // =========================================
    // _fs_* — frame.storage (deprecated): paths resolve inside the `data` folder
    // =========================================
    //
    // _fs_write_bytes: (path_ptr: i32, path_len: i32, bytes_ptr: i32) -> i32
    //   `bytes` is a pointer to a length-prefixed byte buffer
    //   ([4-byte LE length][bytes]) — the exact layout produced by
    //   `_req_body_bytes`, so binary payloads flow request → hash → disk
    //   verbatim without a UTF-8 detour. Returns 0 on success; non-zero on
    //   failure (codes at the top of this file); `_fs_last_error` carries the
    //   case and detail.
    linker.func_wrap(
        "env",
        "_fs_write_bytes",
        |mut caller: Caller<'_, S>, path_ptr: i32, path_len: i32, bytes_ptr: i32| -> i32 {
            write_bytes_call(&mut caller, Api::Storage, path_ptr, path_len, bytes_ptr)
        },
    )?;
    // Dot-notation alias (compiler >= 0.30.120 emits both forms).
    linker.alias("env", "_fs_write_bytes", "env", "fs.write_bytes")?;
    // frame.storage plugin surface (registry entry lists storage.write alias).
    linker.alias("env", "_fs_write_bytes", "env", "storage.write")?;

    // _fs_read_bytes: (path_ptr: i32, path_len: i32) -> i32
    //   pointer to a [4-byte LE length][bytes] buffer — same layout as
    //   `_fs_write_bytes` accepts and `_crypto_sha256_bytes` returns. On
    //   failure (including a missing file) the buffer is empty and
    //   `_fs_last_error` carries the case; on success it is "".
    linker.func_wrap(
        "env",
        "_fs_read_bytes",
        |mut caller: Caller<'_, S>, path_ptr: i32, path_len: i32| -> i32 {
            read_bytes_call(&mut caller, Api::Storage, path_ptr, path_len)
        },
    )?;
    linker.alias("env", "_fs_read_bytes", "env", "fs.read_bytes")?;
    linker.alias("env", "_fs_read_bytes", "env", "storage.read")?;

    // _fs_exists — regular-file existence probe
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
            match resolve_storage_path(caller.data().folders(), &path, Access::Read)
                .and_then(|t| exists_target(&t, &path))
            {
                Ok(true) => 1,
                Ok(false) => 0,
                // A data folder that does not exist yet holds no files.
                Err(err) if err.case == FsCase::NotFound => 0,
                Err(err) => {
                    fs_error_set(&err);
                    0
                }
            }
        },
    )?;
    linker.alias("env", "_fs_exists", "env", "fs.exists")?;
    linker.alias("env", "_fs_exists", "env", "storage.exists")?;

    // _fs_delete — file removal inside the data folder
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
            match resolve_storage_path(caller.data().folders(), &path, Access::Write)
                .and_then(|t| delete_target(&t, &path))
            {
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

    // _fs_last_error — failure of the last _fs_* call on this thread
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
    fn fs_write_bytes_without_root_variables_uses_the_data_folder_in_cwd() {
        // Fixed: decision 05 C2 — with no root variable the data folder is
        // `data/` under the working directory, not `unavailable`.
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::unset();
        let target = resolve_allowlisted_path("anywhere.bin");
        match target {
            Ok(p) => assert!(p.ends_with("data/anywhere.bin"), "{}", p.display()),
            // `data/` does not exist in the test's working directory: a read finds no folder.
            Err(e) => assert_eq!(e.case, FsCase::NotFound),
        }
    }

    #[test]
    fn fs_calls_without_a_data_folder_are_unavailable() {
        // Decision 05 C4: `_fs_*` resolve inside the data folder; an app that
        // does not list one (or whose section was malformed) has none.
        let table = FolderTable::empty();
        let e = resolve_storage_path(&table, "a.bin", Access::Write).unwrap_err();
        assert_eq!(e.case, FsCase::Unavailable);
        assert_eq!(e.write_code(), FS_WRITE_ERR_UNAVAILABLE);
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
            assert!(
                e.detail.contains("outside the storage root"),
                "{}",
                e.detail
            );
        });
    }

    #[test]
    fn no_root_variable_means_data_under_the_working_directory() {
        // Fixed: decision 05 C2 — was `unavailable: no storage root configured`.
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::unset();
        let folder = FolderTable::default_table().get("data").unwrap().clone();
        assert_eq!(
            FolderTable::location(&folder),
            std::env::current_dir().unwrap().join("data")
        );
    }

    #[test]
    fn empty_root_variable_is_ignored() {
        // Fixed: decision 05 C2 — an empty variable falls through to `data/` in cwd.
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::capture();
        std::env::set_var(STORAGE_ROOT_ENV, "");
        std::env::remove_var(LEGACY_STORAGE_ROOT_ENV);
        let folder = FolderTable::default_table().get("data").unwrap().clone();
        assert_eq!(
            FolderTable::location(&folder),
            std::env::current_dir().unwrap().join("data")
        );
    }

    #[test]
    fn missing_root_folder_reads_as_no_file() {
        // Fixed: decision 05 C2 — a missing folder is `notFound` on a read
        // (and is created on the first write), not `unavailable`.
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new().unwrap();
        let _env = EnvGuard::set_storage_root(&tmp.path().join("does-not-exist"), None);
        let e = refused("a.txt");
        assert_eq!(e.case, FsCase::NotFound);
        assert_eq!(e.file_text(), "no file");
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
            assert_eq!(
                read_target(&t, "blocker/child").unwrap_err().case,
                FsCase::NotFound
            );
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
                assert_eq!(
                    e.text(),
                    "permissionDenied: permission denied for secret.bin"
                );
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

    // ---------- decision 05: named folders ----------

    fn folder(name: &str, path: &str, read_only: bool) -> Folder {
        Folder {
            name: name.to_string(),
            path: path.to_string(),
            read_only,
        }
    }

    /// A table with `uploads` (writable) and `config` (read-only), both moved
    /// into fresh temp folders by `CLEAN_FOLDER_*`. Holds the env lock.
    struct NamedFolders {
        _lock: std::sync::MutexGuard<'static, ()>,
        _uploads: TempDir,
        _config: TempDir,
        uploads: PathBuf,
        config: PathBuf,
        table: FolderTable,
    }

    impl NamedFolders {
        fn new() -> Self {
            let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let uploads = TempDir::new().unwrap();
            let config = TempDir::new().unwrap();
            std::env::set_var("CLEAN_FOLDER_UPLOADS", uploads.path());
            std::env::set_var("CLEAN_FOLDER_CONFIG", config.path());
            Self {
                _lock: lock,
                uploads: uploads.path().canonicalize().unwrap(),
                config: config.path().canonicalize().unwrap(),
                _uploads: uploads,
                _config: config,
                table: FolderTable::from_folders(vec![
                    folder("uploads", "data/uploads", false),
                    folder("config", "config", true),
                ]),
            }
        }
    }

    impl Drop for NamedFolders {
        fn drop(&mut self) {
            std::env::remove_var("CLEAN_FOLDER_UPLOADS");
            std::env::remove_var("CLEAN_FOLDER_CONFIG");
        }
    }

    fn resolve_rw(t: &FolderTable, path: &str, a: Access) -> Result<PathBuf, FsError> {
        resolve_file_path(t, path, a, Rest::Required)
    }

    #[test]
    fn named_folder_path_resolves_inside_its_folder() {
        let n = NamedFolders::new();
        let t = resolve_rw(&n.table, "uploads/a/b.txt", Access::Write).unwrap();
        assert_eq!(t, n.uploads.join("a/b.txt"));
        let t = resolve_rw(&n.table, "config/x.txt", Access::Read).unwrap();
        assert_eq!(t, n.config.join("x.txt"));
    }

    #[test]
    fn unknown_folder_name_is_not_inside_a_named_folder() {
        let n = NamedFolders::new();
        for p in ["photos/a.txt", "a.txt", "Uploads/a.txt"] {
            let e = resolve_rw(&n.table, p, Access::Read).unwrap_err();
            assert_eq!(e.case, FsCase::OutsideFolders, "{}", p);
            assert_eq!(e.file_text(), "not inside a named folder");
        }
    }

    #[test]
    fn dotdot_and_absolute_paths_are_not_inside_a_named_folder() {
        let n = NamedFolders::new();
        for p in [
            "../../.env",
            "..",
            "uploads/../config/x.txt",
            "uploads/a/../../b",
            "uploads\\..\\x",
            "/etc/passwd",
            "\\share\\x",
        ] {
            let e = resolve_rw(&n.table, p, Access::Read).unwrap_err();
            assert_eq!(e.case, FsCase::OutsideFolders, "{}", p);
        }
    }

    #[test]
    fn nul_empty_and_folder_only_paths_are_invalid() {
        let n = NamedFolders::new();
        for p in ["uploads/a\0b", "", "uploads", "uploads/", "uploads/."] {
            let e = resolve_rw(&n.table, p, Access::Read).unwrap_err();
            assert_eq!(e.case, FsCase::InvalidPath, "{:?}", p);
            assert_eq!(e.file_text(), "invalid path");
        }
        // A folder-only path is fine where the folder itself is the target.
        assert!(resolve_file_path(&n.table, "uploads", Access::Read, Rest::Optional).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_is_not_inside_a_named_folder() {
        let n = NamedFolders::new();
        let outside = TempDir::new().unwrap();
        fs::write(outside.path().join("secret.txt"), "s").unwrap();
        std::os::unix::fs::symlink(outside.path(), n.uploads.join("link")).unwrap();
        let e = resolve_rw(&n.table, "uploads/link/secret.txt", Access::Read).unwrap_err();
        assert_eq!(e.case, FsCase::OutsideFolders);
        // A symlink to a file outside is refused too.
        std::os::unix::fs::symlink(outside.path().join("secret.txt"), n.uploads.join("f")).unwrap();
        assert_eq!(
            resolve_rw(&n.table, "uploads/f", Access::Read)
                .unwrap_err()
                .case,
            FsCase::OutsideFolders
        );
        // A dangling symlink pointing outside cannot be written through.
        std::os::unix::fs::symlink(outside.path().join("new.txt"), n.uploads.join("d")).unwrap();
        assert_eq!(
            resolve_rw(&n.table, "uploads/d", Access::Write)
                .unwrap_err()
                .case,
            FsCase::OutsideFolders
        );
        // A symlink that stays inside the folder is fine.
        fs::write(n.uploads.join("real.txt"), "r").unwrap();
        std::os::unix::fs::symlink(n.uploads.join("real.txt"), n.uploads.join("ok")).unwrap();
        assert!(resolve_rw(&n.table, "uploads/ok", Access::Read).is_ok());
    }

    #[test]
    fn read_only_folder_refuses_write_append_delete_and_write_bytes() {
        let n = NamedFolders::new();
        fs::write(n.config.join("x.txt"), "keep").unwrap();
        let e = resolve_rw(&n.table, "config/x.txt", Access::Write).unwrap_err();
        assert_eq!(e.case, FsCase::ReadOnly);
        assert_eq!(e.file_text(), "folder config is read-only");
        assert_eq!(e.write_code(), FS_WRITE_ERR_PERMISSION);
        // Reads still work, and the file is untouched.
        let t = resolve_rw(&n.table, "config/x.txt", Access::Read).unwrap();
        assert_eq!(read_text_target(&t, "config/x.txt").unwrap(), "keep");
    }

    #[test]
    fn writable_folder_is_created_on_first_write_and_missing_read_only_reads_no_file() {
        let n = NamedFolders::new();
        let fresh = n.uploads.join("not-yet");
        std::env::set_var("CLEAN_FOLDER_UPLOADS", &fresh);
        let e = resolve_rw(&n.table, "uploads/a.txt", Access::Read).unwrap_err();
        assert_eq!(e.file_text(), "no file");
        assert!(!fresh.exists(), "a read does not create the folder");
        let t = resolve_rw(&n.table, "uploads/a.txt", Access::Write).unwrap();
        assert!(fresh.is_dir(), "the first write creates the folder");
        write_text_target(&t, "uploads/a.txt", "hi").unwrap();
        assert_eq!(fs::read_to_string(fresh.join("a.txt")).unwrap(), "hi");

        std::env::set_var("CLEAN_FOLDER_CONFIG", n.config.join("missing"));
        let e = resolve_rw(&n.table, "config/x.txt", Access::Read).unwrap_err();
        assert_eq!(e.file_text(), "no file");
    }

    #[test]
    fn env_override_beats_data_fallbacks_and_default_is_data_in_cwd() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::capture();
        let a = TempDir::new().unwrap();
        let b = TempDir::new().unwrap();
        let c = TempDir::new().unwrap();
        let data = folder("data", "data", false);
        std::env::remove_var(STORAGE_ROOT_ENV);
        std::env::remove_var(LEGACY_STORAGE_ROOT_ENV);
        std::env::remove_var("CLEAN_FOLDER_DATA");
        assert_eq!(
            FolderTable::location(&data),
            std::env::current_dir().unwrap().join("data")
        );
        std::env::set_var(LEGACY_STORAGE_ROOT_ENV, a.path());
        assert_eq!(FolderTable::location(&data), a.path());
        std::env::set_var(STORAGE_ROOT_ENV, b.path());
        assert_eq!(FolderTable::location(&data), b.path());
        std::env::set_var("CLEAN_FOLDER_DATA", c.path());
        assert_eq!(FolderTable::location(&data), c.path());
        std::env::remove_var("CLEAN_FOLDER_DATA");
        // The fallbacks apply to `data` only.
        let other = folder("uploads", "up", false);
        std::env::remove_var("CLEAN_FOLDER_UPLOADS");
        assert_eq!(
            FolderTable::location(&other),
            std::env::current_dir().unwrap().join("up")
        );
    }

    #[test]
    fn malformed_section_fails_closed_and_missing_section_defaults() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let bad = FolderTable::from_section(Some(b"{nope"));
        let e = resolve_rw(&bad, "data/a.txt", Access::Read).unwrap_err();
        assert_eq!(e.case, FsCase::OutsideFolders);
        let e = resolve_rw(&bad, "data/a.txt", Access::Write).unwrap_err();
        assert_eq!(e.case, FsCase::OutsideFolders);
        let none = FolderTable::from_section(None);
        assert!(parse_file_path(&none, "data/a.txt", Rest::Required).is_ok());
    }

    #[test]
    fn file_error_texts_follow_the_contract() {
        let cases = [
            (FsCase::OutsideFolders, "x", "not inside a named folder"),
            (FsCase::ReadOnly, "config", "folder config is read-only"),
            (FsCase::NotFound, "x", "no file"),
            (FsCase::PermissionDenied, "x", "permission denied"),
            (FsCase::NoSpace, "x", "disk full"),
            (FsCase::NotADirectory, "x", "not a folder"),
            (FsCase::InvalidPath, "x", "invalid path"),
            (FsCase::NotText, "x", "not text"),
            (FsCase::TooLarge, "x", "too large"),
            (FsCase::Io, "boom", "io: boom"),
        ];
        for (case, detail, want) in cases {
            assert_eq!(FsError::new(case, detail).file_text(), want);
        }
        file_error_set(&FsError::new(FsCase::NotFound, "x"));
        assert_eq!(file_error_get(), "no file");
        file_error_reset();
        assert_eq!(file_error_get(), "");
    }

    #[test]
    fn text_read_of_non_utf8_is_not_text_and_delete_of_a_folder_fails() {
        let tmp = TempDir::new().unwrap();
        let p = tmp.path().join("b.dat");
        fs::write(&p, [0xffu8, 0xfe]).unwrap();
        assert_eq!(
            read_text_target(&p, "b.dat").unwrap_err().file_text(),
            "not text"
        );
        assert!(delete_text_target(tmp.path(), "d").is_err());
    }

    #[test]
    fn fs_calls_resolve_inside_the_data_folder_of_the_table() {
        let n = NamedFolders::new();
        let table = FolderTable::from_folders(vec![folder("data", "data", false)]);
        std::env::set_var("CLEAN_FOLDER_DATA", &n.uploads);
        let t = resolve_storage_path(&table, "x/y.bin", Access::Write).unwrap();
        std::env::remove_var("CLEAN_FOLDER_DATA");
        assert_eq!(t, n.uploads.join("x/y.bin"));
        // A read-only data folder refuses `_fs_*` writes.
        let ro = FolderTable::from_folders(vec![folder("data", "data", true)]);
        assert_eq!(
            resolve_storage_path(&ro, "x", Access::Write)
                .unwrap_err()
                .write_code(),
            FS_WRITE_ERR_PERMISSION
        );
    }
}
