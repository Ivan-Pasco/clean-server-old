//! Named folders: the folder table behind every `file_*` call.
//!
//! Decision 05 (file access, named folders). The compiler writes a WASM custom
//! section `clean:folders` holding UTF-8 JSON:
//!
//! ```json
//! {"version": 1, "folders": [
//!   {"name": "uploads", "path": "data/uploads", "readOnly": false},
//!   {"name": "config",  "path": "config",       "readOnly": true}
//! ]}
//! ```
//!
//! The server reads the section once when a module loads ([`FolderTable::from_section`]):
//!
//! - no section (a module from an older compiler): the default table, one
//!   writable folder `data`;
//! - a section that is not valid (bad JSON, unknown version, a malformed
//!   entry, a duplicate name): an EMPTY table, so every file call fails
//!   (fail closed), logged;
//! - otherwise the listed folders.
//!
//! Where a folder lives on disk is decided when a file call resolves a path
//! ([`FolderTable::location`]), first match wins:
//!
//! 1. `CLEAN_FOLDER_<NAME>` (name upper-cased), e.g. `CLEAN_FOLDER_UPLOADS`
//! 2. for `data` only: `FRAME_STORAGE_ROOT`, then `CLEAN_FS_WRITE_ROOT`
//! 3. the folder's `path` joined to the server's working directory

use serde::Deserialize;
use std::path::PathBuf;
use std::sync::OnceLock;
use tracing::error;

/// Name of the WASM custom section the compiler writes.
pub const FOLDERS_SECTION_NAME: &str = "clean:folders";

/// The only section version this server understands.
const SUPPORTED_VERSION: u32 = 1;

/// Name of the folder every app gets when it lists none.
pub const DEFAULT_FOLDER_NAME: &str = "data";

/// Environment variable naming the root of the `data` folder.
pub(crate) const STORAGE_ROOT_ENV: &str = "FRAME_STORAGE_ROOT";
/// Earlier name of the `data` root variable, honored when
/// `FRAME_STORAGE_ROOT` is not set.
pub(crate) const LEGACY_STORAGE_ROOT_ENV: &str = "CLEAN_FS_WRITE_ROOT";

/// One named folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    /// One lowercase word; the first segment of every path.
    pub name: String,
    /// Location relative to the server's working directory (used when no
    /// environment variable moves the folder).
    pub path: String,
    /// Writes, appends and deletes are refused.
    pub read_only: bool,
}

/// The folders one module may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderTable {
    folders: Vec<Folder>,
}

#[derive(Deserialize)]
struct RawSection {
    version: u32,
    folders: Vec<RawFolder>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawFolder {
    name: String,
    path: String,
    #[serde(default)]
    read_only: bool,
}

/// A folder name is one lowercase word: `a-z`, then `a-z` or `0-9`.
fn is_valid_folder_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('a'..='z')) && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

impl FolderTable {
    /// The table of a module with no `folders:` list: one writable `data`
    /// folder at `data/`.
    pub fn default_table() -> Self {
        Self {
            folders: vec![Folder {
                name: DEFAULT_FOLDER_NAME.to_string(),
                path: "data".to_string(),
                read_only: false,
            }],
        }
    }

    /// A table that refuses every file call (fail closed).
    pub fn empty() -> Self {
        Self { folders: Vec::new() }
    }

    /// Build a table from explicit folders (used by tests and embedders).
    pub fn from_folders(folders: Vec<Folder>) -> Self {
        Self { folders }
    }

    /// Build the table from the bytes of the `clean:folders` section, or the
    /// default table when the module has none. Invalid content gives the
    /// empty table and is logged.
    pub fn from_section(section: Option<&[u8]>) -> Self {
        let bytes = match section {
            None => return Self::default_table(),
            Some(b) => b,
        };
        match Self::parse(bytes) {
            Ok(table) => table,
            Err(reason) => {
                error!(
                    "clean:folders section is not usable ({}): every file call will fail",
                    reason
                );
                Self::empty()
            }
        }
    }

    fn parse(bytes: &[u8]) -> Result<Self, String> {
        let raw: RawSection =
            serde_json::from_slice(bytes).map_err(|e| format!("invalid JSON: {}", e))?;
        if raw.version != SUPPORTED_VERSION {
            return Err(format!("unsupported version {}", raw.version));
        }
        let mut folders: Vec<Folder> = Vec::with_capacity(raw.folders.len());
        for f in raw.folders {
            if !is_valid_folder_name(&f.name) {
                return Err(format!("folder name {:?} is not one lowercase word", f.name));
            }
            if f.path.is_empty() {
                return Err(format!("folder {} has an empty path", f.name));
            }
            if folders.iter().any(|existing| existing.name == f.name) {
                return Err(format!("folder {} is listed twice", f.name));
            }
            folders.push(Folder {
                name: f.name,
                path: f.path,
                read_only: f.read_only,
            });
        }
        Ok(Self { folders })
    }

    /// The folder called `name`, if the table has it.
    pub fn get(&self, name: &str) -> Option<&Folder> {
        self.folders.iter().find(|f| f.name == name)
    }

    /// True when no folder is available (every file call fails).
    pub fn is_empty(&self) -> bool {
        self.folders.is_empty()
    }

    /// Where `folder` lives on disk (see the module docs for the order).
    pub fn location(folder: &Folder) -> PathBuf {
        let env_name = format!("CLEAN_FOLDER_{}", folder.name.to_ascii_uppercase());
        if let Some(v) = std::env::var_os(&env_name).filter(|v| !v.is_empty()) {
            return PathBuf::from(v);
        }
        if folder.name == DEFAULT_FOLDER_NAME {
            if let Some(v) = [STORAGE_ROOT_ENV, LEGACY_STORAGE_ROOT_ENV]
                .iter()
                .find_map(|n| std::env::var_os(n).filter(|v| !v.is_empty()))
            {
                return PathBuf::from(v);
            }
        }
        let relative = PathBuf::from(&folder.path);
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(relative),
            Err(_) => relative,
        }
    }
}

impl Default for FolderTable {
    fn default() -> Self {
        Self::default_table()
    }
}

/// Shared default table, for states that carry none of their own.
pub fn default_folder_table() -> &'static FolderTable {
    static DEFAULT: OnceLock<FolderTable> = OnceLock::new();
    DEFAULT.get_or_init(FolderTable::default_table)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_section_gives_the_default_data_folder() {
        let t = FolderTable::from_section(None);
        let data = t.get("data").expect("data folder");
        assert_eq!(data.path, "data");
        assert!(!data.read_only);
        assert!(t.get("uploads").is_none());
    }

    #[test]
    fn section_lists_the_folders_and_replaces_the_default() {
        let json = br#"{"version":1,"folders":[
            {"name":"uploads","path":"data/uploads","readOnly":false},
            {"name":"config","path":"config","readOnly":true}]}"#;
        let t = FolderTable::from_section(Some(json));
        assert!(!t.get("uploads").unwrap().read_only);
        assert!(t.get("config").unwrap().read_only);
        assert!(t.get("data").is_none(), "data is only there if listed");
    }

    #[test]
    fn malformed_sections_fail_closed() {
        for bad in [
            &b"not json"[..],
            br#"{"version":2,"folders":[]}"#,
            br#"{"folders":[]}"#,
            br#"{"version":1,"folders":[{"name":"Up","path":"x"}]}"#,
            br#"{"version":1,"folders":[{"name":"a b","path":"x"}]}"#,
            br#"{"version":1,"folders":[{"name":"a","path":""}]}"#,
            br#"{"version":1,"folders":[{"name":"a","path":"x"},{"name":"a","path":"y"}]}"#,
            b"",
        ] {
            let t = FolderTable::from_section(Some(bad));
            assert!(t.is_empty(), "{:?} must give the empty table", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn an_explicit_empty_list_is_an_empty_table() {
        let t = FolderTable::from_section(Some(br#"{"version":1,"folders":[]}"#));
        assert!(t.is_empty());
    }
}
