//! Named folders through the real server linker (decision 05, file access).
//!
//! Every `file_*` path is `<folder>/<rest>`; the folders come from the module's
//! `clean:folders` section. Here the table is installed on the state and the
//! folders are moved into temp folders with `CLEAN_FOLDER_<NAME>`.

use clean_server::bridge::create_linker;
use clean_server::router::Router;
use clean_server::wasm::WasmState;
use host_bridge::{Folder, FolderTable};
use std::sync::Arc;
use wasmtime::{Engine, Instance, Memory, Module, Store};

const WAT: &str = r#"
(module
  (import "env" "file_read" (func $read (param i32 i32 i32) (result i32)))
  (import "env" "file_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "env" "file_append" (func $append (param i32 i32 i32 i32) (result i32)))
  (import "env" "file_exists" (func $exists (param i32 i32) (result i32)))
  (import "env" "file_delete" (func $delete (param i32 i32) (result i32)))
  (import "env" "file_read_bytes" (func $rbytes (param i32 i32) (result i32)))
  (import "env" "file_write_bytes" (func $wbytes (param i32 i32 i32) (result i32)))
  (import "env" "file_last_error" (func $last (result i32)))
  (import "env" "_fs_write_bytes" (func $fswrite (param i32 i32 i32) (result i32)))
  (memory (export "memory") 4)
  (global $heap (mut i32) (i32.const 16384))
  (func (export "malloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (local.get $size)))
    (local.get $ptr))
  (func (export "read") (param i32 i32) (result i32) (call $read (local.get 0) (local.get 1) (i32.const 0)))
  (func (export "write") (param i32 i32 i32 i32) (result i32) (call $write (local.get 0) (local.get 1) (local.get 2) (local.get 3)))
  (func (export "append") (param i32 i32 i32 i32) (result i32) (call $append (local.get 0) (local.get 1) (local.get 2) (local.get 3)))
  (func (export "exists") (param i32 i32) (result i32) (call $exists (local.get 0) (local.get 1)))
  (func (export "delete") (param i32 i32) (result i32) (call $delete (local.get 0) (local.get 1)))
  (func (export "rbytes") (param i32 i32) (result i32) (call $rbytes (local.get 0) (local.get 1)))
  (func (export "wbytes") (param i32 i32 i32) (result i32) (call $wbytes (local.get 0) (local.get 1) (local.get 2)))
  (func (export "fswrite") (param i32 i32 i32) (result i32) (call $fswrite (local.get 0) (local.get 1) (local.get 2)))
  (func (export "last") (result i32) (call $last)))
"#;

struct Rig {
    store: Store<WasmState>,
    instance: Instance,
    memory: Memory,
    _uploads: tempfile::TempDir,
    _config: tempfile::TempDir,
    _data: tempfile::TempDir,
    uploads: std::path::PathBuf,
    config: std::path::PathBuf,
    data: std::path::PathBuf,
}

fn folder(name: &str, path: &str, read_only: bool) -> Folder {
    Folder {
        name: name.into(),
        path: path.into(),
        read_only,
    }
}

impl Rig {
    /// The only test in this binary, so the environment is ours.
    fn new() -> Self {
        let uploads = tempfile::tempdir().unwrap();
        let config = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        // SAFETY: a single test runs in this binary; nothing reads the
        // environment concurrently.
        unsafe {
            std::env::set_var("CLEAN_FOLDER_UPLOADS", uploads.path());
            std::env::set_var("CLEAN_FOLDER_CONFIG", config.path());
            std::env::set_var("CLEAN_FOLDER_DATA", data.path());
        }
        let engine = Engine::default();
        let linker = create_linker(&engine).expect("linker");
        let module = Module::new(&engine, WAT).expect("module");
        let mut state = WasmState::new(Arc::new(Router::new()));
        state.folders = Arc::new(FolderTable::from_folders(vec![
            folder("uploads", "data/uploads", false),
            folder("config", "config", true),
            folder("data", "data", false),
        ]));
        let mut store = Store::new(&engine, state);
        let instance = linker.instantiate(&mut store, &module).expect("instance");
        let memory = instance.get_memory(&mut store, "memory").unwrap();
        Rig {
            store,
            instance,
            memory,
            uploads: uploads.path().canonicalize().unwrap(),
            config: config.path().canonicalize().unwrap(),
            data: data.path().canonicalize().unwrap(),
            _uploads: uploads,
            _config: config,
            _data: data,
        }
    }

    fn put(&mut self, at: usize, bytes: &[u8]) -> (i32, i32) {
        self.memory.data_mut(&mut self.store)[at..at + bytes.len()].copy_from_slice(bytes);
        (at as i32, bytes.len() as i32)
    }

    fn call2(&mut self, name: &str, path: &str) -> i32 {
        let (p, l) = self.put(16, path.as_bytes());
        self.instance
            .get_typed_func::<(i32, i32), i32>(&mut self.store, name)
            .unwrap()
            .call(&mut self.store, (p, l))
            .unwrap()
    }

    fn call4(&mut self, name: &str, path: &str, content: &str) -> i32 {
        let (p, l) = self.put(16, path.as_bytes());
        let (c, cl) = self.put(2048, content.as_bytes());
        self.instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(&mut self.store, name)
            .unwrap()
            .call(&mut self.store, (p, l, c, cl))
            .unwrap()
    }

    fn read(&mut self, path: &str) -> Option<String> {
        let (p, l) = self.put(16, path.as_bytes());
        let ptr = self
            .instance
            .get_typed_func::<(i32, i32), i32>(&mut self.store, "read")
            .unwrap()
            .call(&mut self.store, (p, l))
            .unwrap();
        if ptr == 0 {
            None
        } else {
            Some(String::from_utf8(self.lp(ptr)).unwrap())
        }
    }

    fn lp(&mut self, ptr: i32) -> Vec<u8> {
        let d = self.memory.data(&self.store);
        let n = u32::from_le_bytes(d[ptr as usize..ptr as usize + 4].try_into().unwrap()) as usize;
        d[ptr as usize + 4..ptr as usize + 4 + n].to_vec()
    }

    fn last_error(&mut self) -> String {
        let ptr = self
            .instance
            .get_typed_func::<(), i32>(&mut self.store, "last")
            .unwrap()
            .call(&mut self.store, ())
            .unwrap();
        String::from_utf8(self.lp(ptr)).unwrap()
    }

    fn write_bytes(&mut self, name: &str, path: &str, bytes: &[u8]) -> i32 {
        let (p, l) = self.put(16, path.as_bytes());
        let mut buf = (bytes.len() as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(bytes);
        let (b, _) = self.put(4096, &buf);
        self.instance
            .get_typed_func::<(i32, i32, i32), i32>(&mut self.store, name)
            .unwrap()
            .call(&mut self.store, (p, l, b))
            .unwrap()
    }

    fn read_bytes(&mut self, path: &str) -> Vec<u8> {
        let (p, l) = self.put(16, path.as_bytes());
        let ptr = self
            .instance
            .get_typed_func::<(i32, i32), i32>(&mut self.store, "rbytes")
            .unwrap()
            .call(&mut self.store, (p, l))
            .unwrap();
        self.lp(ptr)
    }
}

#[test]
fn file_calls_stay_inside_their_named_folders() {
    let mut r = Rig::new();

    // Write, read, append, exists, delete inside a writable folder.
    assert_eq!(r.call4("write", "uploads/a/hello.txt", "hi"), 1);
    assert_eq!(r.last_error(), "");
    assert_eq!(
        std::fs::read_to_string(r.uploads.join("a/hello.txt")).unwrap(),
        "hi"
    );
    assert_eq!(r.call4("append", "uploads/a/hello.txt", "!"), 1);
    assert_eq!(r.read("uploads/a/hello.txt").as_deref(), Some("hi!"));
    assert_eq!(r.call2("exists", "uploads/a/hello.txt"), 1);
    assert_eq!(r.call2("exists", "uploads/a/nope.txt"), 0);
    assert_eq!(r.last_error(), "");
    assert_eq!(r.call2("delete", "uploads/a/hello.txt"), 1);
    assert_eq!(r.call2("exists", "uploads/a/hello.txt"), 0);

    // Missing file: read fails with `no file`.
    assert_eq!(r.read("uploads/missing.txt"), None);
    assert_eq!(r.last_error(), "no file");

    // Not inside a named folder: unknown name, `..`, absolute.
    for p in [
        "photos/a.txt",
        "../../.env",
        "uploads/../config/x",
        "/etc/passwd",
    ] {
        assert_eq!(r.read(p), None, "{}", p);
        assert_eq!(r.last_error(), "not inside a named folder", "{}", p);
        assert_eq!(r.call4("write", p, "x"), 0, "{}", p);
        assert_eq!(r.last_error(), "not inside a named folder", "{}", p);
        assert_eq!(r.call2("exists", p), -1, "{}", p);
        assert_eq!(r.last_error(), "not inside a named folder", "{}", p);
        assert_eq!(r.call2("delete", p), 0, "{}", p);
    }
    assert_eq!(r.call2("exists", "uploads/bad\0name"), -1);
    assert_eq!(r.last_error(), "invalid path");

    // Read-only folder: reads work; write, append, delete, writeBytes are refused.
    std::fs::write(r.config.join("x.txt"), "keep").unwrap();
    assert_eq!(r.read("config/x.txt").as_deref(), Some("keep"));
    assert_eq!(r.call4("write", "config/x.txt", "no"), 0);
    assert_eq!(r.last_error(), "folder config is read-only");
    assert_eq!(r.call4("append", "config/x.txt", "no"), 0);
    assert_eq!(r.last_error(), "folder config is read-only");
    assert_eq!(r.call2("delete", "config/x.txt"), 0);
    assert_eq!(r.last_error(), "folder config is read-only");
    assert_eq!(r.write_bytes("wbytes", "config/y.bin", b"no"), 1);
    assert_eq!(r.last_error(), "folder config is read-only");
    assert_eq!(
        std::fs::read_to_string(r.config.join("x.txt")).unwrap(),
        "keep"
    );
    assert!(!r.config.join("y.bin").exists());

    // Not text.
    std::fs::write(r.uploads.join("bin.dat"), [0xffu8, 0xfe]).unwrap();
    assert_eq!(r.read("uploads/bin.dat"), None);
    assert_eq!(r.last_error(), "not text");

    // Symlink escape.
    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("s.txt"), "secret").unwrap();
        std::os::unix::fs::symlink(outside.path(), r.uploads.join("link")).unwrap();
        assert_eq!(r.read("uploads/link/s.txt"), None);
        assert_eq!(r.last_error(), "not inside a named folder");
    }

    // Bytes round trip, with NUL and high bytes.
    let payload = [0u8, 1, 0xff, 0x80, 0];
    assert_eq!(r.write_bytes("wbytes", "uploads/b/p.bin", &payload), 0);
    assert_eq!(r.last_error(), "");
    assert_eq!(r.read_bytes("uploads/b/p.bin"), payload);
    assert!(r.read_bytes("uploads/b/none.bin").is_empty());
    assert_eq!(r.last_error(), "no file");
    assert_eq!(r.write_bytes("wbytes", "nowhere/p.bin", b"x"), 3);
    assert_eq!(r.last_error(), "not inside a named folder");

    // `_fs_*` still works, inside the `data` folder.
    assert_eq!(r.write_bytes("fswrite", "artifacts/z.bin", b"zz"), 0);
    assert_eq!(
        std::fs::read(r.data.join("artifacts/z.bin")).unwrap(),
        b"zz"
    );
}
