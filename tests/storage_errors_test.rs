//! Storage library failures are raisable (convergence decisions STO-02, 04,
//! 06..09): every `_fs_*` bridge records its failure for `_fs_last_error`,
//! which returns `<case>: <detail>` or "" when the call succeeded.
//!
//! This file holds a single test because it sets process environment
//! variables.

use clean_server::bridge::create_linker;
use clean_server::router::Router;
use clean_server::wasm::WasmState;
use std::sync::Arc;
use wasmtime::{Engine, Memory, Module, Store, TypedFunc};

const WAT: &str = r#"
(module
  (import "env" "_fs_write_bytes" (func $write (param i32 i32 i32) (result i32)))
  (import "env" "_fs_read_bytes" (func $read (param i32 i32) (result i32)))
  (import "env" "_fs_exists" (func $exists (param i32 i32) (result i32)))
  (import "env" "_fs_delete" (func $delete (param i32 i32) (result i32)))
  (import "env" "_fs_last_error" (func $last (result i32)))
  (memory (export "memory") 64)
  (global (export "__heap_ptr") (mut i32) (i32.const 2000000))
  (func (export "malloc") (param $n i32) (result i32)
    (local $p i32)
    (local.set $p (global.get 0))
    (global.set 0 (i32.and (i32.add (i32.add (local.get $p) (local.get $n)) (i32.const 7)) (i32.const -8)))
    (local.get $p))
  (func (export "write") (param i32 i32 i32) (result i32)
    (call $write (local.get 0) (local.get 1) (local.get 2)))
  (func (export "read") (param i32 i32) (result i32)
    (call $read (local.get 0) (local.get 1)))
  (func (export "exists") (param i32 i32) (result i32)
    (call $exists (local.get 0) (local.get 1)))
  (func (export "delete") (param i32 i32) (result i32)
    (call $delete (local.get 0) (local.get 1)))
  (func (export "last") (result i32) (call $last)))
"#;

struct Rig {
    store: Store<WasmState>,
    memory: Memory,
    write: TypedFunc<(i32, i32, i32), i32>,
    read: TypedFunc<(i32, i32), i32>,
    exists: TypedFunc<(i32, i32), i32>,
    delete: TypedFunc<(i32, i32), i32>,
    last: TypedFunc<(), i32>,
}

const PATH_AT: usize = 2048;
const BUF_AT: usize = 65536;

impl Rig {
    fn new() -> Self {
        let engine = Engine::default();
        let linker = create_linker(&engine).expect("linker");
        let module = Module::new(&engine, WAT).expect("module");
        let mut store = Store::new(&engine, WasmState::new(Arc::new(Router::new())));
        let instance = linker.instantiate(&mut store, &module).expect("instance");
        Rig {
            memory: instance.get_memory(&mut store, "memory").unwrap(),
            write: instance.get_typed_func(&mut store, "write").unwrap(),
            read: instance.get_typed_func(&mut store, "read").unwrap(),
            exists: instance.get_typed_func(&mut store, "exists").unwrap(),
            delete: instance.get_typed_func(&mut store, "delete").unwrap(),
            last: instance.get_typed_func(&mut store, "last").unwrap(),
            store,
        }
    }

    fn put_path(&mut self, path: &str) -> (i32, i32) {
        self.memory.data_mut(&mut self.store)[PATH_AT..PATH_AT + path.len()]
            .copy_from_slice(path.as_bytes());
        (PATH_AT as i32, path.len() as i32)
    }

    fn do_write(&mut self, path: &str, bytes: &[u8]) -> i32 {
        let (p, l) = self.put_path(path);
        let d = self.memory.data_mut(&mut self.store);
        d[BUF_AT..BUF_AT + 4].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        d[BUF_AT + 4..BUF_AT + 4 + bytes.len()].copy_from_slice(bytes);
        self.write
            .call(&mut self.store, (p, l, BUF_AT as i32))
            .expect("write must not trap")
    }

    fn do_read(&mut self, path: &str) -> Vec<u8> {
        let (p, l) = self.put_path(path);
        let ptr = self.read.call(&mut self.store, (p, l)).unwrap() as usize;
        let d = self.memory.data(&self.store);
        let n = u32::from_le_bytes(d[ptr..ptr + 4].try_into().unwrap()) as usize;
        d[ptr + 4..ptr + 4 + n].to_vec()
    }

    fn do_exists(&mut self, path: &str) -> i32 {
        let (p, l) = self.put_path(path);
        self.exists.call(&mut self.store, (p, l)).unwrap()
    }

    fn do_delete(&mut self, path: &str) -> i32 {
        let (p, l) = self.put_path(path);
        self.delete.call(&mut self.store, (p, l)).unwrap()
    }

    fn last_error(&mut self) -> String {
        let ptr = self.last.call(&mut self.store, ()).unwrap() as usize;
        let d = self.memory.data(&self.store);
        let n = u32::from_le_bytes(d[ptr..ptr + 4].try_into().unwrap()) as usize;
        String::from_utf8(d[ptr + 4..ptr + 4 + n].to_vec()).unwrap()
    }
}

#[test]
fn every_failure_is_reported_through_last_error() {
    let root = tempfile::tempdir().expect("tempdir");
    // SAFETY: the only test in this binary; nothing reads the environment
    // concurrently.
    unsafe {
        std::env::remove_var("CLEAN_FS_WRITE_ROOT");
        std::env::remove_var("FRAME_STORAGE_ROOT");
        std::env::set_var("FRAME_STORAGE_MAX_WRITE_MB", "1");
    }
    let mut rig = Rig::new();

    // Fixed: decision 05 C2/C4 — a missing root variable now means `data/` in
    // the working directory. "No root" is an app with no `data` folder (a
    // malformed `clean:folders` section, or one that does not list `data`):
    // unavailable, distinct from invalidPath (STO-06).
    rig.store.data_mut().folders = std::sync::Arc::new(host_bridge::FolderTable::empty());
    assert_eq!(rig.do_write("a.txt", b"x"), 6);
    assert_eq!(
        rig.last_error(),
        "unavailable: this app has no data folder (list one under folders:)"
    );
    assert_eq!(rig.do_exists("a.txt"), 0);
    assert!(rig.last_error().starts_with("unavailable: "));
    assert_eq!(rig.do_delete("a.txt"), 0);
    assert!(rig.last_error().starts_with("unavailable: "));
    assert!(rig.do_read("a.txt").is_empty());
    assert!(rig.last_error().starts_with("unavailable: "));

    unsafe { std::env::set_var("FRAME_STORAGE_ROOT", root.path()) };
    rig.store.data_mut().folders =
        std::sync::Arc::new(host_bridge::FolderTable::default_table());

    // Success clears the error.
    assert_eq!(rig.do_write("uploads/a.txt", b"hello"), 0);
    assert_eq!(rig.last_error(), "");
    assert_eq!(rig.do_read("uploads/a.txt"), b"hello");
    assert_eq!(rig.last_error(), "");
    assert_eq!(rig.do_exists("uploads/a.txt"), 1);
    assert_eq!(rig.last_error(), "");

    // Missing file: read is notFound; exists and delete are quiet.
    assert!(rig.do_read("uploads/none.txt").is_empty());
    assert_eq!(rig.last_error(), "notFound: no file at uploads/none.txt");
    assert_eq!(rig.do_exists("uploads/none.txt"), 0);
    assert_eq!(rig.last_error(), "");
    assert_eq!(rig.do_delete("uploads/none.txt"), 0);
    assert_eq!(rig.last_error(), "");

    // A folder at the path: read notFound; exists/delete quiet 0.
    assert!(rig.do_read("uploads").is_empty());
    assert!(rig.last_error().starts_with("notFound: "));
    assert_eq!(rig.do_exists("uploads"), 0);
    assert_eq!(rig.last_error(), "");
    assert_eq!(rig.do_delete("uploads"), 0);
    assert_eq!(rig.last_error(), "");
    assert!(root.path().join("uploads").is_dir());

    // Invalid paths, including an absolute path inside the root (STO-04).
    let inside = root.path().join("uploads/a.txt");
    for bad in ["", "/etc/x", "a/../b", inside.to_str().unwrap()] {
        assert_eq!(rig.do_write(bad, b"x"), 3, "{bad:?}");
        assert!(rig.last_error().starts_with("invalidPath: "), "{bad:?}");
        assert_eq!(rig.do_exists(bad), 0);
        assert!(rig.last_error().starts_with("invalidPath: "));
        assert_eq!(rig.do_delete(bad), 0);
        assert!(rig.last_error().starts_with("invalidPath: "));
        assert!(rig.do_read(bad).is_empty());
        assert!(rig.last_error().starts_with("invalidPath: "));
    }
    assert_eq!(
        {
            rig.do_write("/etc/x", b"x");
            rig.last_error()
        },
        "invalidPath: absolute path /etc/x (paths are relative to the storage root)"
    );

    // Over the cap: tooLarge (code 7), nothing written.
    let over = vec![0u8; 1024 * 1024 + 1];
    assert_eq!(rig.do_write("big.bin", &over), 7);
    assert!(rig.last_error().starts_with("tooLarge: "));
    assert!(!root.path().join("big.bin").exists());

    // Parent is a file: notADirectory (code 4).
    assert_eq!(rig.do_write("uploads/a.txt/child", b"x"), 4);
    assert_eq!(
        rig.last_error(),
        "notADirectory: a parent of uploads/a.txt/child is a file, not a folder"
    );

    // Delete removes the file and reports nothing.
    assert_eq!(rig.do_delete("uploads/a.txt"), 1);
    assert_eq!(rig.last_error(), "");
    assert!(!root.path().join("uploads/a.txt").exists());
}
