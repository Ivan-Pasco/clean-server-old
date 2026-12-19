//! Folder functions through the real server linker (decision 06, command-line
//! programs): `file_list_dir` answers sorted names, `file_is_directory` says
//! -1 for a refused path, `file_size` answers sizes past 2 GB.
//!
//! The folder table is installed on the state and the `data` folder is moved
//! into a temp folder with `CLEAN_FOLDER_DATA`.

use clean_server::bridge::create_linker;
use clean_server::router::Router;
use clean_server::wasm::WasmState;
use host_bridge::{Folder, FolderTable};
use std::sync::Arc;
use wasmtime::{Engine, Instance, Memory, Module, Store};

const WAT: &str = r#"
(module
  (import "env" "file_list_dir" (func $list (param i32 i32) (result i32)))
  (import "env" "file_is_directory" (func $isdir (param i32 i32) (result i32)))
  (import "env" "file_size" (func $size (param i32 i32) (result i64)))
  (import "env" "file_last_error" (func $last (result i32)))
  (memory (export "memory") 4)
  (global $heap (mut i32) (i32.const 16384))
  (func (export "malloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (local.get $size)))
    (local.get $ptr))
  (func (export "list") (param i32 i32) (result i32) (call $list (local.get 0) (local.get 1)))
  (func (export "isdir") (param i32 i32) (result i32) (call $isdir (local.get 0) (local.get 1)))
  (func (export "size") (param i32 i32) (result i64) (call $size (local.get 0) (local.get 1)))
  (func (export "last") (result i32) (call $last)))
"#;

struct Rig {
    store: Store<WasmState>,
    instance: Instance,
    memory: Memory,
    _data: tempfile::TempDir,
    data: std::path::PathBuf,
}

impl Rig {
    /// The only test in this binary, so the environment is ours.
    fn new() -> Self {
        let data = tempfile::tempdir().unwrap();
        // SAFETY: a single test runs in this binary; nothing reads the
        // environment concurrently.
        unsafe {
            std::env::set_var("CLEAN_FOLDER_DATA", data.path());
        }
        let engine = Engine::default();
        let linker = create_linker(&engine).expect("linker");
        let module = Module::new(&engine, WAT).expect("module");
        let mut state = WasmState::new(Arc::new(Router::new()));
        state.folders = Arc::new(FolderTable::from_folders(vec![Folder {
            name: "data".into(),
            path: "data".into(),
            read_only: false,
        }]));
        let mut store = Store::new(&engine, state);
        let instance = linker.instantiate(&mut store, &module).expect("instance");
        let memory = instance.get_memory(&mut store, "memory").unwrap();
        Rig {
            store,
            instance,
            memory,
            data: data.path().canonicalize().unwrap(),
            _data: data,
        }
    }

    fn put(&mut self, path: &str) -> (i32, i32) {
        let bytes = path.as_bytes();
        self.memory.data_mut(&mut self.store)[16..16 + bytes.len()].copy_from_slice(bytes);
        (16, bytes.len() as i32)
    }

    fn lp(&mut self, ptr: i32) -> String {
        let mem = self.memory.data(&self.store);
        let p = ptr as usize;
        let len = u32::from_le_bytes(mem[p..p + 4].try_into().unwrap()) as usize;
        String::from_utf8(mem[p + 4..p + 4 + len].to_vec()).unwrap()
    }

    fn list(&mut self, path: &str) -> String {
        let args = self.put(path);
        let ptr = self
            .instance
            .get_typed_func::<(i32, i32), i32>(&mut self.store, "list")
            .unwrap()
            .call(&mut self.store, args)
            .unwrap();
        self.lp(ptr)
    }

    fn isdir(&mut self, path: &str) -> i32 {
        let args = self.put(path);
        self.instance
            .get_typed_func::<(i32, i32), i32>(&mut self.store, "isdir")
            .unwrap()
            .call(&mut self.store, args)
            .unwrap()
    }

    fn size(&mut self, path: &str) -> i64 {
        let args = self.put(path);
        self.instance
            .get_typed_func::<(i32, i32), i64>(&mut self.store, "size")
            .unwrap()
            .call(&mut self.store, args)
            .unwrap()
    }

    fn last(&mut self) -> String {
        let ptr = self
            .instance
            .get_typed_func::<(), i32>(&mut self.store, "last")
            .unwrap()
            .call(&mut self.store, ())
            .unwrap();
        self.lp(ptr)
    }
}

#[test]
fn folder_functions() {
    let mut rig = Rig::new();

    // file_list_dir: names sorted by byte order, whatever order the disk gives
    // (no two names differing only in case: macOS disks treat them as one)
    for name in ["zeta.md", "Beta.md", "alpha", "10.md", "2.md"] {
        std::fs::write(rig.data.join(name), "x").unwrap();
    }
    std::fs::remove_file(rig.data.join("alpha")).unwrap();
    std::fs::create_dir(rig.data.join("alpha")).unwrap();
    assert_eq!(
        rig.list("data"),
        r#"["10.md","2.md","Beta.md","alpha","zeta.md"]"#
    );
    assert_eq!(rig.last(), "");
    assert_eq!(rig.list("data/alpha"), "[]");
    assert_eq!(rig.last(), "", "an empty folder is not a failure");
    assert_eq!(rig.list("secrets"), "[]");
    assert_eq!(rig.last(), "not inside a named folder");

    // file_is_directory: 1 folder, 0 file or missing, -1 refused
    assert_eq!(rig.isdir("data/alpha"), 1);
    assert_eq!(rig.isdir("data"), 1);
    assert_eq!(rig.isdir("data/zeta.md"), 0);
    assert_eq!(rig.isdir("data/missing"), 0);
    assert_eq!(rig.last(), "");
    assert_eq!(rig.isdir("data/../.."), -1);
    assert_eq!(rig.last(), "not inside a named folder");
    assert_eq!(rig.isdir("/etc"), -1);

    // file_size: an i64, so a file past 2 GB keeps its size (sparse file)
    let big = std::fs::File::create(rig.data.join("big.bin")).unwrap();
    big.set_len(3 * 1024 * 1024 * 1024).unwrap();
    drop(big);
    assert_eq!(rig.size("data/big.bin"), 3 * 1024 * 1024 * 1024);
    assert_eq!(rig.size("data/zeta.md"), 1);
    assert_eq!(rig.size("data/missing"), -1);
    assert_eq!(rig.last(), "no file");
}
