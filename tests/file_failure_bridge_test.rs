//! `file_read` / `file_delete` failure results through the real server
//! linker (decisions ERR-13, STD-24, STD-25,
//! foundation/convergence/gaps/errors.md and gaps/stdlib-core.md).
//!
//! - `file_read` returns the null pointer 0 on any failure, so the compiled
//!   code raises it; an existing empty file still reads as a real "".
//! - `file_delete` of a path where no file exists does nothing and returns 1.

use clean_server::bridge::create_linker;
use clean_server::router::Router;
use clean_server::wasm::WasmState;
use std::sync::Arc;
use wasmtime::{Engine, Instance, Module, Store};

// Fixed: decision 05 — file paths are `<folder>/<rest>`, so these tests use the
// default `data` folder, moved into a temp folder with CLEAN_FOLDER_DATA.
fn data_dir() -> &'static std::path::Path {
    static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let d = tempfile::tempdir().unwrap();
        // SAFETY: set once before any file call runs in this test binary.
        unsafe { std::env::set_var("CLEAN_FOLDER_DATA", d.path()) };
        d
    })
    .path()
}

const WAT: &str = r#"
(module
  (import "env" "file_read" (func $read (param i32 i32 i32) (result i32)))
  (import "env" "file_delete" (func $delete (param i32 i32) (result i32)))
  (memory (export "memory") 4)
  (global $heap (mut i32) (i32.const 8192))
  (func (export "malloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (local.get $size)))
    (local.get $ptr))
  (func (export "read") (param i32 i32) (result i32)
    (call $read (local.get 0) (local.get 1) (i32.const 0)))
  (func (export "delete") (param i32 i32) (result i32)
    (call $delete (local.get 0) (local.get 1))))
"#;

fn setup() -> (Store<WasmState>, Instance) {
    let engine = Engine::default();
    let linker = create_linker(&engine).expect("linker");
    let module = Module::new(&engine, WAT).expect("module");
    let mut store = Store::new(&engine, WasmState::new(Arc::new(Router::new())));
    let instance = linker.instantiate(&mut store, &module).expect("instance");
    (store, instance)
}

/// Call `name(path)` with the path placed at offset 16.
fn call(store: &mut Store<WasmState>, instance: &Instance, name: &str, path: &[u8]) -> i32 {
    let memory = instance.get_memory(&mut *store, "memory").unwrap();
    memory.data_mut(&mut *store)[16..16 + path.len()].copy_from_slice(path);
    instance
        .get_typed_func::<(i32, i32), i32>(&mut *store, name)
        .unwrap()
        .call(&mut *store, (16, path.len() as i32))
        .expect("must not trap")
}

fn lp_len(store: &mut Store<WasmState>, instance: &Instance, ptr: i32) -> u32 {
    let memory = instance.get_memory(&mut *store, "memory").unwrap();
    let d = memory.data(&*store);
    u32::from_le_bytes(d[ptr as usize..ptr as usize + 4].try_into().unwrap())
}

#[test]
fn file_read_failures_return_the_null_pointer() {
    let dir = data_dir();
    let (mut store, instance) = setup();

    let missing = dir.join("missing.txt");
    let p = b"data/missing.txt";
    let _ = &missing;
    assert_eq!(call(&mut store, &instance, "read", p), 0, "missing file");

    let binary = dir.join("bin.dat");
    std::fs::write(&binary, [0xffu8, 0xfe]).unwrap();
    let p = b"data/bin.dat";
    assert_eq!(call(&mut store, &instance, "read", p), 0, "not UTF-8");

    std::fs::create_dir_all(dir.join("readdir")).unwrap();
    let p = b"data/readdir";
    assert_eq!(call(&mut store, &instance, "read", p), 0, "a directory");

    // A path that is not UTF-8 cannot be read from memory.
    assert_eq!(
        call(&mut store, &instance, "read", b"\xff\xfe"),
        0,
        "bad path"
    );
}

#[test]
fn file_read_of_an_empty_file_is_an_empty_string() {
    let dir = data_dir();
    let (mut store, instance) = setup();
    let empty = dir.join("empty.txt");
    std::fs::write(&empty, "").unwrap();
    let ptr = call(
        &mut store,
        &instance,
        "read",
        b"data/empty.txt",
    );
    assert!(ptr > 0, "an existing empty file is not a failure");
    assert_eq!(lp_len(&mut store, &instance, ptr), 0);

    let full = dir.join("full.txt");
    std::fs::write(&full, "abc").unwrap();
    let ptr = call(
        &mut store,
        &instance,
        "read",
        b"data/full.txt",
    );
    assert!(ptr > 0);
    assert_eq!(lp_len(&mut store, &instance, ptr), 3);
}

#[test]
fn file_delete_of_a_missing_file_succeeds() {
    let dir = data_dir();
    let (mut store, instance) = setup();
    let missing = dir.join("missing.txt");
    let _ = &missing;
    let p = b"data/missing.txt";
    assert_eq!(call(&mut store, &instance, "delete", p), 1);

    let f = dir.join("f.txt");
    std::fs::write(&f, "x").unwrap();
    assert_eq!(
        call(
            &mut store,
            &instance,
            "delete",
            b"data/f.txt"
        ),
        1
    );
    assert!(!f.exists());

    // Not a file (a directory): a real failure.
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    let p = b"data/sub";
    assert_eq!(call(&mut store, &instance, "delete", p), 0);
}
