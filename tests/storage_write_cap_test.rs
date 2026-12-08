//! STORAGE-H003 (issue #14): `_fs_write_bytes` (`storage.write`) refuses a
//! write larger than the per-call cap with error code 7 (tooLarge, decision STO-07) and writes nothing.
//! The cap is 200 MB unless `FRAME_STORAGE_MAX_WRITE_MB` sets another one;
//! this test sets 1 MB so it does not need 200 MB of WASM memory.
//!
//! This file holds a single test because it sets process environment
//! variables.

use clean_server::bridge::create_linker;
use clean_server::router::Router;
use clean_server::wasm::WasmState;
use std::sync::Arc;
use wasmtime::{Engine, Module, Store, TypedFunc};

const WAT: &str = r#"
(module
  (import "env" "_fs_write_bytes" (func $write (param i32 i32 i32) (result i32)))
  (memory (export "memory") 64)
  (global (export "__heap_ptr") (mut i32) (i32.const 1024))
  (data (i32.const 16) "big.bin")
  (data (i32.const 32) "small.bin")
  (func (export "write") (param i32 i32 i32) (result i32)
    (call $write (local.get 0) (local.get 1) (local.get 2))))
"#;

#[test]
fn writes_over_the_cap_are_refused_with_code_7() {
    let root = tempfile::tempdir().expect("tempdir");
    // SAFETY: the only test in this binary; nothing reads the environment
    // concurrently.
    unsafe {
        std::env::set_var("FRAME_STORAGE_ROOT", root.path());
        std::env::set_var("FRAME_STORAGE_MAX_WRITE_MB", "1");
    }

    let engine = Engine::default();
    let linker = create_linker(&engine).expect("linker");
    let module = Module::new(&engine, WAT).expect("module");
    let mut store = Store::new(&engine, WasmState::new(Arc::new(Router::new())));
    let instance = linker.instantiate(&mut store, &module).expect("instance");
    let write: TypedFunc<(i32, i32, i32), i32> =
        instance.get_typed_func(&mut store, "write").unwrap();
    let memory = instance.get_memory(&mut store, "memory").unwrap();

    // [4-byte LE length][bytes] buffers at 64 KiB: 1 MiB + 1 byte, then 10 bytes.
    let buf = 65536usize;
    let over = 1024 * 1024 + 1;
    memory.data_mut(&mut store)[buf..buf + 4].copy_from_slice(&(over as u32).to_le_bytes());
    // Updated: convergence decision lib-storage STO-04 — paths are relative to
    // the root (absolute paths are refused).
    let big_path = root.path().join("big.bin");
    let big = "big.bin".to_string();
    let small_path = root.path().join("small.bin");
    let small = "small.bin".to_string();
    let path_at = 2048usize;
    memory.data_mut(&mut store)[path_at..path_at + big.len()].copy_from_slice(big.as_bytes());

    let code = write
        .call(&mut store, (path_at as i32, big.len() as i32, buf as i32))
        .expect("must not trap");
    // Updated: convergence decision lib-storage STO-07 — own code 7 (was 5).
    assert_eq!(code, 7, "a write over the cap returns code 7");
    assert!(!big_path.exists(), "nothing is written");

    memory.data_mut(&mut store)[buf..buf + 4].copy_from_slice(&10u32.to_le_bytes());
    memory.data_mut(&mut store)[path_at..path_at + small.len()].copy_from_slice(small.as_bytes());
    let code = write
        .call(&mut store, (path_at as i32, small.len() as i32, buf as i32))
        .expect("must not trap");
    assert_eq!(code, 0, "a write under the cap succeeds");
    assert_eq!(std::fs::read(&small_path).unwrap().len(), 10);
}
