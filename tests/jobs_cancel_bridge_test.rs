//! `_job_cancel` / `_job_status` through the server linker.
//!
//! Issue #16: `queue.cancel` is declared `boolean` by frame.jobs, so the
//! bridge answers 1 when it cancelled and 0 otherwise.
//! Issue #17: without SQLite a cancelled job's status reads `cancelled`.

use clean_server::bridge::create_linker;
use clean_server::router::Router;
use clean_server::wasm::WasmState;
use std::sync::Arc;
use wasmtime::{Engine, Module, Store, TypedFunc};

const WAT: &str = r#"
(module
  ;; Updated: convergence decision 2.9 — maxAttempts, delay, timeout are i64
  (import "env" "_job_register"
    (func $register (param i32 i32 i32 i32 i64 i32 i32 i64 i64 i32 i32)))
  (import "env" "_job_enqueue" (func $enqueue (param i32 i32 i32 i32) (result i32)))
  (import "env" "_job_cancel" (func $cancel (param i32 i32) (result i32)))
  (import "env" "_job_status" (func $status (param i32 i32) (result i32)))
  (memory (export "memory") 4)
  (global $heap (mut i32) (i32.const 4096))
  (func (export "malloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (local.get $size)))
    (local.get $ptr))
  (data (i32.const 100) "mail")
  (data (i32.const 200) "{}")
  (data (i32.const 300) "fixed")
  (data (i32.const 400) "default")
  (data (i32.const 500) "mail_handler")
  ;; Register `mail` and enqueue one run; returns the LP job id.
  (func (export "setup") (result i32)
    (call $register (i32.const 100) (i32.const 4) (i32.const 500) (i32.const 12)
      (i64.const 1) (i32.const 300) (i32.const 5) (i64.const 0) (i64.const 0)
      (i32.const 400) (i32.const 7))
    (call $enqueue (i32.const 100) (i32.const 4) (i32.const 200) (i32.const 2)))
  (func (export "cancel") (param i32 i32) (result i32)
    (call $cancel (local.get 0) (local.get 1)))
  (func (export "status") (param i32 i32) (result i32)
    (call $status (local.get 0) (local.get 1))))
"#;

#[tokio::test(flavor = "multi_thread")]
async fn cancel_returns_true_once_and_status_reads_cancelled() {
    let engine = Engine::default();
    let linker = create_linker(&engine).expect("linker");
    let module = Module::new(&engine, WAT).expect("module");
    let mut store = Store::new(&engine, WasmState::new(Arc::new(Router::new())));
    let instance = linker.instantiate(&mut store, &module).expect("instance");

    let setup: TypedFunc<(), i32> = instance.get_typed_func(&mut store, "setup").unwrap();
    let cancel: TypedFunc<(i32, i32), i32> = instance.get_typed_func(&mut store, "cancel").unwrap();
    let status: TypedFunc<(i32, i32), i32> = instance.get_typed_func(&mut store, "status").unwrap();

    let id_ptr = setup.call(&mut store, ()).expect("setup");
    let memory = instance.get_memory(&mut store, "memory").unwrap();
    let id_len = u32::from_le_bytes(
        memory.data(&store)[id_ptr as usize..id_ptr as usize + 4]
            .try_into()
            .unwrap(),
    ) as i32;
    assert!(id_len > 0, "enqueue must return a job id");

    assert_eq!(
        cancel.call(&mut store, (id_ptr + 4, id_len)).unwrap(),
        1,
        "first cancel of a pending job cancels it"
    );
    assert_eq!(
        cancel.call(&mut store, (id_ptr + 4, id_len)).unwrap(),
        0,
        "a cancelled job cannot be cancelled again"
    );

    let status_ptr = status.call(&mut store, (id_ptr + 4, id_len)).unwrap();
    let text = {
        let data = memory.data(&store);
        let p = status_ptr as usize;
        let len = u32::from_le_bytes(data[p..p + 4].try_into().unwrap()) as usize;
        String::from_utf8(data[p + 4..p + 4 + len].to_vec()).unwrap()
    };
    assert_eq!(text, "cancelled");

    let unknown = b"00000000-0000-0000-0000-000000000000";
    memory.data_mut(&mut store)[2000..2000 + unknown.len()].copy_from_slice(unknown);
    assert_eq!(
        cancel
            .call(&mut store, (2000, unknown.len() as i32))
            .unwrap(),
        0,
        "an unknown id is not cancelled"
    );
}
