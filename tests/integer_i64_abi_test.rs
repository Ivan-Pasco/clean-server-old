//! 64-bit integer bridge ABI: every registry bridge whose designator is
//! `integer` takes and returns WASM `i64` (function-registry.toml, TYPE
//! EXPANSION RULES). These tests link small modules against the real server
//! linker and pass values that do not fit 32 bits.

use clean_server::bridge::create_linker;
use clean_server::router::Router;
use clean_server::wasm::WasmState;
use std::process::Command;
use std::sync::Arc;
use tempfile::TempDir;
use wasmtime::{Engine, Module, Store};

const TWO_POW_40: i64 = 1 << 40;

fn instantiate(wat: &str) -> Result<(), String> {
    let engine = Engine::default();
    let linker = create_linker(&engine).expect("linker");
    let module = Module::new(&engine, wat).expect("valid WAT");
    let mut store = Store::new(&engine, WasmState::new(Arc::new(Router::new())));
    linker
        .instantiate(&mut store, &module)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Integer stubs (frame.client `_api_*`, `_live_*`, console `_assert`,
/// frame.canvas `_canvas_*`, frame.ui `_ui_*`) accept i64 arguments and
/// return an i64; `print_integer` prints the exact 64-bit value.
#[test]
fn integer_bridges_take_and_return_i64() {
    let wat = format!(
        r#"(module
          (import "env" "print_integer" (func $print_integer (param i64)))
          (import "env" "_api_timeout" (func $api_timeout (param i64) (result i64)))
          (import "env" "_live_send" (func $live_send (param i64 i32 i32) (result i64)))
          (import "env" "_assert" (func $assert (param i64 i32 i32) (result i64)))
          (import "env" "_canvas_set_fps" (func $set_fps (param i64 i64) (result i64)))
          (import "env" "_ui_set_slot" (func $set_slot (param i32 i32 i32 i32) (result i64)))
          (import "env" "printl" (func $printl (param i32 i32)))
          (memory (export "memory") 1)
          (data (i32.const 16) "\n")
          (func $line (call $printl (i32.const 16) (i32.const 0)))
          (func (export "start")
            (call $print_integer (i64.const {big}))
            (call $line)
            (call $print_integer (i64.const 9223372036854775807))
            (call $line)
            (call $print_integer (i64.const -9223372036854775808))
            (call $line)
            (call $print_integer (call $api_timeout (i64.const {big})))
            (call $line)
            (call $print_integer (call $live_send (i64.const {big}) (i32.const 16) (i32.const 0)))
            (call $line)
            (call $print_integer (call $assert (i64.const {big}) (i32.const 16) (i32.const 0)))
            (call $line)
            (call $print_integer (call $set_fps (i64.const {big}) (i64.const {big})))
            (call $line)
            (call $print_integer (call $set_slot (i32.const 16) (i32.const 0) (i32.const 16) (i32.const 0)))
            (call $line)))"#,
        big = TWO_POW_40
    );
    let dir = TempDir::new().expect("temp dir");
    let path = dir.path().join("module.wat");
    std::fs::write(&path, wat).expect("write module");
    let out = Command::new(env!("CARGO_BIN_EXE_canary_runner"))
        .arg(&path)
        .output()
        .expect("run canary_runner");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "1099511627776\n9223372036854775807\n-9223372036854775808\n0\n0\n0\n0\n0\n"
    );
}

/// A module built for the old 32-bit `integer` ABI does not link: the
/// break is reported at instantiation, never as a silently wrong value.
#[test]
fn integer_bridge_with_i32_signature_does_not_link() {
    for import in [
        r#"(import "env" "_api_timeout" (func (param i32) (result i32)))"#,
        r#"(import "env" "_canvas_set_fps" (func (param i32 i32) (result i32)))"#,
        r#"(import "env" "_log_info" (func (param i32 i32) (result i32)))"#,
    ] {
        let wat = format!("(module {})", import);
        let err = instantiate(&wat).expect_err("i32 signature must be rejected");
        assert!(
            err.contains("incompatible import type"),
            "unexpected error for {}: {}",
            import,
            err
        );
    }
    // The i64 form of the same imports links.
    instantiate(
        r#"(module
          (import "env" "_api_timeout" (func (param i64) (result i64)))
          (import "env" "_canvas_set_fps" (func (param i64 i64) (result i64)))
          (import "env" "_log_info" (func (param i32 i32) (result i64))))"#,
    )
    .expect("i64 signatures link");
}
