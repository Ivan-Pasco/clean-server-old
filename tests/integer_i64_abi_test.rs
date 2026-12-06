//! 64-bit integer bridge ABI: every registry bridge whose designator is
//! `integer` takes and returns WASM `i64` (function-registry.toml, TYPE
//! EXPANSION RULES). These tests link small modules against the real server
//! linker and pass values that do not fit 32 bits.

use clean_server::bridge::create_linker;
use clean_server::router::Router;
use clean_server::wasm::{AuthContext, RequestContext, WasmState};
use std::collections::HashMap;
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

/// Past 2^31 and 2^32: a value a 32-bit slot would cap or wrap.
const BIG: i64 = (1 << 33) + 7;

fn store_with(state: WasmState, wat: &str) -> (Store<WasmState>, wasmtime::Instance) {
    let engine = Engine::default();
    let linker = create_linker(&engine).expect("linker");
    let module = Module::new(&engine, wat).expect("valid WAT");
    let mut store = Store::new(&engine, state);
    let instance = linker
        .instantiate(&mut store, &module)
        .expect("instantiate");
    (store, instance)
}

fn request_with_param(name: &str, value: &str) -> RequestContext {
    let mut params = HashMap::new();
    params.insert(name.to_string(), value.to_string());
    RequestContext {
        method: "GET".to_string(),
        path: "/users/1".to_string(),
        headers: Vec::new(),
        body: String::new(),
        body_bytes: None,
        params,
        query: HashMap::new(),
        peer_addr: None,
    }
}

/// `_req_param_int` and `_auth_user_id` return i64: an id past 2^31 reaches
/// the program exactly, whether the user comes from the auth context or from
/// a session set with `_auth_set_session`.
#[test]
fn req_param_int_and_auth_user_id_round_trip_past_2_pow_31() {
    let session_json = format!(r#"{{"user_id":{},"role":"admin"}}"#, BIG + 1);
    let wat = format!(
        r#"(module
          (import "env" "_req_param_int" (func $param (param i32 i32) (result i64)))
          (import "env" "_auth_user_id" (func $user (result i64)))
          (import "env" "_auth_set_session" (func $set_session (param i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 16) "id")
          (data (i32.const 64) "{json}")
          (func (export "param") (result i64) (call $param (i32.const 16) (i32.const 2)))
          (func (export "user") (result i64) (call $user))
          (func (export "set_session") (result i32)
            (call $set_session (i32.const 64) (i32.const {len}))))"#,
        json = session_json.replace('"', "\\\""),
        len = session_json.len()
    );

    let mut state = WasmState::new(Arc::new(Router::new()));
    state.request_context = Some(request_with_param("id", &BIG.to_string()));
    state.auth_context = Some(AuthContext {
        user_id: BIG,
        role: "user".to_string(),
        session_id: None,
    });
    let (mut store, instance) = store_with(state, &wat);
    let call_i64 = |store: &mut Store<WasmState>, name: &str| {
        instance
            .get_typed_func::<(), i64>(&mut *store, name)
            .unwrap()
            .call(&mut *store, ())
            .unwrap()
    };

    assert_eq!(call_i64(&mut store, "param"), BIG);
    assert_eq!(call_i64(&mut store, "user"), BIG);

    let set = instance
        .get_typed_func::<(), i32>(&mut store, "set_session")
        .unwrap()
        .call(&mut store, ())
        .unwrap();
    assert_eq!(set, 1, "_auth_set_session succeeds");
    assert_eq!(call_i64(&mut store, "user"), BIG + 1);

    // A path parameter outside i64 is not a number: 0, never a wrapped value.
    store.data_mut().request_context = Some(request_with_param("id", "99999999999999999999"));
    assert_eq!(call_i64(&mut store, "param"), 0);
}

/// Every bridge that carries a value the program sees as an `integer`
/// (ids, counts, ports, status codes, durations, limits) has an i64 slot;
/// the 32-bit form of the same import no longer links.
#[test]
fn user_facing_integer_bridges_have_i64_slots() {
    let i64_imports = r#"
      (import "env" "_req_param_int" (func (param i32 i32) (result i64)))
      (import "env" "_auth_user_id" (func (result i64)))
      (import "env" "_http_redirect_route" (func (param i32 i32 i32 i32 i32 i32 i64) (result i32)))
      (import "env" "_http_listen_on" (func (param i32 i32 i64) (result i32)))
      (import "env" "_cors_configure" (func (param i32 i32 i32 i32 i32 i32 i64 i32) (result i32)))
      (import "env" "_rate_limit_configure" (func (param i64 i64 i32 i32) (result i32)))
      (import "env" "_http_set_cache" (func (param i64) (result i32)))
      (import "env" "_sse_retry" (func (param i64) (result i32)))
      (import "env" "_mcp_http_serve" (func (param i64 i32 i32) (result i32)))
      (import "env" "_job_register" (func (param i32 i32 i32 i32 i64 i32 i32 i64 i64 i32 i32)))
      (import "env" "_job_current_attempt" (func (result i64)))
      (import "env" "_job_retry_after" (func (param i64)))
      (import "env" "_db_run_migrations" (func (result i64)))
      (import "env" "_time_add" (func (param f64 i64 i32 i32) (result f64)))"#;
    instantiate(&format!("(module {})", i64_imports)).expect("i64 signatures link");

    for import in [
        r#"(import "env" "_req_param_int" (func (param i32 i32) (result i32)))"#,
        r#"(import "env" "_auth_user_id" (func (result i32)))"#,
        r#"(import "env" "_http_listen_on" (func (param i32 i32 i32) (result i32)))"#,
        r#"(import "env" "_job_current_attempt" (func (result i32)))"#,
        r#"(import "env" "_job_retry_after" (func (param i32)))"#,
        r#"(import "env" "_db_run_migrations" (func (result i32)))"#,
        r#"(import "env" "_time_add" (func (param f64 i32 i32 i32) (result f64)))"#,
    ] {
        let err = instantiate(&format!("(module {})", import))
            .expect_err("i32 signature must be rejected");
        assert!(
            err.contains("incompatible import type"),
            "unexpected error for {}: {}",
            import,
            err
        );
    }
}

/// Values past 2^32 are used whole or rejected, never wrapped onto a small
/// value: `_time_add` adds 3e9 seconds, a port or HTTP status of
/// 2^32 + 80 / 2^32 + 301 is out of range (-1), not port 80 / status 301.
#[test]
fn integer_bridge_values_past_2_pow_32_are_not_wrapped() {
    let wrap = 1i64 << 32;
    let wat = format!(
        r#"(module
          (import "env" "_time_add" (func $add (param f64 i64 i32 i32) (result f64)))
          (import "env" "_http_listen_on" (func $listen (param i32 i32 i64) (result i32)))
          (import "env" "_http_redirect_route" (func $redirect (param i32 i32 i32 i32 i32 i32 i64) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 16) "seconds")
          (data (i32.const 32) "127.0.0.1")
          (data (i32.const 48) "GET")
          (data (i32.const 64) "/old")
          (data (i32.const 80) "/new")
          (func (export "add") (result f64)
            (call $add (f64.const 0) (i64.const 3000000000) (i32.const 16) (i32.const 7)))
          (func (export "listen") (param i64) (result i32)
            (call $listen (i32.const 32) (i32.const 9) (local.get 0)))
          (func (export "redirect") (param i64) (result i32)
            (call $redirect (i32.const 48) (i32.const 3) (i32.const 64) (i32.const 4)
                            (i32.const 80) (i32.const 4) (local.get 0))))"#
    );
    let (mut store, instance) = store_with(WasmState::new(Arc::new(Router::new())), &wat);

    let added = instance
        .get_typed_func::<(), f64>(&mut store, "add")
        .unwrap()
        .call(&mut store, ())
        .unwrap();
    assert_eq!(added, 3_000_000_000.0);

    let listen = instance
        .get_typed_func::<i64, i32>(&mut store, "listen")
        .unwrap();
    assert_eq!(listen.call(&mut store, wrap + 80).unwrap(), -1);
    assert_eq!(listen.call(&mut store, 8080).unwrap(), 0);

    let redirect = instance
        .get_typed_func::<i64, i32>(&mut store, "redirect")
        .unwrap();
    assert_eq!(redirect.call(&mut store, wrap + 301).unwrap(), -1);
    assert_eq!(redirect.call(&mut store, 301).unwrap(), 0);
}
