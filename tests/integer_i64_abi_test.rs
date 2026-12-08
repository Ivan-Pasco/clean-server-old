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

/// Integer stubs (frame.client `_api_*`, `_live_*`, `_stream_*`, console `_assert`,
/// frame.canvas `_canvas_*`, frame.ui `_ui_*`) accept i64 arguments and
/// return an i64; `print_integer` prints the exact 64-bit value.
#[test]
fn integer_bridges_take_and_return_i64() {
    let wat = format!(
        r#"(module
          (import "env" "print_integer" (func $print_integer (param i64)))
          ;; Updated: convergence decision client slice 5.6 — `_api_timeout` is gone;
          ;; `_live_reconnect(url, integer)` carries the i64 argument
          (import "env" "_live_reconnect" (func $api_timeout (param i32 i32 i64) (result i64)))
          (import "env" "_live_send" (func $live_send (param i32 i32 i32 i32) (result i64)))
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
            (call $print_integer (call $api_timeout (i32.const 16) (i32.const 0) (i64.const {big})))
            (call $line)
            (call $print_integer (call $live_send (i32.const 16) (i32.const 0) (i32.const 16) (i32.const 0)))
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
        r#"(import "env" "_live_reconnect" (func (param i32 i32 i32) (result i32)))"#,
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
          (import "env" "_live_reconnect" (func (param i32 i32 i64) (result i64)))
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
    // Updated: convergence decision 04-libraries AUT-23 — the user id is
    // text in the auth context; _auth_user_id still reads a numeric id whole.
    state.auth_context = Some(AuthContext {
        user_id: BIG.to_string(),
        roles: vec!["user".to_string()],
        claims: serde_json::json!({}),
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

/// The imports the compiler emits itself also carry user integers as i64
/// (decision 2.9): response and redirect status, listen port, affected
/// rows, session ttl, console integer input, HTTP client timeout /
/// redirects / response code and random byte counts.
#[test]
fn compiler_emitted_integer_bridges_have_i64_slots() {
    instantiate(
        r#"(module
          (import "env" "_http_respond" (func (param i64 i32 i32 i32 i32) (result i32)))
          (import "env" "_http_redirect" (func (param i64 i32 i32) (result i32)))
          (import "env" "_res_status" (func (param i64)))
          (import "env" "_res_redirect" (func (param i32 i32 i64) (result i32)))
          (import "env" "_http_listen" (func (param i64) (result i32)))
          (import "env" "_db_execute" (func (param i32 i32 i32 i32) (result i64)))
          (import "env" "_session_store" (func (param i32 i32 i32 i64 i32) (result i32)))
          (import "env" "input_integer" (func (param i32) (result i64)))
          (import "env" "http_set_timeout" (func (param i64)))
          (import "env" "http_set_max_redirects" (func (param i64)))
          (import "env" "http_get_response_code" (func (result i64)))
          (import "env" "_crypto_random_bytes" (func (param i64) (result i32)))
          (import "env" "_crypto_random_hex" (func (param i64) (result i32))))"#,
    )
    .expect("i64 signatures link");

    for import in [
        r#"(import "env" "_http_respond" (func (param i32 i32 i32 i32 i32) (result i32)))"#,
        r#"(import "env" "_res_status" (func (param i32)))"#,
        r#"(import "env" "_http_listen" (func (param i32) (result i32)))"#,
        r#"(import "env" "_db_execute" (func (param i32 i32 i32 i32) (result i32)))"#,
        r#"(import "env" "input_integer" (func (param i32) (result i32)))"#,
        r#"(import "env" "http_get_response_code" (func (result i32)))"#,
        r#"(import "env" "_crypto_random_hex" (func (param i32) (result i32)))"#,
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

/// Status codes and ports past 2^32 are not wrapped onto valid values:
/// `_http_listen(2^32 + 80)` is -1, `_res_redirect` with 2^32 + 301 falls
/// back to 302, and `_http_respond` / `_res_status` with 2^32 + 201 answer
/// 500 rather than 201.
#[test]
fn compiler_emitted_status_and_port_past_2_pow_32_are_not_wrapped() {
    let wrap = 1i64 << 32;
    let wat = r#"(module
      (import "env" "_http_listen" (func $listen (param i64) (result i32)))
      (import "env" "_res_status" (func $status (param i64)))
      (import "env" "_http_respond" (func $respond (param i64 i32 i32 i32 i32) (result i32)))
      (import "env" "_crypto_random_hex" (func $hex (param i64) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 16) "text/plain")
      (global $heap (export "__heap_ptr") (mut i32) (i32.const 4096))
      (func (export "malloc") (param $size i32) (result i32)
        (local $ptr i32)
        (local.set $ptr (global.get $heap))
        (global.set $heap
          (i32.and (i32.add (i32.add (global.get $heap) (local.get $size)) (i32.const 7))
                   (i32.const -8)))
        (local.get $ptr))
      (func (export "listen") (param i64) (result i32) (call $listen (local.get 0)))
      (func (export "status") (param i64) (call $status (local.get 0)))
      (func (export "respond") (param i64) (result i32)
        (call $respond (local.get 0) (i32.const 16) (i32.const 10) (i32.const 16) (i32.const 0)))
      (func (export "hex") (param i64) (result i32) (call $hex (local.get 0))))"#;
    let (mut store, instance) = store_with(WasmState::new(Arc::new(Router::new())), wat);

    let listen = instance
        .get_typed_func::<i64, i32>(&mut store, "listen")
        .unwrap();
    assert_eq!(listen.call(&mut store, wrap + 80).unwrap(), -1);
    assert_eq!(listen.call(&mut store, 8081).unwrap(), 0);

    let status = instance
        .get_typed_func::<i64, ()>(&mut store, "status")
        .unwrap();
    status.call(&mut store, wrap + 201).unwrap();
    assert_eq!(store.data().pending_status, Some(500));
    status.call(&mut store, 201).unwrap();
    assert_eq!(store.data().pending_status, Some(201));

    let respond = instance
        .get_typed_func::<i64, i32>(&mut store, "respond")
        .unwrap();
    respond.call(&mut store, wrap + 201).unwrap();
    assert_eq!(store.data().pending_status, Some(500));

    // A byte count past 2^32 is refused (empty string), never read as a
    // small count.
    let hex = instance
        .get_typed_func::<i64, i32>(&mut store, "hex")
        .unwrap();
    let ptr = hex.call(&mut store, wrap + 4).unwrap() as usize;
    let memory = instance.get_memory(&mut store, "memory").unwrap();
    let len = u32::from_le_bytes(memory.data(&store)[ptr..ptr + 4].try_into().unwrap());
    assert_eq!(len, 0);
    let ptr = hex.call(&mut store, 4).unwrap() as usize;
    let len = u32::from_le_bytes(memory.data(&store)[ptr..ptr + 4].try_into().unwrap());
    assert_eq!(len, 8);
}

/// `input_range` takes its bounds and returns its result as integers, and
/// `_test_response_status` returns the status as an integer (decision 2.9;
/// the response handle stays an opaque i32). Without a console the server
/// answers `min`, which past 2^31 must come back whole.
#[test]
fn input_range_and_test_response_status_are_i64() {
    instantiate(
        r#"(module
          (import "env" "input_range" (func (param i32 i32 i64 i64) (result i64)))
          (import "env" "_test_response_status" (func (param i32) (result i64))))"#,
    )
    .expect("i64 signatures link");

    for import in [
        r#"(import "env" "input_range" (func (param i32 i32 i32 i32) (result i32)))"#,
        r#"(import "env" "_test_response_status" (func (param i32) (result i32)))"#,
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

    let wat = r#"(module
      (import "env" "input_range" (func $range (param i32 i32 i64 i64) (result i64)))
      (import "env" "_test_response_status" (func $status (param i32) (result i64)))
      (memory (export "memory") 1)
      (data (i32.const 16) "pick")
      (func (export "range") (param i64 i64) (result i64)
        (call $range (i32.const 16) (i32.const 4) (local.get 0) (local.get 1)))
      (func (export "status") (param i32) (result i64) (call $status (local.get 0))))"#;
    let (mut store, instance) = store_with(WasmState::new(Arc::new(Router::new())), wat);
    let range = instance
        .get_typed_func::<(i64, i64), i64>(&mut store, "range")
        .unwrap();
    let min = (1i64 << 32) + 7;
    assert_eq!(range.call(&mut store, (min, min + 10)).unwrap(), min);
    let status = instance
        .get_typed_func::<i32, i64>(&mut store, "status")
        .unwrap();
    assert_eq!(status.call(&mut store, 12345).unwrap(), -1);
}
