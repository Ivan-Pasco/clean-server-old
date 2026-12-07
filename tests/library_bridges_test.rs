//! Bridges of convergence slice 5.1 (decision 04-libraries), called from a
//! module the way frame.server calls them:
//!
//! - `_req_header_names` / `_req_cookie_names` / `_req_form_names` and
//!   `_req_has_query` (`req.headers` / `req.cookies` / `req.form` /
//!   `req.query.q`).
//! - `_ws_conn_id`, `_ws_send_to`, `_ws_close_client`, `_ws_room_add`,
//!   `_ws_room_remove` (SRV-31..33): results outside a connection.
//! - `_email_send` returns a string (SRV-36).
//! - `_security_configure` (SRV-45) stores the policy.

use clean_server::bridge::{
    content_disposition_attachment, create_linker, email_message_id, request_cookie_names,
    request_form_names, request_header_names,
};
use clean_server::router::Router;
use clean_server::wasm::{RequestContext, WasmState};
use std::collections::HashMap;
use std::sync::Arc;
use wasmtime::{Engine, Instance, Module, Store};

/// Data at 2048.. holds raw argument strings; the module exports one
/// function per call under test.
const WAT: &str = r#"
(module
  (import "env" "_req_header_names" (func $header_names (result i32)))
  (import "env" "_req_cookie_names" (func $cookie_names (result i32)))
  (import "env" "_req_form_names" (func $form_names (result i32)))
  (import "env" "_req_has_query" (func $has_query (param i32 i32) (result i32)))
  (import "env" "_ws_conn_id" (func $conn_id (result i32)))
  (import "env" "_ws_send_to" (func $send_to (param i32 i32 i32 i32) (result i32)))
  (import "env" "_ws_close_client" (func $close_client (param i32 i32 i64 i32 i32) (result i32)))
  (import "env" "_ws_room_add" (func $room_add (param i32 i32 i32 i32) (result i32)))
  (import "env" "_ws_room_remove" (func $room_remove (param i32 i32 i32 i32) (result i32)))
  (import "env" "_email_send" (func $email_send (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "env" "_email_last_error" (func $email_last_error (result i32)))
  (import "env" "_security_configure" (func $security (param i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (export "__heap_ptr") (mut i32) (i32.const 8192))
  ;; "q" at 2048, "missing" at 2056, a UUID-shaped id at 2064 (36 bytes),
  ;; "room" at 2104, "bye" at 2112, "a@b.example" at 2120 (11 bytes),
  ;; "default-src 'self'" at 2136 (18 bytes)
  (data (i32.const 2048) "q")
  (data (i32.const 2056) "missing")
  (data (i32.const 2064) "0b6f8a2e-1c1d-4c3e-9f00-5d1f2a3b4c5d")
  (data (i32.const 2104) "room")
  (data (i32.const 2112) "bye")
  (data (i32.const 2120) "a@b.example")
  (data (i32.const 2136) "default-src 'self'")
  (func (export "malloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.and (i32.add (i32.add (global.get $heap) (local.get $size)) (i32.const 7)) (i32.const -8)))
    (local.get $ptr))
  (func (export "header_names") (result i32) (call $header_names))
  (func (export "cookie_names") (result i32) (call $cookie_names))
  (func (export "form_names") (result i32) (call $form_names))
  (func (export "has_q") (result i32) (call $has_query (i32.const 2048) (i32.const 1)))
  (func (export "has_missing") (result i32) (call $has_query (i32.const 2056) (i32.const 7)))
  (func (export "conn_id") (result i32) (call $conn_id))
  (func (export "send_unknown") (result i32)
    (call $send_to (i32.const 2064) (i32.const 36) (i32.const 2112) (i32.const 3)))
  (func (export "close_unknown") (result i32)
    (call $close_client (i32.const 2064) (i32.const 36) (i64.const 4000) (i32.const 2112) (i32.const 3)))
  (func (export "close_bad_code") (result i32)
    (call $close_client (i32.const 2064) (i32.const 36) (i64.const 1001) (i32.const 2112) (i32.const 3)))
  (func (export "room_add_unknown") (result i32)
    (call $room_add (i32.const 2064) (i32.const 36) (i32.const 2104) (i32.const 4)))
  (func (export "room_remove_unknown") (result i32)
    (call $room_remove (i32.const 2064) (i32.const 36) (i32.const 2104) (i32.const 4)))
  (func (export "email_send") (result i32)
    (call $email_send
      (i32.const 2120) (i32.const 11) (i32.const 2112) (i32.const 3)
      (i32.const 2112) (i32.const 3) (i32.const 2112) (i32.const 3)
      (i32.const 2120) (i32.const 11)))
  (func (export "email_last_error") (result i32) (call $email_last_error))
  (func (export "security") (result i32) (call $security (i32.const 2136) (i32.const 18)))
  (func (export "security_off") (result i32) (call $security (i32.const 2136) (i32.const 0))))
"#;

fn request(headers: &[(&str, &str)], body: &str, query: &[(&str, &str)]) -> RequestContext {
    RequestContext {
        method: "POST".to_string(),
        path: "/x".to_string(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: body.to_string(),
        body_bytes: None,
        params: HashMap::new(),
        query: query
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        peer_addr: None,
    }
}

fn instance(request: Option<RequestContext>) -> (Store<WasmState>, Instance) {
    let engine = Engine::default();
    let linker = create_linker(&engine).expect("linker");
    let module = Module::new(&engine, WAT).expect("module");
    let mut state = WasmState::new(Arc::new(Router::new()));
    if let Some(req) = request {
        state.set_request(req);
    }
    let mut store = Store::new(&engine, state);
    let instance = linker.instantiate(&mut store, &module).expect("instance");
    (store, instance)
}

fn call_i32(store: &mut Store<WasmState>, instance: &Instance, name: &str) -> i32 {
    instance
        .get_typed_func::<(), i32>(&mut *store, name)
        .unwrap()
        .call(&mut *store, ())
        .unwrap()
}

fn call_string(store: &mut Store<WasmState>, instance: &Instance, name: &str) -> String {
    let ptr = call_i32(store, instance, name) as usize;
    assert!(ptr > 0, "{name} returns a string pointer");
    let memory = instance.get_memory(&mut *store, "memory").unwrap();
    let data = memory.data(&*store);
    let len = u32::from_le_bytes(data[ptr..ptr + 4].try_into().unwrap()) as usize;
    String::from_utf8(data[ptr + 4..ptr + 4 + len].to_vec()).unwrap()
}

fn tokio_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap()
}

// ---------------------------------------------------------------------------
// Request names
// ---------------------------------------------------------------------------

#[test]
fn header_names_in_request_order_without_duplicates() {
    let (mut store, inst) = instance(Some(request(
        &[
            ("Host", "x"),
            ("Accept", "*/*"),
            ("X-Trace", "1"),
            ("accept", "text/html"),
            ("Cookie", "a=1"),
        ],
        "",
        &[],
    )));
    assert_eq!(
        call_string(&mut store, &inst, "header_names"),
        "host\naccept\nx-trace\ncookie"
    );
}

#[test]
fn cookie_names_as_req_cookie_takes_them() {
    let (mut store, inst) = instance(Some(request(
        &[(
            "Cookie",
            "sid=abc; theme=dark;  sid=other; lang=\"en\"; flag",
        )],
        "",
        &[],
    )));
    assert_eq!(
        call_string(&mut store, &inst, "cookie_names"),
        "sid\ntheme\nlang"
    );
}

#[test]
fn form_names_for_form_and_json_bodies() {
    let (mut store, inst) = instance(Some(request(
        &[("Content-Type", "application/x-www-form-urlencoded")],
        "name=Ann&tags=a&tags=b&note%20x=y",
        &[],
    )));
    assert_eq!(
        call_string(&mut store, &inst, "form_names"),
        "name\ntags\nnote x"
    );

    let (mut store, inst) = instance(Some(request(
        &[("Content-Type", "application/json")],
        r#"{"zeta":1,"alpha":{"x":2},"mid":"m"}"#,
        &[],
    )));
    assert_eq!(
        call_string(&mut store, &inst, "form_names"),
        "zeta\nalpha\nmid"
    );
}

#[test]
fn names_are_empty_without_a_request_or_without_entries() {
    let (mut store, inst) = instance(None);
    for f in ["header_names", "cookie_names", "form_names"] {
        assert_eq!(call_string(&mut store, &inst, f), "", "{f}, no request");
    }
    let (mut store, inst) = instance(Some(request(&[], "not json", &[])));
    for f in ["header_names", "cookie_names", "form_names"] {
        assert_eq!(call_string(&mut store, &inst, f), "", "{f}, empty request");
    }
}

#[test]
fn name_helpers_match_the_bridges() {
    let req = request(
        &[
            ("A", "1"),
            ("Cookie", "x=1; y=2"),
            ("Content-Type", "application/json"),
        ],
        r#"{"k":1}"#,
        &[],
    );
    assert_eq!(request_header_names(&req), ["a", "cookie", "content-type"]);
    assert_eq!(request_cookie_names(&req), ["x", "y"]);
    assert_eq!(request_form_names(&req), ["k"]);
}

#[test]
fn has_query_is_a_boolean() {
    let (mut store, inst) = instance(Some(request(&[], "", &[("q", "")])));
    assert_eq!(call_i32(&mut store, &inst, "has_q"), 1);
    assert_eq!(call_i32(&mut store, &inst, "has_missing"), 0);
    let (mut store, inst) = instance(None);
    assert_eq!(call_i32(&mut store, &inst, "has_q"), 0);
}

// ---------------------------------------------------------------------------
// WebSocket bridges outside a connection
// ---------------------------------------------------------------------------

#[test]
fn ws_bridges_outside_a_live_handler() {
    let rt = tokio_rt();
    let _guard = rt.enter();
    let (mut store, inst) = instance(None);
    assert_eq!(call_string(&mut store, &inst, "conn_id"), "");
    assert_eq!(call_i32(&mut store, &inst, "send_unknown"), -1);
    assert_eq!(call_i32(&mut store, &inst, "close_unknown"), -1);
    assert_eq!(call_i32(&mut store, &inst, "close_bad_code"), -2);
    assert_eq!(call_i32(&mut store, &inst, "room_add_unknown"), -1);
    assert_eq!(call_i32(&mut store, &inst, "room_remove_unknown"), -1);
}

#[test]
fn ws_conn_id_inside_a_handler_is_the_connection_id() {
    let rt = tokio_rt();
    let _guard = rt.enter();
    let (mut store, inst) = instance(None);
    let id = clean_server::websocket::new_connection_id();
    let seen = clean_server::websocket::WS_CONN_ID
        .sync_scope(id.clone(), || call_string(&mut store, &inst, "conn_id"));
    assert_eq!(seen, id);
}

// ---------------------------------------------------------------------------
// Email
// ---------------------------------------------------------------------------

#[test]
fn email_send_returns_empty_text_on_failure() {
    let rt = tokio_rt();
    let _guard = rt.enter();
    let (mut store, inst) = instance(None);
    assert_eq!(call_string(&mut store, &inst, "email_send"), "");
    assert_eq!(
        call_string(&mut store, &inst, "email_last_error"),
        "SMTP not configured"
    );
}

#[test]
fn email_message_id_uses_the_sender_domain() {
    for (from, domain) in [
        ("news@mail.example.com", "mail.example.com"),
        ("Shop <orders@shop.example>", "shop.example"),
        ("no-domain", "localhost"),
        ("", "localhost"),
    ] {
        let id = email_message_id(from);
        assert!(id.starts_with('<') && id.ends_with('>'), "{id}");
        let inner = &id[1..id.len() - 1];
        let (uuid, d) = inner.split_once('@').expect("uuid@domain");
        assert_eq!(d, domain, "from {from:?}");
        let parsed = uuid::Uuid::parse_str(uuid).expect("a UUID");
        assert_eq!(parsed.get_version_num(), 4);
    }
    assert_ne!(email_message_id("a@b.c"), email_message_id("a@b.c"));
}

// ---------------------------------------------------------------------------
// Download names and CSP setting
// ---------------------------------------------------------------------------

#[test]
fn content_disposition_forms() {
    // Printable ASCII other than `"` and `\`: today's exact header.
    assert_eq!(
        content_disposition_attachment("data-2026_v1 (copy).csv"),
        "attachment; filename=\"data-2026_v1 (copy).csv\""
    );
    // Anything else: RFC 6266 with an ASCII fallback.
    assert_eq!(
        content_disposition_attachment("naïve.txt"),
        "attachment; filename=\"na_ve.txt\"; filename*=UTF-8''na%C3%AFve.txt"
    );
    assert_eq!(
        content_disposition_attachment("a\"b.txt"),
        "attachment; filename=\"a_b.txt\"; filename*=UTF-8''a%22b.txt"
    );
    assert_eq!(
        content_disposition_attachment("日本.pdf"),
        "attachment; filename=\"__.pdf\"; filename*=UTF-8''%E6%97%A5%E6%9C%AC.pdf"
    );
    assert_eq!(content_disposition_attachment(""), "attachment");
}

#[test]
fn security_configure_stores_the_policy() {
    let (mut store, inst) = instance(None);
    assert_eq!(call_i32(&mut store, &inst, "security"), 0);
    assert_eq!(
        store
            .data()
            .runtime_config
            .read()
            .content_security_policy
            .as_deref(),
        Some("default-src 'self'")
    );
    assert_eq!(call_i32(&mut store, &inst, "security_off"), 0);
    assert!(
        store
            .data()
            .runtime_config
            .read()
            .content_security_policy
            .is_none()
    );
}
