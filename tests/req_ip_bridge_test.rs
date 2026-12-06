//! `_req_ip` (`req.ip()` / middleware `req.ip`), issue #25.
//!
//! A forwarding header names the client when a proxy sets one; a direct
//! connection answers with the peer address instead of "unknown".

use clean_server::bridge::create_linker;
use clean_server::router::Router;
use clean_server::wasm::{RequestContext, WasmState};
use std::collections::HashMap;
use std::sync::Arc;
use wasmtime::{Engine, Module, Store};

const WAT: &str = r#"
(module
  (import "env" "_req_ip" (func $ip (result i32)))
  (memory (export "memory") 1)
  (global $heap (export "__heap_ptr") (mut i32) (i32.const 1024))
  (func (export "malloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (local.get $size)))
    (local.get $ptr))
  (func (export "ip") (result i32) (call $ip)))
"#;

fn req_ip(headers: &[(&str, &str)], peer: Option<&str>) -> String {
    let engine = Engine::default();
    let linker = create_linker(&engine).expect("linker");
    let module = Module::new(&engine, WAT).expect("module");
    let mut state = WasmState::new(Arc::new(Router::new()));
    state.set_request(RequestContext {
        method: "GET".to_string(),
        path: "/api/ip".to_string(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: String::new(),
        body_bytes: None,
        params: HashMap::new(),
        query: HashMap::new(),
        peer_addr: peer.map(str::to_string),
    });
    let mut store = Store::new(&engine, state);
    let instance = linker.instantiate(&mut store, &module).expect("instance");
    let f = instance
        .get_typed_func::<(), i32>(&mut store, "ip")
        .unwrap();
    let ptr = f.call(&mut store, ()).unwrap() as usize;
    let memory = instance.get_memory(&mut store, "memory").unwrap();
    let data = memory.data(&store);
    let len = u32::from_le_bytes(data[ptr..ptr + 4].try_into().unwrap()) as usize;
    String::from_utf8(data[ptr + 4..ptr + 4 + len].to_vec()).unwrap()
}

#[test]
fn direct_connection_gives_the_peer_address() {
    assert_eq!(req_ip(&[], Some("127.0.0.1")), "127.0.0.1");
}

#[test]
fn forwarding_headers_name_the_client() {
    assert_eq!(
        req_ip(
            &[("X-Forwarded-For", "203.0.113.9, 10.0.0.1")],
            Some("127.0.0.1")
        ),
        "203.0.113.9"
    );
    assert_eq!(
        req_ip(&[("X-Real-IP", "198.51.100.4")], Some("127.0.0.1")),
        "198.51.100.4"
    );
}
