//! Bridges that carry `bytes` values (one i32 pointer to a
//! `[4-byte LE length][bytes]` buffer):
//!
//! - `_http_respond_bytes` — binary response body, exact Content-Type.
//! - `_req_file_count` / `_req_file_field` / `_req_file_name` /
//!   `_req_file_type` / `_req_file_content` — multipart/form-data uploads.
//! - `_ws_message_is_text` / `_ws_message_bytes` / `_ws_send_bytes_to` —
//!   binary WebSocket messages.
//!
//! A WAT module imports each bridge with the ABI in
//! `foundation/spec/platform/function-registry.toml` and exports thin call
//! helpers; the tests seed the request / message context and read results
//! back from linear memory.

use clean_server::bridge::create_linker;
use clean_server::router::Router;
use clean_server::wasm::{RequestContext, WasmState};
use clean_server::websocket::{
    ConnectionEntry, WS_MESSAGE, WsCommand, WsMessage, create_shared_ws_state, new_connection_id,
};
use std::sync::Arc;
use wasmtime::{Engine, Instance, Module, Store};

/// Binary body at 512: [len=5][00 FF C3 28 0A] (0xC3 0x28 is invalid UTF-8).
const BODY: [u8; 5] = [0x00, 0xFF, 0xC3, 0x28, 0x0A];

const WAT: &str = r#"
(module
  (import "env" "_http_respond_bytes" (func $respond_bytes (param i64 i32 i32 i32) (result i32)))
  (import "env" "_req_file_count" (func $file_count (result i64)))
  (import "env" "_req_file_field" (func $file_field (param i64) (result i32)))
  (import "env" "_req_file_name" (func $file_name (param i64) (result i32)))
  (import "env" "_req_file_type" (func $file_type (param i64) (result i32)))
  (import "env" "_req_file_content" (func $file_content (param i64) (result i32)))
  (import "env" "_ws_message_is_text" (func $is_text (result i32)))
  (import "env" "_ws_message_bytes" (func $msg_bytes (result i32)))
  (import "env" "_ws_send_bytes_to" (func $send_bytes (param i32 i32 i32) (result i32)))
  (memory (export "memory") 4)
  (data (i32.const 512) "\05\00\00\00\00\ff\c3\28\0a")
  (data (i32.const 600) "image/png")
  (global $heap (mut i32) (i32.const 4096))
  (func (export "malloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (local.get $size)))
    (local.get $ptr))
  (func (export "respond") (param $status i64) (param $ct_len i32) (param $body i32) (result i32)
    (call $respond_bytes (local.get $status) (i32.const 600) (local.get $ct_len) (local.get $body)))
  (func (export "file_count") (result i64) (call $file_count))
  (func (export "file_field") (param i64) (result i32) (call $file_field (local.get 0)))
  (func (export "file_name") (param i64) (result i32) (call $file_name (local.get 0)))
  (func (export "file_type") (param i64) (result i32) (call $file_type (local.get 0)))
  (func (export "file_content") (param i64) (result i32) (call $file_content (local.get 0)))
  (func (export "is_text") (result i32) (call $is_text))
  (func (export "msg_bytes") (result i32) (call $msg_bytes))
  (func (export "send_bytes") (param i32 i32 i32) (result i32)
    (call $send_bytes (local.get 0) (local.get 1) (local.get 2)))
)
"#;

struct Harness {
    store: Store<WasmState>,
    instance: Instance,
}

impl Harness {
    fn new() -> Self {
        let engine = Engine::default();
        let linker = create_linker(&engine).expect("server linker");
        let module = Module::new(&engine, WAT).expect("test module");
        let mut store = Store::new(&engine, WasmState::new(Arc::new(Router::new())));
        let instance = linker
            .instantiate(&mut store, &module)
            .expect("instantiate test module");
        Self { store, instance }
    }

    fn request(&mut self, content_type: Option<&str>, body: &[u8]) {
        let headers = content_type
            .map(|ct| vec![("content-type".to_string(), ct.to_string())])
            .unwrap_or_default();
        self.store.data_mut().set_request(RequestContext {
            method: "POST".to_string(),
            path: "/upload".to_string(),
            headers,
            body: String::from_utf8_lossy(body).into_owned(),
            body_bytes: Some(body.to_vec()),
            params: Default::default(),
            query: Default::default(),
            peer_addr: None,
        });
    }

    fn memory(&mut self) -> wasmtime::Memory {
        self.instance
            .get_memory(&mut self.store, "memory")
            .expect("memory")
    }

    /// Read the `[4-byte LE length][bytes]` buffer at `ptr`.
    fn read_lp(&mut self, ptr: i32) -> Vec<u8> {
        assert!(ptr > 0, "a valid pointer, got {ptr}");
        let memory = self.memory();
        let data = memory.data(&self.store);
        let start = ptr as usize;
        let len = u32::from_le_bytes(data[start..start + 4].try_into().unwrap()) as usize;
        data[start + 4..start + 4 + len].to_vec()
    }

    /// Write `bytes` as an LP buffer into the module's memory at `at`.
    fn write_lp(&mut self, at: usize, bytes: &[u8]) -> i32 {
        let memory = self.memory();
        let data = memory.data_mut(&mut self.store);
        data[at..at + 4].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        data[at + 4..at + 4 + bytes.len()].copy_from_slice(bytes);
        at as i32
    }

    fn call_i64_to_lp(&mut self, export: &str, index: i64) -> Vec<u8> {
        let f = self
            .instance
            .get_typed_func::<i64, i32>(&mut self.store, export)
            .expect(export);
        let ptr = f.call(&mut self.store, index).expect("call");
        self.read_lp(ptr)
    }

    fn file_count(&mut self) -> i64 {
        let f = self
            .instance
            .get_typed_func::<(), i64>(&mut self.store, "file_count")
            .unwrap();
        f.call(&mut self.store, ()).unwrap()
    }
}

// ---------------------------------------------------------------------------
// _http_respond_bytes
// ---------------------------------------------------------------------------

#[test]
fn respond_bytes_sets_exact_body_status_and_content_type() {
    let mut h = Harness::new();
    let respond = h
        .instance
        .get_typed_func::<(i64, i32, i32), i32>(&mut h.store, "respond")
        .unwrap();
    assert_eq!(respond.call(&mut h.store, (201, 9, 512)).unwrap(), 0);

    let state = h.store.data_mut();
    assert_eq!(state.pending_status, Some(201));
    assert_eq!(state.take_pending_body_bytes(), Some(BODY.to_vec()));
    let content_types: Vec<_> = state
        .pending_headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
        .collect();
    // Exactly as given: no charset appended.
    assert_eq!(content_types, ["image/png"]);
}

#[test]
fn respond_bytes_rejects_a_buffer_outside_memory() {
    let mut h = Harness::new();
    let respond = h
        .instance
        .get_typed_func::<(i64, i32, i32), i32>(&mut h.store, "respond")
        .unwrap();
    // 4 pages = 262144 bytes; the header itself is out of bounds.
    assert_eq!(respond.call(&mut h.store, (200, 9, 262_142)).unwrap(), -1);
    assert_eq!(respond.call(&mut h.store, (200, 9, -8)).unwrap(), -1);
    // A length running past the end of memory.
    let at = 262_144 - 8;
    let memory = h.memory();
    memory.data_mut(&mut h.store)[at..at + 4].copy_from_slice(&100u32.to_le_bytes());
    assert_eq!(respond.call(&mut h.store, (200, 9, at as i32)).unwrap(), -1);
    assert!(h.store.data().pending_body_bytes.is_none());
    assert!(h.store.data().pending_status.is_none());
}

#[test]
fn a_later_text_body_replaces_a_binary_one() {
    let mut h = Harness::new();
    let respond = h
        .instance
        .get_typed_func::<(i64, i32, i32), i32>(&mut h.store, "respond")
        .unwrap();
    respond.call(&mut h.store, (200, 9, 512)).unwrap();
    h.store.data_mut().set_body("text".to_string());
    assert!(h.store.data().pending_body_bytes.is_none());
}

// ---------------------------------------------------------------------------
// Uploads
// ---------------------------------------------------------------------------

fn upload_body() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(
        b"--BnD\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nholiday\r\n",
    );
    body.extend_from_slice(
        b"--BnD\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"C:\\pics\\beach.png\"\r\nContent-Type: image/png\r\n\r\n",
    );
    body.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x00, 0xFF, b'\r', b'\n', 0x00]);
    body.extend_from_slice(b"\r\n--BnD\r\nContent-Disposition: form-data; name=\"notes\"; filename=\"n.txt\"; filename*=UTF-8''n%C3%B6tes.txt\r\n\r\n");
    body.extend_from_slice(b"a\r\nb");
    body.extend_from_slice(b"\r\n--BnD--\r\n");
    body
}

#[test]
fn upload_bridges_read_each_file_part() {
    let mut h = Harness::new();
    h.request(Some("multipart/form-data; boundary=BnD"), &upload_body());
    assert_eq!(h.file_count(), 2);

    assert_eq!(h.call_i64_to_lp("file_field", 0), b"photo");
    assert_eq!(h.call_i64_to_lp("file_name", 0), b"beach.png");
    assert_eq!(h.call_i64_to_lp("file_type", 0), b"image/png");
    assert_eq!(
        h.call_i64_to_lp("file_content", 0),
        vec![0x89, b'P', b'N', b'G', 0x00, 0xFF, b'\r', b'\n', 0x00]
    );

    assert_eq!(h.call_i64_to_lp("file_field", 1), b"notes");
    assert_eq!(h.call_i64_to_lp("file_name", 1), "nötes.txt".as_bytes());
    assert_eq!(h.call_i64_to_lp("file_type", 1), b"");
    assert_eq!(h.call_i64_to_lp("file_content", 1), b"a\r\nb");

    // Out of range: empty results, valid pointers.
    for index in [2, -1, i64::MAX] {
        assert_eq!(h.call_i64_to_lp("file_field", index), b"");
        assert_eq!(h.call_i64_to_lp("file_name", index), b"");
        assert_eq!(h.call_i64_to_lp("file_type", index), b"");
        assert_eq!(h.call_i64_to_lp("file_content", index), b"");
    }
}

#[test]
fn upload_count_is_zero_without_multipart_and_minus_one_when_malformed() {
    let mut h = Harness::new();
    h.request(Some("application/json"), b"{}");
    assert_eq!(h.file_count(), 0);

    h.request(None, b"");
    assert_eq!(h.file_count(), 0);

    // A new request drops the previous request's parse.
    h.request(
        Some("multipart/form-data; boundary=BnD"),
        b"--BnD\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\nno end",
    );
    assert_eq!(h.file_count(), -1);
    assert_eq!(h.call_i64_to_lp("file_content", 0), b"");

    h.request(Some("multipart/form-data"), b"--BnD--");
    assert_eq!(h.file_count(), -1);

    h.store.data_mut().request_context = None;
    h.store.data_mut().uploads = None;
    assert_eq!(h.file_count(), 0);
}

// ---------------------------------------------------------------------------
// Binary WebSocket messages
// ---------------------------------------------------------------------------

#[test]
fn ws_binary_message_is_read_as_bytes() {
    let mut h = Harness::new();
    let is_text = h
        .instance
        .get_typed_func::<(), i32>(&mut h.store, "is_text")
        .unwrap();
    let msg_bytes = h
        .instance
        .get_typed_func::<(), i32>(&mut h.store, "msg_bytes")
        .unwrap();

    let payload = vec![0x00, 0xFF, 0xFE, 0x00];
    let (flag, ptr) = WS_MESSAGE.sync_scope(WsMessage::Binary(payload.clone()), || {
        (
            is_text.call(&mut h.store, ()).unwrap(),
            msg_bytes.call(&mut h.store, ()).unwrap(),
        )
    });
    assert_eq!(flag, 0);
    assert_eq!(h.read_lp(ptr), payload);

    let (flag, ptr) = WS_MESSAGE.sync_scope(WsMessage::Text("hé".to_string()), || {
        (
            is_text.call(&mut h.store, ()).unwrap(),
            msg_bytes.call(&mut h.store, ()).unwrap(),
        )
    });
    assert_eq!(flag, 1);
    assert_eq!(h.read_lp(ptr), "hé".as_bytes());

    // Outside a message: text, no bytes.
    assert_eq!(is_text.call(&mut h.store, ()).unwrap(), 1);
    let ptr = msg_bytes.call(&mut h.store, ()).unwrap();
    assert_eq!(h.read_lp(ptr), b"");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_send_bytes_to_queues_a_binary_frame() {
    let mut h = Harness::new();
    let ws_state = create_shared_ws_state();
    h.store.data_mut().ws_state = ws_state.clone();

    let id = new_connection_id();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    ws_state.write().await.connections.insert(
        id.clone(),
        ConnectionEntry {
            sender: tx,
            last_activity: tokio::time::Instant::now(),
        },
    );

    // Id text at 1024, bytes buffer at 2048.
    let memory = h.memory();
    memory.data_mut(&mut h.store)[1024..1024 + id.len()].copy_from_slice(id.as_bytes());
    let data = vec![0x00, 0xFF, 0x80, 0x7F, 0x00];
    let data_ptr = h.write_lp(2048, &data);

    let send = h
        .instance
        .get_typed_func::<(i32, i32, i32), i32>(&mut h.store, "send_bytes")
        .unwrap();
    assert_eq!(
        send.call(&mut h.store, (1024, id.len() as i32, data_ptr))
            .unwrap(),
        0
    );
    match rx.recv().await {
        Some(WsCommand::Binary(frame)) => assert_eq!(frame, data),
        other => panic!("expected a binary frame, got {other:?}"),
    }

    // Unknown connection.
    let other = new_connection_id();
    memory.data_mut(&mut h.store)[1024..1024 + other.len()].copy_from_slice(other.as_bytes());
    assert_eq!(
        send.call(&mut h.store, (1024, other.len() as i32, data_ptr))
            .unwrap(),
        -1
    );

    // Closed connection.
    memory.data_mut(&mut h.store)[1024..1024 + id.len()].copy_from_slice(id.as_bytes());
    drop(rx);
    assert_eq!(
        send.call(&mut h.store, (1024, id.len() as i32, data_ptr))
            .unwrap(),
        -1
    );
}
