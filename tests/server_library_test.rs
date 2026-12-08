//! Server library behavior (convergence slice 5.1, decision 04-libraries):
//!
//! - SRV-46: an unhandled raised error reaches the `handle:` error handler
//!   with its real message; a trap never does (500 envelope); modules
//!   without `__raised_error` keep the old behavior.
//! - clean-server-old #40: a host function whose allocation fails makes the
//!   handler trap.
//! - SRV-42: CORS closed by default; a declared `cors:` still works.
//! - SRV-45: `security: csp:` adds Content-Security-Policy to HTML only.
//! - SRV-19: download file names (plain and RFC 6266 forms).
//! - SRV-50: `routes: error:` pages answer the server's own errors to page
//!   requests (`_http_error_page`).
//!
//! Each test starts the real `clean-server` binary on a hand-written module.

mod common;

use common::{SERVER_START_TIMEOUT, pick_port, wait_for_server};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

// ---------------------------------------------------------------------------
// Module builder
// ---------------------------------------------------------------------------

/// Strings placed in the module's data segment, each as a length-prefixed
/// string. `(name, text)`.
const STRINGS: &[(&str, &str)] = &[
    ("GET", "GET"),
    ("ok_path", "/ok"),
    ("raise_path", "/raise"),
    ("trap_path", "/trap"),
    ("oom_path", "/oom"),
    ("page_path", "/page"),
    ("dl_plain_path", "/dl-plain"),
    ("dl_utf8_path", "/dl-utf8"),
    ("ok_h", "ok_h"),
    ("raise_h", "raise_h"),
    ("trap_h", "trap_h"),
    ("oom_h", "oom_h"),
    ("page_h", "page_h"),
    ("dl_plain_h", "dl_plain_h"),
    ("dl_utf8_h", "dl_utf8_h"),
    ("err_h", "err_h"),
    ("nf_h", "nf_h"),
    ("oops_h", "oops_h"),
    ("nf_body", "<!DOCTYPE html><h1>Nothing here</h1>"),
    ("oops_body", "<!DOCTYPE html><h1>Something broke</h1>"),
    ("ok_body", "ok"),
    ("page_body", "<!doctype html><p>hi</p>"),
    ("raised_msg", "quota exceeded for ünïcode user"),
    ("x_clean_error", "x-clean-error"),
    ("cors_origins", "https://app.example"),
    ("cors_methods", "GET,POST"),
    ("cors_headers", "content-type"),
    ("csp", "default-src 'self'"),
    ("plain_name", "report 2026.csv"),
    ("utf8_name", "résumé \"final\".pdf"),
];

/// Where each string lives: the length prefix at `addr`, the bytes at
/// `addr + 4`.
fn layout() -> Vec<(&'static str, u32, usize)> {
    let mut addr = 1024u32;
    let mut out = Vec::new();
    for (name, text) in STRINGS {
        out.push((*name, addr, text.len()));
        addr += (4 + text.len() as u32 + 7) & !7;
    }
    out
}

fn addr(name: &str) -> u32 {
    layout()
        .into_iter()
        .find(|(n, _, _)| *n == name)
        .unwrap_or_else(|| panic!("no string {name}"))
        .1
}

/// `(ptr, len)` arguments for a raw-string bridge parameter.
fn raw(name: &str) -> String {
    let (_, a, len) = layout().into_iter().find(|(n, _, _)| *n == name).unwrap();
    format!("(i32.const {}) (i32.const {})", a + 4, len)
}

fn data_segments() -> String {
    let mut out = String::new();
    for ((_, text), (_, a, _)) in STRINGS.iter().zip(layout()) {
        let mut bytes = String::new();
        for b in (text.len() as u32).to_le_bytes() {
            write!(bytes, "\\{:02x}", b).unwrap();
        }
        for b in text.bytes() {
            write!(bytes, "\\{:02x}", b).unwrap();
        }
        writeln!(out, "  (data (i32.const {a}) \"{bytes}\")").unwrap();
    }
    out
}

struct ModuleOptions {
    /// Export `__raised_error` (modules from compilers with SRV-46).
    raised_error_export: bool,
    /// Declare `cors:` and `security: csp:` in `main`.
    cors_and_csp: bool,
    /// Register a `handle:` error handler.
    error_handler: bool,
    /// Register the error pages of 404 and 500 (`routes: error:`).
    error_pages: bool,
}

fn module(opts: &ModuleOptions) -> Vec<u8> {
    let route = |path: &str, handler: &str| {
        format!(
            "(drop (call $route {} {} {}))",
            raw("GET"),
            raw(path),
            raw(handler)
        )
    };
    let mut main = String::new();
    for (p, h) in [
        ("ok_path", "ok_h"),
        ("raise_path", "raise_h"),
        ("trap_path", "trap_h"),
        ("oom_path", "oom_h"),
        ("page_path", "page_h"),
        ("dl_plain_path", "dl_plain_h"),
        ("dl_utf8_path", "dl_utf8_h"),
    ] {
        main.push_str(&route(p, h));
        main.push('\n');
    }
    if opts.error_handler {
        writeln!(main, "(drop (call $set_error_handler {}))", raw("err_h")).unwrap();
    }
    if opts.error_pages {
        // A status outside 400-599 is refused with -1.
        writeln!(
            main,
            "(if (i32.ne (call $error_page (i64.const 700) {}) (i32.const -1)) (then unreachable))",
            raw("nf_h")
        )
        .unwrap();
        writeln!(
            main,
            "(drop (call $error_page (i64.const 404) {}))",
            raw("nf_h")
        )
        .unwrap();
        writeln!(
            main,
            "(drop (call $error_page (i64.const 500) {}))",
            raw("oops_h")
        )
        .unwrap();
    }
    if opts.cors_and_csp {
        writeln!(
            main,
            "(drop (call $cors {} {} {} (i64.const 600) (i32.const 0)))",
            raw("cors_origins"),
            raw("cors_methods"),
            raw("cors_headers")
        )
        .unwrap();
        writeln!(main, "(drop (call $security {}))", raw("csp")).unwrap();
    }
    let raised_global = if opts.raised_error_export {
        r#"(global $raised (export "__raised_error") (mut i32) (i32.const 0))"#
    } else {
        r#"(global $raised (mut i32) (i32.const 0))"#
    };
    let wat = format!(
        r#"(module
  (import "env" "_http_route" (func $route (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "env" "_http_set_global_error_handler" (func $set_error_handler (param i32 i32) (result i32)))
  (import "env" "_http_error_page" (func $error_page (param i64 i32 i32) (result i32)))
  (import "env" "_cors_configure" (func $cors (param i32 i32 i32 i32 i32 i32 i64 i32) (result i32)))
  (import "env" "_security_configure" (func $security (param i32 i32) (result i32)))
  (import "env" "_req_header" (func $req_header (param i32 i32) (result i32)))
  (import "env" "_req_path" (func $req_path (result i32)))
  (import "env" "_res_download" (func $download (param i32 i32)))
  (memory (export "memory") 2)
  (global $heap (export "__heap_ptr") (mut i32) (i32.const 32768))
  (global $fail (mut i32) (i32.const 0))
  {raised_global}
{data}
  (func (export "malloc") (param $n i32) (result i32)
    (local $p i32)
    (if (global.get $fail) (then unreachable))
    (local.set $p (global.get $heap))
    (global.set $heap (i32.and (i32.add (i32.add (global.get $heap) (local.get $n)) (i32.const 7)) (i32.const -8)))
    (local.get $p))
  (func (export "main")
{main}  )
  (func (export "ok_h") (result i32) (i32.const {ok_body}))
  ;; An unhandled `error("...")`: flag the raised error, then stop.
  (func (export "raise_h") (result i32)
    (global.set $raised (i32.or (i32.shl (i32.const {raised_msg}) (i32.const 1)) (i32.const 1)))
    unreachable)
  ;; A trap: integer division by zero.
  (func (export "trap_h") (result i32)
    (i32.div_s (i32.const 1) (i32.sub (global.get $heap) (global.get $heap))))
  ;; Memory runs out inside a host function (clean-server-old #40).
  (func (export "oom_h") (result i32)
    (global.set $fail (i32.const 1))
    (call $req_path))
  (func (export "page_h") (result i32) (i32.const {page_body}))
  (func (export "dl_plain_h") (result i32)
    (call $download {plain_name})
    (i32.const {ok_body}))
  (func (export "dl_utf8_h") (result i32)
    (call $download {utf8_name})
    (i32.const {ok_body}))
  (func (export "nf_h") (result i32) (i32.const {nf_body}))
  (func (export "oops_h") (result i32) (i32.const {oops_body}))
  ;; handle: answers with the error message it was given.
  (func (export "err_h") (result i32)
    (call $req_header {x_clean_error}))
)"#,
        data = data_segments(),
        ok_body = addr("ok_body"),
        page_body = addr("page_body"),
        nf_body = addr("nf_body"),
        oops_body = addr("oops_body"),
        raised_msg = addr("raised_msg"),
        plain_name = raw("plain_name"),
        utf8_name = raw("utf8_name"),
        x_clean_error = raw("x_clean_error"),
    );
    wat::parse_str(&wat).unwrap_or_else(|e| panic!("fixture WAT: {e}\n{wat}"))
}

// ---------------------------------------------------------------------------
// Server process
// ---------------------------------------------------------------------------

struct Server {
    child: Child,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(opts: &ModuleOptions) -> Server {
    let dir = tempfile::tempdir().expect("tempdir");
    let wasm_path: PathBuf = dir.path().join("app.wasm");
    std::fs::write(&wasm_path, module(opts)).expect("write wasm");
    let port = pick_port();
    let stderr_log = dir.path().join("server.err");
    let mut child = Command::new(env!("CARGO_BIN_EXE_clean-server"))
        .arg(&wasm_path)
        .args(["--port", &port.to_string(), "--host", "127.0.0.1"])
        // Run from the temp dir so no ./public is auto-mounted.
        .current_dir(dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            std::fs::File::create(&stderr_log).expect("stderr log"),
        ))
        .spawn()
        .expect("spawn clean-server");
    if let Err(why) = wait_for_server(&mut child, port, &stderr_log, SERVER_START_TIMEOUT) {
        let _ = child.kill();
        let _ = child.wait();
        let err = std::fs::read_to_string(&stderr_log).unwrap_or_default();
        panic!("{why}\n--- stderr ---\n{err}");
    }
    Server {
        child,
        port,
        _dir: dir,
    }
}

struct Reply {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: String,
}

async fn get(server: &Server, path: &str, origin: Option<&str>) -> Reply {
    request(server, reqwest::Method::GET, path, origin, None).await
}

async fn request(
    server: &Server,
    method: reqwest::Method,
    path: &str,
    origin: Option<&str>,
    accept: Option<&str>,
) -> Reply {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let mut req = client.request(method, format!("http://127.0.0.1:{}{}", server.port, path));
    if let Some(origin) = origin {
        req = req.header("Origin", origin);
    }
    if let Some(accept) = accept {
        req = req.header("Accept", accept);
    }
    let resp = req.send().await.expect("request");
    Reply {
        status: resp.status().as_u16(),
        headers: resp.headers().clone(),
        body: resp.text().await.unwrap_or_default(),
    }
}

fn assert_internal_error_envelope(reply: &Reply, what: &str) {
    assert_eq!(reply.status, 500, "{what}: status");
    let v: serde_json::Value = serde_json::from_str(&reply.body)
        .unwrap_or_else(|e| panic!("{what}: body is not JSON ({e}): {}", reply.body));
    assert_eq!(
        v,
        serde_json::json!({"ok": false, "err": {"code": "INTERNAL_ERROR", "message": "Internal server error"}}),
        "{what}: body"
    );
}

const CURRENT: ModuleOptions = ModuleOptions {
    raised_error_export: true,
    cors_and_csp: false,
    error_handler: true,
    error_pages: false,
};

// ---------------------------------------------------------------------------
// SRV-46 — raised errors vs traps
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raised_error_reaches_handle_with_its_message() {
    let server = start(&CURRENT);
    let reply = get(&server, "/raise", None).await;
    assert_eq!(reply.status, 200, "handle: answered: {}", reply.body);
    assert_eq!(reply.body, "quota exceeded for ünïcode user");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trap_never_reaches_handle() {
    let server = start(&CURRENT);
    let reply = get(&server, "/trap", None).await;
    assert_internal_error_envelope(&reply, "trap");
    assert!(
        !reply.body.contains("wasm"),
        "no trap details: {}",
        reply.body
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_allocation_in_a_host_function_traps() {
    // clean-server-old #40: `_req_path` cannot allocate its result, so the
    // handler traps (500, `handle:` not called) instead of continuing with
    // a pointer to address 0.
    let server = start(&CURRENT);
    let reply = get(&server, "/oom", None).await;
    assert_internal_error_envelope(&reply, "allocation failure");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raised_error_without_handle_is_the_500_envelope() {
    let server = start(&ModuleOptions {
        error_handler: false,
        ..CURRENT
    });
    let reply = get(&server, "/raise", None).await;
    assert_internal_error_envelope(&reply, "raised error, no handle:");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn modules_without_raised_error_keep_the_old_behavior() {
    // Older compilers: every failure reaches `handle:` with the generic
    // message.
    let server = start(&ModuleOptions {
        raised_error_export: false,
        ..CURRENT
    });
    for path in ["/raise", "/trap"] {
        let reply = get(&server, path, None).await;
        assert_eq!(reply.status, 200, "{path}: handle: answered");
        assert_eq!(reply.body, "Internal server error", "{path}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_raised_error_does_not_leak_into_the_next_request() {
    let server = start(&CURRENT);
    assert_eq!(get(&server, "/raise", None).await.status, 200);
    let trap = get(&server, "/trap", None).await;
    assert_internal_error_envelope(&trap, "trap after a raised error");
    assert_eq!(get(&server, "/ok", None).await.body, "ok");
}

// ---------------------------------------------------------------------------
// SRV-42 — CORS closed by default
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_cors_headers_without_a_cors_block() {
    let server = start(&CURRENT);
    let reply = get(&server, "/ok", Some("https://evil.example")).await;
    assert_eq!(reply.status, 200);
    let cors: Vec<_> = reply
        .headers
        .keys()
        .filter(|k| k.as_str().starts_with("access-control-"))
        .collect();
    assert!(cors.is_empty(), "unexpected CORS headers: {cors:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declared_cors_block_still_applies() {
    let server = start(&ModuleOptions {
        cors_and_csp: true,
        ..CURRENT
    });
    let reply = get(&server, "/ok", Some("https://app.example")).await;
    assert_eq!(
        reply
            .headers
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://app.example")
    );
    let other = get(&server, "/ok", Some("https://evil.example")).await;
    assert!(other.headers.get("access-control-allow-origin").is_none());
}

// ---------------------------------------------------------------------------
// SRV-45 — Content-Security-Policy on HTML
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn csp_is_added_to_html_responses_only() {
    let server = start(&ModuleOptions {
        cors_and_csp: true,
        ..CURRENT
    });
    let page = get(&server, "/page", None).await;
    assert!(
        page.headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("text/html")),
        "fixture page is HTML"
    );
    assert_eq!(
        page.headers
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'self'")
    );
    let text = get(&server, "/ok", None).await;
    assert!(text.headers.get("content-security-policy").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_csp_without_a_security_block() {
    let server = start(&CURRENT);
    let page = get(&server, "/page", None).await;
    assert!(page.headers.get("content-security-policy").is_none());
}

// ---------------------------------------------------------------------------
// SRV-19 — download file names
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn download_names_plain_and_rfc_6266() {
    let server = start(&CURRENT);
    let plain = get(&server, "/dl-plain", None).await;
    assert_eq!(
        plain.headers.get("content-disposition").unwrap().as_bytes(),
        b"attachment; filename=\"report 2026.csv\""
    );
    let utf8 = get(&server, "/dl-utf8", None).await;
    assert_eq!(
        utf8.headers.get("content-disposition").unwrap().as_bytes(),
        b"attachment; filename=\"r_sum_ _final_.pdf\"; filename*=UTF-8''r%C3%A9sum%C3%A9%20%22final%22.pdf"
    );
}

// ---------------------------------------------------------------------------
// SRV-50 — routes: error: pages
// ---------------------------------------------------------------------------

const PAGES: ModuleOptions = ModuleOptions {
    error_pages: true,
    error_handler: false,
    ..CURRENT
};
const BROWSER: Option<&str> = Some("text/html,application/xhtml+xml,*/*;q=0.8");

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unmatched_page_request_gets_the_404_page() {
    let server = start(&PAGES);
    let reply = request(&server, reqwest::Method::GET, "/missing", None, BROWSER).await;
    assert_eq!(reply.status, 404);
    assert_eq!(reply.body, "<!DOCTYPE html><h1>Nothing here</h1>");
    assert!(
        reply.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html"),
        "{:?}",
        reply.headers
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_handler_gets_the_500_page() {
    let server = start(&PAGES);
    for path in ["/trap", "/raise"] {
        let reply = request(&server, reqwest::Method::GET, path, None, BROWSER).await;
        assert_eq!(reply.status, 500, "{path}");
        assert_eq!(
            reply.body, "<!DOCTYPE html><h1>Something broke</h1>",
            "{path}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_clients_and_other_methods_keep_the_envelope() {
    let server = start(&PAGES);
    let api = request(
        &server,
        reqwest::Method::GET,
        "/missing",
        None,
        Some("application/json"),
    )
    .await;
    assert_eq!(api.status, 404);
    assert!(api.body.contains("NOT_FOUND"), "{}", api.body);
    let post = request(&server, reqwest::Method::POST, "/missing", None, BROWSER).await;
    assert_eq!(post.status, 404);
    assert!(post.body.contains("NOT_FOUND"), "{}", post.body);
    let trap = get(&server, "/trap", None).await;
    assert_internal_error_envelope(&trap, "trap without Accept: text/html");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_error_pages_a_page_request_gets_the_envelope() {
    let server = start(&CURRENT);
    let reply = request(&server, reqwest::Method::GET, "/missing", None, BROWSER).await;
    assert_eq!(reply.status, 404);
    assert!(reply.body.contains("NOT_FOUND"), "{}", reply.body);
}
