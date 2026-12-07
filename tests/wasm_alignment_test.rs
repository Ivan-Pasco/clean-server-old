//! WASM Alignment Tests
//!
//! Validates that the server linker can instantiate actual WASM binaries and
//! that the host function signatures provided by the linker match what compiled
//! WASM modules import.
//!
//! This closes the "three-way disagreement" gap: while the spec compliance test
//! validates registry <-> implementation, these tests validate
//! implementation <-> actual compiled binaries.
//!
//! # Tests
//!
//! 1. `test_examples_compile_and_instantiate_with_cln` — compiles every
//!    examples/**/*.cln and instantiates it against the full server linker.
//! 2. `test_compile_and_instantiate_with_cln` — compiles a minimal Clean
//!    Language source and instantiates the result.
//!
//! Tests 1 and 2 need the `cln` compiler (`~/.cleen/bin/cln`) and fail
//! without it. CI runs them in the e2e job, which installs the compiler, and
//! skips them (`--skip _with_cln`) in the integration job, which does not.
//! 3. `test_linker_provides_all_standard_imports` — a static WAT contract
//!    listing every import the current compiler is known to generate.

mod common;

use clean_server::bridge::create_linker;
use clean_server::router::Router;
use clean_server::wasm::WasmState;
use common::compile_cln;
use std::path::PathBuf;
use std::sync::Arc;
use wasmtime::{Engine, Module, Store};

// ---------------------------------------------------------------------------
// Helper: create a minimal WasmState + Store for instantiation attempts
// ---------------------------------------------------------------------------

fn make_store(engine: &Engine) -> Store<WasmState> {
    let router = Arc::new(Router::new());
    let state = WasmState::new(router);
    Store::new(engine, state)
}

// ---------------------------------------------------------------------------
// Helper: attempt to instantiate a pre-compiled .wasm file.
//
// Returns Ok(()) on success or Err with a detailed diagnostic message.
// ---------------------------------------------------------------------------

fn try_instantiate_wasm_file(engine: &Engine, wasm_path: &std::path::Path) -> Result<(), String> {
    let wasm_bytes = std::fs::read(wasm_path)
        .map_err(|e| format!("Failed to read {}: {}", wasm_path.display(), e))?;

    let module = Module::from_binary(engine, &wasm_bytes).map_err(|e| {
        format!(
            "Failed to parse WASM module at {}: {}",
            wasm_path.display(),
            e
        )
    })?;

    let linker =
        create_linker(engine).map_err(|e| format!("Failed to create server linker: {}", e))?;

    let mut store = make_store(engine);

    linker.instantiate(&mut store, &module).map_err(|e| {
        // Produce a clear message that identifies exactly which import failed.
        // Wasmtime's error message already names the missing/mismatched import.
        format!(
            "Instantiation failed for {}:\n  {}\n\n\
             This means the server linker does not provide (or has the wrong \
             signature for) a host function that the compiled binary imports. \
             Check the function name and signature against the server \
             implementation in src/bridge.rs and host-bridge/src/wasm_linker/.",
            wasm_path.display(),
            e
        )
    })?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Test 1: Compile every example under examples/ and instantiate it.
//
// The examples are the programs users copy from, so each must still compile
// with the current compiler and load on this server.
// ---------------------------------------------------------------------------

#[test]
fn test_examples_compile_and_instantiate_with_cln() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let examples_dir = manifest_dir.join("examples");

    let sources = collect_files(&examples_dir, "cln");
    assert!(
        !sources.is_empty(),
        "no .cln examples found under {}",
        examples_dir.display()
    );

    let engine = Engine::default();
    let temp_dir = tempfile::TempDir::new().expect("Failed to create temp directory");
    let mut failures: Vec<String> = Vec::new();

    for (index, source_path) in sources.iter().enumerate() {
        let wasm_path = temp_dir.path().join(format!("example_{index}.wasm"));
        let result = compile_cln(source_path, &wasm_path, &[])
            .and_then(|()| try_instantiate_wasm_file(&engine, &wasm_path));
        if let Err(msg) = result {
            failures.push(format!("{}:\n{}", source_path.display(), msg));
        }
    }

    assert!(
        failures.is_empty(),
        "{} of {} example(s) failed to compile or instantiate:\n\n{}",
        failures.len(),
        sources.len(),
        failures.join("\n\n---\n\n")
    );
}

/// Recursively collect all files with extension `ext` under `dir`.
fn collect_files(dir: &std::path::Path, ext: &str) -> Vec<PathBuf> {
    let mut result = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return result;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            result.extend(collect_files(&path, ext));
        } else if path.extension().and_then(|e| e.to_str()) == Some(ext) {
            result.push(path);
        }
    }
    result.sort();
    result
}

// ---------------------------------------------------------------------------
// Test 2: Compile a minimal Clean Language source then instantiate it.
//
// This is the highest-fidelity test: it uses the actual compiler to produce
// a binary and immediately checks that the server linker can satisfy all of
// its imports. It needs `~/.cleen/bin/cln`; CI runs the `_with_cln` tests in
// the e2e job, which installs the compiler.
// ---------------------------------------------------------------------------

#[test]
fn test_compile_and_instantiate_with_cln() {
    // Changed: one source in the current syntax (`start:` before
    // `functions:`, `_http_route` naming its handler export) replaces the
    // list of old/new syntax candidates; the `plugins: frame.server` block is
    // gone because the calls below are host bridge functions that need no
    // plugin, and CI has no plugins installed.
    let source = r#"start:
	integer status = 0
	status = _http_route("GET", "/test", "routeHandler0")
	integer listenStatus = _http_listen(3000)

functions:
	string routeHandler0()
		return _req_body()
"#;

    let temp_dir = tempfile::TempDir::new().expect("Failed to create temp directory");
    let source_path = temp_dir.path().join("alignment_test.cln");
    let wasm_path = temp_dir.path().join("alignment_test.wasm");
    std::fs::write(&source_path, source).expect("Failed to write alignment_test.cln");

    if let Err(msg) = compile_cln(&source_path, &wasm_path, &[]) {
        panic!("test_compile_and_instantiate_with_cln: {msg}");
    }

    let engine = Engine::default();
    if let Err(msg) = try_instantiate_wasm_file(&engine, &wasm_path) {
        panic!(
            "test_compile_and_instantiate_with_cln: The compiled binary \
             could not be instantiated against the server linker.\n\n{}",
            msg
        );
    }
}

// ---------------------------------------------------------------------------
// Test 3: Static WAT contract — every import the compiler is known to emit.
//
// This is a compile-time contract.  If the server linker ever stops providing
// one of these functions (or changes its signature), this test catches it
// immediately without needing a compiled binary or a running compiler.
//
// Signatures are derived directly from the host-bridge and bridge.rs
// implementations, verified against actual source code.
//
// Convention:
//   - length-prefixed string ptr  => single i32
//   - raw (ptr, len) string pair  => (i32 i32)
//   - integer                     => i64
//   - number/float                => f64
//   - boolean / status / index    => i32
// ---------------------------------------------------------------------------

/// WAT module that imports every function the Clean Language compiler is known
/// to generate.  The module itself does nothing — we only need the linker to
/// be able to satisfy all imports.
const FULL_CONTRACT_WAT: &str = r#"
(module
  ;; -----------------------------------------------------------------------
  ;; IMPORTANT: All imports must appear before any local definitions in the
  ;; WASM text format.  Local definitions (memory, global, func) come last.
  ;;
  ;; This WAT module lists every host function that the server linker
  ;; provides, with the exact signature used in the implementation.
  ;; Verified against:
  ;;   - host-bridge/src/wasm_linker/console.rs
  ;;   - host-bridge/src/wasm_linker/memory.rs
  ;;   - host-bridge/src/wasm_linker/string_ops.rs
  ;;   - host-bridge/src/wasm_linker/math.rs
  ;;   - host-bridge/src/wasm_linker/http_client.rs
  ;;   - host-bridge/src/wasm_linker/file_io.rs
  ;;   - host-bridge/src/wasm_linker/database.rs
  ;;   - src/bridge.rs (Layer 3)
  ;; -----------------------------------------------------------------------

  ;; -----------------------------------------------------------------------
  ;; Layer 2 — Console (module "env")
  ;; print/printl/print_string use raw (ptr: i32, len: i32) pairs.
  ;; print_integer uses i64 per spec.
  ;; -----------------------------------------------------------------------
  (import "env" "print"         (func (param i32 i32)))
  (import "env" "printl"        (func (param i32 i32)))
  (import "env" "print_string"  (func (param i32 i32)))
  (import "env" "print_integer" (func (param i64)))
  (import "env" "print_float"   (func (param f64)))
  (import "env" "print_boolean" (func (param i32)))
  (import "env" "console_log"   (func (param i32 i32)))
  (import "env" "console_error" (func (param i32 i32)))

  ;; -----------------------------------------------------------------------
  ;; Layer 2 — Memory runtime (module "memory_runtime")
  ;; -----------------------------------------------------------------------
  (import "memory_runtime" "mem_alloc"      (func (param i32 i32) (result i32)))
  (import "memory_runtime" "mem_retain"     (func (param i32)))
  (import "memory_runtime" "mem_release"    (func (param i32)))
  (import "memory_runtime" "mem_scope_push" (func))
  (import "memory_runtime" "mem_scope_pop"  (func))

  ;; -----------------------------------------------------------------------
  ;; Layer 2 — String operations (module "env")
  ;;
  ;; Single-string functions use a length-prefixed ptr (single i32).
  ;; Two-string functions use two length-prefixed ptrs (two i32 values).
  ;; Three-arg functions use three ptrs.
  ;; -----------------------------------------------------------------------

  ;; concat: (ptr1, ptr2) -> result_ptr
  (import "env" "string_concat"    (func (param i32 i32) (result i32)))
  (import "env" "string.concat"    (func (param i32 i32) (result i32)))

  ;; substring: (str_ptr, start: i32, end: i32) -> result_ptr
  (import "env" "string_substring" (func (param i32 i32 i32) (result i32)))
  (import "env" "string.substring" (func (param i32 i32 i32) (result i32)))

  ;; trim variants: (ptr) -> result_ptr
  (import "env" "string_trim"       (func (param i32) (result i32)))
  (import "env" "string.trim"       (func (param i32) (result i32)))
  (import "env" "string_trim_start" (func (param i32) (result i32)))
  (import "env" "string.trimStart"  (func (param i32) (result i32)))
  (import "env" "string_trim_end"   (func (param i32) (result i32)))
  (import "env" "string.trimEnd"    (func (param i32) (result i32)))

  ;; case: (ptr) -> result_ptr — registered as camelCase (not snake_case)
  (import "env" "string_toUpperCase" (func (param i32) (result i32)))
  (import "env" "string.toUpperCase" (func (param i32) (result i32)))
  (import "env" "string_toLowerCase" (func (param i32) (result i32)))
  (import "env" "string.toLowerCase" (func (param i32) (result i32)))

  ;; replace: (str_ptr, from_ptr, to_ptr) -> result_ptr
  (import "env" "string_replace" (func (param i32 i32 i32) (result i32)))
  (import "env" "string.replace" (func (param i32 i32 i32) (result i32)))

  ;; split: (str_ptr, delim_ptr) -> list_ptr (Clean list<string>: 16-byte header
  ;; + N*4-byte element pointers; behavior verified in string_split_test.rs)
  (import "env" "string_split"   (func (param i32 i32) (result i32)))
  (import "env" "string.split"   (func (param i32 i32) (result i32)))

  ;; index_of: (haystack_ptr, needle_ptr) -> i32
  (import "env" "string_index_of" (func (param i32 i32) (result i32)))

  ;; compare: (a_ptr, b_ptr) -> i32 (-1 / 0 / 1)
  (import "env" "string_compare"  (func (param i32 i32) (result i32)))

  ;; -----------------------------------------------------------------------
  ;; Layer 2 — Type conversions (module "env")
  ;;
  ;; int_to_string takes i32 (NOT i64).
  ;; string_to_int / string_to_float take a single length-prefixed ptr.
  ;; -----------------------------------------------------------------------
  (import "env" "int_to_string"    (func (param i32) (result i32)))
  (import "env" "integer.toString" (func (param i32) (result i32)))
  (import "env" "float_to_string"  (func (param f64) (result i32)))
  (import "env" "number.toString"  (func (param f64) (result i32)))
  (import "env" "bool_to_string"   (func (param i32) (result i32)))
  (import "env" "boolean.toString" (func (param i32) (result i32)))
  (import "env" "string_to_int"    (func (param i32) (result i32)))
  (import "env" "string.toInteger" (func (param i32) (result i32)))
  (import "env" "string_to_float"  (func (param i32) (result f64)))
  (import "env" "string.toNumber"  (func (param i32) (result f64)))
  (import "env" "string_to_bool"   (func (param i32) (result i32)))
  (import "env" "string.toBoolean" (func (param i32) (result i32)))

  ;; -----------------------------------------------------------------------
  ;; Layer 2 — Math (module "env")
  ;; Note: natural log is math_ln (NOT math_log).
  ;; -----------------------------------------------------------------------
  (import "env" "math_pow"    (func (param f64 f64) (result f64)))
  (import "env" "math_sqrt"   (func (param f64) (result f64)))
  (import "env" "math_abs"    (func (param f64) (result f64)))
  (import "env" "math_floor"  (func (param f64) (result f64)))
  (import "env" "math_ceil"   (func (param f64) (result f64)))
  (import "env" "math_round"  (func (param f64) (result f64)))
  (import "env" "math_trunc"  (func (param f64) (result f64)))
  (import "env" "math_sign"   (func (param f64) (result f64)))
  (import "env" "math_sin"    (func (param f64) (result f64)))
  (import "env" "math_cos"    (func (param f64) (result f64)))
  (import "env" "math_tan"    (func (param f64) (result f64)))
  (import "env" "math_asin"   (func (param f64) (result f64)))
  (import "env" "math_acos"   (func (param f64) (result f64)))
  (import "env" "math_atan"   (func (param f64) (result f64)))
  (import "env" "math_atan2"  (func (param f64 f64) (result f64)))
  (import "env" "math_sinh"   (func (param f64) (result f64)))
  (import "env" "math_cosh"   (func (param f64) (result f64)))
  (import "env" "math_tanh"   (func (param f64) (result f64)))
  (import "env" "math_ln"     (func (param f64) (result f64)))
  (import "env" "math_log10"  (func (param f64) (result f64)))
  (import "env" "math_log2"   (func (param f64) (result f64)))
  (import "env" "math_exp"    (func (param f64) (result f64)))
  (import "env" "math_exp2"   (func (param f64) (result f64)))
  (import "env" "math_min"    (func (param f64 f64) (result f64)))
  (import "env" "math_max"    (func (param f64 f64) (result f64)))
  (import "env" "math_pi"     (func (result f64)))
  (import "env" "math_e"      (func (result f64)))
  (import "env" "math_random" (func (result f64)))

  ;; -----------------------------------------------------------------------
  ;; Layer 2 — HTTP client (module "env")
  ;; All use raw (ptr: i32, len: i32) pairs for URL / body strings.
  ;; -----------------------------------------------------------------------
  (import "env" "http_get"       (func (param i32 i32) (result i32)))
  (import "env" "http_post"      (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "http_put"       (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "http_patch"     (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "http_delete"    (func (param i32 i32) (result i32)))
  (import "env" "http_head"      (func (param i32 i32) (result i32)))
  (import "env" "http_options"   (func (param i32 i32) (result i32)))
  (import "env" "http_post_json" (func (param i32 i32 i32 i32) (result i32)))

  ;; -----------------------------------------------------------------------
  ;; Layer 2 — File I/O (module "env")
  ;; file_read takes a mode parameter: (path_ptr, path_len, mode) -> ptr
  ;; -----------------------------------------------------------------------
  (import "env" "file_read"   (func (param i32 i32 i32) (result i32)))
  (import "env" "file_write"  (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "file_exists" (func (param i32 i32) (result i32)))
  (import "env" "file_delete" (func (param i32 i32) (result i32)))
  (import "env" "file_append" (func (param i32 i32 i32 i32) (result i32)))

  ;; -----------------------------------------------------------------------
  ;; Layer 2 — Database (module "env")
  ;; -----------------------------------------------------------------------
  (import "env" "_db_query"    (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "_db_execute"  (func (param i32 i32 i32 i32) (result i64))) ;; Updated: convergence decision 2.9
  (import "env" "_db_begin"    (func (result i32)))
  (import "env" "_db_commit"   (func (result i32)))
  (import "env" "_db_rollback" (func (result i32)))

  ;; -----------------------------------------------------------------------
  ;; Layer 3 — HTTP server (module "env", src/bridge.rs)
  ;; String parameters use raw (ptr: i32, len: i32) pairs.
  ;; -----------------------------------------------------------------------

  ;; _http_listen: (port: i32) -> i32
  (import "env" "_http_listen" (func (param i64) (result i32))) ;; Updated: convergence decision 2.9

  ;; _http_route: (method_ptr, method_len, path_ptr, path_len, handler_ptr, handler_len) -> i32
  (import "env" "_http_route" (func (param i32 i32 i32 i32 i32 i32) (result i32)))

  ;; _http_route_protected: (method_ptr, method_len, path_ptr, path_len, handler_ptr, handler_len, role_ptr, role_len) -> i32
  (import "env" "_http_route_protected" (func (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))

  ;; _http_serve_static: (prefix_ptr, prefix_len, dir_ptr, dir_len) -> i32
  (import "env" "_http_serve_static" (func (param i32 i32 i32 i32) (result i32)))

  ;; -----------------------------------------------------------------------
  ;; Layer 3 — Request context (module "env")
  ;; Key parameters use raw (ptr, len); zero-arg accessors return a ptr.
  ;; -----------------------------------------------------------------------
  (import "env" "_req_param"      (func (param i32 i32) (result i32)))
  (import "env" "_req_query"      (func (param i32 i32) (result i32)))
  (import "env" "_req_body"       (func (result i32)))
  (import "env" "_req_header"     (func (param i32 i32) (result i32)))
  (import "env" "_req_method"     (func (result i32)))
  (import "env" "_req_path"       (func (result i32)))
  (import "env" "_req_cookie"     (func (param i32 i32) (result i32)))
  (import "env" "_req_headers"    (func (result i32)))
  (import "env" "_req_form"       (func (result i32)))
  (import "env" "_req_ip"         (func (result i32)))
  (import "env" "_req_body_field" (func (param i32 i32) (result i32)))
  ;; Updated: convergence decision 2.9 — user-facing integers are i64
  (import "env" "_req_param_int"  (func (param i32 i32) (result i64)))

  ;; -----------------------------------------------------------------------
  ;; Layer 3 — Response (module "env")
  ;; -----------------------------------------------------------------------

  ;; _http_respond: (status, ct_ptr, ct_len, body_ptr, body_len) -> i32
  (import "env" "_http_respond"   (func (param i64 i32 i32 i32 i32) (result i32))) ;; Updated: convergence decision 2.9

  ;; _http_redirect: (status, url_ptr, url_len) -> i32
  (import "env" "_http_redirect"  (func (param i64 i32 i32) (result i32)))

  ;; _http_set_header: (name_ptr, name_len, val_ptr, val_len) -> void (per function-registry.toml)
  ;; _res_set_header:  (name_ptr, name_len, val_ptr, val_len) -> i32 (boolean)
  (import "env" "_http_set_header" (func (param i32 i32 i32 i32)))
  (import "env" "_res_set_header"  (func (param i32 i32 i32 i32) (result i32)))

  ;; _res_redirect: (url_ptr, url_len, status_code) -> i32
  (import "env" "_res_redirect"   (func (param i32 i32 i64) (result i32)))

  ;; _res_status: (code: i32)
  (import "env" "_res_status"     (func (param i64)))

  ;; _res_body: (body_ptr, body_len)
  (import "env" "_res_body"       (func (param i32 i32)))

  ;; _res_json: (json_ptr, json_len)
  (import "env" "_res_json"       (func (param i32 i32)))

  ;; _http_set_cache: (max_age: i64) -> i32 (Updated: convergence decision 2.9)
  (import "env" "_http_set_cache" (func (param i64) (result i32)))

  ;; _http_no_cache: () -> i32
  (import "env" "_http_no_cache"  (func (result i32)))

  ;; -----------------------------------------------------------------------
  ;; Layer 3 — JSON helpers (module "env", src/bridge.rs)
  ;; -----------------------------------------------------------------------
  ;; Note: _json_parse is NOT registered by the server — only _json_encode
  ;; and _json_decode are available (_json_get was dropped with compiler
  ;; 0.33.213, decision STD-40).
  (import "env" "_json_encode" (func (param i32 i32) (result i32)))
  (import "env" "_json_decode" (func (param i32 i32) (result i32)))

  ;; -----------------------------------------------------------------------
  ;; Layer 3 — Authentication (module "env")
  ;; -----------------------------------------------------------------------
  (import "env" "_auth_get_session"   (func (result i32)))
  (import "env" "_auth_require_auth"  (func (result i32)))
  (import "env" "_auth_require_role"  (func (param i32 i32) (result i32)))
  (import "env" "_auth_can"           (func (param i32 i32) (result i32)))
  (import "env" "_auth_has_any_role"  (func (param i32 i32) (result i32)))
  (import "env" "_auth_set_session"   (func (param i32 i32) (result i32)))
  (import "env" "_auth_clear_session" (func (result i32)))
  (import "env" "_auth_user_id"       (func (result i64)))
  (import "env" "_auth_user_role"     (func (result i32)))

  ;; -----------------------------------------------------------------------
  ;; Layer 3 — Session management (module "env")
  ;;
  ;; _session_store: session_id, key, value use length-prefixed ptrs (i32
  ;; each), plus ttl (i64, a Clean integer) and flags (i32).
  ;; _session_exists / _session_set_csrf use raw (ptr, len) pairs.
  ;; _http_set_cookie uses two length-prefixed ptrs (name_ptr, value_ptr).
  ;; -----------------------------------------------------------------------
  (import "env" "_session_store"    (func (param i32 i32 i32 i64 i32) (result i32))) ;; Updated: convergence decision 2.9 (ttl i64)
  (import "env" "_session_get"      (func (result i32)))
  (import "env" "_session_delete"   (func (result i32)))
  (import "env" "_session_exists"   (func (param i32 i32) (result i32)))
  (import "env" "_session_set_csrf" (func (param i32 i32) (result i32)))
  (import "env" "_session_get_csrf" (func (result i32)))
  (import "env" "_http_set_cookie"  (func (param i32 i32) (result i32)))

  ;; -----------------------------------------------------------------------
  ;; Layer 3 — Roles (module "env")
  ;; -----------------------------------------------------------------------
  (import "env" "_roles_register"       (func (param i32 i32) (result i32)))
  (import "env" "_role_has_permission"  (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "_role_get_permissions" (func (param i32 i32) (result i32)))

  ;; -----------------------------------------------------------------------
  ;; Local definitions — MUST appear AFTER all imports per WASM spec.
  ;; -----------------------------------------------------------------------
  (memory (export "memory") 1)
  (global $heap_ptr (export "__heap_ptr") (mut i32) (i32.const 1024))

  ;; Minimal bump-allocator malloc stub.  Host functions that write strings
  ;; back into WASM memory use the "memory" export and this global.
  (func (export "malloc") (param i32) (result i32)
    (local $old_ptr i32)
    (local.set $old_ptr (global.get $heap_ptr))
    (global.set $heap_ptr (i32.add (global.get $heap_ptr) (local.get 0)))
    (local.get $old_ptr)
  )
)
"#;

#[test]
fn test_linker_provides_all_standard_imports() {
    let engine = Engine::default();

    // Parse the WAT contract into a WASM module.
    let module = Module::new(&engine, FULL_CONTRACT_WAT).unwrap_or_else(|e| {
        panic!(
            "test_linker_provides_all_standard_imports: WAT contract failed to parse.\n\
             This is a bug in the test itself — fix the WAT syntax.\n\
             Error: {}",
            e
        )
    });

    // Create the full server linker (Layer 2 + Layer 3).
    let linker = create_linker(&engine).unwrap_or_else(|e| {
        panic!(
            "test_linker_provides_all_standard_imports: Failed to create server linker: {}",
            e
        )
    });

    let mut store = make_store(&engine);

    // If the linker cannot instantiate the module, wasmtime will report exactly
    // which import is missing or has the wrong signature.
    linker.instantiate(&mut store, &module).unwrap_or_else(|e| {
        panic!(
            "test_linker_provides_all_standard_imports: CONTRACT FAILURE\n\n\
             The server linker is missing a host function or has a signature \
             mismatch for a function that compiled WASM binaries import.\n\n\
             Wasmtime error (identifies the exact failing import):\n  {}\n\n\
             Fix the implementation in src/bridge.rs or \
             host-bridge/src/wasm_linker/ to match the contract, not the \
             other way around.",
            e
        )
    });

    // Count imports for the success message.
    let import_count = module.imports().count();
    eprintln!(
        "test_linker_provides_all_standard_imports: PASSED — linker satisfied \
         all {} imports in the standard contract.",
        import_count
    );
}

// ---------------------------------------------------------------------------
// Test: mem_alloc argument order honors compiler-emitted (type_id, size).
//
// Regression for RUNTIME-WASMTIME-DIVERGES-FROM-CLN-TEST (fingerprint
// d8c010f7a7b2). Before the fix, the linker bound mem_alloc's parameters as
// (size, align) — but the compiler emits `mem_alloc(type_id, size)`. Every
// allocation therefore had size=0, the bump allocator never advanced, and the
// next allocation returned the same pointer. json.encode of an object literal
// trapped because the three Any-box allocations all overlapped.
//
// This test asserts the second sequential allocation lands at a strictly
// greater pointer than the first (proving size was honored, not coerced to 0).
// ---------------------------------------------------------------------------

#[test]
fn test_mem_alloc_honors_compiler_size_arg() {
    let wat = r#"
        (module
            (import "memory_runtime" "mem_alloc"
                (func $mem_alloc (param i32 i32) (result i32)))
            (memory (export "memory") 1)
            (global $heap_ptr (mut i32) (i32.const 4152))
            (global (export "__heap_ptr") (mut i32) (i32.const 4152))
            ;; alloc_twice() calls mem_alloc(0, 12) twice and returns
            ;; (second_ptr - first_ptr). A working host returns >= 12;
            ;; the buggy host (which read size from the first arg, getting 0)
            ;; returns 0 because the bump allocator never advances.
            (func (export "alloc_twice") (result i32)
                (local $a i32)
                (local $b i32)
                (local.set $a (call $mem_alloc (i32.const 0) (i32.const 12)))
                (local.set $b (call $mem_alloc (i32.const 0) (i32.const 12)))
                (i32.sub (local.get $b) (local.get $a))
            )
        )
    "#;

    let engine = Engine::default();
    let module = Module::new(&engine, wat).expect("compile WAT");
    let linker = create_linker(&engine).expect("create linker");
    let mut store = make_store(&engine);

    let instance = linker
        .instantiate(&mut store, &module)
        .expect("instantiate module");

    let alloc_twice = instance
        .get_typed_func::<(), i32>(&mut store, "alloc_twice")
        .expect("get alloc_twice export");

    let diff = alloc_twice.call(&mut store, ()).expect("call alloc_twice");

    assert!(
        diff >= 12,
        "mem_alloc argument order regression: two sequential 12-byte allocations \
         returned pointers differing by {} (expected >= 12). The host is reading \
         size from the wrong argument — compiler emits (type_id, size), the host \
         must consume (type_id, size). See RUNTIME-WASMTIME-DIVERGES-FROM-CLN-TEST.",
        diff
    );
}

// ---------------------------------------------------------------------------
// Test: the server no longer links `_json_get` or its `json.get` alias.
//
// Compiler 0.33.213 removed `json.get(data, path)` (convergence decision
// STD-40): JSON is read with dots and brackets on parsed data, which the
// compiled module does itself, so no module imports `_json_get` any more and
// the bridge is gone from function-registry.toml and runtime-abi/v1.toml.
// ---------------------------------------------------------------------------

#[test]
fn test_linker_no_longer_provides_json_get() {
    let engine = Engine::default();
    let linker = create_linker(&engine).expect("create server linker");
    for name in ["_json_get", "json.get"] {
        let wat =
            format!(r#"(module (import "env" "{name}" (func (param i32 i32) (result i32))))"#);
        let module = Module::new(&engine, &wat).expect("parse WAT");
        let mut store = make_store(&engine);
        assert!(
            linker.instantiate(&mut store, &module).is_err(),
            "the server linker still provides `{name}`; it was removed with \
             compiler 0.33.213 (decision STD-40)"
        );
    }
}
