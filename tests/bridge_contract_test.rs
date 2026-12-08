//! Bridge Contract Test
//!
//! Verifies that every function and alias defined in `function-registry.toml`
//! is resolvable in the server linker.  Unlike `bridge_compliance_test.rs`
//! (which stops at the first failure), this test collects **all** missing
//! registrations and reports them together, making it easier to spot
//! systematic omissions (e.g. an entire alias group missing).
//!
//! This is the load-bearing test for dual-name registration: a new bridge
//! function added without its dot-notation alias will be caught here before
//! it causes a production `LinkError`.
//!
//! See `foundation/spec/platform/HOST_BRIDGE.md § Dual Naming`.

use clean_server::bridge::create_linker;
use clean_server::router::Router;
use clean_server::wasm::WasmState;
use std::path::PathBuf;
use std::sync::Arc;
use wasmtime::{Engine, Module, Store};

// ---------------------------------------------------------------------------
// Registry types
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct Registry {
    #[allow(dead_code)]
    meta: RegistryMeta,
    functions: Vec<FunctionEntry>,
}

#[derive(serde::Deserialize)]
struct RegistryMeta {
    #[allow(dead_code)]
    version: String,
    #[allow(dead_code)]
    generated_from: Vec<String>,
}

#[derive(serde::Deserialize)]
struct FunctionEntry {
    name: String,
    layer: u32,
    #[allow(dead_code)]
    category: String,
    module: String,
    params: Vec<String>,
    returns: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[allow(dead_code)]
    description: String,
    // Empty = unrestricted (backward compat with pre-2026-06 entries).
    // See registry header "HOST SCOPING" section.
    #[serde(default)]
    hosts: Vec<String>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// `integer` is a 64-bit signed value on every bridge (registry header,
/// TYPE EXPANSION RULES): it expands to `i64` for host-bridge, server and
/// browser-hosted (plugin) functions alike.
fn expand_param_type(t: &str) -> Vec<&str> {
    match t {
        "string" => vec!["i32", "i32"],
        "integer" => vec!["i64"],
        "number" => vec!["f64"],
        "boolean" => vec!["i32"],
        "i32" => vec!["i32"],
        "i64" => vec!["i64"],
        "any" => vec!["i32"],
        // "ptr" param is a single i32 pointing into linear memory — the
        // callee reads a length prefix (or other framing) from that address.
        "ptr" => vec!["i32"],
        // "bytes" is one i32 pointer to a [4-byte LE length][bytes] buffer.
        "bytes" => vec!["i32"],
        other => panic!("Unknown param type in registry: '{}'", other),
    }
}

fn expand_return_type(t: &str) -> Option<&str> {
    match t {
        "void" => None,
        "ptr" => Some("i32"),
        "string" => Some("i32"), // string return = ptr to length-prefixed string
        "i32" => Some("i32"),
        "i64" => Some("i64"),
        "boolean" => Some("i32"),
        "integer" => Some("i64"),
        "number" => Some("f64"),
        "any" => Some("i32"),
        "bytes" => Some("i32"),
        other => panic!("Unknown return type in registry: '{}'", other),
    }
}

fn single_import_wat(module: &str, name: &str, params: &[String], returns: &str) -> String {
    let mut wat = format!("(module\n  (import \"{}\" \"{}\" (func", module, name);
    let wasm_params: Vec<&str> = params.iter().flat_map(|t| expand_param_type(t)).collect();
    if !wasm_params.is_empty() {
        wat.push_str(" (param");
        for p in &wasm_params {
            wat.push_str(&format!(" {}", p));
        }
        wat.push(')');
    }
    if let Some(ret) = expand_return_type(returns) {
        wat.push_str(&format!(" (result {})", ret));
    }
    wat.push_str("))\n)\n");
    wat
}

fn make_store(engine: &Engine) -> Store<WasmState> {
    let router = Arc::new(Router::new());
    Store::new(engine, WasmState::new(router))
}

// ---------------------------------------------------------------------------
// The contract test
// ---------------------------------------------------------------------------

/// Verify that every canonical function and every alias in `function-registry.toml`
/// is registered in the server linker.
///
/// Each function/alias is probed individually so **all** missing registrations
/// are collected and reported in one failure message, rather than stopping at
/// the first absent import.
///
/// This is the enforcement gate for the dual-name registration convention
/// (`register_bridge_fn!` macro).  It catches:
/// - A new `_namespace_fn` added without its `namespace.fn` alias.
/// - A function removed from the implementation but left in the registry.
/// - A signature mismatch between the registry and the implementation.
#[test]
fn bridge_covers_registry() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let registry_path = manifest_dir.join("../foundation/spec/platform/function-registry.toml");

    let toml_str = std::fs::read_to_string(&registry_path).unwrap_or_else(|e| {
        panic!(
            "bridge_covers_registry: Cannot read function-registry.toml at {:?}: {}",
            registry_path, e
        )
    });

    let registry: Registry = toml::from_str(&toml_str)
        .expect("bridge_covers_registry: Failed to parse function-registry.toml");

    let engine = Engine::default();
    let linker =
        create_linker(&engine).expect("bridge_covers_registry: Failed to create server linker");

    let mut missing: Vec<String> = Vec::new();

    for func in registry.functions.iter().filter(|f| {
        (f.layer == 2 || f.layer == 3)
            && (f.hosts.is_empty() || f.hosts.iter().any(|h| h == "server"))
    }) {
        // Probe canonical name.
        let wat = single_import_wat(&func.module, &func.name, &func.params, &func.returns);
        if let Ok(module) = Module::new(&engine, &wat) {
            let mut store = make_store(&engine);
            if linker.instantiate(&mut store, &module).is_err() {
                missing.push(format!("canonical  {}::{}", func.module, func.name));
            }
        }

        // Probe every alias.
        for alias in &func.aliases {
            let wat = single_import_wat(&func.module, alias, &func.params, &func.returns);
            if let Ok(module) = Module::new(&engine, &wat) {
                let mut store = make_store(&engine);
                if linker.instantiate(&mut store, &module).is_err() {
                    missing.push(format!(
                        "alias      {}::{} (of {})",
                        func.module, alias, func.name
                    ));
                }
            }
        }
    }

    assert!(
        missing.is_empty(),
        "bridge_covers_registry FAILED — {} registration(s) missing from the server linker:\n\n{}\n\n\
         Add each missing function/alias to the appropriate registration function.\n\
         Use the register_bridge_fn! macro for new _namespace_fn functions.\n\
         Never modify function-registry.toml to make this test pass.",
        missing.len(),
        missing.join("\n")
    );

    eprintln!(
        "bridge_covers_registry PASSED — all registry entries resolved by the server linker."
    );
}

/// Probe every registry entry whose name starts with `prefix` against the
/// server linker, using the signature the compiler emits for it, and return
/// the entries that fail to link.
fn stub_signature_mismatches(prefix: &str) -> Vec<String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let registry_path = manifest_dir.join("../foundation/spec/platform/function-registry.toml");
    let toml_str =
        std::fs::read_to_string(&registry_path).expect("Cannot read function-registry.toml");
    let registry: Registry =
        toml::from_str(&toml_str).expect("Failed to parse function-registry.toml");

    let engine = Engine::default();
    let linker = create_linker(&engine).expect("Failed to create server linker");

    let funcs: Vec<&FunctionEntry> = registry
        .functions
        .iter()
        .filter(|f| f.name.starts_with(prefix))
        .collect();
    assert!(
        !funcs.is_empty(),
        "registry must declare the frame.client {}* bridges",
        prefix
    );

    let mut mismatched: Vec<String> = Vec::new();
    for func in funcs {
        let wat = single_import_wat(&func.module, &func.name, &func.params, &func.returns);
        let module = Module::new(&engine, &wat).expect("generated WAT must be valid");
        let mut store = make_store(&engine);
        if let Err(e) = linker.instantiate(&mut store, &module) {
            mismatched.push(format!("{}::{} — {}", func.module, func.name, e));
        }
    }
    mismatched
}

/// The server registers no-op stubs for browser-hosted frame.client `_api_*`
/// bridges so modules that also contain client code (form:/send: blocks)
/// instantiate on the server. Those stubs must match the compiler-emitted
/// import exactly: `integer` is `i64` here too, as on every bridge.
#[test]
fn api_stubs_match_registry_signatures() {
    let mismatched = stub_signature_mismatches("_api_");
    assert!(
        mismatched.is_empty(),
        "{} _api_* stub(s) do not match function-registry.toml:\n{}",
        mismatched.len(),
        mismatched.join("\n")
    );
}

/// The frame.client `live.*` (WebSocket) and `stream.*` (event stream)
/// bridges are browser-hosted plugin bridges too: the compiler emits
/// `integer` as `i64` for them (`live.reconnect(url, ms)` imports
/// `(i32, i32, i64) -> i64`), so the server stubs must use the same
/// signature or a module that contains a `live.*` / `stream.*` call fails
/// to instantiate on the server.
#[test]
fn live_and_stream_stubs_match_registry_signatures() {
    // Updated: convergence decision client slice 5.6 — `_feed_*` became `_stream_*`
    let mut mismatched = stub_signature_mismatches("_live_");
    mismatched.extend(stub_signature_mismatches("_stream_"));
    assert!(
        mismatched.is_empty(),
        "{} _live_*/_stream_* stub(s) do not match function-registry.toml:\n{}",
        mismatched.len(),
        mismatched.join("\n")
    );
}
