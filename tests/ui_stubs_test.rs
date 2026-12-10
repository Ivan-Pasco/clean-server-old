//! UI Bridge Stub Coverage Test
//!
//! Verifies that the server linker registers every server-side frame.ui
//! bridge and none of the browser-only ones (gap UI-12: the compiler leaves
//! browser functions out of server builds, so the server needs no stubs).
//!
//! Without these stubs, any WASM module compiled with a client-hydration
//! component fails `Linker::instantiate` with
//! `unknown import: env::_ui_on_event`. This test catches missing stubs, wrong
//! signatures and trapping stubs before they cause production failures.
//!
//! # Source of truth
//!
//! The set of browser-side UI bridges comes from the function registry
//! (`foundation/spec/platform/function-registry.toml`): every entry in the
//! frame.ui categories (`ui`, `ui_browser`, `storage`) whose `hosts` field
//! includes `"browser"`. That covers both the SSR-stubbed entries
//! (`hosts = ["browser", "server"]`) and the browser-only entries
//! (`hosts = ["browser"]`) that the `events:` DSL may still emit into
//! server-mode WASM (`_ui_navigate`, `_ui_shortcut_*`, ...).
//!
//! # How It Works
//!
//! 1. Reads the registry and selects the browser-side UI entries.
//! 2. Generates one synthetic WAT module importing every function (with the
//!    plugin-bridge type convention, `integer` → `i32`, which is what the
//!    compiler emits for browser-hosted bridges) plus one exported probe per
//!    import that calls it with zero arguments.
//! 3. Instantiates it against the full server linker — fails with the precise
//!    missing import if any stub is absent or has the wrong signature.
//! 4. Calls every probe — fails listing every stub that traps.

use clean_server::bridge::create_linker;
use clean_server::router::Router;
use clean_server::wasm::WasmState;
use std::path::PathBuf;
use std::sync::Arc;
use wasmtime::{Engine, Module, Store};

/// Registry categories that make up the frame.ui bridge surface.
const UI_CATEGORIES: &[&str] = &["ui", "ui_browser", "storage"];

#[derive(serde::Deserialize)]
struct Registry {
    functions: Vec<FunctionEntry>,
}

#[derive(serde::Deserialize)]
struct FunctionEntry {
    name: String,
    category: String,
    module: String,
    params: Vec<String>,
    returns: String,
    #[serde(default)]
    hosts: Vec<String>,
}

fn load_ui_entries() -> Vec<FunctionEntry> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let registry_path = manifest_dir.join("../foundation/spec/platform/function-registry.toml");
    let text = std::fs::read_to_string(&registry_path)
        .unwrap_or_else(|e| panic!("Failed to read {}: {}", registry_path.display(), e));
    let registry: Registry = toml::from_str(&text).expect("Failed to parse function-registry.toml");
    registry
        .functions
        .into_iter()
        .filter(|f| UI_CATEGORIES.contains(&f.category.as_str()))
        .collect()
}

/// The frame.ui bridges the server implements (hosts include "server").
fn load_server_ui_entries() -> Vec<FunctionEntry> {
    load_ui_entries()
        .into_iter()
        .filter(|f| f.hosts.iter().any(|h| h == "server"))
        .collect()
}

/// The frame.ui bridges only the browser implements (hosts = ["browser"]).
fn load_browser_only_ui_entries() -> Vec<FunctionEntry> {
    load_ui_entries()
        .into_iter()
        .filter(|f| !f.hosts.is_empty() && f.hosts.iter().all(|h| h == "browser"))
        .collect()
}

/// Browser-hosted bridges use the same expansion as every other bridge:
/// `integer` is an `i64` (64-bit integer bridge ABI).
fn expand_param_type(t: &str) -> Vec<&'static str> {
    match t {
        "string" => vec!["i32", "i32"],
        "boolean" | "i32" | "ptr" | "any" | "bytes" => vec!["i32"],
        "integer" | "i64" => vec!["i64"],
        "number" => vec!["f64"],
        other => panic!("Unknown param type in function-registry.toml: '{}'", other),
    }
}

fn expand_return_type(t: &str) -> Option<&'static str> {
    match t {
        "" | "void" => None,
        "string" | "ptr" | "boolean" | "i32" | "any" | "bytes" => Some("i32"),
        "integer" | "i64" => Some("i64"),
        "number" => Some("f64"),
        other => panic!("Unknown return type in function-registry.toml: '{}'", other),
    }
}

fn zero_const(wasm_type: &str) -> String {
    format!("({}.const 0)", wasm_type)
}

/// Builds a module that imports every entry and exports `probe_<i>` calling
/// import `i` with zero arguments. It also exports `memory`, `malloc` and
/// `__heap_ptr` so string-returning stubs can write their (empty) result the
/// same way they do for compiler-generated modules.
fn generate_probe_module(entries: &[FunctionEntry]) -> String {
    let mut wat = String::from("(module\n");
    for (i, entry) in entries.iter().enumerate() {
        let params: Vec<&str> = entry
            .params
            .iter()
            .flat_map(|t| expand_param_type(t))
            .collect();
        let result = expand_return_type(&entry.returns);
        wat.push_str(&format!(
            "  (import \"{}\" \"{}\" (func $f{}",
            entry.module, entry.name, i
        ));
        if !params.is_empty() {
            wat.push_str(&format!(" (param {})", params.join(" ")));
        }
        if let Some(r) = result {
            wat.push_str(&format!(" (result {})", r));
        }
        wat.push_str("))\n");
    }
    wat.push_str("  (memory (export \"memory\") 1)\n");
    wat.push_str("  (global $heap (export \"__heap_ptr\") (mut i32) (i32.const 1024))\n");
    wat.push_str(
        "  (func (export \"malloc\") (param $n i32) (result i32)\n\
         \x20   (local $p i32)\n\
         \x20   (local.set $p (global.get $heap))\n\
         \x20   (global.set $heap (i32.add (global.get $heap) (local.get $n)))\n\
         \x20   (local.get $p))\n",
    );
    for (i, entry) in entries.iter().enumerate() {
        let args: Vec<String> = entry
            .params
            .iter()
            .flat_map(|t| expand_param_type(t))
            .map(zero_const)
            .collect();
        let call = format!("(call $f{} {})", i, args.join(" "));
        let body = if expand_return_type(&entry.returns).is_some() {
            format!("(drop {})", call)
        } else {
            call
        };
        wat.push_str(&format!("  (func (export \"probe_{}\") {})\n", i, body));
    }
    wat.push(')');
    wat
}

/// Every frame.ui bridge the registry gives the server links and runs.
#[test]
fn server_ui_bridges_link_and_run() {
    let entries = load_server_ui_entries();
    assert!(
        !entries.is_empty(),
        "Expected server-side UI bridge entries in function-registry.toml (categories {:?})",
        UI_CATEGORIES
    );

    let wat = generate_probe_module(&entries);
    let engine = Engine::default();
    let module = Module::new(&engine, &wat).unwrap_or_else(|e| {
        panic!(
            "Failed to parse synthetic UI WAT module ({} imports): {}\nWAT:\n{}",
            entries.len(),
            e,
            &wat[..wat.len().min(800)]
        )
    });

    let linker = create_linker(&engine).expect("create_linker should succeed");
    let router = Arc::new(Router::new());
    let state = WasmState::new(router);
    let mut store = Store::new(&engine, state);

    let instance = linker.instantiate(&mut store, &module).unwrap_or_else(|e| {
        panic!(
            "Failed to instantiate UI WAT module with {} imports: {}\n\
             A server-side `_ui_*` bridge is missing or has the wrong signature.",
            entries.len(),
            e
        )
    });

    let mut trapped: Vec<String> = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let probe = instance
            .get_typed_func::<(), ()>(&mut store, &format!("probe_{}", i))
            .expect("probe export must exist");
        if let Err(e) = probe.call(&mut store, ()) {
            trapped.push(format!("{} — {}", entry.name, e));
        }
    }
    assert!(
        trapped.is_empty(),
        "{} server-side UI bridge(s) trapped:\n{}",
        trapped.len(),
        trapped.join("\n")
    );
}

/// Gap UI-12: a browser function is a compile error in a server build, so
/// the server has no stub for any browser-only frame.ui bridge.
// Updated: convergence decision lib-ui UI-12 — this test used to require a
// server stub for every browser-side bridge.
#[test]
fn browser_only_ui_bridges_have_no_server_stub() {
    let entries = load_browser_only_ui_entries();
    assert!(
        entries.len() >= 40,
        "Expected at least 40 browser-only UI bridge entries in function-registry.toml — found {}",
        entries.len()
    );
    let engine = Engine::default();
    let linker = create_linker(&engine).expect("create_linker should succeed");
    let router = Arc::new(Router::new());
    let mut store = Store::new(&engine, WasmState::new(router));
    let stubbed: Vec<&str> = entries
        .iter()
        .filter(|e| linker.get(&mut store, &e.module, &e.name).is_some())
        .map(|e| e.name.as_str())
        .collect();
    assert!(
        stubbed.is_empty(),
        "browser-only frame.ui bridges with a server stub: {}",
        stubbed.join(", ")
    );
}
