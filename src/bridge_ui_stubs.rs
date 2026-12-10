//! Frame.ui server-side bridge stubs: component registration and slots,
//! which SSR code may import but the server does not use.
//!
//! Browser functions (`_ui_add_class`, `_storage_local_get`, ...) have no
//! stub here: a call to one from server code is a compile error (gap UI-12),
//! and the compiler leaves component handlers, which only the browser build
//! runs, out of server modules. `tests/ui_stubs_test.rs` checks that no
//! browser-only frame.ui bridge is registered.
//!
//! Server-side UI functions (`_ui_render_page`, `_ui_load_layout`, etc.) are
//! registered with real implementations in `bridge.rs::register_ui_functions`.

use crate::error::{RuntimeError, RuntimeResult};
use crate::wasm::WasmState;
use host_bridge::write_string_to_caller;
use wasmtime::{Caller, Linker};

macro_rules! register_bridge_fn {
    ($linker:expr, $name:literal, $func:expr) => {{
        $linker
            .func_wrap("env", $name, $func)
            .map_err(|e| RuntimeError::wasm(format!("Failed to define {}: {}", $name, e)))?;
        let _stripped: &str = $name.trim_start_matches('_');
        if $name.starts_with('_') && !$name.starts_with("__") {
            if let Some(_dot_idx) = _stripped.find('_') {
                let _dot_name =
                    format!("{}.{}", &_stripped[.._dot_idx], &_stripped[_dot_idx + 1..]);
                $linker
                    .alias("env", $name, "env", &_dot_name)
                    .map_err(|e| {
                        RuntimeError::wasm(format!(
                            "Failed to alias {} -> {}: {}",
                            $name, _dot_name, e
                        ))
                    })?;
            }
        }
    }};
}

pub fn register_ui_stubs(linker: &mut Linker<WasmState>) -> RuntimeResult<()> {
    // ── Event Handler Registration ────────────────────────────────────────────

    // ── State Management ──────────────────────────────────────────────────────

    // ── DOM Manipulation ──────────────────────────────────────────────────────

    // ── Form Binding & Validation ─────────────────────────────────────────────

    // ── Event Handler Context ─────────────────────────────────────────────────

    // ── Class & Style Manipulation ────────────────────────────────────────────

    // ── CSS Variables ─────────────────────────────────────────────────────────

    // ── Focus Management ──────────────────────────────────────────────────────

    // ── DOM Queries ───────────────────────────────────────────────────────────

    // ── Clipboard ─────────────────────────────────────────────────────────────

    // ── URL / Location ────────────────────────────────────────────────────────

    // ── Compiler-owned build_state keystore (no-op at runtime) ──
    // Registered at compile time by the WasmPluginAdapter; runtime stub exists
    // only so WASM modules referencing them can instantiate.
    register_bridge_fn!(linker, "_build_state_get", |mut caller: Caller<
        '_,
        WasmState,
    >,
                                                     _p0: i32,
                                                     _l0: i32|
     -> i32 {
        write_string_to_caller(&mut caller, "")
    });
    register_bridge_fn!(
        linker,
        "_build_state_set",
        |_caller: Caller<'_, WasmState>, _p0: i32, _l0: i32, _p1: i32, _l1: i32| {}
    );

    // ── Component / slot stubs (browser-only; SSR cannot dispatch component events) ──
    register_bridge_fn!(linker, "_ui_register_component", |_caller: Caller<
        '_,
        WasmState,
    >,
                                                           _p0: i32,
                                                           _l0: i32,
                                                           _p1: i32,
                                                           _l1: i32|
     -> i64 { 0 });
    register_bridge_fn!(linker, "_ui_get_component", |mut caller: Caller<
        '_,
        WasmState,
    >,
                                                      _p0: i32,
                                                      _l0: i32|
     -> i32 {
        write_string_to_caller(&mut caller, "")
    });
    register_bridge_fn!(linker, "_ui_set_slot", |_caller: Caller<'_, WasmState>,
                                                 _p0: i32,
                                                 _l0: i32,
                                                 _p1: i32,
                                                 _l1: i32|
     -> i64 { 0 });
    register_bridge_fn!(linker, "_ui_get_slot", |mut caller: Caller<
        '_,
        WasmState,
    >,
                                                 _p0: i32,
                                                 _l0: i32|
     -> i32 {
        write_string_to_caller(&mut caller, "")
    });

    // ── Storage (localStorage / sessionStorage) ───────────────────────────────

    // ── Keyboard Shortcuts (browser-only, may be emitted by events: DSL) ──────

    // ── Navigation (browser-only, may be emitted by events: DSL) ─────────────

    Ok(())
}
