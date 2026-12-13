# KNOWLEDGE.md — Clean Server

Known considerations and areas to watch. Read before modifying server code.

---

## 1. Host Bridge Contract

**What:** The server implements the Layer 2 (Host Bridge) and Layer 3 (Server Extensions) functions that WASM modules import. The function signatures in the server MUST match exactly what the compiler generates as WASM imports. Any mismatch causes runtime link failures.

**Where:** Bridge function implementations, WASM module instantiation code

**Watch for:** Adding or modifying bridge functions requires coordinating with `foundation/spec/platform/HOST_BRIDGE.md` and the corresponding plugin.toml `[bridge]` section. The compiler reads plugin.toml to generate import declarations.

---

## 2. String Passing Convention

**What:** Strings cross the WASM-host boundary as `(ptr, len)` pairs. The server must read from WASM memory using the length-prefix format (4 bytes length + content). Functions with `expand_strings = true` in plugin.toml have their string parameters automatically expanded by the compiler.

**Watch for:** Changes to string memory layout in the compiler must be mirrored in the server's string reading/writing code.

---

## 3. Integer Width (64-bit since 1.9.133)

**What:** Clean `integer` is a 64-bit signed value. Every bridge whose registry designator is `"integer"` takes and returns WASM `i64`, on host bridges and plugin bridges (frame.canvas, frame.ui, frame.client `_api_*` / `_live_*` / `_feed_*`) alike. Raw designators keep their width: `"i32"`, `"boolean"`, `"handler"`, `"string"`, `"ptr"` and `"any"` are `i32`; `"i64"` is `i64`; `"number"` is `f64`.

**Where:** `src/bridge_*_stubs.rs`, `tests/bridge_contract_test.rs`, `tests/bridge_compliance_test.rs`, `tests/canvas_stubs_test.rs`, `tests/ui_stubs_test.rs`, `tools/gen_*_stubs.py`.

**Watch for:**
- Handlers the server calls with no arguments (jobs, WebSocket, SSE) may return `i64`; `wasm.rs::call_export_discarding_result` calls them through their own type. Do not go back to `get_typed_func::<(), i32>` there.
- A value the program sees as an integer (id, count, port, status code, duration) is `"integer"` in the registry, so `i64` here (1.9.134: `_req_param_int`, `_auth_user_id`, ports, jobs, ...; 1.9.135: the compiler-emitted `_http_respond`, `_res_status`, `_http_listen`, `_db_execute`, `input_integer`, ...). Convert to the narrower Rust type with `try_from` and reject or saturate; never `as u16`/`as u32`, which wraps 2^32 + 80 onto port 80. User ids are `i64` in `SessionData`, `SessionIdentity` and `AuthContext`.
- Boxed `any` (BOXED_ANY_ABI): every JSON integer that fits in i64 decodes to tag 1 with the exact value; only integers outside i64 become tag 3. Tag 1 encodes as the exact i64. Never route an integer through f64.
- Modules built with the 32-bit integer ABI (compiler <= 0.33.202) fail at instantiation with `incompatible import type`.

---

## 4. Planned Improvements

- Windows process checking (`core/frame.rs`) — not yet implemented
- Plugin checksum verification (`plugin/registry.rs`) — planned

## File access resolver (decision 05)

- One resolver serves every file call: `resolve_in_folder` in
  `host-bridge/src/wasm_linker/file_io.rs`. `file_*` paths are `<folder>/<rest>`
  (`parse_file_path`); `_fs_*` paths are relative to the `data` folder
  (`resolve_storage_path`, deprecated).
- The folder table is per module: `src/permissions.rs::parse_folders` reads the
  `clean:folders` section at load, `WasmInstance` keeps it, and every request's
  `WasmState.folders` gets a copy (`WasmStateCore::folders`). Folder locations
  (env variables) are read when a path is resolved, not at load.
- `file_last_error` and `_fs_last_error` are separate thread-local slots.
- A dangling symlink on the way is refused (writing through it would create a
  file at its target); keep that check when touching the resolver.
