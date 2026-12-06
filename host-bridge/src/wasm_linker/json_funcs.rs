//! JSON Host Functions
//!
//! `_json_decode_v2`, `_json_encode_v2`, `_json_encode_pretty_v2` and
//! `_json_get` (HOST_BRIDGE.md § JSON, stdlib-reference.md §8), plus the
//! legacy `_json_encode` / `_json_decode` text bridges kept for plugin WASM
//! built against frame.server 2.9.5. Values cross the boundary as boxed-Any
//! trees (foundation/spec/platform/BOXED_ANY_ABI.md).
//!
//! These are Layer 2: every host (clean-server, clean-runner) links the same
//! implementation. All functions are generic over `WasmStateCore`.

use super::helpers::{read_raw_string, read_string_from_caller, write_string_to_caller};
use super::state::WasmStateCore;
use crate::error::BridgeResult;
use tracing::{debug, error};
use wasmtime::{Caller, Linker};

/// At most `max_bytes` of `s` for a log line, cut back to a character
/// boundary, with `...` when shortened.
fn log_preview(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

/// Read a boxed Any struct at `ptr`. Layout: `[tag@0:i32][value1@4:i32][value2@8:i32]`.
/// Tag values match `AnyTypeTag` in the compiler: 0=Null, 1=Integer, 2=Boolean,
/// 3=Number, 4=String, 5=List, 6=Object.
fn read_boxed_any<S: WasmStateCore>(
    caller: &mut Caller<'_, S>,
    ptr: i32,
) -> Option<(i32, i32, i32)> {
    let memory = caller.get_export("memory").and_then(|e| e.into_memory())?;
    let data = memory.data(&*caller);
    let p = ptr as usize;
    if p + 12 > data.len() {
        error!(
            "read_boxed_any: ptr {} out of bounds (memory size: {})",
            ptr,
            data.len()
        );
        return None;
    }
    let tag = i32::from_le_bytes(data[p..p + 4].try_into().ok()?);
    let v1 = i32::from_le_bytes(data[p + 4..p + 8].try_into().ok()?);
    let v2 = i32::from_le_bytes(data[p + 8..p + 12].try_into().ok()?);
    Some((tag, v1, v2))
}

/// Allocate a 12-byte boxed Any of tag=String (4) whose value1 points at the
/// given length-prefixed string pointer, returning the box pointer.
///
/// Uses the WASM module's exported `malloc` so the allocation is coordinated
/// with the guest heap (same convention as `write_bytes_to_caller`).
fn write_boxed_any_string<S: WasmStateCore>(caller: &mut Caller<'_, S>, s: &str) -> i32 {
    // First allocate the length-prefixed string payload.
    let str_ptr = write_string_to_caller(caller, s);
    if str_ptr == 0 {
        return 0;
    }

    // Allocate the 12-byte box via WASM malloc.
    let malloc = match caller.get_export("malloc").and_then(|e| e.into_func()) {
        Some(f) => f,
        None => {
            error!("write_boxed_any_string: no malloc export found");
            return 0;
        }
    };
    let typed_malloc = match malloc.typed::<i32, i32>(&*caller) {
        Ok(t) => t,
        Err(e) => {
            error!("write_boxed_any_string: malloc type mismatch: {}", e);
            return 0;
        }
    };
    let box_ptr = match typed_malloc.call(&mut *caller, 12) {
        Ok(p) if p > 0 => p,
        Ok(p) => {
            error!("write_boxed_any_string: malloc returned invalid ptr {}", p);
            return 0;
        }
        Err(e) => {
            error!("write_boxed_any_string: malloc call failed: {}", e);
            return 0;
        }
    };

    let memory = match caller.get_export("memory").and_then(|e| e.into_memory()) {
        Some(m) => m,
        None => {
            error!("write_boxed_any_string: no memory export found");
            return 0;
        }
    };

    // Write [tag=4 (String), value1=str_ptr, value2=0].
    let mut buf = [0u8; 12];
    buf[0..4].copy_from_slice(&4i32.to_le_bytes());
    buf[4..8].copy_from_slice(&str_ptr.to_le_bytes());
    buf[8..12].copy_from_slice(&0i32.to_le_bytes());
    if let Err(e) = memory.write(&mut *caller, box_ptr as usize, &buf) {
        error!("write_boxed_any_string: failed to write box: {}", e);
        return 0;
    }
    box_ptr
}

/// Register JSON encode/decode/query functions (_json_encode, _json_decode, _json_get)
pub fn register_functions<S: WasmStateCore>(linker: &mut Linker<S>) -> BridgeResult<()> {
    // _json_encode - Serialize value to JSON string
    linker.func_wrap(
        "env",
        "_json_encode",
        |mut caller: Caller<'_, S>, value_ptr: i32, value_len: i32| -> i32 {
            let value = match read_raw_string(&mut caller, value_ptr, value_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, "null"),
            };

            // Try to parse as JSON first to validate and re-serialize
            match serde_json::from_str::<serde_json::Value>(&value) {
                Ok(json_value) => {
                    let encoded =
                        serde_json::to_string(&json_value).unwrap_or_else(|_| "null".to_string());
                    debug!("_json_encode: encoded {} bytes", encoded.len());
                    write_string_to_caller(&mut caller, &encoded)
                }
                Err(_) => {
                    // If not valid JSON, treat as a string value and encode it
                    let json_str = serde_json::Value::String(value);
                    let encoded =
                        serde_json::to_string(&json_str).unwrap_or_else(|_| "\"\"".to_string());
                    debug!("_json_encode: encoded string as JSON");
                    write_string_to_caller(&mut caller, &encoded)
                }
            }
        },
    )?;

    // _json_decode - Parse JSON string to value
    linker.func_wrap(
        "env",
        "_json_decode",
        |mut caller: Caller<'_, S>, json_ptr: i32, json_len: i32| -> i32 {
            let json_str = match read_raw_string(&mut caller, json_ptr, json_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, "null"),
            };

            match serde_json::from_str::<serde_json::Value>(&json_str) {
                Ok(value) => {
                    let decoded =
                        serde_json::to_string(&value).unwrap_or_else(|_| "null".to_string());
                    debug!("_json_decode: decoded {} bytes", json_str.len());
                    write_string_to_caller(&mut caller, &decoded)
                }
                Err(e) => {
                    error!("_json_decode: parse error: {}", e);
                    let error_json = serde_json::json!({
                        "error": "JSON parse error",
                        "message": e.to_string()
                    })
                    .to_string();
                    write_string_to_caller(&mut caller, &error_json)
                }
            }
        },
    )?;

    // _json_get - Extract value from JSON by dot-separated path.
    //
    // Signature (frame.server v2.8.4+ / compiler 0.33.54+):
    //   _json_get(any: i32, path: i32) -> any (i32)
    //
    // The first parameter is a pointer to a boxed Any value
    // ([tag@0:i32][value1@4:i32][value2@8:i32]). Common shapes:
    //   - tag=4 (String):  value1 is a length-prefixed string pointer holding
    //                       the JSON payload (the case from `json.get("{}", k)`
    //                       and from `_db_query` results boxed as Any-string).
    //   - tag=0 (Null):    the source was null — return "" boxed as String.
    //   - tags 1/2/3/5/6:  an already-decoded value (`json.get(json.decode(t),
    //                       path)`). The tree is walked and the leaf returned
    //                       as a typed boxed-Any, null-tag on a miss — see
    //                       `json_get_from_tree`.
    //   - other tags:      treat value1 as an lp-str pointer as a best-effort
    //                       fallback so the runtime does not trap on unfamiliar
    //                       shapes. Parse failures return "" boxed as String.
    //
    // The second parameter is a bare length-prefixed string pointer (single
    // i32) holding the dot-separated path. Returns a boxed Any whose tag is
    // String (4) and whose value1 points at the extracted value, serialised
    // as a string (matching the previous ptr-returning behaviour so downstream
    // string coercion continues to work).
    linker.func_wrap(
        "env",
        "_json_get",
        |mut caller: Caller<'_, S>, any_ptr: i32, path_ptr: i32| -> i32 {
            // DIAG-JSON-GET-ENTRY: emitted UNCONDITIONALLY at closure entry
            // so we can prove the host bridge is even being called. Prompt
            // eafc9b47 reports zero DIAG-JSON-GET lines in real logs while
            // db.query envelopes are demonstrably being parsed — pointing
            // to either (a) the emit at the success path is unreachable
            // because every real call takes an early-return branch, or
            // (b) _json_get is never being called and json.get is going
            // through a different path (compiler stdlib json.decode).
            // This entry log fires no matter what happens inside.
            debug!(
                "DIAG-JSON-GET-ENTRY any_ptr={} path_ptr={}",
                any_ptr, path_ptr
            );

            // Wire-format detection. Prompt f2c316ce reports every db.query
            // result being unreadable via json.get in clean-server 1.9.99+.
            // Root cause: _db_query returns a BARE length-prefixed string
            // pointer, but _json_get expects a 12-byte boxed-Any struct
            // ([tag@0][value1@4][value2@8]). If the compiler emits code
            // that forwards the bare pointer without boxing, we read the
            // first 4 bytes of the JSON as `tag` and the next 4 as
            // `value1` — both garbage, and the fallback path never sees
            // the actual JSON.
            //
            // Fix: try the spec-compliant boxed path first; if the payload
            // it points at is not parseable JSON, fall back to treating
            // any_ptr itself as a bare lp-string pointer. This rescues the
            // drift case while keeping the boxed path unchanged for callers
            // that box correctly.
            let (tag, value1, _value2) = match read_boxed_any(&mut caller, any_ptr) {
                Some(t) => t,
                None => return write_boxed_any_string(&mut caller, ""),
            };

            if tag == 0 {
                debug!("_json_get: source is Null-boxed, returning empty");
                return write_boxed_any_string(&mut caller, "");
            }

            // An already-decoded value (array, object or scalar box —
            // e.g. `json.get(json.decode(text), path)`): walk the tree
            // and return the leaf as a typed boxed-Any, or a null-tag
            // box when the path does not resolve (runtime-abi/v1.toml).
            // Only the compiler's JSON lowering produces these sources,
            // so no deployed binary depends on another shape.
            // A source that does not read as a tree falls through to the
            // string handling below (the bare lp-string fallback).
            if matches!(tag, 1 | 2 | 3 | 5 | 6) {
                if let Ok(tree) = read_boxed_any_recursive(&mut caller, any_ptr) {
                    return json_get_from_tree(&mut caller, &tree, path_ptr);
                }
            }

            let boxed_str = read_string_from_caller(&mut caller, value1);
            let bare_str = read_string_from_caller(&mut caller, any_ptr);

            let json_str = match (boxed_str, bare_str) {
                (Some(s), _) if serde_json::from_str::<serde_json::Value>(&s).is_ok() => s,
                (_, Some(s)) if serde_json::from_str::<serde_json::Value>(&s).is_ok() => {
                    debug!(
                        "_json_get: any_ptr was a bare lp-string pointer, not a boxed Any \
                             (tag={} did not resolve to JSON via value1={}). Falling back to \
                             bare-pointer wire format. See prompt f2c316ce.",
                        tag, value1
                    );
                    s
                }
                _ => {
                    debug!(
                        "_json_get: could not read source string as either boxed-Any or \
                             bare lp-string (tag={}, value1={}, any_ptr={})",
                        tag, value1, any_ptr
                    );
                    return write_boxed_any_string(&mut caller, "");
                }
            };

            let path = match read_string_from_caller(&mut caller, path_ptr) {
                Some(s) => s,
                None => return write_boxed_any_string(&mut caller, ""),
            };

            let parsed: serde_json::Value = match serde_json::from_str(&json_str) {
                Ok(v) => v,
                Err(_) => return write_boxed_any_string(&mut caller, ""),
            };

            let mut current = &parsed;
            for part in path.split('.') {
                // Support both numeric array indices (e.g. "rows.0.slug") and object keys
                let next = if let Ok(idx) = part.parse::<usize>() {
                    current.get(idx)
                } else {
                    current.get(part)
                };
                match next {
                    Some(v) => current = v,
                    None => return write_boxed_any_string(&mut caller, ""),
                }
            }

            let result = match current {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Null => String::new(),
                other => other.to_string(),
            };

            // DIAG-JSON-GET: log the tuple (tag, path, source_bytes, result)
            // so _db_query envelope shape can be reconciled against
            // _json_get traversal. Debug level: at info it wrote every
            // value an app reads (user data included) into the server log
            // on every request. Companion to DIAG-DB-QUERY-SHAPE.
            debug!(
                "DIAG-JSON-GET tag={} path={:?} source_bytes={} source={} result={:?}",
                tag,
                path,
                json_str.len(),
                log_preview(&json_str, 200),
                result
            );
            debug!("_json_get: path='{}' -> '{}'", path, result);
            write_boxed_any_string(&mut caller, &result)
        },
    )?;

    // ------------------------------------------------------------------
    // V2 bridges (Delivery-2 / [P3a-reissue-2])
    //
    // These operate on the compiler's boxed-Any wire format per
    // foundation/spec/platform/BOXED_ANY_ABI.md (§3.2 Array, §3.3 Object).
    // Container fragments are JSON-tree layouts (4-byte count header, then
    // count × 4-byte pointers for Arrays / count × 8-byte (key,val) pairs
    // for Objects) — NOT Clean list/pairs structures.
    //
    // Byte-for-byte reference: clean-language-compiler/src/stdlib/json_class.rs
    //   __json_from_cln_list  (lines 4056–4104)
    //   __json_from_cln_pairs (lines 4262–4297)
    //
    // Legacy _json_encode / _json_decode / _json_get above are unchanged for
    // frame.server 2.9.5 backward compatibility (dropped in [P5]).
    // ------------------------------------------------------------------
    linker.func_wrap(
        "env",
        "_json_encode_v2",
        |mut caller: Caller<'_, S>, boxed_ptr: i32| -> i32 {
            let value = match read_boxed_any_recursive(&mut caller, boxed_ptr) {
                Ok(v) => v,
                Err(e) => {
                    // D5: malformed boxed-Any traps (panic → wasmtime Trap).
                    panic!("_json_encode_v2: malformed boxed-Any: {}", e);
                }
            };
            let encoded = serde_json::to_string(&value).unwrap_or_else(|_| "null".to_string());
            write_string_to_caller(&mut caller, &encoded)
        },
    )?;

    linker.func_wrap(
        "env",
        "_json_encode_pretty_v2",
        |mut caller: Caller<'_, S>, boxed_ptr: i32| -> i32 {
            let value = match read_boxed_any_recursive(&mut caller, boxed_ptr) {
                Ok(v) => v,
                Err(e) => {
                    panic!("_json_encode_pretty_v2: malformed boxed-Any: {}", e);
                }
            };
            let encoded =
                serde_json::to_string_pretty(&value).unwrap_or_else(|_| "null".to_string());
            write_string_to_caller(&mut caller, &encoded)
        },
    )?;

    linker.func_wrap(
        "env",
        "_json_decode_v2",
        |mut caller: Caller<'_, S>, bytes_ptr: i32, len: i32| -> i32 {
            let json_str = match read_raw_string(&mut caller, bytes_ptr, len) {
                Some(s) => s,
                None => return 0, // sentinel: parse failure per BOXED_ANY_ABI §6
            };
            let value: serde_json::Value = match serde_json::from_str(&json_str) {
                Ok(v) => v,
                Err(e) => {
                    debug!("_json_decode_v2: parse error: {}", e);
                    return 0;
                }
            };
            match write_boxed_any_recursive(&mut caller, &value) {
                Ok(p) => p,
                Err(e) => {
                    error!("_json_decode_v2: allocation failure: {}", e);
                    0
                }
            }
        },
    )?;

    // Dot-notation aliases (HOST_BRIDGE.md § Dual Naming). The v2 canonicals
    // own json.encode / json.encodePretty / json.decode; the legacy
    // _json_encode / _json_decode declare no aliases.
    for (canonical, dot_alias) in [
        ("_json_encode_v2", "json.encode"),
        ("_json_encode_pretty_v2", "json.encodePretty"),
        ("_json_decode_v2", "json.decode"),
        ("_json_get", "json.get"),
    ] {
        linker.alias("env", canonical, "env", dot_alias)?;
    }

    Ok(())
}

/// `_json_get` on a decoded boxed-Any tree: the value at the dot-separated
/// LP path `path_ptr` as a typed boxed-Any, or a null-tag box when the path
/// does not resolve.
fn json_get_from_tree<S: WasmStateCore>(
    caller: &mut Caller<'_, S>,
    tree: &serde_json::Value,
    path_ptr: i32,
) -> i32 {
    let path = read_lp_string(caller, path_ptr).unwrap_or_default();
    let leaf = json_get_by_path(tree, &path).unwrap_or(&serde_json::Value::Null);
    match write_boxed_any_recursive(caller, leaf) {
        Ok(p) => p,
        Err(e) => {
            error!("_json_get: allocation failure: {}", e);
            0
        }
    }
}

/// Follow a dot-separated path through a JSON value. A segment selects an
/// object member by name, or an array element when it is a decimal index.
fn json_get_by_path<'a>(value: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    path.split('.')
        .try_fold(value, |current, segment| match current {
            serde_json::Value::Object(map) => map.get(segment),
            serde_json::Value::Array(items) => segment
                .parse::<usize>()
                .ok()
                .and_then(|index| items.get(index)),
            _ => None,
        })
}

// ============================================================================
// Boxed-Any ↔ serde_json::Value marshalling for v2 JSON bridges.
// See foundation/spec/platform/BOXED_ANY_ABI.md §3 for the wire format.
// ============================================================================

/// Call the WASM module's exported `malloc(size: i32) -> i32` and return the
/// allocated offset. Returns Err on any failure so the caller can propagate.
fn wasm_malloc<S: WasmStateCore>(caller: &mut Caller<'_, S>, size: i32) -> Result<i32, String> {
    let malloc = caller
        .get_export("malloc")
        .and_then(|e| e.into_func())
        .ok_or_else(|| "no malloc export".to_string())?;
    let typed = malloc
        .typed::<i32, i32>(&*caller)
        .map_err(|e| format!("malloc type mismatch: {}", e))?;
    let ptr = typed
        .call(&mut *caller, size)
        .map_err(|e| format!("malloc call failed: {}", e))?;
    if ptr <= 0 {
        return Err(format!("malloc returned invalid ptr {}", ptr));
    }
    Ok(ptr)
}

/// Read a length-prefixed string at `ptr` (LP layout: 4-byte little-endian
/// length header followed by UTF-8 content).
fn read_lp_string<S: WasmStateCore>(
    caller: &mut Caller<'_, S>,
    ptr: i32,
) -> Result<String, String> {
    let memory = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| "no memory export".to_string())?;
    let data = memory.data(&*caller);
    let p = ptr as usize;
    if p + 4 > data.len() {
        return Err(format!("LP string header out of bounds at {}", ptr));
    }
    let len = i32::from_le_bytes(
        data[p..p + 4]
            .try_into()
            .map_err(|_| "LP length read failed".to_string())?,
    ) as usize;
    if p + 4 + len > data.len() {
        return Err(format!("LP string content out of bounds at {}", ptr));
    }
    let bytes = &data[p + 4..p + 4 + len];
    String::from_utf8(bytes.to_vec()).map_err(|e| format!("LP string not valid UTF-8: {}", e))
}

/// Allocate an LP string in guest memory via WASM malloc and return its offset.
fn alloc_lp_string<S: WasmStateCore>(caller: &mut Caller<'_, S>, s: &str) -> Result<i32, String> {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let ptr = wasm_malloc(caller, (4 + len) as i32)?;
    let memory = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| "no memory export".to_string())?;
    let mut header = [0u8; 4];
    header.copy_from_slice(&(len as i32).to_le_bytes());
    memory
        .write(&mut *caller, ptr as usize, &header)
        .map_err(|e| format!("LP header write failed: {}", e))?;
    if len > 0 {
        memory
            .write(&mut *caller, ptr as usize + 4, bytes)
            .map_err(|e| format!("LP content write failed: {}", e))?;
    }
    Ok(ptr)
}

/// Read a 32-bit little-endian integer at absolute offset `off` in guest memory.
fn read_i32_at<S: WasmStateCore>(caller: &mut Caller<'_, S>, off: usize) -> Result<i32, String> {
    let memory = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| "no memory export".to_string())?;
    let data = memory.data(&*caller);
    if off + 4 > data.len() {
        return Err(format!("i32 read out of bounds at {}", off));
    }
    Ok(i32::from_le_bytes(
        data[off..off + 4]
            .try_into()
            .map_err(|_| "i32 read failed".to_string())?,
    ))
}

/// Read 8 bytes of a 12-byte boxed-Any's value slot (offset 4..12) as a raw
/// buffer so callers can decode as i64 / f64 / (i32, i32) as needed.
fn read_boxed_value_bytes<S: WasmStateCore>(
    caller: &mut Caller<'_, S>,
    ptr: i32,
) -> Result<(i32, [u8; 8]), String> {
    let memory = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| "no memory export".to_string())?;
    let data = memory.data(&*caller);
    let p = ptr as usize;
    if p + 12 > data.len() {
        return Err(format!("boxed-Any read out of bounds at {}", ptr));
    }
    let tag = i32::from_le_bytes(
        data[p..p + 4]
            .try_into()
            .map_err(|_| "tag read failed".to_string())?,
    );
    let mut val = [0u8; 8];
    val.copy_from_slice(&data[p + 4..p + 12]);
    Ok((tag, val))
}

/// Walk a boxed-Any tree rooted at `ptr` per BOXED_ANY_ABI §3 and produce a
/// `serde_json::Value`. Container payloads use the JSON-tree fragment layout
/// (§3.2 Array, §3.3 Object). Errors on invalid tags or OOB reads (caller maps
/// to a wasmtime trap per D5).
fn read_boxed_any_recursive<S: WasmStateCore>(
    caller: &mut Caller<'_, S>,
    ptr: i32,
) -> Result<serde_json::Value, String> {
    let (tag, val_bytes) = read_boxed_value_bytes(caller, ptr)?;
    match tag {
        0 => Ok(serde_json::Value::Null),
        1 => {
            // i64 split across offsets 4..12 (little-endian whole i64)
            let n = i64::from_le_bytes(val_bytes);
            Ok(serde_json::Value::Number(n.into()))
        }
        2 => {
            // Boolean at offset 4 (low 4 bytes)
            let b = i32::from_le_bytes([val_bytes[0], val_bytes[1], val_bytes[2], val_bytes[3]]);
            Ok(serde_json::Value::Bool(b != 0))
        }
        3 => {
            // f64 at offsets 4..12
            let f = f64::from_le_bytes(val_bytes);
            Ok(serde_json::Number::from_f64(f)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null))
        }
        4 => {
            // LP-string pointer at offset 4
            let str_ptr =
                i32::from_le_bytes([val_bytes[0], val_bytes[1], val_bytes[2], val_bytes[3]]);
            let s = read_lp_string(caller, str_ptr)?;
            Ok(serde_json::Value::String(s))
        }
        5 => {
            // JSON-tree Array pointer at offset 4 (§3.2)
            //   [count:i32][elem_ptr_0:i32][elem_ptr_1:i32]…
            let arr_ptr =
                i32::from_le_bytes([val_bytes[0], val_bytes[1], val_bytes[2], val_bytes[3]]);
            let count = read_i32_at(caller, arr_ptr as usize)?;
            if count < 0 {
                return Err(format!("negative Array count {}", count));
            }
            let mut items = Vec::with_capacity(count as usize);
            for i in 0..count {
                let slot = arr_ptr as usize + 4 + (i as usize) * 4;
                let elem_ptr = read_i32_at(caller, slot)?;
                items.push(read_boxed_any_recursive(caller, elem_ptr)?);
            }
            Ok(serde_json::Value::Array(items))
        }
        6 => {
            // JSON-tree Object pointer at offset 4 (§3.3)
            //   [count:i32] then count × [key_ptr:i32 (LP str), val_ptr:i32 (boxed)]
            let obj_ptr =
                i32::from_le_bytes([val_bytes[0], val_bytes[1], val_bytes[2], val_bytes[3]]);
            let count = read_i32_at(caller, obj_ptr as usize)?;
            if count < 0 {
                return Err(format!("negative Object count {}", count));
            }
            // preserve_order is enabled on serde_json (Cargo.toml) so insertion
            // order is retained per D3.
            let mut map = serde_json::Map::new();
            for i in 0..count {
                let entry_off = obj_ptr as usize + 4 + (i as usize) * 8;
                let key_ptr = read_i32_at(caller, entry_off)?;
                let val_ptr = read_i32_at(caller, entry_off + 4)?;
                let key = read_lp_string(caller, key_ptr)?;
                let val = read_boxed_any_recursive(caller, val_ptr)?;
                map.insert(key, val);
            }
            Ok(serde_json::Value::Object(map))
        }
        other => Err(format!("invalid boxed-Any tag {}", other)),
    }
}

/// Materialize a `serde_json::Value` into a freshly-allocated boxed-Any tree in
/// guest memory per BOXED_ANY_ABI §3 and return the root pointer. Container
/// payloads use the JSON-tree fragment layout to match __json_from_cln_list /
/// __json_from_cln_pairs byte-for-byte.
fn write_boxed_any_recursive<S: WasmStateCore>(
    caller: &mut Caller<'_, S>,
    value: &serde_json::Value,
) -> Result<i32, String> {
    // 12-byte outer box first, so children live at higher offsets when malloc
    // is a bump allocator. The order does not affect correctness; only
    // that the returned root points at a valid 12-byte block.
    let box_ptr = wasm_malloc(caller, 12)?;
    let mut buf = [0u8; 12];

    match value {
        serde_json::Value::Null => {
            buf[0..4].copy_from_slice(&0i32.to_le_bytes());
        }
        serde_json::Value::Bool(b) => {
            buf[0..4].copy_from_slice(&2i32.to_le_bytes());
            buf[4..8].copy_from_slice(&(if *b { 1i32 } else { 0i32 }).to_le_bytes());
        }
        serde_json::Value::Number(n) => {
            // D1: integers in JS-safe range (|n| ≤ 2^53) → tag 1; else tag 3.
            const JS_SAFE: i64 = 1i64 << 53;
            if let Some(i) = n.as_i64() {
                if i.abs() <= JS_SAFE {
                    buf[0..4].copy_from_slice(&1i32.to_le_bytes());
                    buf[4..12].copy_from_slice(&i.to_le_bytes());
                } else {
                    let f = i as f64;
                    buf[0..4].copy_from_slice(&3i32.to_le_bytes());
                    buf[4..12].copy_from_slice(&f.to_le_bytes());
                }
            } else if let Some(u) = n.as_u64() {
                if u <= JS_SAFE as u64 {
                    buf[0..4].copy_from_slice(&1i32.to_le_bytes());
                    buf[4..12].copy_from_slice(&(u as i64).to_le_bytes());
                } else {
                    let f = u as f64;
                    buf[0..4].copy_from_slice(&3i32.to_le_bytes());
                    buf[4..12].copy_from_slice(&f.to_le_bytes());
                }
            } else if let Some(f) = n.as_f64() {
                buf[0..4].copy_from_slice(&3i32.to_le_bytes());
                buf[4..12].copy_from_slice(&f.to_le_bytes());
            } else {
                return Err(format!("unhandled JSON number {:?}", n));
            }
        }
        serde_json::Value::String(s) => {
            let str_ptr = alloc_lp_string(caller, s)?;
            buf[0..4].copy_from_slice(&4i32.to_le_bytes());
            buf[4..8].copy_from_slice(&str_ptr.to_le_bytes());
        }
        serde_json::Value::Array(items) => {
            // First materialize every child boxed-Any so we know their pointers,
            // then allocate the JSON-tree Array (4 + count*4) and store them.
            let mut child_ptrs = Vec::with_capacity(items.len());
            for item in items {
                child_ptrs.push(write_boxed_any_recursive(caller, item)?);
            }
            let arr_size = 4 + items.len() as i32 * 4;
            let arr_ptr = wasm_malloc(caller, arr_size)?;
            let memory = caller
                .get_export("memory")
                .and_then(|e| e.into_memory())
                .ok_or_else(|| "no memory export".to_string())?;
            let mut arr_buf = vec![0u8; arr_size as usize];
            arr_buf[0..4].copy_from_slice(&(items.len() as i32).to_le_bytes());
            for (i, cp) in child_ptrs.iter().enumerate() {
                let off = 4 + i * 4;
                arr_buf[off..off + 4].copy_from_slice(&cp.to_le_bytes());
            }
            memory
                .write(&mut *caller, arr_ptr as usize, &arr_buf)
                .map_err(|e| format!("Array write failed: {}", e))?;
            buf[0..4].copy_from_slice(&5i32.to_le_bytes());
            buf[4..8].copy_from_slice(&arr_ptr.to_le_bytes());
        }
        serde_json::Value::Object(map) => {
            // Materialize keys and children up front to know pointers before
            // writing the entry table. Iteration order = insertion order (D3)
            // because serde_json is compiled with preserve_order.
            let mut entries: Vec<(i32, i32)> = Vec::with_capacity(map.len());
            for (k, v) in map.iter() {
                let key_ptr = alloc_lp_string(caller, k)?;
                let val_ptr = write_boxed_any_recursive(caller, v)?;
                entries.push((key_ptr, val_ptr));
            }
            let obj_size = 4 + map.len() as i32 * 8;
            let obj_ptr = wasm_malloc(caller, obj_size)?;
            let memory = caller
                .get_export("memory")
                .and_then(|e| e.into_memory())
                .ok_or_else(|| "no memory export".to_string())?;
            let mut obj_buf = vec![0u8; obj_size as usize];
            obj_buf[0..4].copy_from_slice(&(map.len() as i32).to_le_bytes());
            for (i, (kp, vp)) in entries.iter().enumerate() {
                let off = 4 + i * 8;
                obj_buf[off..off + 4].copy_from_slice(&kp.to_le_bytes());
                obj_buf[off + 4..off + 8].copy_from_slice(&vp.to_le_bytes());
            }
            memory
                .write(&mut *caller, obj_ptr as usize, &obj_buf)
                .map_err(|e| format!("Object write failed: {}", e))?;
            buf[0..4].copy_from_slice(&6i32.to_le_bytes());
            buf[4..8].copy_from_slice(&obj_ptr.to_le_bytes());
        }
    }

    let memory = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| "no memory export".to_string())?;
    memory
        .write(&mut *caller, box_ptr as usize, &buf)
        .map_err(|e| format!("box write failed: {}", e))?;
    Ok(box_ptr)
}

#[cfg(test)]
mod tests {
    use super::{json_get_by_path, log_preview};

    #[test]
    fn json_get_by_path_walks_objects_and_array_indices() {
        let parsed = serde_json::json!({
            "ok": true,
            "data": {"count": 4, "rows": [{"slug": "post-1"}, {"slug": "post-2"}]}
        });
        assert_eq!(
            json_get_by_path(&parsed, "ok"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(
            json_get_by_path(&parsed, "data.count"),
            Some(&serde_json::json!(4))
        );
        assert_eq!(
            json_get_by_path(&parsed, "data.rows.1.slug"),
            Some(&serde_json::json!("post-2"))
        );
        assert!(json_get_by_path(&parsed, "data.rows.5.slug").is_none());
        assert!(json_get_by_path(&parsed, "data.missing").is_none());
        assert!(json_get_by_path(&parsed, "ok.deeper").is_none());
    }

    #[test]
    fn log_preview_cuts_at_a_character_boundary() {
        assert_eq!(log_preview("hola", 200), "hola");
        let text = format!("{}\u{2014}resto", "a".repeat(199));
        assert_eq!(log_preview(&text, 200), format!("{}...", "a".repeat(199)));
    }
}
