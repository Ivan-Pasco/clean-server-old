//! JSON Host Functions
//!
//! `_json_decode_v2`, `_json_encode_v2` and `_json_encode_pretty_v2`
//! (HOST_BRIDGE.md § JSON, stdlib-reference.md §8), plus the
//! legacy `_json_encode` / `_json_decode` text bridges kept for plugin WASM
//! built against frame.server 2.9.5. Values cross the boundary as boxed-Any
//! trees (foundation/spec/platform/BOXED_ANY_ABI.md).
//!
//! These are Layer 2: every host (clean-server, clean-runner) links the same
//! implementation. All functions are generic over `WasmStateCore`.

use super::helpers::{read_raw_bytes, read_raw_string, write_string_to_caller};
use super::state::WasmStateCore;
use crate::error::BridgeResult;
use tracing::{debug, error};
use wasmtime::{Caller, Linker};

/// Register the JSON encode/decode functions (_json_encode, _json_decode and the v2 bridges)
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
    // Legacy _json_encode / _json_decode above are unchanged for
    // frame.server 2.9.5 backward compatibility (dropped in [P5]).
    // ------------------------------------------------------------------
    linker.func_wrap(
        "env",
        "_json_encode_v2",
        |mut caller: Caller<'_, S>, boxed_ptr: i32| -> i32 {
            let value = match read_boxed_any_recursive(&mut caller, boxed_ptr) {
                Ok(v) => v,
                // A value holding bytes: the failure result 0, which the
                // compiled code raises (HOST_BRIDGE.md "Host function failures").
                Err(e) if e == BYTES_HAVE_NO_JSON => {
                    debug!("_json_encode_v2: {}", e);
                    return 0;
                }
                Err(e) => {
                    // D5: malformed boxed-Any traps (panic → wasmtime Trap).
                    panic!("_json_encode_v2: malformed boxed-Any: {}", e);
                }
            };
            let encoded = on_deep_stack(json_value_depth(&value), move || {
                serde_json::to_string(&value).unwrap_or_else(|_| "null".to_string())
            });
            write_string_to_caller(&mut caller, &encoded)
        },
    )?;

    linker.func_wrap(
        "env",
        "_json_encode_pretty_v2",
        |mut caller: Caller<'_, S>, boxed_ptr: i32| -> i32 {
            let value = match read_boxed_any_recursive(&mut caller, boxed_ptr) {
                Ok(v) => v,
                Err(e) if e == BYTES_HAVE_NO_JSON => {
                    debug!("_json_encode_pretty_v2: {}", e);
                    return 0;
                }
                Err(e) => {
                    panic!("_json_encode_pretty_v2: malformed boxed-Any: {}", e);
                }
            };
            let encoded = on_deep_stack(json_value_depth(&value), move || {
                serde_json::to_string_pretty(&value).unwrap_or_else(|_| "null".to_string())
            });
            write_string_to_caller(&mut caller, &encoded)
        },
    )?;

    linker.func_wrap(
        "env",
        "_json_decode_v2",
        |mut caller: Caller<'_, S>, bytes_ptr: i32, len: i32| -> anyhow::Result<i32> {
            // Failures return a negative code, -6..=-10 for RUN006..RUN010
            // (BOXED_ANY_ABI §6, decision STD-43); the compiled code raises it.
            let bytes = match read_raw_bytes(&mut caller, bytes_ptr, len) {
                Some(b) => b,
                None => {
                    debug!("_json_decode_v2: input out of bounds");
                    return Ok(-JSON_PARSE_ERROR);
                }
            };
            // Parsing, writing the boxed tree and dropping the parsed value
            // all recurse once per level: deep input runs on a grown stack.
            on_deep_stack(json_nesting_depth(&bytes), || {
                let value = match parse_json_text(&bytes) {
                    Ok(v) => v,
                    Err(code) => return Ok(-code),
                };
                // A failed allocation is not a parse failure: the call traps
                // (MEMORY_MODEL.md "Memory Growth"), it never returns a failure
                // code that `onError` would catch as invalid JSON.
                write_boxed_any_recursive(&mut caller, &value).map_err(|e| {
                    error!("_json_decode_v2: allocation failure: {}", e);
                    e
                })
            })
        },
    )?;

    // Dot-notation aliases (HOST_BRIDGE.md § Dual Naming). The v2 canonicals
    // own json.encode / json.encodePretty / json.decode; the legacy
    // _json_encode / _json_decode declare no aliases.
    for (canonical, dot_alias) in [
        ("_json_encode_v2", "json.encode"),
        ("_json_encode_pretty_v2", "json.encodePretty"),
        ("_json_decode_v2", "json.decode"),
    ] {
        linker.alias("env", canonical, "env", dot_alias)?;
    }

    Ok(())
}
// ============================================================================
// JSON parsing for `_json_decode_v2`: failure codes and the depth limit.
// ============================================================================

/// RUN006: malformed JSON (no more specific code applies).
pub const JSON_PARSE_ERROR: i32 = 6;
/// RUN007: invalid number.
pub const JSON_INVALID_NUMBER: i32 = 7;
/// RUN008: invalid string, including input that is not valid UTF-8.
pub const JSON_INVALID_STRING: i32 = 8;
/// RUN009: invalid structure.
pub const JSON_INVALID_STRUCTURE: i32 = 9;
/// RUN010: nesting deeper than [`JSON_MAX_DEPTH`].
pub const JSON_TOO_DEEP: i32 = 10;

/// The deepest combined array/object nesting `json.decode` accepts on every
/// host (decision STD-43).
pub const JSON_MAX_DEPTH: usize = 1000;

/// The deepest `[`/`{` nesting of `text`, counting only brackets outside
/// strings. Stops counting once the depth passes `JSON_MAX_DEPTH`.
pub fn json_nesting_depth(text: &[u8]) -> usize {
    let (mut depth, mut max) = (0usize, 0usize);
    let (mut in_string, mut escaped) = (false, false);
    for &b in text {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > max {
                    max = depth;
                    if max > JSON_MAX_DEPTH {
                        return max;
                    }
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    max
}

/// Nesting up to this depth runs on the caller's stack.
const SHALLOW_DEPTH: usize = 64;

/// Run `f` on a stack big enough for `depth` levels of recursive JSON work
/// (serde_json parse/serialize/drop and the boxed-Any walkers). Shallow
/// values run in place; deeper ones get a fresh stack segment, so 1000
/// levels are safe on a 2 MB tokio worker thread.
pub fn on_deep_stack<R>(depth: usize, f: impl FnOnce() -> R) -> R {
    if depth <= SHALLOW_DEPTH {
        f()
    } else {
        stacker::grow((1 << 20) + depth.min(JSON_MAX_DEPTH + 1) * 64 * 1024, f)
    }
}

/// The array/object nesting depth of a parsed value (iterative).
fn json_value_depth(value: &serde_json::Value) -> usize {
    let mut max = 0;
    let mut stack = vec![(value, 0usize)];
    while let Some((v, d)) = stack.pop() {
        let children: Box<dyn Iterator<Item = &serde_json::Value>> = match v {
            serde_json::Value::Array(a) => Box::new(a.iter()),
            serde_json::Value::Object(o) => Box::new(o.values()),
            _ => continue,
        };
        max = max.max(d + 1);
        stack.extend(children.map(|c| (c, d + 1)));
    }
    max
}

/// Parse `bytes` as one JSON text, or give the failure code (6..=10).
/// Nesting is checked first, so serde_json runs without its recursion limit
/// and up to `JSON_MAX_DEPTH` levels parse.
pub fn parse_json_text(bytes: &[u8]) -> Result<serde_json::Value, i32> {
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) => {
            debug!("_json_decode_v2: input is not UTF-8: {}", e);
            return Err(JSON_INVALID_STRING);
        }
    };
    if json_nesting_depth(bytes) > JSON_MAX_DEPTH {
        debug!("_json_decode_v2: nesting deeper than {}", JSON_MAX_DEPTH);
        return Err(JSON_TOO_DEEP);
    }
    let unsigned_zero = integer_minus_zero_as_zero(text);
    let text = unsigned_zero.as_deref().unwrap_or(text);
    let mut de = serde_json::Deserializer::from_str(text);
    de.disable_recursion_limit();
    let parsed = serde::Deserialize::deserialize(&mut de).and_then(|v: serde_json::Value| {
        de.end()?;
        Ok(v)
    });
    parsed.map_err(|e| {
        debug!("_json_decode_v2: parse error: {}", e);
        json_error_code(&e, text)
    })
}

/// A JSON number written without `.` or exponent reads as `integer`
/// (core.md "JSON Type Mapping", decision 03 3.5), so `-0` is the integer
/// `0`. serde_json reads it as the float `-0.0`; the `-` of every `-0`
/// number token outside a string is blanked first. The text keeps its
/// length, so error positions do not move. `None` when nothing changes.
fn integer_minus_zero_as_zero(text: &str) -> Option<String> {
    if !text.contains("-0") {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out: Option<Vec<u8>> = None;
    let mut in_string = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            match b {
                b'\\' => i += 1,
                b'"' => in_string = false,
                _ => {}
            }
        } else if b == b'"' {
            in_string = true;
        } else if b == b'-'
            && bytes.get(i + 1) == Some(&b'0')
            && !matches!(bytes.get(i + 2), Some(b'0'..=b'9' | b'.' | b'e' | b'E'))
            && !matches!(i.checked_sub(1).map(|p| bytes[p]), Some(b'-'))
        {
            out.get_or_insert_with(|| bytes.to_vec())[i] = b' ';
        }
        i += 1;
    }
    out.map(|v| String::from_utf8(v).expect("only an ASCII byte was replaced"))
}

/// The JSON failure code (6..=10 for RUN006..RUN010) of a serde_json error.
/// `text` is the input, used to look at the character where parsing stopped.
pub fn json_error_code(err: &serde_json::Error, text: &str) -> i32 {
    let m = err.to_string();
    if m.contains("recursion limit") {
        return JSON_TOO_DEEP;
    }
    if m.contains("number") {
        return JSON_INVALID_NUMBER; // invalid number, number out of range
    }
    if m.contains("key must be")
        || m.contains("trailing")
        || m.contains("expected `")
        || m.contains("EOF while parsing a list")
        || m.contains("EOF while parsing an object")
    {
        return JSON_INVALID_STRUCTURE;
    }
    if m.contains("string")
        || m.contains("escape")
        || m.contains("unicode")
        || m.contains("surrogate")
        || m.contains("control character")
    {
        return JSON_INVALID_STRING;
    }
    if m.contains("expected value") || m.contains("EOF while parsing a value") {
        // `.5`, `+1`, `-` : a number that is malformed at its first character;
        // `-`, `1e`, `1.` at the end of the text: a number cut short
        if let Some(c) = char_at(text, err.line(), err.column()) {
            if "+-.0123456789eE".contains(c) {
                return JSON_INVALID_NUMBER;
            }
        }
    }
    JSON_PARSE_ERROR
}

/// The character at serde_json's 1-based `line` / `column` (the column
/// counts characters, and names the character where parsing stopped).
fn char_at(text: &str, line: usize, column: usize) -> Option<char> {
    let l = text.split('\n').nth(line.checked_sub(1)?)?;
    l.chars().nth(column.checked_sub(1)?)
}

// ============================================================================
// Boxed-Any ↔ serde_json::Value marshalling for v2 JSON bridges.
// See foundation/spec/platform/BOXED_ANY_ABI.md §3 for the wire format.
// ============================================================================

/// Call the WASM module's exported `malloc(size: i32) -> i32` and return the
/// allocated offset. Returns Err on any failure so the caller can propagate.
fn wasm_malloc<S: WasmStateCore>(caller: &mut Caller<'_, S>, size: i32) -> anyhow::Result<i32> {
    let malloc = caller
        .get_export("malloc")
        .and_then(|e| e.into_func())
        .ok_or_else(|| anyhow::anyhow!("no malloc export"))?;
    let typed = malloc
        .typed::<i32, i32>(&*caller)
        .map_err(|e| anyhow::anyhow!("malloc type mismatch: {}", e))?;
    // A trapping malloc (the module ran out of memory) is passed on
    // unchanged so the bridge call traps with the module's own message.
    let ptr = typed.call(&mut *caller, size)?;
    if ptr <= 0 {
        return Err(anyhow::anyhow!("malloc returned invalid ptr {}", ptr));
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
fn alloc_lp_string<S: WasmStateCore>(caller: &mut Caller<'_, S>, s: &str) -> anyhow::Result<i32> {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let ptr = wasm_malloc(caller, (4 + len) as i32)?;
    let memory = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| anyhow::anyhow!("no memory export"))?;
    let mut header = [0u8; 4];
    header.copy_from_slice(&(len as i32).to_le_bytes());
    memory
        .write(&mut *caller, ptr as usize, &header)
        .map_err(|e| anyhow::anyhow!("LP header write failed: {}", e))?;
    if len > 0 {
        memory
            .write(&mut *caller, ptr as usize + 4, bytes)
            .map_err(|e| anyhow::anyhow!("LP content write failed: {}", e))?;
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
    // A tree of any depth: grow the stack in 1 MB segments as needed.
    stacker::maybe_grow(128 * 1024, 1 << 20, || read_boxed_any_level(caller, ptr))
}

fn read_boxed_any_level<S: WasmStateCore>(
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
        // A `bytes` value (BOXED_ANY_ABI §2, decision TYP-02) has no JSON
        // form: the encoders fail with the 0 result instead of trapping.
        7 => Err(BYTES_HAVE_NO_JSON.to_string()),
        other => Err(format!("invalid boxed-Any tag {}", other)),
    }
}

/// The error of [`read_boxed_any_recursive`] for a `bytes` value.
const BYTES_HAVE_NO_JSON: &str = "a bytes value has no JSON form";

/// Materialize a `serde_json::Value` into a freshly-allocated boxed-Any tree in
/// guest memory per BOXED_ANY_ABI §3 and return the root pointer. Container
/// payloads use the JSON-tree fragment layout to match __json_from_cln_list /
/// __json_from_cln_pairs byte-for-byte.
fn write_boxed_any_recursive<S: WasmStateCore>(
    caller: &mut Caller<'_, S>,
    value: &serde_json::Value,
) -> anyhow::Result<i32> {
    stacker::maybe_grow(128 * 1024, 1 << 20, || write_boxed_any_level(caller, value))
}

fn write_boxed_any_level<S: WasmStateCore>(
    caller: &mut Caller<'_, S>,
    value: &serde_json::Value,
) -> anyhow::Result<i32> {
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
            // D1: every JSON integer that fits in i64 → tag 1 with the exact
            // value (Clean `integer` is 64-bit). Only integers outside the
            // i64 range (above i64::MAX) become tag 3 (number).
            if let Some(i) = n.as_i64() {
                buf[0..4].copy_from_slice(&1i32.to_le_bytes());
                buf[4..12].copy_from_slice(&i.to_le_bytes());
            } else if let Some(u) = n.as_u64() {
                let f = u as f64;
                buf[0..4].copy_from_slice(&3i32.to_le_bytes());
                buf[4..12].copy_from_slice(&f.to_le_bytes());
            } else if let Some(f) = n.as_f64() {
                buf[0..4].copy_from_slice(&3i32.to_le_bytes());
                buf[4..12].copy_from_slice(&f.to_le_bytes());
            } else {
                return Err(anyhow::anyhow!("unhandled JSON number {:?}", n));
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
                .ok_or_else(|| anyhow::anyhow!("no memory export"))?;
            let mut arr_buf = vec![0u8; arr_size as usize];
            arr_buf[0..4].copy_from_slice(&(items.len() as i32).to_le_bytes());
            for (i, cp) in child_ptrs.iter().enumerate() {
                let off = 4 + i * 4;
                arr_buf[off..off + 4].copy_from_slice(&cp.to_le_bytes());
            }
            memory
                .write(&mut *caller, arr_ptr as usize, &arr_buf)
                .map_err(|e| anyhow::anyhow!("Array write failed: {}", e))?;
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
                .ok_or_else(|| anyhow::anyhow!("no memory export"))?;
            let mut obj_buf = vec![0u8; obj_size as usize];
            obj_buf[0..4].copy_from_slice(&(map.len() as i32).to_le_bytes());
            for (i, (kp, vp)) in entries.iter().enumerate() {
                let off = 4 + i * 8;
                obj_buf[off..off + 4].copy_from_slice(&kp.to_le_bytes());
                obj_buf[off + 4..off + 8].copy_from_slice(&vp.to_le_bytes());
            }
            memory
                .write(&mut *caller, obj_ptr as usize, &obj_buf)
                .map_err(|e| anyhow::anyhow!("Object write failed: {}", e))?;
            buf[0..4].copy_from_slice(&6i32.to_le_bytes());
            buf[4..8].copy_from_slice(&obj_ptr.to_le_bytes());
        }
    }

    let memory = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| anyhow::anyhow!("no memory export"))?;
    memory
        .write(&mut *caller, box_ptr as usize, &buf)
        .map_err(|e| anyhow::anyhow!("box write failed: {}", e))?;
    Ok(box_ptr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(text: &str) -> i32 {
        match parse_json_text(text.as_bytes()) {
            Ok(v) => panic!("{text:?} parsed as {v}"),
            Err(c) => c,
        }
    }

    #[test]
    fn failure_codes_follow_the_kind_of_error() {
        for t in ["[.5]", "[+1]", "[-]", "[01]", "-", ".5", "1e", "[1.]"] {
            assert_eq!(code(t), JSON_INVALID_NUMBER, "{t}");
        }
        for t in [r#"["\x"]"#, "[\"a", "\"\u{1}\"", r#"["\uD800x"]"#] {
            assert_eq!(code(t), JSON_INVALID_STRING, "{t}");
        }
        assert_eq!(
            parse_json_text(b"[\"\xff\"]").unwrap_err(),
            JSON_INVALID_STRING
        );
        for t in ["[1,]", "[1 2]", r#"{"a" 1}"#, "[1]x", "[", "{", "{1:2}"] {
            assert_eq!(code(t), JSON_INVALID_STRUCTURE, "{t}");
        }
        for t in ["tru", "", "   ", "undefined", "'x'"] {
            assert_eq!(code(t), JSON_PARSE_ERROR, "{t:?}");
        }
    }

    #[test]
    fn depth_limit_is_1000_levels() {
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(depth_limit_checks)
            .unwrap()
            .join()
            .unwrap();
    }

    fn parse_deep(text: &str) -> Result<(), i32> {
        on_deep_stack(json_nesting_depth(text.as_bytes()), || {
            parse_json_text(text.as_bytes()).map(drop)
        })
    }

    fn depth_limit_checks() {
        let code = |t: &str| parse_deep(t).unwrap_err();
        let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(parse_deep(&deep(1000)).is_ok());
        assert_eq!(code(&deep(1001)), JSON_TOO_DEEP);
        let mixed = format!("{}1{}", r#"{"a":["#.repeat(500), "]}".repeat(500));
        assert!(parse_deep(&mixed).is_ok());
        let mixed = format!("{}[]{}", r#"{"a":["#.repeat(500), "]}".repeat(500));
        assert_eq!(code(&mixed), JSON_TOO_DEEP);
        // Brackets inside strings do not count, escaped quotes included.
        let s = format!(r#"["\"{}"]"#, "[".repeat(5000));
        assert!(parse_deep(&s).is_ok());
    }
}
