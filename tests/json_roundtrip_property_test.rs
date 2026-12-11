//! Layer-2 JSON round-trip property tests (decision STD-51,
//! foundation/convergence/decisions/03-stdlib-state-async-testing.md).
//!
//! Through the real `_json_decode_v2` / `_json_encode_v2` bridges:
//!   decode(encode(decode(x))) is structurally equal to decode(x)
//! for every JSONTestSuite `y_*` file, and for a few hundred values from a
//! seeded random generator (bounded depth; null, booleans, integers including
//! the ±2^53 edges, numbers, strings with escapes and unicode, arrays,
//! objects). Trees are compared by reading the boxed-Any back from guest
//! memory, so the tag (integer vs number) is part of the comparison: a whole
//! number within ±2^53 stays an integer (decision 3.5) — `42` round-trips as
//! `42`, never `42.0`.

use clean_server::bridge::create_linker;
use clean_server::router::Router;
use clean_server::wasm::WasmState;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use wasmtime::{Engine, Instance, Module, Store, TypedFunc};

const WAT: &str = r#"
(module
  (import "env" "_json_decode_v2" (func $decode (param i32 i32) (result i32)))
  (import "env" "_json_encode_v2" (func $encode (param i32) (result i32)))
  (memory (export "memory") 64)
  (global $heap (mut i32) (i32.const 1024))
  (func (export "malloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (local.get $size)))
    (local.get $ptr))
  (func (export "reset_heap")
    (global.set $heap (i32.const 1024)))
  (func (export "call_decode") (param $ptr i32) (param $len i32) (result i32)
    (call $decode (local.get $ptr) (local.get $len)))
  (func (export "call_encode") (param $boxed i32) (result i32)
    (call $encode (local.get $boxed))))
"#;

/// A boxed-Any tree read back from guest memory (BOXED_ANY_ABI §3).
#[derive(Debug, Clone, PartialEq)]
enum Tree {
    Null,
    Integer(i64),
    Bool(bool),
    /// The f64 bits, so -0.0 and 0.0 stay apart.
    Number(u64),
    Text(String),
    List(Vec<Tree>),
    Object(Vec<(String, Tree)>),
}

struct H {
    store: Store<WasmState>,
    instance: Instance,
    decode: TypedFunc<(i32, i32), i32>,
    encode: TypedFunc<i32, i32>,
    malloc: TypedFunc<i32, i32>,
    reset_heap: TypedFunc<(), ()>,
}

impl H {
    fn new() -> Self {
        let engine = Engine::default();
        let linker = create_linker(&engine).expect("linker");
        let module = Module::new(&engine, WAT).expect("WAT");
        let mut store = Store::new(&engine, WasmState::new(Arc::new(Router::new())));
        let instance = linker
            .instantiate(&mut store, &module)
            .expect("instantiate");
        Self {
            decode: instance.get_typed_func(&mut store, "call_decode").unwrap(),
            encode: instance.get_typed_func(&mut store, "call_encode").unwrap(),
            malloc: instance.get_typed_func(&mut store, "malloc").unwrap(),
            reset_heap: instance.get_typed_func(&mut store, "reset_heap").unwrap(),
            store,
            instance,
        }
    }

    fn mem(&mut self) -> &[u8] {
        let memory = self.instance.get_memory(&mut self.store, "memory").unwrap();
        memory.data(&self.store)
    }

    fn i32_at(&mut self, off: usize) -> i32 {
        i32::from_le_bytes(self.mem()[off..off + 4].try_into().unwrap())
    }

    fn lp_string(&mut self, ptr: i32) -> String {
        let p = ptr as usize;
        let len = self.i32_at(p) as usize;
        String::from_utf8(self.mem()[p + 4..p + 4 + len].to_vec()).expect("UTF-8")
    }

    /// `_json_decode_v2` on raw text; the result pointer (or failure code).
    fn decode(&mut self, text: &[u8]) -> i32 {
        let ptr = self
            .malloc
            .call(&mut self.store, text.len() as i32)
            .unwrap();
        let memory = self.instance.get_memory(&mut self.store, "memory").unwrap();
        memory.data_mut(&mut self.store)[ptr as usize..ptr as usize + text.len()]
            .copy_from_slice(text);
        self.decode
            .call(&mut self.store, (ptr, text.len() as i32))
            .expect("decode trapped")
    }

    /// `_json_encode_v2` of a boxed-Any; the JSON text.
    fn encode(&mut self, boxed: i32) -> String {
        let out = self
            .encode
            .call(&mut self.store, boxed)
            .expect("encode trapped");
        assert!(out > 0, "encode failed with {out}");
        self.lp_string(out)
    }

    fn tree(&mut self, ptr: i32) -> Tree {
        let p = ptr as usize;
        let tag = self.i32_at(p);
        let word = |h: &mut H| h.i32_at(p + 4);
        let wide = |h: &mut H| u64::from_le_bytes(h.mem()[p + 4..p + 12].try_into().unwrap());
        match tag {
            0 => Tree::Null,
            1 => Tree::Integer(wide(self) as i64),
            2 => Tree::Bool(word(self) != 0),
            3 => Tree::Number(wide(self)),
            4 => {
                let s = word(self);
                Tree::Text(self.lp_string(s))
            }
            5 => {
                let a = word(self) as usize;
                let n = self.i32_at(a) as usize;
                (0..n)
                    .map(|i| {
                        let e = self.i32_at(a + 4 + i * 4);
                        self.tree(e)
                    })
                    .collect::<Vec<_>>()
                    .pipe(Tree::List)
            }
            6 => {
                let o = word(self) as usize;
                let n = self.i32_at(o) as usize;
                (0..n)
                    .map(|i| {
                        let k = self.i32_at(o + 4 + i * 8);
                        let v = self.i32_at(o + 8 + i * 8);
                        (self.lp_string(k), self.tree(v))
                    })
                    .collect::<Vec<_>>()
                    .pipe(Tree::Object)
            }
            t => panic!("invalid boxed-Any tag {t}"),
        }
    }

    /// Check decode(encode(decode(text))) == decode(text); returns the tree.
    fn round_trip(&mut self, text: &[u8], what: &str) -> Tree {
        self.reset_heap.call(&mut self.store, ()).unwrap();
        let first = self.decode(text);
        assert!(first > 0, "{what}: decode failed with {first}");
        let t1 = self.tree(first);
        let encoded = self.encode(first);
        let second = self.decode(encoded.as_bytes());
        assert!(
            second > 0,
            "{what}: re-decode of {encoded:?} failed with {second}"
        );
        let t2 = self.tree(second);
        assert_eq!(
            t1, t2,
            "{what}: round trip through {encoded:?} changed the value"
        );
        t1
    }
}

trait Pipe: Sized {
    fn pipe<R>(self, f: impl FnOnce(Self) -> R) -> R {
        f(self)
    }
}
impl<T> Pipe for T {}

#[test]
fn every_y_fixture_round_trips() {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/JSONTestSuite/test_parsing");
    let mut names: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("JSONTestSuite corpus missing at {}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            n.starts_with("y_") && n.ends_with(".json")
        })
        .collect();
    names.sort();
    assert!(
        names.len() >= 95,
        "expected the 95 y_* fixtures, found {}",
        names.len()
    );
    let mut h = H::new();
    for path in names {
        let bytes = fs::read(&path).unwrap();
        h.round_trip(&bytes, &path.file_name().unwrap().to_string_lossy());
    }
}

#[test]
fn whole_numbers_stay_integers() {
    let mut h = H::new();
    for (src, want) in [
        ("42", Tree::Integer(42)),
        ("9007199254740992", Tree::Integer(1 << 53)),
        ("-9007199254740992", Tree::Integer(-(1 << 53))),
        ("42.0", Tree::Number(42f64.to_bits())),
    ] {
        assert_eq!(h.round_trip(src.as_bytes(), src), want, "{src}");
    }
    h.reset_heap.call(&mut h.store, ()).unwrap();
    let p = h.decode(b"[42]");
    assert_eq!(h.encode(p), "[42]");
}

/// A small seeded generator (xorshift64*), so every run checks the same
/// cases and a failure reproduces.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const TWO_53: i64 = 1 << 53;

fn gen_string(r: &mut Rng) -> String {
    const PIECES: &[&str] = &[
        "a", "Z", "0", " ", "\"", "\\", "/", "\n", "\r", "\t", "\u{8}", "\u{c}", "\u{1}", "\u{1f}",
        "é", "ß", "€", "中", "𝄞", "😀", "\u{7f}", "\u{2028}", "{", "]", ",", ":",
    ];
    (0..r.below(12))
        .map(|_| PIECES[r.below(PIECES.len() as u64) as usize])
        .collect()
}

fn gen_value(r: &mut Rng, depth: u32) -> serde_json::Value {
    use serde_json::Value;
    let kinds = if depth == 0 { 6 } else { 8 };
    match r.below(kinds) {
        0 => Value::Null,
        1 => Value::Bool(r.below(2) == 1),
        2 => {
            let edges = [0, 1, -1, TWO_53, -TWO_53, TWO_53 - 1, -TWO_53 + 1, 42];
            let n = if r.below(2) == 0 {
                edges[r.below(edges.len() as u64) as usize]
            } else {
                (r.next() % (2 * TWO_53 as u64 + 1)) as i64 - TWO_53
            };
            Value::from(n)
        }
        3 | 4 => {
            // A finite number: fractions, huge and tiny magnitudes, -0.0.
            let f = match r.below(4) {
                0 => (r.next() as i64 as f64) / 1024.0 + 0.5,
                1 => f64::from_bits(r.next() & !(0x7ff << 52) | ((r.below(2046) + 1) << 52)),
                2 => -0.0,
                _ => (r.below(1_000_000) as f64) / 1000.0,
            };
            serde_json::Number::from_f64(f)
                .map(Value::Number)
                .unwrap_or(Value::Null)
        }
        5 => Value::String(gen_string(r)),
        6 => Value::Array((0..r.below(5)).map(|_| gen_value(r, depth - 1)).collect()),
        _ => {
            let mut m = serde_json::Map::new();
            for _ in 0..r.below(5) {
                m.insert(gen_string(r), gen_value(r, depth - 1));
            }
            Value::Object(m)
        }
    }
}

/// The tree `_json_decode_v2` must build for a generated value.
fn expected_tree(v: &serde_json::Value) -> Tree {
    use serde_json::Value;
    match v {
        Value::Null => Tree::Null,
        Value::Bool(b) => Tree::Bool(*b),
        Value::Number(n) => match n.as_i64() {
            Some(i) => Tree::Integer(i),
            None => Tree::Number(n.as_f64().unwrap().to_bits()),
        },
        Value::String(s) => Tree::Text(s.clone()),
        Value::Array(a) => Tree::List(a.iter().map(expected_tree).collect()),
        Value::Object(o) => Tree::Object(
            o.iter()
                .map(|(k, v)| (k.clone(), expected_tree(v)))
                .collect(),
        ),
    }
}

#[test]
fn random_values_round_trip() {
    let mut h = H::new();
    let mut r = Rng(0x5EED_C1EA_2026_1210);
    for case in 0..400 {
        let value = gen_value(&mut r, 4);
        let text = serde_json::to_string(&value).unwrap();
        let what = format!("case {case}: {text}");
        let tree = h.round_trip(text.as_bytes(), &what);
        assert_eq!(tree, expected_tree(&value), "{what}: decoded tree differs");
    }
}
