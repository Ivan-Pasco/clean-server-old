//! A failed module `malloc` inside a host function makes the call trap
//! (clean-server-old #40, MEMORY_MODEL.md "Memory Growth").
//!
//! The fixture module's `malloc` stops with `unreachable` once a flag is
//! set, the way compiler 0.33.214+ modules stop with "out of memory" when
//! memory cannot grow. The host function must not turn that failure into a
//! value: not the `_json_decode_v2` parse-failure sentinel 0, and not a
//! pointer to address 0 from `write_string_to_caller`.

use host_bridge::{create_linker, install_alloc_trap_hook, WasmState, WasmStateCore};
use wasmtime::{Engine, Instance, Module, Store};

/// `fail` (global) switches `malloc` from a bump allocator to a trap.
/// Data at 16: the length-prefixed text `  hi  `; at 32: the 13 bytes of
/// `{"k":["v",1]}` (raw, for `_json_decode_v2(ptr, len)`).
const FIXTURE: &str = r#"
(module
  (import "env" "_json_decode_v2" (func $decode (param i32 i32) (result i32)))
  (import "env" "string_trim" (func $trim (param i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 1024))
  (global $fail (mut i32) (i32.const 0))
  (data (i32.const 16) "\06\00\00\00  hi  ")
  (data (i32.const 32) "{\"k\":[\"v\",1]}")
  (func (export "malloc") (param $n i32) (result i32)
    (local $p i32)
    (if (global.get $fail) (then unreachable))
    (local.set $p (global.get $heap))
    (global.set $heap (i32.and (i32.add (i32.add (global.get $heap) (local.get $n)) (i32.const 7)) (i32.const -8)))
    (local.get $p))
  (func (export "set_fail") (global.set $fail (i32.const 1)))
  (func (export "decode") (result i32)
    (call $decode (i32.const 32) (i32.const 13)))
  (func (export "trim") (result i32)
    (call $trim (i32.const 16)))
)
"#;

fn setup() -> (Store<WasmState>, Instance) {
    let engine = Engine::default();
    let linker = create_linker(&engine).expect("linker");
    let module = Module::new(&engine, FIXTURE).expect("fixture compiles");
    let mut store = Store::new(&engine, WasmState::default());
    install_alloc_trap_hook(&mut store);
    let instance = linker
        .instantiate(&mut store, &module)
        .expect("instantiate");
    (store, instance)
}

fn call(store: &mut Store<WasmState>, instance: &Instance, name: &str) -> wasmtime::Result<i32> {
    let f = instance
        .get_typed_func::<(), i32>(&mut *store, name)
        .expect("export");
    f.call(&mut *store, ())
}

fn set_fail(store: &mut Store<WasmState>, instance: &Instance) {
    instance
        .get_typed_func::<(), ()>(&mut *store, "set_fail")
        .expect("set_fail")
        .call(&mut *store, ())
        .expect("set_fail runs");
}

#[test]
fn json_decode_v2_works_while_memory_lasts() {
    let (mut store, instance) = setup();
    let p = call(&mut store, &instance, "decode").expect("decode succeeds");
    assert!(
        p > 0,
        "a successful decode returns the boxed value, got {p}"
    );
}

#[test]
fn json_decode_v2_traps_when_malloc_fails() {
    let (mut store, instance) = setup();
    set_fail(&mut store, &instance);
    let result = call(&mut store, &instance, "decode");
    assert!(
        result.is_err(),
        "a failed allocation must trap, not return the parse-failure sentinel; got {:?}",
        result
    );
}

#[test]
fn string_result_works_while_memory_lasts() {
    let (mut store, instance) = setup();
    let p = call(&mut store, &instance, "trim").expect("trim succeeds");
    assert!(p > 0);
    let memory = instance.get_memory(&mut store, "memory").unwrap();
    let data = memory.data(&store);
    let p = p as usize;
    let len = u32::from_le_bytes(data[p..p + 4].try_into().unwrap()) as usize;
    assert_eq!(&data[p + 4..p + 4 + len], b"hi");
}

#[test]
fn string_result_traps_when_malloc_fails() {
    let (mut store, instance) = setup();
    set_fail(&mut store, &instance);
    let result = call(&mut store, &instance, "trim");
    assert!(
        result.is_err(),
        "write_string_to_caller must make the call trap, not return pointer 0; got {:?}",
        result
    );
}

#[test]
fn the_failure_does_not_leak_into_the_next_call() {
    let (mut store, instance) = setup();
    set_fail(&mut store, &instance);
    assert!(call(&mut store, &instance, "trim").is_err());
    // The recorded failure was consumed by the trap: a call that does not
    // allocate afterwards is unaffected.
    assert!(store
        .data_mut()
        .memory_mut()
        .take_failed_allocation()
        .is_none());
}
