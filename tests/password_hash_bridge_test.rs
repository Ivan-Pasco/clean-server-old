//! `_crypto_hash_password` / `_crypto_verify_password` (AUTH-C007).
//!
//! New hashes are Argon2id. Hashes written by older servers (bcrypt,
//! `$2b$...`) still verify, so existing accounts keep logging in.

use clean_server::bridge::create_linker;
use clean_server::router::Router;
use clean_server::wasm::WasmState;
use std::sync::Arc;
use wasmtime::{Engine, Instance, Module, Store, TypedFunc};

const WAT: &str = r#"
(module
  (import "env" "_crypto_hash_password" (func $hash (param i32 i32) (result i32)))
  (import "env" "_crypto_verify_password" (func $verify (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 4)
  (global $heap (mut i32) (i32.const 1024))
  (func (export "malloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (local.get $size)))
    (local.get $ptr))
  (func (export "hash") (param i32 i32) (result i32)
    (call $hash (local.get 0) (local.get 1)))
  (func (export "verify") (param i32 i32 i32 i32) (result i32)
    (call $verify (local.get 0) (local.get 1) (local.get 2) (local.get 3))))
"#;

struct Harness {
    store: Store<WasmState>,
    instance: Instance,
    malloc: TypedFunc<i32, i32>,
}

impl Harness {
    fn new() -> Self {
        let engine = Engine::default();
        let linker = create_linker(&engine).expect("linker");
        let module = Module::new(&engine, WAT).expect("module");
        let mut store = Store::new(&engine, WasmState::new(Arc::new(Router::new())));
        let instance = linker.instantiate(&mut store, &module).expect("instance");
        let malloc = instance
            .get_typed_func(&mut store, "malloc")
            .expect("malloc");
        Self {
            store,
            instance,
            malloc,
        }
    }

    fn put(&mut self, text: &str) -> (i32, i32) {
        let ptr = self
            .malloc
            .call(&mut self.store, text.len() as i32 + 1)
            .expect("malloc");
        let memory = self.instance.get_memory(&mut self.store, "memory").unwrap();
        memory.data_mut(&mut self.store)[ptr as usize..ptr as usize + text.len()]
            .copy_from_slice(text.as_bytes());
        (ptr, text.len() as i32)
    }

    fn read_lp(&mut self, ptr: i32) -> String {
        let memory = self.instance.get_memory(&mut self.store, "memory").unwrap();
        let data = memory.data(&self.store);
        let p = ptr as usize;
        let len = u32::from_le_bytes(data[p..p + 4].try_into().unwrap()) as usize;
        String::from_utf8(data[p + 4..p + 4 + len].to_vec()).unwrap()
    }

    fn hash(&mut self, password: &str) -> String {
        let (p, l) = self.put(password);
        let f: TypedFunc<(i32, i32), i32> = self
            .instance
            .get_typed_func(&mut self.store, "hash")
            .unwrap();
        let ptr = f.call(&mut self.store, (p, l)).expect("hash call");
        self.read_lp(ptr)
    }

    fn verify(&mut self, password: &str, hash: &str) -> i32 {
        let (p, pl) = self.put(password);
        let (h, hl) = self.put(hash);
        let f: TypedFunc<(i32, i32, i32, i32), i32> = self
            .instance
            .get_typed_func(&mut self.store, "verify")
            .unwrap();
        f.call(&mut self.store, (p, pl, h, hl))
            .expect("verify call")
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn new_password_hashes_are_argon2id() {
    let mut h = Harness::new();
    let hash = h.hash("correct horse");
    assert!(
        hash.starts_with("$argon2id$"),
        "expected an Argon2id PHC string, got {hash}"
    );
    assert_eq!(h.verify("correct horse", &hash), 1);
    assert_eq!(h.verify("wrong horse", &hash), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_bcrypt_hashes_still_verify() {
    // A hash as servers before 1.9.131 wrote it.
    let reply = host_bridge::CryptoBridge::new()
        .call(
            "hash",
            serde_json::json!({"password": "old secret", "algorithm": "bcrypt", "cost": 10}),
        )
        .await
        .expect("bcrypt hash");
    let legacy = reply["data"].as_str().unwrap().to_string();
    assert!(legacy.starts_with("$2"), "{legacy}");
    let mut h = Harness::new();
    assert_eq!(h.verify("old secret", &legacy), 1);
    assert_eq!(h.verify("not it", &legacy), 0);
}
