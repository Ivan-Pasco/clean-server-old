//! Job outcome calls end the handler at once (JOB-08), `_job_retry_after` is
//! an outcome (JOB-09) and `_job_scheduled_at` is stable across retries
//! (JOB-07).
//!
//! Every handler below calls an outcome bridge and then hits `unreachable`.
//! If the call did not stop the handler, the trap would turn the attempt into
//! a failure with a trap message instead of the recorded outcome.

use clean_server::jobs::{self, JobStatus};
use clean_server::router::Router;
use clean_server::wasm::WasmInstance;
use std::sync::Arc;
use std::time::{Duration, Instant};

const WAT: &str = r#"
(module
  (import "env" "_job_register"
    (func $register (param i32 i32 i32 i32 i64 i32 i32 i64 i64 i32 i32)))
  (import "env" "_job_succeed" (func $succeed (param i32 i32)))
  (import "env" "_job_fail" (func $fail (param i32 i32)))
  (import "env" "_job_retry_after" (func $retry_after (param i64)))
  (import "env" "_job_scheduled_at" (func $scheduled_at (result i64)))
  (import "env" "_job_current_attempt" (func $attempt (result i64)))
  (memory (export "memory") 2)
  (global $heap (export "__heap_ptr") (mut i32) (i32.const 8192))
  (func (export "malloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (local.get $size)))
    (local.get $ptr))
  (data (i32.const 100) "okjob")
  (data (i32.const 110) "ok_handler")
  (data (i32.const 130) "badjob")
  (data (i32.const 140) "bad_handler")
  (data (i32.const 160) "retryjob")
  (data (i32.const 170) "retry_handler")
  (data (i32.const 190) "latejob")
  (data (i32.const 200) "late_handler")
  (data (i32.const 220) "schedjob")
  (data (i32.const 230) "sched_handler")
  (data (i32.const 260) "fixed")
  (data (i32.const 270) "default")
  (data (i32.const 280) "done")
  (data (i32.const 290) "boom")
  (data (i32.const 300) "mismatch")
  (func (export "_start")
    (call $register (i32.const 100) (i32.const 5) (i32.const 110) (i32.const 10)
      (i64.const 3) (i32.const 260) (i32.const 5) (i64.const 0) (i64.const 0)
      (i32.const 270) (i32.const 7))
    (call $register (i32.const 130) (i32.const 6) (i32.const 140) (i32.const 11)
      (i64.const 3) (i32.const 260) (i32.const 5) (i64.const 0) (i64.const 0)
      (i32.const 270) (i32.const 7))
    ;; retryjob: 2 attempts
    (call $register (i32.const 160) (i32.const 8) (i32.const 170) (i32.const 13)
      (i64.const 2) (i32.const 260) (i32.const 5) (i64.const 0) (i64.const 0)
      (i32.const 270) (i32.const 7))
    ;; latejob: 2 attempts, asks for a one hour wait
    (call $register (i32.const 190) (i32.const 7) (i32.const 200) (i32.const 12)
      (i64.const 2) (i32.const 260) (i32.const 5) (i64.const 0) (i64.const 0)
      (i32.const 270) (i32.const 7))
    ;; schedjob: 2 attempts
    (call $register (i32.const 220) (i32.const 8) (i32.const 230) (i32.const 13)
      (i64.const 2) (i32.const 260) (i32.const 5) (i64.const 0) (i64.const 0)
      (i32.const 270) (i32.const 7)))
  (func (export "ok_handler") (result i32)
    (call $succeed (i32.const 280) (i32.const 4))
    unreachable)
  (func (export "bad_handler") (result i32)
    (call $fail (i32.const 290) (i32.const 4))
    unreachable)
  (func (export "retry_handler") (result i32)
    (call $retry_after (i64.const 0))
    unreachable)
  (func (export "late_handler") (result i32)
    (call $retry_after (i64.const 3600))
    unreachable)
  ;; First scheduled for 1700000000 s; every attempt must see the same value.
  (func (export "sched_handler") (result i32)
    (if (i64.ne (call $scheduled_at) (i64.const 1700000000))
      (then (call $fail (i32.const 300) (i32.const 8))))
    (if (i64.eq (call $attempt) (i64.const 1))
      (then (call $retry_after (i64.const 0))))
    (call $succeed (i32.const 280) (i32.const 4))
    unreachable)
)
"#;

async fn wait_for(state: &jobs::SharedJobsState, id: &str, want: &str, limit: Duration) -> String {
    let started = Instant::now();
    let mut s = String::new();
    while started.elapsed() < limit {
        s = jobs::job_status(state, id).await;
        if s == want {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outcome_calls_end_the_handler_and_decide_the_job() {
    let wasm = wat::parse_str(WAT).expect("valid WAT");
    let instance =
        Arc::new(WasmInstance::from_bytes(&wasm, Arc::new(Router::new())).expect("load"));
    let init = instance.clone();
    tokio::task::spawn_blocking(move || init.initialize())
        .await
        .unwrap()
        .expect("start function should run");
    let state = instance.jobs_state.clone();

    let ok = jobs::enqueue_job(&state, "okjob".into(), "{}".into()).await;
    let bad = jobs::enqueue_job(&state, "badjob".into(), "{}".into()).await;
    let retry = jobs::enqueue_job(&state, "retryjob".into(), "{}".into()).await;
    let late = jobs::enqueue_job(&state, "latejob".into(), "{}".into()).await;
    let sched =
        jobs::enqueue_job_at(&state, "schedjob".into(), "{}".into(), 1_700_000_000_000).await;
    jobs::start_worker_loop(state.clone(), instance.clone(), None);
    let limit = Duration::from_secs(15);

    // _job_succeed ends the handler: succeeded with the result, no trap.
    assert_eq!(wait_for(&state, &ok, "succeeded", limit).await, "succeeded");
    assert_eq!(jobs::job_result(&state, &ok).await, "done");

    // _job_fail ends the handler and does not retry although 3 attempts allowed.
    assert_eq!(wait_for(&state, &bad, "failed", limit).await, "failed");
    assert_eq!(jobs::job_result(&state, &bad).await, "boom");

    // _job_retry_after is the outcome: attempt 1 goes back to pending, attempt
    // 2 (the last) fails with the retryAfter text.
    assert_eq!(wait_for(&state, &retry, "failed", limit).await, "failed");
    assert_eq!(
        jobs::job_result(&state, &retry).await,
        "job.retryAfter on the last attempt (2 of 2)"
    );

    // A long retry_after puts the job back to pending, due about an hour away.
    let started = Instant::now();
    loop {
        let r = state.lock().await.records.get(&late).cloned();
        if let Some(r) = r
            && r.attempt == 1
            && r.status == JobStatus::Pending
        {
            let wanted = jobs::now_ms() + 3_600_000;
            assert!(
                r.scheduled_at > wanted - 60_000 && r.scheduled_at <= wanted,
                "scheduled_at {} should be about now + 1 h ({})",
                r.scheduled_at,
                wanted
            );
            break;
        }
        assert!(
            started.elapsed() < limit,
            "latejob never went back to pending"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // _job_scheduled_at is the requested time on both attempts.
    assert_eq!(
        wait_for(&state, &sched, "succeeded", limit).await,
        "succeeded"
    );
    assert_eq!(jobs::job_result(&state, &sched).await, "done");
}

const OUTSIDE_WAT: &str = r#"
(module
  (import "env" "_job_fail" (func $fail (param i32 i32)))
  (import "env" "_job_succeed" (func $succeed (param i32 i32)))
  (import "env" "_job_retry_after" (func $retry_after (param i64)))
  (import "env" "_job_scheduled_at" (func $scheduled_at (result i64)))
  (memory (export "memory") 1)
  (data (i32.const 16) "x")
  ;; Outside a job the three outcome calls only warn and return.
  (func (export "run") (result i64)
    (call $fail (i32.const 16) (i32.const 1))
    (call $succeed (i32.const 16) (i32.const 1))
    (call $retry_after (i64.const 5))
    (call $scheduled_at)
    (i64.add (i64.const 7)))
)
"#;

#[test]
fn outcome_calls_outside_a_job_warn_and_return() {
    use clean_server::bridge::create_linker;
    use clean_server::wasm::WasmState;
    use wasmtime::{Engine, Module, Store};

    let engine = Engine::default();
    let linker = create_linker(&engine).expect("linker");
    let module = Module::new(&engine, OUTSIDE_WAT).expect("module");
    let mut store = Store::new(&engine, WasmState::new(Arc::new(Router::new())));
    let instance = linker.instantiate(&mut store, &module).expect("instance");
    let run = instance
        .get_typed_func::<(), i64>(&mut store, "run")
        .unwrap();
    // 0 (scheduled_at outside a job) + 7: the handler ran to its end.
    assert_eq!(run.call(&mut store, ()).expect("must not trap"), 7);
}
