//! The job worker: timeouts (issue #18) and named queues (issue #19).
//!
//! - A job running past its `timeout` is stopped and counted as a failed
//!   attempt.
//! - Each named queue is worked on its own, so a long job in one queue does
//!   not hold up the jobs of another queue.

use clean_server::jobs;
use clean_server::router::Router;
use clean_server::wasm::WasmInstance;
use std::sync::Arc;
use std::time::{Duration, Instant};

const WAT: &str = r#"
(module
  ;; Updated: convergence decision 2.9 — maxAttempts, delay, timeout are i64
  (import "env" "_job_register"
    (func $register (param i32 i32 i32 i32 i64 i32 i32 i64 i64 i32 i32)))
  (memory (export "memory") 2)
  (global $heap (export "__heap_ptr") (mut i32) (i32.const 4096))
  (func (export "malloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (local.get $size)))
    (local.get $ptr))
  (data (i32.const 100) "slow")
  (data (i32.const 120) "slow_handler")
  (data (i32.const 140) "fast")
  (data (i32.const 160) "fast_handler")
  (data (i32.const 200) "fixed")
  (data (i32.const 220) "reports")
  (data (i32.const 240) "mail")
  (func (export "_start")
    ;; slow: 1 attempt, 1 s timeout, queue "reports"
    (call $register (i32.const 100) (i32.const 4) (i32.const 120) (i32.const 12)
      (i64.const 1) (i32.const 200) (i32.const 5) (i64.const 0) (i64.const 1)
      (i32.const 220) (i32.const 7))
    ;; fast: 1 attempt, no timeout, queue "mail"
    (call $register (i32.const 140) (i32.const 4) (i32.const 160) (i32.const 12)
      (i64.const 1) (i32.const 200) (i32.const 5) (i64.const 0) (i64.const 0)
      (i32.const 240) (i32.const 4)))
  ;; Never returns on its own.
  (func (export "slow_handler") (result i32)
    (loop $forever (br $forever))
    (i32.const 0))
  (func (export "fast_handler") (result i32)
    (i32.const 0)))
"#;

async fn status(state: &jobs::SharedJobsState, id: &str) -> String {
    jobs::job_status(state, id).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timeout_stops_a_job_and_queues_run_independently() {
    let wasm = wat::parse_str(WAT).expect("valid WAT");
    let instance =
        Arc::new(WasmInstance::from_bytes(&wasm, Arc::new(Router::new())).expect("load"));
    let init = instance.clone();
    tokio::task::spawn_blocking(move || init.initialize())
        .await
        .unwrap()
        .expect("start function should run");

    let state = instance.jobs_state.clone();
    let slow = jobs::enqueue_job(&state, "slow".into(), "{}".into()).await;
    let fast = jobs::enqueue_job(&state, "fast".into(), "{}".into()).await;
    assert!(!slow.is_empty() && !fast.is_empty());

    let started = Instant::now();
    jobs::start_worker_loop(state.clone(), instance.clone(), None);

    // The fast job (queue "mail") finishes while the slow one (queue
    // "reports") is still running.
    let mut fast_done_while_slow_ran = false;
    while started.elapsed() < Duration::from_secs(10) {
        let f = status(&state, &fast).await;
        let s = status(&state, &slow).await;
        if f == "succeeded" {
            fast_done_while_slow_ran = s == "running";
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        fast_done_while_slow_ran,
        "a job in another queue must not wait for the running slow job"
    );

    // The slow job is stopped at its 1 s timeout and fails.
    let mut slow_status = String::new();
    while started.elapsed() < Duration::from_secs(10) {
        slow_status = status(&state, &slow).await;
        if slow_status == "failed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(slow_status, "failed", "a job past its timeout is stopped");
    let reason = jobs::job_result(&state, &slow).await;
    assert!(reason.contains("timed out"), "failure reason: {reason}");
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "the timeout must stop the job promptly"
    );
}
