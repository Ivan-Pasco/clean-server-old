//! Async Task Host Functions
//!
//! `_async_fire_slot` and `_async_await_slot` run the `background` and
//! `later` statements, `_async_task_failed` reports a task that failed (HOST_BRIDGE.md § Async, specification 19-async.md),
//! and `_server_sleep` suspends the calling thread (HOST_BRIDGE.md § State
//! and Sleep).
//!
//! A task is the function `(env: i32) -> i32` at index `slot` of the
//! module's exported `__indirect_function_table`, called with its
//! environment block. `_async_fire_slot` only queues it; the host drains the
//! queue with [`run_async_tasks`] once the entry point that started the task
//! has returned. When that is differs per host (clean-server: after the
//! handler; clean-runner: after `start:`), so draining is the host's call.

use super::helpers::read_raw_string;
use super::state::WasmStateCore;
use crate::error::BridgeResult;
use tracing::{debug, warn};
use wasmtime::{AsContextMut, Caller, Instance, Linker, Store, TypedFunc};

/// Register `_async_fire_slot`, `_async_await_slot` and `_server_sleep`,
/// each under its canonical name and its dot alias.
pub fn register_functions<S: WasmStateCore>(linker: &mut Linker<S>) -> BridgeResult<()> {
    // _async_fire_slot(slot, env) — `background f(...)` / `later x = f(...)`:
    // queue the task; it runs after the entry point has returned.
    crate::register_bridge_fn!(
        linker,
        "env",
        "_async_fire_slot",
        |mut caller: Caller<'_, S>, slot: i32, env: i32| {
            caller.data_mut().async_tasks().push_back((slot, env));
        }
    );

    // _async_await_slot(slot, env) -> i32 — reading a `later` variable: run
    // the task now (a task that already ran returns at once) and return the
    // address of its result cell.
    crate::register_bridge_fn!(linker, "env", "_async_await_slot", |mut caller: Caller<
        '_,
        S,
    >,
                                                                    slot: i32,
                                                                    env: i32|
     -> wasmtime::Result<
        i32,
    > {
        let table = caller
            .get_export("__indirect_function_table")
            .and_then(|e| e.into_table())
            .ok_or_else(|| wasmtime::Error::msg("module exports no __indirect_function_table"))?;
        let task = u64::try_from(slot)
            .ok()
            .and_then(|index| table.get(&mut caller, index))
            .and_then(|entry| entry.as_func().flatten().copied())
            .ok_or_else(|| {
                wasmtime::Error::msg(format!("async task slot {} holds no function", slot))
            })?
            .typed::<i32, i32>(&caller)?;
        task.call(&mut caller, env)
    });

    // _async_task_failed(name_ptr, name_len, message_ptr, message_len) — a
    // task's call raised an error that no `onError` handled. The task
    // function calls this before it ends, so the failure is never silent:
    // the host writes the function name and the message to stderr.
    crate::register_bridge_fn!(
        linker,
        "env",
        "_async_task_failed",
        |mut caller: Caller<'_, S>,
         name_ptr: i32,
         name_len: i32,
         message_ptr: i32,
         message_len: i32| {
            let name = read_raw_string(&mut caller, name_ptr, name_len)
                .unwrap_or_else(|| "<unknown>".to_string());
            let message = read_raw_string(&mut caller, message_ptr, message_len)
                .unwrap_or_default();
            eprintln!("{}", task_failure_line(&name, &message));
        }
    );

    // _server_sleep(ms: i64) — suspend for `ms` milliseconds.
    crate::register_bridge_fn!(
        linker,
        "env",
        "_server_sleep",
        |_caller: Caller<'_, S>, ms: i64| {
            debug!("_server_sleep: sleeping for {}ms", ms);
            std::thread::sleep(std::time::Duration::from_millis(ms.max(0) as u64));
        }
    );

    Ok(())
}

/// The log line for a task whose call raised an unhandled error.
pub fn task_failure_line(function: &str, message: &str) -> String {
    format!(
        "[ERROR] background task '{}' failed: {}",
        function, message
    )
}

/// A queued task that trapped or could not be called.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsyncTaskFailure {
    /// The task's `__indirect_function_table` index.
    pub slot: i32,
    /// Why it failed.
    pub message: String,
}

impl std::fmt::Display for AsyncTaskFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "background task (slot {}) failed: {}",
            self.slot, self.message
        )
    }
}

/// Run the queued tasks in the order they were handed over, including the
/// ones those tasks start, until the queue is empty. A task that traps does
/// not stop the others: each failure is logged (`warn`) and returned, so a
/// host without a log subscriber can report it its own way.
pub fn run_async_tasks<S: WasmStateCore>(
    store: &mut Store<S>,
    instance: &Instance,
) -> Vec<AsyncTaskFailure> {
    let mut failures = Vec::new();
    while let Some((slot, env)) = store.data_mut().async_tasks().pop_front() {
        let result = async_task_function(&mut *store, instance, slot)
            .and_then(|task| task.call(&mut *store, env).map_err(|e| e.to_string()));
        if let Err(message) = result {
            let failure = AsyncTaskFailure { slot, message };
            warn!("{}", failure);
            failures.push(failure);
        }
    }
    failures
}

/// The task function `(env: i32) -> i32` at `slot` of the module's
/// `__indirect_function_table`.
fn async_task_function<S: WasmStateCore>(
    mut store: impl AsContextMut<Data = S>,
    instance: &Instance,
    slot: i32,
) -> Result<TypedFunc<i32, i32>, String> {
    let table = instance
        .get_table(&mut store, "__indirect_function_table")
        .ok_or_else(|| "module exports no __indirect_function_table".to_string())?;
    let func = u64::try_from(slot)
        .ok()
        .and_then(|index| table.get(&mut store, index))
        .and_then(|entry| entry.as_func().flatten().copied())
        .ok_or_else(|| format!("async task slot {} holds no function", slot))?;
    func.typed::<i32, i32>(&store)
        .map_err(|e| format!("async task slot {} has the wrong signature: {}", slot, e))
}
