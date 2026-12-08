//! Background job queue runtime for frame.jobs.
//!
//! Implements a persistent job queue backed by SQLite (`__clean_jobs` table)
//! with a write-through in-memory cache for hot-path lookups.
//!
//! # Persistence model
//!
//! - Every mutation to a `JobRecord` is written through to SQLite immediately.
//! - On startup, `recover_from_disk` loads all `pending` and `running` rows
//!   from SQLite.  Any row left in `running` (orphaned by a hard kill) is
//!   reset to `pending` so the worker retries it.
//! - `succeeded`, `failed`, and `cancelled` rows remain in the DB but are NOT
//!   loaded into the in-memory cache — `_job_status` / `_job_result` fall back
//!   to a DB query when the id is absent from the cache.
//! - A startup cleanup sweep deletes finished rows older than
//!   `JOBS_RETENTION_DAYS` (default 7).
//!
//! # Architecture
//!
//! ```text
//! _job_register / _job_enqueue
//!        │
//!        ▼
//! ┌──────────────────────────┐        ┌─────────────────┐
//! │  SharedJobsState         │ ──────▶│  __clean_jobs   │
//! │  (Arc<Mutex<JobsStore>>) │ write- │  SQLite table   │
//! │  + HashMap<id,JobRecord> │ through│  (via SqlitePool│
//! └──────────┬───────────────┘        └─────────────────┘
//!            │ polled every second
//!            ▼
//! ┌──────────────────────────┐
//! │  worker_loop             │  tokio task
//! │  - pick pending+due jobs │
//! │  - set task-locals       │
//! │  - call WASM handler     │
//! │  - apply retry policy    │
//! └──────────────────────────┘
//! ```

use crate::wasm::{RequestContext, WasmInstance};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio::time::{Duration, Instant};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Task-local job execution context
// ---------------------------------------------------------------------------

tokio::task_local! {
    /// The job ID of the job currently being executed. Empty string outside handler.
    pub static JOB_CURRENT_ID: String;

    /// The args JSON of the job currently being executed. Empty string outside handler.
    pub static JOB_CURRENT_ARGS: String;

    /// The attempt number (1-based) of the current job execution. 0 outside handler.
    pub static JOB_CURRENT_ATTEMPT: i32;

    /// When set by `_job_retry_after`, override the computed backoff delay (milliseconds).
    /// -1 means not set (use default backoff formula).
    pub static JOB_RETRY_OVERRIDE_MS: std::cell::Cell<i64>;

    /// Reason string when `_job_fail` was called; None if not called.
    pub static JOB_EXPLICIT_FAIL: std::cell::RefCell<Option<String>>;

    /// Result JSON when `_job_succeed` was called; None if not called.
    pub static JOB_EXPLICIT_SUCCEED: std::cell::RefCell<Option<String>>;

    /// Unix seconds the running job was first scheduled for (JOB-07), or the
    /// firing minute of the running schedule body. Unset elsewhere.
    pub static JOB_SCHEDULED_AT: i64;
}

/// The error a host function returns to end a job handler at once
/// (`_job_fail`, `_job_succeed`, `_job_retry_after`, JOB-08). The outcome is
/// recorded in the task-locals before it is returned; the stop is not a
/// failure and is never logged as one.
#[derive(Debug)]
pub struct JobHandlerStop;

impl std::fmt::Display for JobHandlerStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("job handler ended by its own outcome call")
    }
}

impl std::error::Error for JobHandlerStop {}

/// True when called from inside a job handler (the job task-locals are set).
/// Endpoints and schedule bodies are not job handlers.
pub fn in_job_handler() -> bool {
    JOB_CURRENT_ID.try_with(|_| ()).is_ok()
}

/// Unix seconds the current job was first scheduled for, or the firing minute
/// inside a schedule body. 0 elsewhere (JOB-07).
pub fn current_job_scheduled_at() -> i64 {
    JOB_SCHEDULED_AT.try_with(|t| *t).unwrap_or(0)
}

/// Retrieve the current job ID from task-local storage.
/// Returns an empty string when called outside a job handler.
pub fn current_job_id() -> String {
    JOB_CURRENT_ID.try_with(|s| s.clone()).unwrap_or_default()
}

/// Retrieve the current job args from task-local storage.
/// Returns an empty string when called outside a job handler.
pub fn current_job_args() -> String {
    JOB_CURRENT_ARGS.try_with(|s| s.clone()).unwrap_or_default()
}

/// Retrieve the current attempt number from task-local storage.
/// Returns 0 when called outside a job handler.
pub fn current_job_attempt() -> i32 {
    JOB_CURRENT_ATTEMPT.try_with(|n| *n).unwrap_or(0)
}

/// Convert a duration or Unix timestamp in seconds — the unit the job bridges
/// take, like `_time_now` — to the milliseconds the queue stores internally.
/// Negative, NaN and infinite inputs clamp to 0.
pub fn seconds_to_ms(seconds: f64) -> u64 {
    if seconds.is_finite() && seconds > 0.0 {
        (seconds * 1000.0).round() as u64
    } else {
        0
    }
}

/// Request a retry after the specified delay in milliseconds (called from inside a handler).
/// Overrides the computed backoff for this attempt.
pub fn request_retry_after_ms(delay_ms: i64) {
    JOB_RETRY_OVERRIDE_MS
        .try_with(|cell| cell.set(delay_ms))
        .ok();
}

/// Mark the current job as explicitly failed (called from inside a handler via `_job_fail`).
pub fn mark_explicit_fail(reason: String) {
    JOB_EXPLICIT_FAIL
        .try_with(|cell| {
            *cell.borrow_mut() = Some(reason);
        })
        .ok();
}

/// Mark the current job as explicitly succeeded with a result JSON (called via `_job_succeed`).
pub fn mark_explicit_succeed(result: String) {
    JOB_EXPLICIT_SUCCEED
        .try_with(|cell| {
            *cell.borrow_mut() = Some(result);
        })
        .ok();
}

// ---------------------------------------------------------------------------
// Job configuration (registered at startup via _job_register)
// ---------------------------------------------------------------------------

/// Retry backoff strategy for a registered job type.
#[derive(Debug, Clone, PartialEq)]
pub enum BackoffStrategy {
    /// Always use the same fixed delay.
    Fixed,
    /// Delay doubles with each attempt: `delay * 2^(attempt-1)`.
    Exponential,
}

impl BackoffStrategy {
    /// Parse from the string representation used in `_job_register`.
    pub fn parse(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "exponential" => BackoffStrategy::Exponential,
            _ => BackoffStrategy::Fixed,
        }
    }

    /// Compute the next delay in milliseconds given the base delay and attempt number.
    ///
    /// `attempt` is 1-based (first execution = 1, first retry = 2, …).
    pub fn compute_delay(&self, base_ms: u64, attempt: u32) -> u64 {
        match self {
            BackoffStrategy::Fixed => base_ms,
            BackoffStrategy::Exponential => {
                // delay * 2^(attempt-1), capped at 24 hours to prevent overflow
                let exponent = (attempt.saturating_sub(1)).min(30);
                base_ms.saturating_mul(1u64 << exponent).min(86_400_000)
            }
        }
    }
}

/// Configuration for a registered job handler, stored at startup.
#[derive(Debug, Clone)]
pub struct JobConfig {
    /// Job name used in `_job_enqueue` calls.
    pub name: String,
    /// The WASM export name to call when the job runs.
    pub handler: String,
    /// Maximum number of attempts before the job is marked failed.
    pub max_attempts: u32,
    /// Backoff strategy for retries.
    pub backoff: BackoffStrategy,
    /// Base retry delay in milliseconds.
    pub delay_ms: u64,
    /// Maximum handler run time in milliseconds (0 = the worker ceiling,
    /// `JOB_TIMEOUT_CEILING_MS`).
    pub timeout_ms: u64,
    /// Named queue; each queue is worked independently of the others.
    pub queue: String,
}

// ---------------------------------------------------------------------------
// Job record (live state stored in memory during server run)
// ---------------------------------------------------------------------------

/// Current lifecycle status of a job.
#[derive(Debug, Clone, PartialEq)]
pub enum JobStatus {
    Pending,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl JobStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            JobStatus::Pending => "pending",
            JobStatus::Running => "running",
            JobStatus::Succeeded => "succeeded",
            JobStatus::Failed => "failed",
            JobStatus::Cancelled => "cancelled",
        }
    }

    pub fn parse_status(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(JobStatus::Pending),
            "running" => Some(JobStatus::Running),
            "succeeded" => Some(JobStatus::Succeeded),
            "failed" => Some(JobStatus::Failed),
            "cancelled" => Some(JobStatus::Cancelled),
            _ => None,
        }
    }
}

/// A single job instance tracked in the in-memory store.
#[derive(Debug, Clone)]
pub struct JobRecord {
    /// Unique job identifier (UUID v4 string).
    pub id: String,
    /// Name of the registered job type.
    pub name: String,
    /// Serialised argument payload (JSON string).
    pub args: String,
    /// Current lifecycle status.
    pub status: JobStatus,
    /// Number of attempts that have run so far.
    pub attempt: u32,
    /// Maximum attempts allowed (copied from JobConfig at enqueue time).
    pub max_attempts: u32,
    /// Backoff strategy (copied from JobConfig at enqueue time).
    pub backoff: BackoffStrategy,
    /// Base retry delay in ms (copied from JobConfig at enqueue time).
    pub delay_ms: u64,
    /// Timeout in ms (0 = the worker ceiling, `JOB_TIMEOUT_CEILING_MS`).
    pub timeout_ms: u64,
    /// Queue name.
    pub queue: String,
    /// The WASM handler export name.
    pub handler: String,
    /// When the job should next run (Unix ms). Moves on every retry.
    pub scheduled_at: u64,
    /// When the job was first scheduled to run (Unix ms): the enqueue time, or
    /// the time given to `enqueueAt`. Never changes, so every retry sees the
    /// same `_job_scheduled_at` (JOB-07).
    pub run_at: u64,
    /// When this record was created (Unix ms).
    pub created_at: u64,
    /// When this record was last updated (Unix ms).
    pub updated_at: u64,
    /// When the job transitioned to a terminal state (Unix ms). None while
    /// pending or running.
    pub finished_at: Option<u64>,
    /// Result payload set by `_job_succeed`, None until then.
    pub result: Option<String>,
    /// Error message from the last failed attempt, if any.
    pub error: Option<String>,
}

// ---------------------------------------------------------------------------
// Cron schedule registration
// ---------------------------------------------------------------------------

/// A registered cron schedule entry.
#[derive(Debug, Clone)]
pub struct CronSchedule {
    /// User-visible name (key in `_schedule_cancel`).
    pub name: String,
    /// Registration ID returned by `_schedule_cron`; also accepted by
    /// `_schedule_cancel`.
    pub id: String,
    /// Cron expression string (e.g. `"*/1 * * * *"`).
    pub cron_expr: String,
    /// WASM export name to call on each tick.
    pub handler: String,
    /// Whether this schedule is still active.
    pub active: bool,
}

// ---------------------------------------------------------------------------
// SQLite persistence helpers
// ---------------------------------------------------------------------------

/// How many days of finished job records to retain in `__clean_jobs`.
/// Records with `finished_at_ms < now - JOBS_RETENTION_DAYS * 86_400_000`
/// are deleted at startup.
const JOBS_RETENTION_DAYS: u64 = 7;

/// Ensure the `__clean_jobs` table and index exist.
pub async fn ensure_jobs_table(pool: &sqlx::SqlitePool) -> anyhow::Result<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS __clean_jobs (
            id              TEXT PRIMARY KEY,
            name            TEXT NOT NULL,
            args_json       TEXT NOT NULL,
            status          TEXT NOT NULL,
            attempt         INTEGER NOT NULL DEFAULT 0,
            scheduled_at_ms INTEGER NOT NULL,
            started_at_ms   INTEGER,
            finished_at_ms  INTEGER,
            result_json     TEXT,
            error_message   TEXT,
            queue           TEXT NOT NULL DEFAULT 'default',
            created_at_ms   INTEGER NOT NULL,
            run_at_ms       INTEGER
        )",
    )
    .execute(pool)
    .await?;

    // Tables created before JOB-07 lack run_at_ms; rows without it fall back
    // to scheduled_at_ms when they are read back.
    let columns: Vec<(i64, String, String, i64, Option<String>, i64)> =
        sqlx::query_as("PRAGMA table_info(__clean_jobs)")
            .fetch_all(pool)
            .await?;
    if !columns.iter().any(|c| c.1 == "run_at_ms") {
        sqlx::query("ALTER TABLE __clean_jobs ADD COLUMN run_at_ms INTEGER")
            .execute(pool)
            .await?;
    }

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_jobs_status_scheduled
         ON __clean_jobs(status, scheduled_at_ms)",
    )
    .execute(pool)
    .await?;

    Ok(())
}

/// Persist a freshly created `JobRecord` to SQLite (INSERT).
async fn db_insert_job(pool: &sqlx::SqlitePool, r: &JobRecord) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO __clean_jobs
            (id, name, args_json, status, attempt, scheduled_at_ms, started_at_ms,
             finished_at_ms, result_json, error_message, queue, created_at_ms, run_at_ms)
         VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, ?, ?, ?)",
    )
    .bind(&r.id)
    .bind(&r.name)
    .bind(&r.args)
    .bind(r.status.as_str())
    .bind(r.attempt as i64)
    .bind(r.scheduled_at as i64)
    .bind(&r.queue)
    .bind(r.created_at as i64)
    .bind(r.run_at as i64)
    .execute(pool)
    .await?;
    Ok(())
}

/// Write the mutable fields of a `JobRecord` back to SQLite (UPDATE).
///
/// Called after every state transition (Pending→Running, Running→Succeeded, etc.).
async fn db_update_job(pool: &sqlx::SqlitePool, r: &JobRecord) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE __clean_jobs
         SET status          = ?,
             attempt         = ?,
             scheduled_at_ms = ?,
             started_at_ms   = CASE WHEN ? = 'running' THEN ? ELSE started_at_ms END,
             finished_at_ms  = ?,
             result_json     = ?,
             error_message   = ?
         WHERE id = ?",
    )
    .bind(r.status.as_str())
    .bind(r.attempt as i64)
    .bind(r.scheduled_at as i64)
    // started_at_ms: set to now_ms when transitioning to running, keep existing otherwise
    .bind(r.status.as_str())
    .bind(r.updated_at as i64)
    // finished_at_ms: None while pending/running, Some when terminal
    .bind(r.finished_at.map(|v| v as i64))
    .bind(r.result.as_deref())
    .bind(r.error.as_deref())
    .bind(&r.id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Query a single row from `__clean_jobs` by id without loading it into memory.
///
/// Returns `(status_str, result_json_opt, error_message_opt)` or `None` when not found.
async fn db_query_job_by_id(
    pool: &sqlx::SqlitePool,
    job_id: &str,
) -> anyhow::Result<Option<(String, Option<String>, Option<String>)>> {
    let row = sqlx::query_as::<_, (String, Option<String>, Option<String>)>(
        "SELECT status, result_json, error_message FROM __clean_jobs WHERE id = ? LIMIT 1",
    )
    .bind(job_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Delete finished rows older than `retention_days`.
///
/// Targets `succeeded`, `failed`, and `cancelled` rows whose `finished_at_ms`
/// is older than the retention window.  Rows with NULL `finished_at_ms` are
/// never deleted here (they are still active).
async fn db_cleanup_old_jobs(pool: &sqlx::SqlitePool, retention_days: u64) -> anyhow::Result<u64> {
    let cutoff = now_ms().saturating_sub(retention_days * 86_400_000);
    let result = sqlx::query(
        "DELETE FROM __clean_jobs
         WHERE status IN ('succeeded', 'failed', 'cancelled')
           AND finished_at_ms IS NOT NULL
           AND finished_at_ms < ?",
    )
    .bind(cutoff as i64)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

// ---------------------------------------------------------------------------
// The shared jobs store
// ---------------------------------------------------------------------------

/// All in-memory job state — one instance per server process.
pub struct JobsStore {
    /// Registered job configurations keyed by job name.
    pub configs: HashMap<String, JobConfig>,
    /// Active job records keyed by job ID (pending + running only after recovery).
    /// Finished records (succeeded / failed / cancelled) are evicted from memory
    /// after completion; the DB is queried on-demand for their status/result.
    pub records: HashMap<String, JobRecord>,
    /// Registered cron schedules keyed by schedule name.
    pub schedules: HashMap<String, CronSchedule>,
    /// Optional SQLite pool for write-through persistence.
    /// `None` when the server is running without a SQLite database.
    pub sqlite_pool: Option<sqlx::SqlitePool>,
}

impl JobsStore {
    pub fn new() -> Self {
        Self {
            configs: HashMap::new(),
            records: HashMap::new(),
            schedules: HashMap::new(),
            sqlite_pool: None,
        }
    }

    /// Wire in a SQLite pool for persistence.  Called once during server startup,
    /// before the worker loop is started.
    pub fn set_sqlite_pool(&mut self, pool: sqlx::SqlitePool) {
        self.sqlite_pool = Some(pool);
    }
}

impl Default for JobsStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Thread-safe handle to the shared jobs state.
pub type SharedJobsState = Arc<Mutex<JobsStore>>;

/// Create a new empty shared jobs state.
pub fn create_shared_jobs_state() -> SharedJobsState {
    Arc::new(Mutex::new(JobsStore::new()))
}

// ---------------------------------------------------------------------------
// Startup: schema creation, recovery, and cleanup
// ---------------------------------------------------------------------------

/// Initialise persistence for the jobs runtime.
///
/// Steps executed in order:
/// 1. Create `__clean_jobs` table and index if they don't exist.
/// 2. Delete finished rows older than `retention_days`.
/// 3. Load all `pending` and `running` rows into the in-memory cache.
///    Any `running` row (orphaned by a previous hard kill) is reset to `pending`.
///
/// Safe to call when `state` has no SQLite pool configured — all steps are
/// no-ops in that case.
pub async fn init_persistence(state: &SharedJobsState, retention_days: u64) {
    let pool = {
        let store = state.lock().await;
        store.sqlite_pool.clone()
    };

    let pool = match pool {
        Some(p) => p,
        None => {
            debug!("jobs: no SQLite pool configured — persistence disabled");
            return;
        }
    };

    // 1. Create table + index.
    if let Err(e) = ensure_jobs_table(&pool).await {
        error!("jobs: failed to create __clean_jobs table: {}", e);
        return;
    }
    debug!("jobs: __clean_jobs table verified");

    // 2. Delete stale finished rows.
    match db_cleanup_old_jobs(&pool, retention_days).await {
        Ok(0) => debug!("jobs: no stale records to clean up"),
        Ok(n) => info!(
            "jobs: cleaned up {} finished job record(s) older than {}d",
            n, retention_days
        ),
        Err(e) => warn!("jobs: cleanup of old records failed: {}", e),
    }

    // 3. Recover pending + running rows.
    recover_from_disk(state, &pool).await;
}

/// Load `pending` and `running` rows from SQLite into the in-memory cache.
///
/// `running` rows are reset to `pending` (the handler that was executing
/// was cut short by the process kill and must be retried).
async fn recover_from_disk(state: &SharedJobsState, pool: &sqlx::SqlitePool) {
    let rows = sqlx::query_as::<
        _,
        (
            String,
            String,
            String,
            String,
            i64,
            i64,
            Option<String>,
            Option<String>,
            String,
            i64,
            i64,
        ),
    >(
        "SELECT id, name, args_json, status, attempt, scheduled_at_ms,
                result_json, error_message, queue, created_at_ms,
                COALESCE(run_at_ms, scheduled_at_ms)
         FROM __clean_jobs
         WHERE status IN ('pending', 'running')",
    )
    .fetch_all(pool)
    .await;

    let rows = match rows {
        Ok(r) => r,
        Err(e) => {
            error!("jobs: recovery query failed: {}", e);
            return;
        }
    };

    let count = rows.len();
    let mut reset_count = 0usize;

    let mut store = state.lock().await;
    for (
        id,
        name,
        args,
        status_str,
        attempt,
        scheduled_at_ms,
        result_json,
        error_msg,
        queue,
        created_at_ms,
        run_at_ms,
    ) in rows
    {
        let was_running = status_str == "running";
        let status = if was_running {
            reset_count += 1;
            JobStatus::Pending
        } else {
            JobStatus::Pending
        };

        let record = JobRecord {
            id: id.clone(),
            name,
            args,
            status,
            attempt: attempt as u32,
            max_attempts: 3, // default; will be overwritten when the job config is re-registered
            backoff: BackoffStrategy::Fixed,
            delay_ms: 1000,
            timeout_ms: 0,
            queue,
            handler: String::new(), // handler is resolved from the registered config at dispatch time
            scheduled_at: scheduled_at_ms as u64,
            run_at: run_at_ms as u64,
            created_at: created_at_ms as u64,
            updated_at: now_ms(),
            finished_at: None,
            result: result_json,
            error: error_msg,
        };
        store.records.insert(id, record);
    }

    if was_running_reset_needed(reset_count) {
        // Flush the status reset to disk so if we crash again the rows
        // are still pending rather than running.
        let pool_clone = pool.clone();
        drop(store); // release lock before async work

        if let Err(e) =
            sqlx::query("UPDATE __clean_jobs SET status = 'pending' WHERE status = 'running'")
                .execute(&pool_clone)
                .await
        {
            warn!(
                "jobs: failed to reset orphaned running rows to pending: {}",
                e
            );
        }
    } else {
        drop(store);
    }

    if count > 0 {
        info!(
            "jobs: recovered {} job record(s) from disk ({} reset from running→pending)",
            count, reset_count
        );
    }
}

/// Public entry point for recovery used in integration tests.
///
/// Calls the same internal recovery logic as the startup path, but accepts the
/// pool as a direct parameter so tests can pass an in-memory pool without
/// attaching it to the `JobsStore`.
pub async fn recover_from_disk_with_pool(state: &SharedJobsState, pool: &sqlx::SqlitePool) {
    recover_from_disk(state, pool).await;
}

/// Helper to make the borrow-checker happy around the conditional pool flush.
#[inline(always)]
fn was_running_reset_needed(reset_count: usize) -> bool {
    reset_count > 0
}

// ---------------------------------------------------------------------------
// Utility
// ---------------------------------------------------------------------------

/// Current Unix timestamp in milliseconds.
pub fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Public API used by bridge functions
// ---------------------------------------------------------------------------

/// Register a job handler with its retry configuration.
///
/// Silently replaces any existing config for the same name.
#[allow(clippy::too_many_arguments)]
pub async fn register_job(
    state: &SharedJobsState,
    name: String,
    handler: String,
    max_attempts: u32,
    backoff: BackoffStrategy,
    delay_ms: u64,
    timeout_ms: u64,
    queue: String,
) {
    let config = JobConfig {
        name: name.clone(),
        handler,
        max_attempts: max_attempts.max(1),
        backoff,
        delay_ms,
        timeout_ms,
        queue,
    };

    // Re-apply the config to any recovered records for this job name so their
    // max_attempts / backoff / handler reflect the current registration.
    let mut store = state.lock().await;
    for r in store.records.values_mut() {
        if r.name == name {
            r.max_attempts = config.max_attempts;
            r.backoff = config.backoff.clone();
            r.delay_ms = config.delay_ms;
            r.timeout_ms = config.timeout_ms;
            r.queue = config.queue.clone();
            r.handler = config.handler.clone();
        }
    }
    store.configs.insert(name.clone(), config);
    debug!("job.register: registered handler for '{}'", name);
}

/// Enqueue a job for immediate execution.
///
/// Returns the generated UUID v4 job ID, or an empty string if the job name
/// is not registered.
pub async fn enqueue_job(state: &SharedJobsState, name: String, args: String) -> String {
    enqueue_job_at(state, name, args, now_ms()).await
}

/// Enqueue a job scheduled to run at a specific future Unix millisecond timestamp.
///
/// Returns the generated UUID v4 job ID, or an empty string if the job name
/// is not registered.
pub async fn enqueue_job_at(
    state: &SharedJobsState,
    name: String,
    args: String,
    run_at_ms: u64,
) -> String {
    let (record, pool) = {
        let mut store = state.lock().await;

        let config = match store.configs.get(&name) {
            Some(c) => c.clone(),
            None => {
                warn!("job.enqueue: unknown job name '{}' — not registered", name);
                return String::new();
            }
        };

        let id = Uuid::new_v4().to_string();
        let ts = now_ms();

        let record = JobRecord {
            id: id.clone(),
            name: name.clone(),
            args,
            status: JobStatus::Pending,
            attempt: 0,
            max_attempts: config.max_attempts,
            backoff: config.backoff,
            delay_ms: config.delay_ms,
            timeout_ms: config.timeout_ms,
            queue: config.queue,
            handler: config.handler,
            scheduled_at: run_at_ms,
            run_at: run_at_ms,
            created_at: ts,
            updated_at: ts,
            finished_at: None,
            result: None,
            error: None,
        };

        let pool = store.sqlite_pool.clone();
        store.records.insert(id.clone(), record.clone());
        (record, pool)
    };

    // Write-through to SQLite outside the lock.
    if let Some(ref p) = pool
        && let Err(e) = db_insert_job(p, &record).await
    {
        warn!("jobs: failed to persist enqueued job {}: {}", record.id, e);
    }

    debug!(
        "job.enqueue: enqueued '{}' as {} (scheduled_at={})",
        name, record.id, run_at_ms
    );
    record.id
}

/// Cancel a pending job.
///
/// Returns `true` if the job existed and was in `Pending` state.
/// Running, succeeded, failed, or cancelled jobs cannot be cancelled.
pub async fn cancel_job(state: &SharedJobsState, job_id: &str) -> bool {
    let (updated_opt, was_pending) = {
        let mut store = state.lock().await;
        if let Some(record) = store.records.get_mut(job_id) {
            if record.status == JobStatus::Pending {
                record.status = JobStatus::Cancelled;
                record.updated_at = now_ms();
                record.finished_at = Some(now_ms());
                let r = record.clone();
                let p = store.sqlite_pool.clone();
                (Some((r, p)), true)
            } else {
                (None, false)
            }
        } else {
            (None, false)
        }
    };

    if was_pending {
        debug!("job.cancel: {} cancelled", job_id);
        if let Some((ref record, Some(ref p))) = updated_opt
            && let Err(e) = db_update_job(p, record).await
        {
            warn!("jobs: failed to persist cancellation of {}: {}", job_id, e);
            // Keep the memory copy: the database does not have it.
            return true;
        }
        // Evict the terminal record from memory only once SQLite holds it;
        // without a database the memory copy is the only record, and
        // `queue.status` must keep reading `cancelled`.
        if let Some((_, Some(_))) = updated_opt {
            state.lock().await.records.remove(job_id);
        }
        return true;
    }
    false
}

/// Return the current status string for a job ID.
///
/// Lookup order:
/// 1. In-memory cache (pending / running records are always here).
/// 2. SQLite fallback for finished records that have been evicted from memory.
///
/// Returns `"not_found"` if the ID is unknown in both locations.
pub async fn job_status(state: &SharedJobsState, job_id: &str) -> String {
    let (cached, pool) = {
        let store = state.lock().await;
        let cached = store
            .records
            .get(job_id)
            .map(|r| r.status.as_str().to_string());
        (cached, store.sqlite_pool.clone())
    };

    if let Some(status) = cached {
        return status;
    }

    // Fallback to DB.
    if let Some(ref p) = pool {
        match db_query_job_by_id(p, job_id).await {
            Ok(Some((status, _, _))) => return status,
            Ok(None) => {}
            Err(e) => warn!("jobs: DB lookup for status of {} failed: {}", job_id, e),
        }
    }

    "not_found".to_string()
}

/// Return the result or error string for a job.
///
/// - Succeeded → result JSON (or empty string for implicit success).
/// - Failed     → error message.
/// - Otherwise  → empty string.
///
/// Checks in-memory cache first, then falls back to SQLite for evicted records.
pub async fn job_result(state: &SharedJobsState, job_id: &str) -> String {
    let (cached, pool) = {
        let store = state.lock().await;
        let cached = store.records.get(job_id).map(|r| match r.status {
            JobStatus::Succeeded => r.result.clone().unwrap_or_default(),
            JobStatus::Failed => r.error.clone().unwrap_or_default(),
            _ => String::new(),
        });
        (cached, store.sqlite_pool.clone())
    };

    if let Some(result) = cached {
        return result;
    }

    // Fallback to DB for terminal records that were evicted from the cache.
    if let Some(ref p) = pool {
        match db_query_job_by_id(p, job_id).await {
            Ok(Some((status, result_json, error_msg))) => {
                return match status.as_str() {
                    "succeeded" => result_json.unwrap_or_default(),
                    "failed" => error_msg.unwrap_or_default(),
                    _ => String::new(),
                };
            }
            Ok(None) => {}
            Err(e) => warn!("jobs: DB lookup for result of {} failed: {}", job_id, e),
        }
    }

    String::new()
}

/// Register a named cron schedule.
///
/// Returns the registration ID (per the `_schedule_cron` contract in
/// function-registry.toml), or `None` if the name is empty or the cron
/// expression is unparseable. Registering an existing name replaces the
/// previous schedule and issues a new ID.
pub async fn schedule_cron(
    state: &SharedJobsState,
    name: String,
    cron_expr: String,
    handler: String,
) -> Option<String> {
    if name.is_empty() {
        warn!("schedule.cron: schedule name must not be empty");
        return None;
    }
    if !is_valid_cron(&cron_expr) {
        error!(
            "schedule.cron: invalid cron expression '{}' for schedule '{}' \
             (5 fields; numbers in range, month names jan-dec, weekday names sun-sat)",
            cron_expr, name
        );
        return None;
    }

    let id = format!("sched_{}", Uuid::new_v4().simple());
    let schedule = CronSchedule {
        name: name.clone(),
        id: id.clone(),
        cron_expr,
        handler,
        active: true,
    };
    state.lock().await.schedules.insert(name.clone(), schedule);
    debug!("schedule.cron: registered '{}' as {}", name, id);
    Some(id)
}

/// Cancel a cron schedule by marking it inactive.
///
/// `key` is either the schedule name or the registration ID returned by
/// [`schedule_cron`]. Returns `true` if the schedule existed and was active.
pub async fn schedule_cancel(state: &SharedJobsState, key: &str) -> bool {
    let mut store = state.lock().await;
    let sched = if store.schedules.contains_key(key) {
        store.schedules.get_mut(key)
    } else {
        store.schedules.values_mut().find(|s| s.id == key)
    };
    if let Some(sched) = sched
        && sched.active
    {
        sched.active = false;
        debug!("schedule.cancel: '{}' deactivated", sched.name);
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Cron expression parsing and next-tick calculation
// ---------------------------------------------------------------------------

/// Validate that a 5-field cron expression can be parsed.
fn is_valid_cron(expr: &str) -> bool {
    parse_cron_fields(expr).is_some()
}

/// One field of a 5-field cron expression, expanded to the set of values it
/// matches.
///
/// Accepted forms: `*`, a number, a name (`jan`–`dec` in the month field,
/// `sun`–`sat` in the weekday field, any case), a range `a-b`, a step over
/// `*` or a range (`*/15`, `8-18/2`), and comma lists of these. Every value
/// must lie inside the field's range; weekday `7` means Sunday. Anything else
/// makes the whole expression invalid (never a schedule that silently never
/// fires).
struct CronField {
    values: Vec<u32>,
    /// The field text does not start with `*`: the field restricts the day.
    /// Only the day-of-month and day-of-week fields use it (JOB-F6).
    restricted: bool,
}

impl CronField {
    fn matches(&self, value: u32) -> bool {
        self.values.contains(&value)
    }

    fn parse(text: &str, kind: CronFieldKind) -> Option<Self> {
        let (min, max) = kind.range();
        let mut values: Vec<u32> = Vec::new();
        for part in text.split(',') {
            let (base, step) = match part.split_once('/') {
                Some((base, step)) => {
                    let step: u32 = step.parse().ok()?;
                    if step == 0 {
                        return None;
                    }
                    (base, step)
                }
                None => (part, 1),
            };
            let (start, end) = if base == "*" {
                (min, max)
            } else if let Some((a, b)) = base.split_once('-') {
                (kind.value(a)?, kind.value(b)?)
            } else {
                let v = kind.value(base)?;
                // `5/10` (a start with a step) runs to the end of the range.
                if step > 1 { (v, max) } else { (v, v) }
            };
            if start > end {
                return None;
            }
            let mut v = start;
            while v <= end {
                values.push(kind.normalize(v));
                v += step;
            }
        }
        if values.is_empty() {
            return None;
        }
        values.sort_unstable();
        values.dedup();
        Some(CronField {
            values,
            restricted: !text.starts_with('*'),
        })
    }
}

/// Which of the five cron fields is being parsed.
#[derive(Clone, Copy)]
enum CronFieldKind {
    Minute,
    Hour,
    DayOfMonth,
    Month,
    DayOfWeek,
}

const MONTH_NAMES: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const WEEKDAY_NAMES: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

impl CronFieldKind {
    /// Inclusive range of values written in this field.
    fn range(self) -> (u32, u32) {
        match self {
            CronFieldKind::Minute => (0, 59),
            CronFieldKind::Hour => (0, 23),
            CronFieldKind::DayOfMonth => (1, 31),
            CronFieldKind::Month => (1, 12),
            // 0 and 7 are both Sunday.
            CronFieldKind::DayOfWeek => (0, 7),
        }
    }

    /// Read one value (a number or, in the month and weekday fields, a
    /// name) and check it lies inside the field's range.
    fn value(self, text: &str) -> Option<u32> {
        let lower = text.to_ascii_lowercase();
        let named = match self {
            CronFieldKind::Month => MONTH_NAMES
                .iter()
                .position(|n| *n == lower)
                .map(|i| i as u32 + 1),
            CronFieldKind::DayOfWeek => WEEKDAY_NAMES
                .iter()
                .position(|n| *n == lower)
                .map(|i| i as u32),
            _ => None,
        };
        let v = match named {
            Some(v) => v,
            None => {
                if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                text.parse().ok()?
            }
        };
        let (min, max) = self.range();
        (min..=max).contains(&v).then_some(v)
    }

    fn normalize(self, v: u32) -> u32 {
        match self {
            CronFieldKind::DayOfWeek if v == 7 => 0,
            _ => v,
        }
    }
}

/// Parsed 5-field cron expression.
struct CronFields {
    minute: CronField, // 0–59
    hour: CronField,   // 0–23
    dom: CronField,    // 1–31
    month: CronField,  // 1–12
    dow: CronField,    // 0–6 (Sunday=0)
}

impl CronFields {
    /// Classic cron day rule: when both the day-of-month and the day-of-week
    /// fields are restricted, a day matches when EITHER matches; otherwise
    /// both must match (an unrestricted field matches every day anyway).
    fn day_matches(&self, day_of_month: u32, weekday_from_sunday: u32) -> bool {
        let dom = self.dom.matches(day_of_month);
        let dow = self.dow.matches(weekday_from_sunday);
        if self.dom.restricted && self.dow.restricted {
            dom || dow
        } else {
            dom && dow
        }
    }
}

fn parse_cron_fields(expr: &str) -> Option<CronFields> {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    if parts.len() != 5 {
        return None;
    }
    Some(CronFields {
        minute: CronField::parse(parts[0], CronFieldKind::Minute)?,
        hour: CronField::parse(parts[1], CronFieldKind::Hour)?,
        dom: CronField::parse(parts[2], CronFieldKind::DayOfMonth)?,
        month: CronField::parse(parts[3], CronFieldKind::Month)?,
        dow: CronField::parse(parts[4], CronFieldKind::DayOfWeek)?,
    })
}

/// The first minute strictly after `after`'s minute that matches `expr`
/// (UTC). `None` when the expression is invalid or nothing matches within
/// one year (e.g. `0 0 31 2 *`, Feb 31st).
pub fn next_cron_time(
    expr: &str,
    after: chrono::DateTime<chrono::Utc>,
) -> Option<chrono::DateTime<chrono::Utc>> {
    use chrono::{Datelike, Timelike};

    let fields = parse_cron_fields(expr)?;
    let base = after.with_second(0).and_then(|t| t.with_nanosecond(0))?;
    let mut candidate = base + chrono::Duration::minutes(1);

    for _ in 0..(366 * 24 * 60) {
        if fields.minute.matches(candidate.minute())
            && fields.hour.matches(candidate.hour())
            && fields.month.matches(candidate.month())
            && fields.day_matches(candidate.day(), candidate.weekday().num_days_from_sunday())
        {
            return Some(candidate);
        }
        candidate += chrono::Duration::minutes(1);
    }

    None
}

/// How long until the next tick of a 5-field cron expression, to the
/// millisecond (a whole-second wait would wake just before the minute and
/// fire the same minute again).
pub fn next_cron_tick(expr: &str) -> Option<Duration> {
    let now = chrono::Utc::now();
    let next = next_cron_time(expr, now)?;
    Some(
        next.signed_duration_since(now)
            .to_std()
            .unwrap_or(Duration::ZERO),
    )
}

// ---------------------------------------------------------------------------
// Worker loop
// ---------------------------------------------------------------------------

/// Worker poll interval — check for due jobs every second.
const WORKER_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// How often the worker emits a heartbeat log line when jobs are tracked.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);

/// Maximum jobs picked up per poll cycle.
const MAX_JOBS_PER_POLL: usize = 20;

/// Start the background worker loop as a detached tokio task.
///
/// Accepts an optional `SharedDbBridge` so it can extract a `SqlitePool` and
/// wire it into the `JobsStore` before the first poll.  The bridge must be
/// fully configured (i.e. `db_bridge.configure(...)` has already been called)
/// before this function is invoked — `server.rs` guarantees this by calling
/// `configure_db_bridge` before `start_worker_loop`.
pub fn start_worker_loop(
    state: SharedJobsState,
    wasm: Arc<WasmInstance>,
    db_bridge: Option<crate::wasm::SharedDbBridge>,
) {
    tokio::spawn(async move {
        // Wire in the SQLite pool from the DbBridge (if one is configured).
        if let Some(bridge) = db_bridge {
            let bridge_read = bridge.read().await;
            if let Some(pool) = bridge_read.get_sqlite_pool().await {
                state.lock().await.set_sqlite_pool(pool);
                debug!("jobs: SQLite persistence wired in from DbBridge");
            } else {
                debug!("jobs: DbBridge is not SQLite — persistence disabled");
            }
        }

        // Initialise schema, run cleanup, and recover pending/running records.
        init_persistence(&state, JOBS_RETENTION_DAYS).await;

        info!("Job worker loop started");
        let mut last_heartbeat = Instant::now();
        // Queues with a task working through their due jobs.
        let busy_queues: Arc<std::sync::Mutex<std::collections::HashSet<String>>> =
            Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));

        loop {
            tokio::time::sleep(WORKER_POLL_INTERVAL).await;

            // Heartbeat every 60 seconds while there are tracked records.
            if last_heartbeat.elapsed() >= HEARTBEAT_INTERVAL {
                let count = state.lock().await.records.len();
                if count > 0 {
                    info!("Job worker heartbeat: {} total job records in store", count);
                }
                last_heartbeat = Instant::now();
            }

            // Due pending jobs of every queue that is not busy, oldest first
            // (by scheduled time, then enqueue time — JOB-18). Each named
            // queue is worked by its own task, so a slow queue never holds
            // up another one (JOB-06 `queue`).
            let batches: Vec<(String, Vec<JobRecord>)> = {
                let store = state.lock().await;
                let now = now_ms();
                let busy = busy_queues.lock().expect("busy queue set poisoned");
                let mut due: Vec<&JobRecord> = store
                    .records
                    .values()
                    .filter(|r| {
                        r.status == JobStatus::Pending
                            && r.scheduled_at <= now
                            && !busy.contains(&r.queue)
                    })
                    .collect();
                due.sort_by(|a, b| {
                    (a.scheduled_at, a.created_at, &a.id).cmp(&(
                        b.scheduled_at,
                        b.created_at,
                        &b.id,
                    ))
                });
                let mut batches: Vec<(String, Vec<JobRecord>)> = Vec::new();
                for r in due {
                    match batches.iter_mut().find(|(q, _)| *q == r.queue) {
                        Some((_, jobs)) if jobs.len() < MAX_JOBS_PER_POLL => jobs.push(r.clone()),
                        Some(_) => {}
                        None => batches.push((r.queue.clone(), vec![r.clone()])),
                    }
                }
                batches
            };

            for (queue, jobs) in batches {
                busy_queues
                    .lock()
                    .expect("busy queue set poisoned")
                    .insert(queue.clone());
                let state = state.clone();
                let wasm = wasm.clone();
                let busy_queues = busy_queues.clone();
                tokio::spawn(async move {
                    for job in jobs {
                        run_job(&state, &wasm, job).await;
                    }
                    busy_queues
                        .lock()
                        .expect("busy queue set poisoned")
                        .remove(&queue);
                });
            }
        }
    });
}

/// The longest a job attempt may run when its declaration sets no
/// `timeout` (JOB-06: 0 means the worker ceiling, 300 s).
pub const JOB_TIMEOUT_CEILING_MS: u64 = 300_000;

/// Claim one due job, run its handler (stopped at its timeout) and record
/// the outcome.
async fn run_job(state: &SharedJobsState, wasm: &Arc<WasmInstance>, job: JobRecord) {
    // Atomically claim the job: Pending → Running.
    let (claimed, pool) = {
        let mut store = state.lock().await;
        if let Some(r) = store.records.get_mut(&job.id) {
            if r.status == JobStatus::Pending {
                r.status = JobStatus::Running;
                r.attempt += 1;
                r.updated_at = now_ms();
                (true, store.sqlite_pool.clone())
            } else {
                (false, None)
            }
        } else {
            (false, None)
        }
    };

    if !claimed {
        debug!("job {}: skipped (already claimed)", job.id);
        return;
    }

    // Persist the Running status.
    if let Some(ref p) = pool {
        let updated = state.lock().await.records.get(&job.id).cloned();
        if let Some(ref r) = updated
            && let Err(e) = db_update_job(p, r).await
        {
            warn!(
                "jobs: failed to persist running status for {}: {}",
                job.id, e
            );
        }
    }

    let attempt = state
        .lock()
        .await
        .records
        .get(&job.id)
        .map(|r| r.attempt)
        .unwrap_or(1);

    let timeout_ms = if job.timeout_ms == 0 {
        JOB_TIMEOUT_CEILING_MS
    } else {
        job.timeout_ms
    };

    debug!(
        "job {}: starting attempt {}/{} on queue '{}' (timeout {} ms)",
        job.id, attempt, job.max_attempts, job.queue, timeout_ms
    );

    // Execute the WASM handler in spawn_blocking with task-local context.
    let wasm_clone = wasm.clone();
    let handler_name = job.handler.clone();
    let job_id_clone = job.id.clone();
    let job_args_clone = job.args.clone();
    let attempt_i32 = attempt as i32;
    let scheduled_at_secs = (job.run_at / 1000) as i64;

    let call_result = tokio::task::spawn_blocking(move || {
        JOB_SCHEDULED_AT.sync_scope(scheduled_at_secs, || {
            JOB_CURRENT_ID.sync_scope(job_id_clone, || {
                JOB_CURRENT_ARGS.sync_scope(job_args_clone, || {
                    JOB_CURRENT_ATTEMPT.sync_scope(attempt_i32, || {
                        JOB_RETRY_OVERRIDE_MS.sync_scope(std::cell::Cell::new(-1i64), || {
                            JOB_EXPLICIT_FAIL.sync_scope(std::cell::RefCell::new(None), || {
                                JOB_EXPLICIT_SUCCEED.sync_scope(
                                    std::cell::RefCell::new(None),
                                    || {
                                        let req = RequestContext {
                                            method: "JOB".to_string(),
                                            path: String::new(),
                                            headers: Vec::new(),
                                            body: String::new(),
                                            body_bytes: None,
                                            params: std::collections::HashMap::new(),
                                            query: std::collections::HashMap::new(),
                                            peer_addr: None,
                                        };
                                        let handler_result = wasm_clone
                                            .call_handler_job_with_timeout(
                                                &handler_name,
                                                req,
                                                None,
                                                timeout_ms,
                                            );

                                        let retry_override = JOB_RETRY_OVERRIDE_MS
                                            .try_with(|c| c.get())
                                            .unwrap_or(-1);
                                        let explicit_fail = JOB_EXPLICIT_FAIL
                                            .try_with(|r| r.borrow().clone())
                                            .unwrap_or(None);
                                        let explicit_succeed = JOB_EXPLICIT_SUCCEED
                                            .try_with(|r| r.borrow().clone())
                                            .unwrap_or(None);

                                        JobOutcome {
                                            handler_result,
                                            retry_override_ms: retry_override,
                                            explicit_fail,
                                            explicit_succeed,
                                        }
                                    },
                                )
                            })
                        })
                    })
                })
            })
        })
    })
    .await;

    match call_result {
        Err(join_err) => {
            let err_msg = format!("Job handler task panicked: {}", join_err);
            error!("job {}: {}", job.id, err_msg);
            apply_failure(state, &job, attempt, err_msg).await;
        }
        Ok(outcome) => {
            apply_outcome(state, &job, attempt, outcome).await;
        }
    }
}

/// The bundled outcome of a single job handler invocation.
struct JobOutcome {
    /// What the WASM handler returned.
    handler_result: Result<(), crate::error::RuntimeError>,
    /// Milliseconds requested by `_job_retry_after` (-1 = not set). Setting it
    /// is the outcome "retry after N" (JOB-09).
    retry_override_ms: i64,
    /// Reason if `_job_fail` was called.
    explicit_fail: Option<String>,
    /// Result JSON if `_job_succeed` was called.
    explicit_succeed: Option<String>,
}

/// Apply the outcome of a job handler invocation to the job store.
async fn apply_outcome(
    state: &SharedJobsState,
    job: &JobRecord,
    attempt: u32,
    outcome: JobOutcome,
) {
    // _job_succeed takes highest priority regardless of handler error.
    if let Some(result_json) = outcome.explicit_succeed {
        let (updated, pool) = {
            let mut store = state.lock().await;
            let pool = store.sqlite_pool.clone();
            if let Some(r) = store.records.get_mut(&job.id) {
                r.status = JobStatus::Succeeded;
                r.result = Some(result_json);
                r.updated_at = now_ms();
                r.finished_at = Some(now_ms());
                (Some(r.clone()), pool)
            } else {
                (None, pool)
            }
        };
        info!("job {}: succeeded (explicit, attempt {})", job.id, attempt);
        if let (Some(r), Some(p)) = (updated, pool) {
            persist_and_evict(state, &p, r).await;
        }
        return;
    }

    // _job_fail forces immediate failure (no more retries).
    if let Some(reason) = outcome.explicit_fail {
        let (updated, pool) = {
            let mut store = state.lock().await;
            let pool = store.sqlite_pool.clone();
            if let Some(r) = store.records.get_mut(&job.id) {
                r.status = JobStatus::Failed;
                r.error = Some(reason.clone());
                r.updated_at = now_ms();
                r.finished_at = Some(now_ms());
                (Some(r.clone()), pool)
            } else {
                (None, pool)
            }
        };
        warn!(
            "job {}: explicitly failed (attempt {}): {}",
            job.id, attempt, reason
        );
        if let (Some(r), Some(p)) = (updated, pool) {
            persist_and_evict(state, &p, r).await;
        }
        return;
    }

    // _job_retry_after: the attempt ends and the job goes back to pending at
    // now + N (overriding backoff), or fails when no attempt is left.
    if outcome.retry_override_ms >= 0 {
        apply_retry_after(state, job, attempt, outcome.retry_override_ms as u64).await;
        return;
    }

    match outcome.handler_result {
        Ok(()) => {
            let (updated, pool) = {
                let mut store = state.lock().await;
                let pool = store.sqlite_pool.clone();
                if let Some(r) = store.records.get_mut(&job.id) {
                    r.status = JobStatus::Succeeded;
                    r.updated_at = now_ms();
                    r.finished_at = Some(now_ms());
                    (Some(r.clone()), pool)
                } else {
                    (None, pool)
                }
            };
            info!("job {}: succeeded (implicit, attempt {})", job.id, attempt);
            if let (Some(r), Some(p)) = (updated, pool) {
                persist_and_evict(state, &p, r).await;
            }
        }
        Err(e) => {
            apply_failure(state, job, attempt, e.to_string()).await;
        }
    }
}

/// Write a terminal (succeeded / failed / cancelled) record to SQLite and then
/// evict it from the in-memory cache to keep memory usage bounded.
///
/// Eviction is safe because `job_status` and `job_result` fall back to the DB
/// when the id is absent from the cache.
async fn persist_and_evict(state: &SharedJobsState, pool: &sqlx::SqlitePool, record: JobRecord) {
    if let Err(e) = db_update_job(pool, &record).await {
        warn!(
            "jobs: failed to persist terminal status for {}: {}",
            record.id, e
        );
    }
    // Evict the record from the hot cache.
    state.lock().await.records.remove(&record.id);
}

/// Apply failure logic: retry if attempts remain, otherwise mark permanently failed.
async fn apply_failure(state: &SharedJobsState, job: &JobRecord, attempt: u32, err_msg: String) {
    if attempt < job.max_attempts {
        let next_delay = job.backoff.compute_delay(job.delay_ms, attempt);
        reschedule_pending(state, job, attempt, next_delay, err_msg).await;
    } else {
        fail_permanently(state, job, attempt, err_msg).await;
    }
}

/// The outcome of `_job_retry_after(seconds)` (JOB-09): back to pending at
/// now + `delay_ms` while attempts remain, otherwise failed.
async fn apply_retry_after(state: &SharedJobsState, job: &JobRecord, attempt: u32, delay_ms: u64) {
    if attempt < job.max_attempts {
        let reason = format!("retry requested after {} ms", delay_ms);
        reschedule_pending(state, job, attempt, delay_ms, reason).await;
    } else {
        let reason = format!(
            "job.retryAfter on the last attempt ({} of {})",
            attempt, job.max_attempts
        );
        fail_permanently(state, job, attempt, reason).await;
    }
}

/// Put the job back to pending, due `next_delay` ms from now. `run_at` stays
/// the original schedule time.
async fn reschedule_pending(
    state: &SharedJobsState,
    job: &JobRecord,
    attempt: u32,
    next_delay: u64,
    err_msg: String,
) {
    let next_scheduled = now_ms() + next_delay;

    let (updated, pool) = {
        let mut store = state.lock().await;
        let pool = store.sqlite_pool.clone();
        if let Some(r) = store.records.get_mut(&job.id) {
            r.status = JobStatus::Pending;
            r.scheduled_at = next_scheduled;
            r.error = Some(err_msg.clone());
            r.updated_at = now_ms();
            (Some(r.clone()), pool)
        } else {
            (None, pool)
        }
    };

    warn!(
        "job {}: attempt {} ended, retry in {}ms: {}",
        job.id, attempt, next_delay, err_msg
    );

    if let (Some(r), Some(p)) = (updated, pool)
        && let Err(e) = db_update_job(&p, &r).await
    {
        warn!(
            "jobs: failed to persist retry schedule for {}: {}",
            job.id, e
        );
    }
}

/// Mark the job failed for good.
async fn fail_permanently(state: &SharedJobsState, job: &JobRecord, attempt: u32, err_msg: String) {
    let (updated, pool) = {
        let mut store = state.lock().await;
        let pool = store.sqlite_pool.clone();
        if let Some(r) = store.records.get_mut(&job.id) {
            r.status = JobStatus::Failed;
            r.error = Some(err_msg.clone());
            r.updated_at = now_ms();
            r.finished_at = Some(now_ms());
            (Some(r.clone()), pool)
        } else {
            (None, pool)
        }
    };

    error!(
        "job {}: permanently failed after {} attempt(s): {}",
        job.id, attempt, err_msg
    );

    if let (Some(r), Some(p)) = (updated, pool) {
        persist_and_evict(state, &p, r).await;
    }
}

// ---------------------------------------------------------------------------
// Cron scheduler
// ---------------------------------------------------------------------------

/// Start the cron scheduler monitor.
///
/// A monitor task polls the schedule registry every 5 seconds.  When it
/// discovers a new active schedule it spawns a dedicated per-schedule task.
/// Each per-schedule task computes the next tick, sleeps until then, fires the
/// WASM handler, then loops.  When a schedule is cancelled (active = false)
/// the task exits cleanly after its next wake-up.
///
/// Cron schedules are declarative — they are re-registered on every server
/// start via `_schedule_cron` calls.  No persistence is needed.
pub fn start_cron_scheduler(state: SharedJobsState, wasm: Arc<WasmInstance>) {
    tokio::spawn(async move {
        info!("Cron scheduler monitor started");

        let mut running: std::collections::HashSet<String> = std::collections::HashSet::new();

        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;

            // Collect active schedules that don't have a running task yet.
            let new_schedules: Vec<CronSchedule> = {
                let store = state.lock().await;
                store
                    .schedules
                    .values()
                    .filter(|s| s.active && !running.contains(&s.name))
                    .cloned()
                    .collect()
            };

            for sched in new_schedules {
                running.insert(sched.name.clone());
                let state_clone = state.clone();
                let wasm_clone = wasm.clone();

                tokio::spawn(async move {
                    info!(
                        "cron '{}': task started (expr: '{}')",
                        sched.name, sched.cron_expr
                    );

                    // The minute that fired last. The next firing is always
                    // computed strictly after it, so one matching minute
                    // fires exactly once even when the sleep wakes early.
                    let mut last_fired: Option<chrono::DateTime<chrono::Utc>> = None;

                    loop {
                        let still_active = state_clone
                            .lock()
                            .await
                            .schedules
                            .get(&sched.name)
                            .map(|s| s.active)
                            .unwrap_or(false);

                        if !still_active {
                            info!("cron '{}': deactivated, task exiting", sched.name);
                            break;
                        }

                        // `next_cron_time` returns a minute strictly after
                        // `from`, so never the minute that already fired.
                        let now = chrono::Utc::now();
                        let from = match last_fired {
                            Some(last) if last > now => last,
                            _ => now,
                        };
                        let fire_at = match next_cron_time(&sched.cron_expr, from) {
                            Some(t) => t,
                            None => {
                                error!(
                                    "cron '{}': cannot compute next tick for '{}', deactivating",
                                    sched.name, sched.cron_expr
                                );
                                break;
                            }
                        };
                        // Sleep until the firing minute; repeat if the timer
                        // woke before it.
                        loop {
                            let remaining = fire_at.signed_duration_since(chrono::Utc::now());
                            match remaining.to_std() {
                                Ok(d) if !d.is_zero() => tokio::time::sleep(d).await,
                                _ => break,
                            }
                        }
                        last_fired = Some(fire_at);

                        debug!("cron '{}': tick for {}", sched.name, fire_at.to_rfc3339());

                        let still_active = state_clone
                            .lock()
                            .await
                            .schedules
                            .get(&sched.name)
                            .map(|s| s.active)
                            .unwrap_or(false);

                        if !still_active {
                            info!(
                                "cron '{}': cancelled during sleep, task exiting",
                                sched.name
                            );
                            break;
                        }

                        info!("cron '{}': firing handler '{}'", sched.name, sched.handler);

                        let wasm_fire = wasm_clone.clone();
                        let h_name = sched.handler.clone();
                        let sched_name = sched.name.clone();

                        let fired_secs = fire_at.timestamp();
                        let result = tokio::task::spawn_blocking(move || {
                            JOB_SCHEDULED_AT.sync_scope(fired_secs, || {
                                let req = RequestContext {
                                    method: "CRON".to_string(),
                                    path: sched_name,
                                    headers: Vec::new(),
                                    body: String::new(),
                                    body_bytes: None,
                                    params: std::collections::HashMap::new(),
                                    query: std::collections::HashMap::new(),
                                    peer_addr: None,
                                };
                                wasm_fire.call_handler_job(&h_name, req, None)
                            })
                        })
                        .await;

                        match result {
                            Ok(Ok(())) => {
                                debug!("cron '{}': handler completed", sched.name);
                            }
                            Ok(Err(e)) => {
                                warn!("cron '{}': handler error: {}", sched.name, e);
                            }
                            Err(join_err) => {
                                warn!("cron '{}': handler panicked: {}", sched.name, join_err);
                            }
                        }
                    }
                });
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[test]
    fn job_bridge_seconds_convert_to_internal_milliseconds() {
        assert_eq!(super::seconds_to_ms(30.0), 30_000);
        assert_eq!(super::seconds_to_ms(1.5), 1_500);
        assert_eq!(super::seconds_to_ms(1_767_225_600.0), 1_767_225_600_000);
        assert_eq!(super::seconds_to_ms(-5.0), 0);
        assert_eq!(super::seconds_to_ms(f64::NAN), 0);
    }

    use super::*;

    #[tokio::test]
    async fn test_register_and_enqueue() {
        let state = create_shared_jobs_state();

        register_job(
            &state,
            "sendWelcomeEmail".to_string(),
            "sendWelcomeEmail_handler".to_string(),
            3,
            BackoffStrategy::Exponential,
            1000,
            0,
            "default".to_string(),
        )
        .await;

        let id = enqueue_job(
            &state,
            "sendWelcomeEmail".to_string(),
            r#"{"email":"test@example.com"}"#.to_string(),
        )
        .await;

        assert!(
            !id.is_empty(),
            "enqueue should return a non-empty UUID job ID"
        );

        let status = job_status(&state, &id).await;
        assert_eq!(status, "pending");
    }

    #[tokio::test]
    async fn test_enqueue_unknown_job_returns_empty() {
        let state = create_shared_jobs_state();
        let id = enqueue_job(&state, "nonexistent".to_string(), "{}".to_string()).await;
        assert!(id.is_empty(), "unknown job type should return empty string");
    }

    #[tokio::test]
    async fn test_cancel_pending_job() {
        let state = create_shared_jobs_state();

        register_job(
            &state,
            "cancelMe".to_string(),
            "cancelMe_handler".to_string(),
            1,
            BackoffStrategy::Fixed,
            0,
            0,
            "default".to_string(),
        )
        .await;

        let id = enqueue_job(&state, "cancelMe".to_string(), "{}".to_string()).await;
        assert!(!id.is_empty());

        let cancelled = cancel_job(&state, &id).await;
        assert!(cancelled, "cancel should succeed for a pending job");

        // Updated: issue #17 (JOB-14) — without SQLite the cancelled record
        // stays in memory, so its status reads `cancelled`, never `not_found`.
        let status = job_status(&state, &id).await;
        assert_eq!(status, "cancelled");

        // Second cancel should return false regardless.
        let cancelled_again = cancel_job(&state, &id).await;
        assert!(!cancelled_again, "second cancel of same job should fail");
    }

    #[tokio::test]
    async fn test_cancel_nonexistent_returns_false() {
        let state = create_shared_jobs_state();
        let cancelled = cancel_job(&state, "00000000-0000-0000-0000-000000000000").await;
        assert!(!cancelled);
    }

    #[tokio::test]
    async fn test_job_result_pending_is_empty() {
        let state = create_shared_jobs_state();

        register_job(
            &state,
            "resultTest".to_string(),
            "resultTest_handler".to_string(),
            1,
            BackoffStrategy::Fixed,
            0,
            0,
            "default".to_string(),
        )
        .await;

        let id = enqueue_job(&state, "resultTest".to_string(), "{}".to_string()).await;
        let result = job_result(&state, &id).await;
        assert_eq!(result, "", "pending job should return empty result");
    }

    #[tokio::test]
    async fn test_enqueue_at_sets_future_schedule() {
        let state = create_shared_jobs_state();

        register_job(
            &state,
            "futureTask".to_string(),
            "futureTask_handler".to_string(),
            1,
            BackoffStrategy::Fixed,
            0,
            0,
            "default".to_string(),
        )
        .await;

        let future_ms = now_ms() + 10_000;
        let id = enqueue_job_at(
            &state,
            "futureTask".to_string(),
            "{}".to_string(),
            future_ms,
        )
        .await;

        assert!(!id.is_empty());

        let store = state.lock().await;
        let record = store.records.get(&id).unwrap();
        assert_eq!(record.status, JobStatus::Pending);
        assert!(record.scheduled_at > now_ms());
    }

    #[test]
    fn test_backoff_fixed() {
        let b = BackoffStrategy::Fixed;
        assert_eq!(b.compute_delay(1000, 1), 1000);
        assert_eq!(b.compute_delay(1000, 2), 1000);
        assert_eq!(b.compute_delay(1000, 5), 1000);
    }

    #[test]
    fn test_backoff_exponential() {
        let b = BackoffStrategy::Exponential;
        assert_eq!(b.compute_delay(1000, 1), 1000); // 1000 * 2^0
        assert_eq!(b.compute_delay(1000, 2), 2000); // 1000 * 2^1
        assert_eq!(b.compute_delay(1000, 3), 4000); // 1000 * 2^2
        assert_eq!(b.compute_delay(1000, 4), 8000); // 1000 * 2^3
    }

    #[test]
    fn test_backoff_strategy_parse() {
        assert_eq!(
            BackoffStrategy::parse("exponential"),
            BackoffStrategy::Exponential
        );
        assert_eq!(
            BackoffStrategy::parse("EXPONENTIAL"),
            BackoffStrategy::Exponential
        );
        assert_eq!(BackoffStrategy::parse("fixed"), BackoffStrategy::Fixed);
        assert_eq!(BackoffStrategy::parse("linear"), BackoffStrategy::Fixed);
        assert_eq!(BackoffStrategy::parse("unknown"), BackoffStrategy::Fixed);
    }

    #[test]
    fn test_cron_validation_valid() {
        assert!(is_valid_cron("* * * * *"));
        assert!(is_valid_cron("*/5 * * * *"));
        assert!(is_valid_cron("0 0 * * *"));
        assert!(is_valid_cron("*/1 * * * *"));
        assert!(is_valid_cron("0 9 * * 1-5"));
        assert!(is_valid_cron("0,30 * * * *"));
    }

    #[test]
    fn test_cron_validation_invalid() {
        assert!(!is_valid_cron("invalid"));
        assert!(!is_valid_cron("* * * *")); // too few fields
        assert!(!is_valid_cron("* * * * * *")); // too many fields
        assert!(!is_valid_cron("*/0 * * * *")); // zero step
        assert!(!is_valid_cron(""));
    }

    #[test]
    fn cron_accepts_month_and_weekday_names() {
        // Issue #20: names were rejected at start and the schedule dropped.
        assert!(is_valid_cron("0 8 * * mon"));
        assert!(is_valid_cron("0 8 * * MON-FRI"));
        assert!(is_valid_cron("0 0 1 jan,jul *"));
        assert!(is_valid_cron("0 0 * * sun,7"));
        let f = parse_cron_fields("0 8 * jun-aug sat,sun").unwrap();
        assert_eq!(f.month.values, vec![6, 7, 8]);
        assert_eq!(f.dow.values, vec![0, 6]);
    }

    #[test]
    fn cron_rejects_out_of_range_fields() {
        // Issue #20: `dow 9` was accepted and never fired.
        assert!(!is_valid_cron("0 8 * * 9"));
        assert!(!is_valid_cron("60 * * * *"));
        assert!(!is_valid_cron("0 24 * * *"));
        assert!(!is_valid_cron("0 0 0 * *"));
        assert!(!is_valid_cron("0 0 32 * *"));
        assert!(!is_valid_cron("0 0 * 13 *"));
        assert!(!is_valid_cron("0 0 * 0 *"));
        assert!(!is_valid_cron("0 0 * * mon-xyz"));
        assert!(!is_valid_cron("0 0 * jan *x"));
        assert!(!is_valid_cron("0 0 * * -1"));
        assert!(!is_valid_cron("0 0 * mon *")); // weekday name in the month field
    }

    #[test]
    fn cron_steps_start_at_the_field_minimum() {
        let f = parse_cron_fields("*/20 8-12/2 */10 * *").unwrap();
        assert_eq!(f.minute.values, vec![0, 20, 40]);
        assert_eq!(f.hour.values, vec![8, 10, 12]);
        assert_eq!(f.dom.values, vec![1, 11, 21, 31]);
    }

    #[test]
    fn cron_next_time_is_strictly_after_the_fired_minute() {
        // Issue #15: a wait truncated to whole seconds woke just before the
        // minute and fired the same minute hundreds of times. The next
        // firing computed from any instant inside or just before a fired
        // minute is a later minute.
        use chrono::TimeZone;
        let fired = chrono::Utc.with_ymd_and_hms(2026, 12, 6, 4, 18, 0).unwrap();
        let just_before = fired - chrono::Duration::milliseconds(480);
        assert_eq!(next_cron_time("* * * * *", just_before), Some(fired));
        let next = next_cron_time("* * * * *", fired).unwrap();
        assert_eq!(next, fired + chrono::Duration::minutes(1));
        let inside = fired + chrono::Duration::milliseconds(999);
        assert_eq!(next_cron_time("* * * * *", inside), Some(next));
    }

    #[test]
    fn cron_next_time_matches_names() {
        use chrono::TimeZone;
        // 2026-12-06 is a Sunday; the next Monday 08:00 is 2026-12-07.
        let now = chrono::Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap();
        let next = next_cron_time("0 8 * * mon", now).unwrap();
        assert_eq!(
            next,
            chrono::Utc.with_ymd_and_hms(2026, 12, 7, 8, 0, 0).unwrap()
        );
    }

    #[test]
    fn cron_tick_is_not_truncated_to_whole_seconds() {
        let wait = next_cron_tick("* * * * *").unwrap();
        assert!(wait <= Duration::from_secs(60));
        assert!(wait > Duration::ZERO);
    }

    #[tokio::test]
    async fn test_schedule_cron_and_cancel() {
        let state = create_shared_jobs_state();

        let id = schedule_cron(
            &state,
            "dailyDigest".to_string(),
            "0 0 * * *".to_string(),
            "daily_digest_handler".to_string(),
        )
        .await;
        assert!(
            id.as_deref().is_some_and(|id| !id.is_empty()),
            "valid cron expression should register and return an ID"
        );

        let cancelled = schedule_cancel(&state, "dailyDigest").await;
        assert!(cancelled, "should cancel an active schedule");

        let cancelled_again = schedule_cancel(&state, "dailyDigest").await;
        assert!(!cancelled_again, "second cancel should fail");
    }

    #[tokio::test]
    async fn test_schedule_cancel_by_registration_id() {
        let state = create_shared_jobs_state();
        let id = schedule_cron(
            &state,
            "hourly".to_string(),
            "0 * * * *".to_string(),
            "hourly_handler".to_string(),
        )
        .await
        .expect("valid cron expression should register");

        assert!(
            schedule_cancel(&state, &id).await,
            "cancel by ID should succeed"
        );
        assert!(
            !schedule_cancel(&state, &id).await,
            "second cancel should fail"
        );
        assert!(
            !schedule_cancel(&state, "sched_unknown").await,
            "unknown ID should not cancel anything"
        );
    }

    #[tokio::test]
    async fn test_schedule_invalid_cron_returns_false() {
        let state = create_shared_jobs_state();
        let id = schedule_cron(
            &state,
            "bad".to_string(),
            "not a cron".to_string(),
            "handler".to_string(),
        )
        .await;
        assert!(id.is_none(), "invalid cron expression should not register");
    }

    #[test]
    fn test_task_local_defaults_outside_handler() {
        assert_eq!(current_job_id(), "");
        assert_eq!(current_job_args(), "");
        assert_eq!(current_job_attempt(), 0);
    }

    #[test]
    fn test_status_strings() {
        assert_eq!(JobStatus::Pending.as_str(), "pending");
        assert_eq!(JobStatus::Running.as_str(), "running");
        assert_eq!(JobStatus::Succeeded.as_str(), "succeeded");
        assert_eq!(JobStatus::Failed.as_str(), "failed");
        assert_eq!(JobStatus::Cancelled.as_str(), "cancelled");
    }

    #[test]
    fn test_status_from_str() {
        assert_eq!(JobStatus::parse_status("pending"), Some(JobStatus::Pending));
        assert_eq!(JobStatus::parse_status("running"), Some(JobStatus::Running));
        assert_eq!(
            JobStatus::parse_status("succeeded"),
            Some(JobStatus::Succeeded)
        );
        assert_eq!(JobStatus::parse_status("failed"), Some(JobStatus::Failed));
        assert_eq!(
            JobStatus::parse_status("cancelled"),
            Some(JobStatus::Cancelled)
        );
        assert_eq!(JobStatus::parse_status("unknown"), None);
    }

    // ---- JOB-F6 / JOB-17: day-of-month vs day-of-week ----

    fn utc(y: i32, m: u32, d: u32, h: u32, mi: u32) -> chrono::DateTime<chrono::Utc> {
        use chrono::TimeZone;
        chrono::Utc.with_ymd_and_hms(y, m, d, h, mi, 0).unwrap()
    }

    /// Days of the given month (2027) on which `expr` fires at 00:00.
    fn firing_days(expr: &str, month: u32) -> Vec<u32> {
        use chrono::Datelike;
        let mut days = Vec::new();
        let mut t = utc(2027, month, 1, 0, 0) - chrono::Duration::minutes(1);
        while let Some(next) = next_cron_time(expr, t) {
            if next.month() != month {
                break;
            }
            days.push(next.day());
            t = next;
        }
        days
    }

    #[test]
    fn cron_both_day_fields_restricted_match_either() {
        // Feb 2027: the 1st is a Monday; Mondays are 1, 8, 15, 22.
        assert_eq!(firing_days("0 0 1 * 1", 2), vec![1, 8, 15, 22]);
        // Mar 2027: the 1st is a Monday too; the 1st also matches by date.
        // Apr 2027: the 1st is a Thursday; Mondays 5, 12, 19, 26.
        assert_eq!(firing_days("0 0 1 * 1", 4), vec![1, 5, 12, 19, 26]);
    }

    #[test]
    fn cron_only_weekday_restricted_fires_on_those_weekdays() {
        assert_eq!(firing_days("0 0 * * 1", 4), vec![5, 12, 19, 26]);
    }

    #[test]
    fn cron_only_day_of_month_restricted_fires_on_that_day() {
        assert_eq!(firing_days("0 0 1 * *", 4), vec![1]);
    }

    #[test]
    fn cron_star_step_fields_are_unrestricted() {
        // `*/2` starts with `*`: unrestricted, so the weekday must also match.
        let both = firing_days("0 0 */2 * 1", 4);
        assert!(both.iter().all(|d| [5, 12, 19, 26].contains(d)), "{both:?}");
    }

    // ---- JOB-07: scheduled-at task-local ----

    #[test]
    fn scheduled_at_is_zero_outside_and_scoped_inside() {
        assert_eq!(current_job_scheduled_at(), 0);
        let seen = JOB_SCHEDULED_AT.sync_scope(1_700_000_000, current_job_scheduled_at);
        assert_eq!(seen, 1_700_000_000);
        assert_eq!(current_job_scheduled_at(), 0);
    }

    #[test]
    fn in_job_handler_is_true_only_with_the_job_scope() {
        assert!(!in_job_handler());
        // A schedule body sets only JOB_SCHEDULED_AT: still not a job.
        assert!(!JOB_SCHEDULED_AT.sync_scope(5, in_job_handler));
        assert!(JOB_CURRENT_ID.sync_scope("j1".to_string(), in_job_handler));
    }

    async fn pending_job(state: &SharedJobsState, max_attempts: u32, run_at: u64) -> JobRecord {
        register_job(
            state,
            "t".to_string(),
            "h".to_string(),
            max_attempts,
            BackoffStrategy::Fixed,
            10,
            0,
            "default".to_string(),
        )
        .await;
        let id = enqueue_job_at(state, "t".to_string(), "{}".to_string(), run_at).await;
        let mut store = state.lock().await;
        let r = store.records.get_mut(&id).unwrap();
        r.status = JobStatus::Running;
        r.attempt = 1;
        r.clone()
    }

    fn outcome(retry_ms: i64, fail: Option<&str>, succeed: Option<&str>) -> JobOutcome {
        JobOutcome {
            handler_result: Ok(()),
            retry_override_ms: retry_ms,
            explicit_fail: fail.map(str::to_string),
            explicit_succeed: succeed.map(str::to_string),
        }
    }

    #[tokio::test]
    async fn run_at_survives_retries_while_scheduled_at_moves() {
        let state = create_shared_jobs_state();
        let job = pending_job(&state, 3, 1_700_000_000_000).await;
        apply_outcome(&state, &job, 1, outcome(60_000, None, None)).await;
        let r = state.lock().await.records.get(&job.id).cloned().unwrap();
        assert_eq!(r.status, JobStatus::Pending);
        assert_eq!(r.run_at, 1_700_000_000_000);
        assert!(r.scheduled_at > now_ms() + 50_000, "due about a minute out");

        // A failure retry keeps run_at too.
        {
            let mut store = state.lock().await;
            store.records.get_mut(&job.id).unwrap().status = JobStatus::Running;
        }
        apply_failure(&state, &job, 2, "boom".to_string()).await;
        let r = state.lock().await.records.get(&job.id).cloned().unwrap();
        assert_eq!(r.run_at, 1_700_000_000_000);
    }

    #[tokio::test]
    async fn retry_after_on_the_last_attempt_fails_with_the_decided_text() {
        let state = create_shared_jobs_state();
        let job = pending_job(&state, 2, now_ms()).await;
        // attempt == max_attempts: no attempt left; the record is evicted only
        // when a pool exists, so read it back from the cache.
        apply_outcome(&state, &job, 2, outcome(5_000, None, None)).await;
        let r = state.lock().await.records.get(&job.id).cloned().unwrap();
        assert_eq!(r.status, JobStatus::Failed);
        assert_eq!(
            r.error.as_deref(),
            Some("job.retryAfter on the last attempt (2 of 2)")
        );
    }

    #[tokio::test]
    async fn retry_after_with_attempts_left_overrides_backoff() {
        let state = create_shared_jobs_state();
        let job = pending_job(&state, 3, now_ms()).await;
        let before = now_ms();
        apply_outcome(&state, &job, 1, outcome(120_000, None, None)).await;
        let r = state.lock().await.records.get(&job.id).cloned().unwrap();
        assert_eq!(r.status, JobStatus::Pending);
        assert!(r.scheduled_at >= before + 120_000);
        assert!(r.scheduled_at <= now_ms() + 120_000);
    }

    #[tokio::test]
    async fn explicit_succeed_and_fail_win_without_counting_a_failure() {
        let state = create_shared_jobs_state();
        let job = pending_job(&state, 3, now_ms()).await;
        apply_outcome(&state, &job, 1, outcome(-1, None, Some("{\"n\":1}"))).await;
        let r = state.lock().await.records.get(&job.id).cloned().unwrap();
        assert_eq!(r.status, JobStatus::Succeeded);
        assert_eq!(r.result.as_deref(), Some("{\"n\":1}"));

        let job = pending_job(&state, 3, now_ms()).await;
        apply_outcome(&state, &job, 1, outcome(-1, Some("bad input"), None)).await;
        let r = state.lock().await.records.get(&job.id).cloned().unwrap();
        assert_eq!(r.status, JobStatus::Failed, "no retry after _job_fail");
        assert_eq!(r.error.as_deref(), Some("bad input"));
    }

    #[test]
    fn job_handler_stop_is_a_distinct_error() {
        let e = wasmtime::Error::new(JobHandlerStop);
        assert!(e.downcast_ref::<JobHandlerStop>().is_some());
    }

    // ---- JOB-07: run_at_ms column ----

    #[tokio::test]
    async fn run_at_column_is_added_to_an_existing_table_and_read_back() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        // The table as older servers created it, without run_at_ms.
        sqlx::query(
            "CREATE TABLE __clean_jobs (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, args_json TEXT NOT NULL,
                status TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 0,
                scheduled_at_ms INTEGER NOT NULL, started_at_ms INTEGER,
                finished_at_ms INTEGER, result_json TEXT, error_message TEXT,
                queue TEXT NOT NULL DEFAULT 'default', created_at_ms INTEGER NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO __clean_jobs (id, name, args_json, status, attempt,
                scheduled_at_ms, created_at_ms)
             VALUES ('old', 'n', '{}', 'pending', 0, 1700000000000, 1700000000000)",
        )
        .execute(&pool)
        .await
        .unwrap();

        ensure_jobs_table(&pool).await.unwrap();
        ensure_jobs_table(&pool).await.unwrap(); // idempotent

        let state = create_shared_jobs_state();
        recover_from_disk(&state, &pool).await;
        let r = state.lock().await.records.get("old").cloned().unwrap();
        assert_eq!(r.run_at, 1_700_000_000_000, "falls back to scheduled_at");

        // A new row stores run_at_ms and recovery reads it back.
        let rec = JobRecord {
            id: "new".into(),
            run_at: 1_800_000_000_000,
            scheduled_at: 1_800_000_999_000,
            ..r
        };
        db_insert_job(&pool, &rec).await.unwrap();
        let state2 = create_shared_jobs_state();
        recover_from_disk(&state2, &pool).await;
        let r2 = state2.lock().await.records.get("new").cloned().unwrap();
        assert_eq!(r2.run_at, 1_800_000_000_000);
        assert_eq!(r2.scheduled_at, 1_800_000_999_000);
    }
}
