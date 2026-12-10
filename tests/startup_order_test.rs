//! What a program's `start:` body can rely on when the server runs it.
//!
//! - Issue #28: the `migrate` blocks of a program are applied before its
//!   `start:` body runs, so `start:` reads the tables they create
//!   (foundation/docs/libraries/data.md §3.10).
//! - Issue #10: an outgoing `http.*` call that gets no response raises an
//!   error: `onError` gives its fallback, and without `onError` the error
//!   stops `start:` (foundation/spec/stdlib-reference.md §7).
//!
//! Each program is compiled with the old-toolchain `cln` and run by the
//! `clean-server` binary built for this test run; its stdout is checked.

mod common;

use common::{SERVER_START_TIMEOUT, compile_cln, pick_port, wait_for_server};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn server_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_clean-server"))
}

/// Compile `source` into `dir/app.wasm`; panics with the compiler output.
fn compile(dir: &Path, source: &str) -> PathBuf {
    let source_path = dir.join("app.cln");
    let wasm_path = dir.join("app.wasm");
    std::fs::write(&source_path, source).expect("write app.cln");
    if let Err(e) = compile_cln(&source_path, &wasm_path, &[]) {
        panic!("test program does not compile:\n{e}\n--- source ---\n{source}");
    }
    wasm_path
}

fn spawn(dir: &Path, wasm: &Path, port: u16, extra: &[&str]) -> Child {
    Command::new(server_binary())
        .arg(wasm)
        .args(["--host", "127.0.0.1", "--port", &port.to_string()])
        .args(extra)
        .current_dir(dir)
        .stdout(std::fs::File::create(dir.join("server.out")).expect("create server.out"))
        .stderr(std::fs::File::create(dir.join("server.err")).expect("create server.err"))
        .spawn()
        .expect("start clean-server")
}

fn output(dir: &Path) -> (String, String) {
    (
        std::fs::read_to_string(dir.join("server.out")).unwrap_or_default(),
        std::fs::read_to_string(dir.join("server.err")).unwrap_or_default(),
    )
}

/// Run the program until the server listens, then stop it; returns stdout.
fn run_until_listening(dir: &Path, wasm: &Path, extra: &[&str]) -> String {
    let port = pick_port();
    let mut child = spawn(dir, wasm, port, extra);
    let ready = wait_for_server(
        &mut child,
        port,
        &dir.join("server.err"),
        SERVER_START_TIMEOUT,
    );
    let _ = child.kill();
    let _ = child.wait();
    let (out, err) = output(dir);
    if let Err(why) = ready {
        panic!("server did not start: {why}\n--- stdout ---\n{out}\n--- stderr ---\n{err}");
    }
    out
}

#[test]
fn migrations_are_applied_before_start_runs() {
    let temp = TempDir::new().expect("temp dir");
    let wasm = compile(
        temp.path(),
        r#"libraries: data

start:
	list<pairs<string, any>> rows = db.query:
		sql: "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'notes'"
	integer count = rows.length()
	print("tables named notes: {count}")

migrate "001_create_notes":
	up:
		"CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)"
	down:
		"DROP TABLE notes"
"#,
    );
    let db = format!("sqlite://{}", temp.path().join("app.db").display());
    let out = run_until_listening(temp.path(), &wasm, &["--database", &db]);
    assert!(
        out.contains("tables named notes: 1"),
        "start: ran before the migration created the table (issue #28); stdout:\n{out}"
    );
}

#[test]
fn http_call_without_response_raises() {
    // `.invalid` never resolves (RFC 2606), so the request gets no response.
    let caught = TempDir::new().expect("temp dir");
    let wasm = compile(
        caught.path(),
        r#"libraries: server

start:
	string a = http.get("http://no-such-host.invalid/x") onError "fallback"
	print("[{a}]")
"#,
    );
    let out = run_until_listening(caught.path(), &wasm, &[]);
    assert!(
        out.contains("[fallback]"),
        "onError did not run for a request with no response (issue #10); stdout:\n{out}"
    );

    // Without onError the error stops start:, and the server does not start.
    let raised = TempDir::new().expect("temp dir");
    let wasm = compile(
        raised.path(),
        r#"libraries: server

start:
	string b = http.get("http://no-such-host.invalid/x")
	print("[{b}]")
	print("after")
"#,
    );
    let mut child = spawn(raised.path(), &wasm, pick_port(), &[]);
    let deadline = Instant::now() + SERVER_START_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait for clean-server") {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            let (out, err) = output(raised.path());
            panic!(
                "the unhandled http error did not stop start: (issue #10)\n--- stdout ---\n{out}\n--- stderr ---\n{err}"
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let (out, err) = output(raised.path());
    assert!(
        !status.success(),
        "server exited successfully; stdout:\n{out}\nstderr:\n{err}"
    );
    assert!(
        !out.contains("after") && !out.contains("[]"),
        "start: went on after the failed request (issue #10); stdout:\n{out}"
    );
}
