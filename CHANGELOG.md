# Changelog

All notable changes to Clean Server will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.9.153] — CI policy for named folders

- The named-folders bridge test is listed in its test tier; formatting.

## [1.9.152] — named folders for file access (decision 05)

### Added

- `clean:folders` custom section: the module's folder table, read at load
  (default `data` when absent, empty table = fail closed when malformed).
  Folders move with `CLEAN_FOLDER_<NAME>`; `data` also follows
  `FRAME_STORAGE_ROOT` / `CLEAN_FS_WRITE_ROOT`.
- `file_read_bytes`, `file_write_bytes` (same shape as `_fs_read_bytes` /
  `_fs_write_bytes`) and `file_last_error`.

### Changed

- Every `file_*` call (read, write, append, exists, delete, size, list_dir,
  mkdir, copy, rename, is_directory, read/write_binary, rmdir) resolves its
  path as `<folder>/<rest>` inside a named folder: `..`, absolute paths,
  unknown folder names and symlink escapes are refused; read-only folders
  refuse writes. Security fix for the unsandboxed `file.*` paths.
- `file_exists` returns `-1` when the path is refused or the check failed.
- `_fs_*` are deprecated; their paths resolve inside the `data` folder. With
  no root variable the `data` folder is `data/` under the working directory
  (it was `unavailable`); `unavailable` now means the app has no `data` folder.

## [1.9.150] — JSON failure codes, file failures (convergence slice L3)

### Changed

- `_json_decode_v2` returns a negative failure code instead of `0`: `-6`
  malformed (RUN006), `-7` invalid number (RUN007), `-8` invalid string or
  text that is not UTF-8 (RUN008), `-9` invalid structure (RUN009), `-10`
  nesting deeper than 1000 levels (RUN010). The depth limit is 1000 levels
  of combined array/object nesting (decision STD-43); deep input runs on a
  grown stack, so 1000 levels are safe on a 2 MB worker thread. Number
  parsing is exact (`float_roundtrip`).
- `file_read` returns the null pointer `0` on any failure (missing,
  unreadable, path not readable, not UTF-8); an existing empty file still
  reads as `""` (decisions ERR-13, STD-25).
- `file_delete` of a path where no file exists does nothing and returns `1`
  (decision STD-24).
- JSONTestSuite conformance: an `i_*` outcome that differs from the baseline,
  or a fixture missing from it, fails the test (decision STD-50);
  `i_structure_500_nested_arrays.json` now parses. Every `n_*` rejection must
  be a code in -10..=-6.

### Added

- `tests/json_roundtrip_property_test.rs`: decode(encode(decode(x))) equals
  decode(x) through the real bridges for every `y_*` fixture and 400 seeded
  random values (decision STD-51).
- `tests/file_failure_bridge_test.rs`.

### Removed

- The `http_build_query` bridge (decision STD-29; `http.buildQuery` left the
  compiler in 0.33.232).

## [1.9.149] — startup order tests

### Added

- `tests/startup_order_test.rs` (T3, runs in the e2e job with the released
  Frame plugins): a program's `migrate` blocks are applied before its
  `start:` body runs (issue #28), and an outgoing `http.*` call that gets no
  response raises — `onError` gives its fallback, without it the error stops
  `start:` (issue #10).

## [1.9.147] — ui library slice (gaps UI-03, UI-12)

Pairs with frame.ui 4.0.0 and clean-language-compiler-old 0.33.227.

### Changed

- `public/` is the web root: a GET or HEAD for a path no route matches is
  answered from `public/` (`public/css/main.css` at `/css/main.css`); the
  `/public/...` mount is gone (gap UI-03).

### Removed

- The no-op stubs of every browser-only frame.ui bridge (`_ui_add_class`,
  `_storage_local_get`, `_ui_toast`, ...) and of the bridges the ui library
  removed. A browser function reached from server code is a compile error
  (BRIDGE-HOST-MISMATCH), and the compiler leaves component handlers out of
  server modules, so a server module imports none (gap UI-12).

## [1.9.146] — error pages (gap SRV-50)

Pairs with frame.server 3.1.0, frame.ui 3.5.0 and
clean-language-compiler-old 0.33.225 (the `_http_error_page` registry
entry).

### Added

- `_http_error_page(status, handler)` registers the render handler of the
  page of `routes: error: <status> to "<page>"` (400-599; -1 otherwise or
  for an empty name). The server renders it, with that status, for an error
  answer it makes itself — no route (404), a protected route without a login
  or the role (401/403), a handler failure after `handle:` (500) — to a GET
  or HEAD request whose `Accept` names `text/html`. API clients and other
  methods keep the JSON envelope; a response a handler returns is never
  replaced; a failing page falls back to the envelope.

## [1.9.144] — locale library slice 5.6 (breaking)

Convergence decisions LOC-04..LOC-22 of gaps/lib-locale.md. Pairs with
frame.locale 2.0.0, frame.client 2.0.0, frame.ui 3.4.0 and
clean-language-compiler-old 0.33.223. `_i18n_set_locale` returns an
integer (i64, as the registry declares `integer`).

### Changed

- Detection (`_i18n_configure`, LOC-11): `detection` is `auto` or `manual`.
  `auto` (also a program with no `locale:` block) tries the `?locale=` query
  parameter, the `cl_locale` cookie, then `Accept-Language` in preference
  order; every value is checked against the loaded locales (exact tag, else
  its primary language) and a value with no catalog is skipped. The single
  source strategies `header`, `cookie` and `query` are removed; an unknown
  value is logged and treated as `auto`.
- `_i18n_set_locale(string) -> integer` (LOC-13): 0 on success, 1 when no
  catalog is loaded for the tag (exact, or its primary language) or the tag
  is empty; nothing changes then. The startup call applies the same check.
- `_i18n_format_date(integer, string, string) -> string` (LOC-16): the
  timestamp is Unix milliseconds (UTC), an `i64`.
- `_i18n_format_number`, `_i18n_format_currency`, `_i18n_format_date`
  (LOC-17): an empty tag is a failure (null string), no longer "the active
  locale". `_i18n_format_date` also fails for an unknown style or tag.
- Catalogs (LOC-04/05/06): a translation file is a JSON object with
  `"schema_version": 1` (an integer; missing, not an integer or higher than 1
  is invalid). Every other leaf must be a string. `schema_version` is not a
  translation key. An invalid catalog stops the program: `_i18n_configure`
  and `_i18n_load` trap with `<file>: <problem>`.
- `_i18n_t_count` keeps its count as a 64-bit integer end to end (LOC-22).
- HTML pages (LOC-19): when translations are loaded the `<html>` start tag
  gets `lang="<active tag>"` and `dir="rtl"|"ltr"` (existing `lang`/`dir`
  are replaced). The `x-cl-locale-dir` response header is removed.

### Removed

- The `i18n.*` dot-alias registrations (`i18n.t`, `i18n.tc`, `i18n.locale`,
  `i18n.setLocale`, `i18n.formatNumber`, ...) (LOC-20). The
  canonical `_i18n_*` names, the `t`, `tc` and `locale.*` aliases and the registry alias `i18n.load` stay.

## [1.9.143] — the bytes type (decision TYP-02)

Pairs with clean-language-compiler-old 0.33.222, frame.server 3.0.0 and
frame.storage 3.0.0. A `bytes` value is one i32 pointer to
`[4-byte LE length][bytes]` at the bridge ABI (HOST_BRIDGE.md "Bytes values").

### Added

- `_http_respond_bytes(status, contentType, data)`: a binary response sent
  byte-for-byte with the content type as given and a matching
  Content-Length; it wins over the handler's returned value (`res.binary`).
- Multipart uploads: `_req_file_count`, `_req_file_field`, `_req_file_name`,
  `_req_file_type`, `_req_file_content` read the file parts of a
  `multipart/form-data` body (parsed once per request, at most 1000 parts;
  -1 for a body that cannot be parsed). `req.files()` / `req.file(name)`.
- Binary WebSocket messages reach `onMessage`; `_ws_message_is_text`,
  `_ws_message_bytes` and `_ws_send_bytes_to` (`message.bytes()`,
  `conn.replyBytes(data)`).

### Changed

- `_json_encode_v2` / `_json_encode_pretty_v2` return the failure result 0
  for a value holding bytes (box tag 7), which the compiled code raises,
  instead of trapping (BOXED_ANY_ABI §2).
- The CSRF check reads the `_csrf` field of a multipart body with the same
  parser.

## [1.9.142] — lists keep their address (compiler-old #145)

Pairs with clean-language-compiler-old 0.33.219, where a growing list or
pairs moves its items and never its header (MEMORY_MODEL.md "List / Array").

### Changed

- `string.split` builds the list header `[length][capacity][data][flags]`:
  offset 8 holds the address of the elements (`list + 16`), not a type id.
  Modules built by older compilers read the elements after the header, so
  they work unchanged.
- `list.push_f64` writes at the list's `data` address and counts capacity in
  4-byte slots (two per f64). A list of a module built before compiler
  0.33.219 (a type id below 16 in that word) is written right after the header,
  as before.

## [1.9.141] — storage and jobs library slice 5.5 (breaking)

Phase 5 slice 5.5 (convergence decisions STO-02..09, JOB-07..09, JOB-F6 of
gaps/lib-storage.md and gaps/lib-jobs.md). Pairs with frame.storage and
frame.jobs.

### Added

- `_fs_last_error() -> string`: the failure of the most recent
  `_fs_write_bytes` / `_fs_read_bytes` / `_fs_exists` / `_fs_delete` call on
  this thread, as `<case>: <detail>`, or `""` when that call succeeded. Cases:
  `invalidPath`, `notFound`, `tooLarge`, `notADirectory`, `permissionDenied`,
  `noSpace`, `unavailable`, `io`. The frame.storage helpers read it right after
  each call and raise (STO-02, STO-09).
- `_job_scheduled_at() -> i64` (alias `job.scheduledAt`): Unix seconds. In a job
  handler, the time the job was first scheduled for (the enqueue time, or the
  time given to `enqueueAt`), the same on every retry; in a schedule body, the
  firing minute; 0 elsewhere (JOB-07). `__clean_jobs` gets a `run_at_ms`
  column (added with `ALTER TABLE` to existing tables).

### Changed (behavior)

- Storage paths: absolute paths are always refused, also inside the root
  (STO-04). An empty path, a `..` segment or a NUL byte is `invalidPath`
  (logged `SRV009`); a path that resolves outside the root, symlinks
  included, is `invalidPath` (logged `SRV010`). No storage root configured, or
  a root that cannot be used, is `unavailable` instead of an invalid path
  (STO-06). A write over the cap is `tooLarge` (logged `SRV011`, STO-07).
- `_fs_write_bytes` return codes: 3 invalid path, 6 unavailable, 7 too large
  (a write over the cap was 5); 0..5 as before.
- `_fs_read_bytes`: a missing file or a folder at the path is `notFound`
  (empty buffer plus the error). `_fs_exists` / `_fs_delete`: a missing file or
  a folder is `0` with no error; refused paths and real failures are `0` with
  the error.
- `_job_fail`, `_job_succeed` and `_job_retry_after` end a job handler at once:
  the outcome is recorded and the host function returns an error, so the
  handler stops (code after the call never runs, a user `onError` does not
  catch it). The stop is not logged as an error and does not count as a failed
  attempt (JOB-08). Outside a job they warn and return as before.
- `_job_retry_after(seconds)` is the outcome "retry after N seconds": the
  job goes back to pending at now + N (overriding backoff) while attempts
  remain; on the last attempt it is failed with `job.retryAfter on the last
  attempt (<attempt> of <max>)` (JOB-09).
- Cron day rule: when both the day-of-month and the day-of-week fields are
  restricted (do not start with `*`), a minute matches when either matches;
  otherwise both must match (JOB-F6).

## [1.9.140] — auth library slice 5.2 (breaking)

Phase 5 slice 5.2 (convergence decisions 04-libraries Group 1, gaps AUT-* of
gaps/lib-auth.md). Pairs with frame.auth 3.0.0, frame.server 2.11.0 and
compiler 0.33.217.

### Changed (behavior)

- Identities carry a text user id and a list of roles (AUT-03, AUT-23):
  sessions store `{"userId":"..","roles":[..],"claims":{..}}`, bearer tokens
  `sub` / `roles` / `claims`. Guards (`_auth_require_role`) check the list;
  roles do not inherit (the protected-route path no longer lets `admin` in by
  name). `_auth_get_session` adds `roles`; `_auth_user_id` reads a numeric id.
- A whole session stored during a request (`auth.login`) becomes the
  request's identity, so guards and `auth.user(req)` see the new user.
- CSRF (AUT-14, AUT-32): one token per client in the `cl_csrf` cookie, the
  same for signed-in and anonymous requests; the session-held token is gone.
  A request with a session cookie but no CSRF cookie is refused.
  `_session_set_csrf(token)` replaces the client's cookie token.
- Refresh tokens (AUT-27): `_jwt_refresh_and_rotate` keeps the token's
  family (`fam`) on the rotated token and sets `nbf`; reusing a consumed
  token revokes the whole family, and tokens of a revoked family are refused.
- `_auth_create_reset_token(user_id: string, ttl)` and
  `_auth_consume_reset_token` → user id text (`""` on failure) (AUT-23).
- JWT verification (host-bridge): `nbf` is checked; an `aud` claim no longer
  fails verification (the application checks it against its own audience,
  AUT-11).

### Added

- `_auth_identity()` — the request's identity as JSON (auth.user(req)).
- `_jwt_revoke(token, secret, alg)` — revoke a refresh family
  (auth.jwt.revoke(req)).
- `_http_route_csrf_exempt(method, path)` — routes declared
  `csrf("exempt")` skip the CSRF check.

## [1.9.139] — server library slice 5.1 (breaking)

### Fixed

- A host function whose allocation fails (the module's `malloc` traps when
  memory cannot grow) now makes the call trap with the module's message
  instead of returning a value: `_json_decode_v2` no longer returns the
  parse-failure sentinel 0 (so `onError` does not treat running out of
  memory as invalid JSON), and every string/bytes/list result written
  through `write_string_to_caller` / `write_bytes_to_caller` /
  `write_string_list_to_caller` traps instead of handing back address 0.
  Hosts install `host_bridge::install_alloc_trap_hook` on each store.
  (#40)
- `_email_send` no longer deadlocks when SMTP is not configured.

### Changed (behavior)

- Raised errors vs traps (gap SRV-46): before each handler call the server
  clears the module's `__raised_error` export. When a route handler fails
  and bit 0 is set, `handle:` runs with `X-Clean-Error` = the error's own
  message; when it is clear (a trap) `handle:` is never called, the trap
  and backtrace are logged and the client gets the 500 envelope. Modules
  without the export keep the old behavior.
- CORS is closed by default (gap SRV-42): without a `cors:` block
  (`_cors_configure`) no CORS headers are sent. `--no-cors` also ignores a
  declared block.
- `_res_download` (gap SRV-19): names that are not plain printable ASCII
  (or contain `"` / `\`) get the RFC 6266 `filename*=UTF-8''...` form with
  an ASCII fallback; plain names keep the exact old header.

### Added

- `_security_configure(csp)` (gap SRV-45): `Content-Security-Policy` on
  every `text/html` response that does not set it.
- `_req_header_names`, `_req_cookie_names`, `_req_form_names`: the names in
  the current request, one per line; `_req_has_query` is now in the
  registry.

### Changed (ABI-breaking)

- `_email_send` returns a string: the Message-ID it set
  (`<uuid-v4@sender-domain>`), `""` on failure (gap SRV-36).
- WebSocket connection ids are UUIDv4 text (gaps SRV-31..33). Removed
  `_ws_send`, `_ws_close`, `_ws_client_id`, `_ws_room_join`,
  `_ws_room_leave`, `_ws_room_broadcast`; added `_ws_conn_id`,
  `_ws_send_to`, `_ws_close_client` (code 1000 or 3000-4999, reason up to
  123 bytes), `_ws_room_add`, `_ws_room_remove`, all with result codes.
  Needs frame.server built for these bridges.

## [1.9.138] — `_json_get` removed (breaking)

### Removed (ABI-breaking)

- `_json_get` and its `json.get` alias are no longer linked (decision
  STD-40, compiler 0.33.213): JSON is read with dots and brackets on parsed
  data, which the compiled module does itself. A module built before
  compiler 0.33.213 that reads JSON with `json.get` must be rebuilt.

### Changed

- The server's own Clean test programs and `examples/auth-demo` use the
  Phase 4 forms (handler functions with plain names, `print` only), so the
  `*_with_cln` and host-function tests compile with compiler 0.33.213.

## [1.9.135] — compiler-emitted integer bridges on i64 (breaking)

### Changed (ABI-breaking)

- The imports the compiler emits itself now carry user integers as WASM
  `i64` too (decision 2.9): `_http_respond`, `_http_redirect`,
  `_res_status`, `_res_redirect` (status), `_http_listen` (port),
  `_db_execute` (affected rows), `_session_store` (ttl, param 3),
  `input_integer` (result), `http_set_timeout`, `http_set_max_redirects`,
  `http_get_response_code` and `_crypto_random_bytes` / `_crypto_random_hex`
  (byte count). Needs the matching compiler; programs built by 0.33.203 or
  older do not link.
- A response status outside 100..=599 answers 500 instead of a status
  wrapped to 16 bits; a listen port past 65535 is rejected (-1).
- `input_integer` reads the full 64-bit range.

## [1.9.134] — user-facing integers on i64 bridges (breaking)

### Changed (ABI-breaking)

- Bridges that carry a value a Clean program sees as an `integer` now take
  or return WASM `i64` (registry designator `"integer"`, decision 2.9):
  `_req_param_int`, `_auth_user_id` (results), `_http_redirect_route`
  (status), `_http_listen_on` and `_mcp_http_serve` (port),
  `_cors_configure` (max age), `_rate_limit_configure` (limit, window),
  `_http_set_cache` (seconds), `_sse_retry` (ms), `_job_register`
  (attempts, delay, timeout), `_job_current_attempt`, `_job_retry_after`,
  `_db_run_migrations` (count) and `_time_add` (amount). Modules built
  against the 32-bit form of these imports no longer link.
- User ids are 64-bit end to end: sessions, JWT and session identities,
  `_auth_set_session`, `_auth_is_owner` and reset tokens keep ids past 2^31
  (reset tokens rejected them before).
- Values past 2^32 are never wrapped: an out-of-range port or redirect
  status is rejected (-1), CORS max age and rate-limit values saturate,
  and `_time_add` with more months than chrono supports gives NaN.
- Imports the compiler emits with a fixed signature (`_http_respond`,
  `_res_status`, `_http_listen`, `_db_execute`, `_session_store`,
  `_crypto_random_*`, `http_set_timeout`, ...) stay `i32` until the
  compiler emits them as i64.

## [1.9.133] — 64-bit integer bridge ABI (breaking)

### Changed (ABI-breaking)

- Clean `integer` is now 64-bit on every bridge. All 266 registry functions
  whose `params` or `returns` contain `"integer"` now take and return WASM
  `i64` at those positions. 251 of them changed: the frame.canvas,
  frame.ui, frame.client (`_api_*`, `_live_*`, `_feed_*`) and console/memory
  stubs (`_panic`, `_log_*`, `_parse_int`, `_alloc_string`, `_memory_copy`,
  `_memory_fill`, ...) that used `i32` there. The other 15 (`print_integer`,
  `_server_sleep`, `_assert`, ...) were already `i64`. Raw `"i32"`, `"boolean"`,
  `"handler"`, `"string"`, `"ptr"` and `"any"` stay `i32`.
- Modules compiled by compiler 0.33.202 or older do not link against this
  server (`incompatible import type`). Rebuild them with the new compiler.
- Job, WebSocket and SSE handlers are called through their own export type,
  so a handler returning `integer` (`() -> i64`) runs.
- `json.decode`: every JSON integer that fits in i64 is a boxed `integer`
  (tag 1) with its exact value; only integers outside i64 become `number`
  (tag 3). The old rule cut off at 2^53. `json.encode` prints tag-1 values
  exactly, so 9007199254740993, i64 min and i64 max round-trip.
- Legacy `array_*` callbacks receive `i64` arguments when the callback
  declares them.

## [Post-1.0 / Unreleased] — current version `1.9.87`

This CHANGELOG was frozen at v1.0.0 (2024-12-07) and went unmaintained while
Clean Server's host bridge expanded substantially. Rather than invent a
retroactive per-version history (the bridge landed piecemeal across many
minor releases and the accurate mapping isn't in this file's git log), this
entry summarizes the aggregate delta between v1.0.0 and the current
`Cargo.toml` version.

### Host-bridge surface, then vs. now

- **v1.0.0 (2024-12-07):** 8 namespaces — `http`, `db`, `env`, `time`,
  `crypto`, `log`, `fs`, `sys`.
- **Current:** 476 unique bridge functions registered against the WASM
  `env` linker — 308 in **Layer 2** (`host-bridge/src/wasm_linker/`,
  portable across all hosts) and 168 in **Layer 3**
  (`src/bridge.rs`, server-only).

### Major bridge namespaces added since v1.0.0

Grouped by prefix, with rough function counts per group (source: grep of
`func_wrap("env", …)` and `register_bridge_fn!(linker, …)` in this repo):

**Layer 2 — portable (`host-bridge/src/wasm_linker/`):**

- `math.*` (~96) — full IEEE-754 math + Clean stdlib coverage.
- `string.*` (~49) — UTF-8-aware string ops, formatting, parsing.
- `http.*` (~27) — HTTP client (GET/POST/PUT/…/response inspection).
- `db.*` (~19) — SQL query, exec, transactions, connection state.
- `time.*` (~16) — epoch, ISO, timezone offsets, sleep.
- `crypto.*` (~16) — hashing, HMAC, UUID, random, JWT helpers.
- `file.*` / `fs.*` (~16) — file I/O, including opaque byte-handle bridges.
- `array.*` / `list.*` (~23) — heap collection operations.
- `print*` / `console.*` (~11) — stdout formatting for primitives.
- `env.*` (~7), `input.*` (~5), `arena.*` (~4), `state.*` (~4),
  plus scalar coercions (`int`, `boolean`, `float`, `number`, …).

**Layer 3 — server-only (`src/bridge.rs`):**

- `_http_*` (~26) — routing (`_http_route`, `_http_ws_route`,
  `_http_sse_route`), response helpers (`_http_json`, `_http_html`,
  `_http_redirect`, `_http_not_found`, …), CORS, cache, cookies.
- `_req_*` (~24) — request context (method, path, headers, cookies,
  form/body/JSON parsing, params/queries, IP, auth token).
- `_ui_*` (~19) — server-side UI helpers (component HTML registration,
  page rendering, layouts, patches, iframe messaging).
- `_auth_*` (~16) — authentication guards, session roles, user identity,
  password-reset tokens.
- `_session_*` (~15) — session lifecycle (create, extend, destroy, claim,
  CSRF tokens, key/value store).
- `_job_*` (~12) — background jobs (enqueue, cancel, register, retry,
  status, results).
- `_i18n_*` (~8) — locale, translation lookup, currency/date/number
  formatting.
- `_ws_*` (~8) — WebSocket lifecycle, send, broadcast, room membership.
- `_mcp_*` (~7) — Model Context Protocol transport (stdio + HTTP + SSE).
- `_res_*` (~6) — response mutation (status, body, JSON, redirect,
  download, headers).
- `_sse_*` (~5) — Server-Sent Events emit/close/retry.
- `_email_*` (~3), `_role_*` / `_roles_*` (~3), `_json_*` (~3),
  `_test_*` (~3), `_async_*` (~2), `_schedule_*` (~2),
  plus singletons: `_dev_snapshot`, `_island_register`,
  `_jwt_refresh_and_rotate`, `_cors_configure`, `_rate_limit_configure`,
  `_server_sleep`.

### Authoritative sources

The counts above are approximate and derived from source grep. The
authoritative registry is:

- **`foundation/spec/platform/function-registry.toml`** — machine-readable
  signature registry for every Layer 2 + Layer 3 bridge function.
- **`foundation/spec/platform/HOST_BRIDGE.md`** — Layer 2 contract.
- **`foundation/spec/platform/SERVER_EXTENSIONS.md`** — Layer 3 contract.

### CI parity

Drift between the shipped bridge implementation and
`function-registry.toml` is caught by
`foundation/management/scripts/check_host_parity.py --host server --strict`,
run as part of the `comita` pipeline. Two in-repo tests
(`host-bridge/src/wasm_linker/mod.rs::test_spec_compliance` for Layer 2 and
`src/bridge.rs::test_layer3_spec_compliance` for Layer 3) additionally
instantiate every registered signature against the WASM linker.

### Note

Future changes should be recorded per-release under a proper
`## [x.y.z] - YYYY-MM-DD` heading below.

## [1.0.0] - 2024-12-07

### Added

- Initial release of Clean Server
- WebAssembly runtime using Wasmtime 26.0
- HTTP server built on Axum with async/await support
- Complete Host Bridge implementation with 8 namespaces:
  - `bridge:http` - HTTP client operations
  - `bridge:db` - Database operations (PostgreSQL, MySQL, SQLite)
  - `bridge:env` - Environment variables
  - `bridge:time` - Time and date operations
  - `bridge:crypto` - Cryptographic functions (bcrypt, argon2, JWT, SHA-256)
  - `bridge:log` - Structured logging
  - `bridge:fs` - Filesystem operations
  - `bridge:sys` - System information
- Dynamic route registration from WASM modules
- Request/response handling with JSON support
- CORS support with configurable origins
- Configurable request body size limits
- Verbose logging mode for debugging
- Multi-platform support (Linux x64/ARM64, macOS x64/ARM64, Windows x64)
- GitHub Actions CI/CD for automated releases
- Comprehensive documentation (README, CONTRIBUTING, LICENSE)

### Technical Details

- Rust 2021 edition
- Zero-copy WASM memory access where possible
- Connection pooling for HTTP and database clients
- Async runtime using Tokio
- Secure defaults (HTTPS, HTTP-only cookies, etc.)
- Production-ready performance (< 100ms cold start, < 1ms p50 latency)

### Security

- WASM sandboxing for application code
- Host Bridge allowlisting for system access
- SQL injection prevention via parameterized queries
- XSS prevention via automatic HTML escaping
- CSRF protection built-in
- Secure cookie handling

### Performance

- Optimized release builds with LTO
- Minimal memory footprint (< 50MB baseline)
- High throughput (> 10,000 req/sec for simple endpoints)
- Fast WASM execution via Wasmtime JIT compilation

[Unreleased]: https://github.com/Ivan-Pasco/clean-server/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/Ivan-Pasco/clean-server/releases/tag/v1.0.0
