# CLAUDE.md - Clean Server Development Guide

This file provides guidance when working with the Clean Server codebase.

## Project Overview

Clean Server is the runtime server for Clean Language applications compiled to WebAssembly.

## Important Constraints

- **NEVER** write any reference to AI assistants in any documents, git commits, or any part of the code
- **NEVER** mention AI tools in git commit messages or any part of the codebase

## Cross-Component Work Policy

**CRITICAL: You are a Team Developer AI.** When you discover something in another component, choose the correct channel based on what you found:

| What you found | Channel | Why |
|---|---|---|
| A **bug** (crash, wrong output, spec violation, regression) | **`report_error` MCP tool** — MANDATORY | Fingerprint dedup, occurrence tracking, automatic user notification on fix, visible on errors.cleanlanguage.dev |
| A **design proposal, directive change, schema/API request, architectural ask** | `/team-prompt` skill (publishes to https://errors.cleanlanguage.dev/prompts) | Requires discussion, not auto-fix |

**Never** write a markdown file for something that is a bug. Bug reports in markdown are invisible to the dashboard, don't notify users when fixed, and can't be queried via `list_component_bugs`.

### What You CAN Do

- Read files from other components to understand interfaces
- Call `report_error` for bugs found in other components
- Write markdown prompts for design/architecture discussions
- Update your component to work with existing interfaces

### What You MUST NOT Do

- Directly edit code in other components
- Make changes to other components' configuration files
- Write a markdown file for something that is a bug — use `report_error` instead

See `../foundation/docs/governance/USER_TYPES_AND_ERROR_REPORTING.md` for the full policy.

## Test Strategy

**Authoritative doc:** [`system-documents/TEST_STRATEGY.md`](system-documents/TEST_STRATEGY.md). Read it before adding or moving tests. Do not duplicate its content here.

Quick summary:

| Tier | Trigger | Command |
|------|---------|---------|
| T1 · Fast | `pre-commit` hook | `scripts/hooks/pre-commit` (fmt, clippy, `cargo test --lib`, policy scan) |
| T2 · Medium | `pre-push` hook | `scripts/hooks/pre-push` (T1 + all bridge/plugin/wasm integration tests) |
| T3 · Full | CI on PR / push | `.github/workflows/ci.yml` (T2 + spec compliance + `host_functions_test` + `server_smoke_test`) |
| T4 · Deep | Nightly workflow | `.github/workflows/nightly-canaries.yml` (Layer 2 canaries) |

**Policies enforced by `scripts/check_test_policy.sh`** — CI fails if any is violated:

- P1 No `todo!()` / `unimplemented!()` / `panic!("not implemented")` in `src/` or `host-bridge/src/`
- P2 No `// TODO` / `// FIXME` in production code (use `TASKS.md` or `report_error`)
- P3 Every `#[test]` / `#[tokio::test]` fn must contain at least one `assert!`/`expect(`/`unwrap(` — no empty tests
- P4 No `#[ignore]` without an `// allowlisted: <reason>` marker on the same line
- P5 Every file in `tests/*.rs` must be assigned to a tier in `scripts/check_test_policy.sh`
- P6 No test file may be empty (must contain at least one `#[test]`)

**Install the hooks locally** once per checkout:

```bash
scripts/install_hooks.sh
```

**When you add a test file**, you must also assign it to a tier in `scripts/check_test_policy.sh` (`TIER1_FILES`, `TIER2_FILES`, `TIER3_FILES`) in the same commit. The policy scanner (P5) blocks landing without this.

**Never modify a test to make it pass.** Fix the underlying code. If a test contradicts the spec, fix the test to match `foundation/spec/grammar.ebnf` (authoritative).

## Function Registry Spec Compliance

**CRITICAL: All host function signatures are enforced by the shared function registry.**

The file `../foundation/spec/platform/function-registry.toml` is the single source of truth for ALL host function signatures (Layer 2 + Layer 3). Two automated spec compliance tests validate that every registered function matches the implementation:

- **Layer 2 test** (`test_spec_compliance` in `host-bridge/src/wasm_linker/mod.rs`) — validates 154 portable host function imports
- **Layer 3 test** (`test_layer3_spec_compliance` in `src/bridge.rs`) — validates 47 server-specific function imports

Both tests dynamically parse the TOML registry, expand high-level types to WASM types, generate WAT import declarations, and instantiate them against the linker.

### Rules for Modifying Host Functions

1. **NEVER** change a host function's WASM signature without updating `function-registry.toml`
2. **NEVER** modify the registry just to make a test pass — fix the implementation instead
3. When adding or changing a host function, follow this order:
   1. Update `../foundation/spec/platform/function-registry.toml` (the authoritative source)
   2. Update the implementation (host-bridge for Layer 2, bridge.rs for Layer 3)
   3. Run `cargo test` to verify everything matches
4. The registry uses high-level types that expand to WASM types:
   - `"string"` → `(i32, i32)` ptr + len pair
   - `"integer"` → `(i64)` 64-bit signed
   - `"number"` → `(f64)` 64-bit float
   - `"boolean"` → `(i32)` 0 or 1
   - `"ptr"` → `(i32)` return: length-prefixed string pointer

### Key Signature Convention

- ALL string input parameters use raw `(ptr: i32, len: i32)` pairs
- Return strings use length-prefixed format: `[4-byte LE length][UTF-8 data]`
- Every `"integer"` designator is `i64`, on host bridges and plugin bridges alike (since 1.9.133); raw `"i32"` stays `i32`

### Running the Compliance Tests

```bash
# Layer 2 (host-bridge portable functions)
cd host-bridge && cargo test test_spec_compliance

# Layer 3 (server-specific functions)
cargo test test_layer3_spec_compliance
```

If a test fails, the error message identifies exactly which function has the wrong signature.

## Bridge Function Naming — Dual Registration (Temporary)

The compiler currently emits both `_namespace_fn` and `namespace.fn` import styles.
Both must be registered until the compiler is fixed to emit only canonical names
(tracked in `compiler-dual-naming-registry-sync.md`).

Use `register_bridge_fn!` when adding new bridge functions. See
`foundation/spec/platform/HOST_BRIDGE.md § Dual Naming`.

### How it works

- **New functions (Layer 2):** use `host_bridge::register_bridge_fn!(linker, "env", "_namespace_fn", closure)?;` — macro derives the `namespace.fn` alias automatically.
- **New functions (Layer 3):** use the local `register_bridge_fn!(linker, "_namespace_fn", closure);` macro defined at the top of `src/bridge.rs`.
- **Existing functions:** covered by `register_dot_aliases()` post-registration loops in `host-bridge/src/wasm_linker/mod.rs` and `src/bridge.rs`.

### Enforcement

`tests/bridge_contract_test.rs::bridge_covers_registry` probes every canonical name and alias from `function-registry.toml` individually and reports all missing registrations in one failure message. This test must stay green.

## Documentation Sync Protocol

Facts about the language live in `foundation/spec/` (at the project root). Facts about the platform live in `foundation/spec/platform/`. Do not duplicate them here — link to them instead.

**When you make a change in this component, update the corresponding spec file in the same commit:**

| Change type | Update required |
|-------------|-----------------|
| New or changed host bridge function | `foundation/spec/platform/HOST_BRIDGE.md` |
| New or changed execution layer | `foundation/spec/platform/EXECUTION_LAYERS.md` |
| New or changed plugin contract | `foundation/spec/framework/plugin-contract.md` |

The spec files are the single source of truth. Component documentation explains implementation — it does not redefine language rules.

## Cross-component prompts

The team publishes cross-component prompts, change requests, and handoffs at https://errors.cleanlanguage.dev/prompts.

- `/team-prompt` publishes a prompt. Use it when this session discovered something a session in a **different** component must know before working: a required change there, a discovered contract, a blocker needing a decision from another maintainer, or a session-end handoff whose next reader is in a different repo.
- `/team-prompts-list` fetches open prompts addressed to this component (inferred from `$PWD`). Consider running it at session start if the user asks for status.

Do **not** use these skills for:
- Compiler/plugin/runtime bug reports — those go through `report_error` via the MCP server.
- Same-component notes — use `TASKS.md` or a session-handoff markdown file.
- Chat.

The API token lives at `~/.config/clean-errors/api_token` (mode 600). Team members without it get it from the team vault.
