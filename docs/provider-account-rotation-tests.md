# Provider-account rotation: offline test specification

Status: normative test oracle for `hax-hlj.3` offline verification, aligned 1:1 with
`docs/provider-account-rotation-design.md`. Beads `hax-hlj.4` live validation is specified at the
end as a deferred, user-coordinated handoff and is never run autonomously. This document specifies
the oracle; the current staged WIP code does NOT yet implement it. No tests were run for this spec.

## Test philosophy and layers

Assert each behavior at the lowest layer that directly observes it. Do not assert the same
behavior at two levels. Layer ownership:

1. Pure classifier unit tests: `codex_classify_quota` and route marker-table lookup on explicit
   `struct http_quota_evidence` vectors. No sockets, files, or threads. Exhaustive status/header/
   body truth tables live ONLY here.
2. Pool state, identity, and upsert unit tests: canonical pool-key encoding/decoding, composite
   identity, bare `account_id` fallback, pure `/accounts` and `/logout` arg parsers, JSON entry
   transforms, and store persistence via `cred_store_update` in a `t_tempdir()` temp home. No HTTP.
3. Rotation policy state-machine unit tests: `codex_auth` / pool auth-source callbacks driven
   directly with fake evidence, fake clock/tick, and fake token-refresh seams. Owns once-per-pass
   bounds, pin vs preferred state, D4 binding preservation, RR cursor math, notice queue separation,
   and `set_preferred` result mapping. Does not assert HTTP framing.
4. Loopback fake HTTP/SSE integration tests (`tests/loopback.h`, `http_sse_post`, real
   `http_provider` + `stream_retry` path, and `FakeCodex` e2e wire scenarios): owns header capture
   (`x-codex-rate-limit-reached-type` beside `Retry-After`), end-to-end evidence delivery,
   `chatgpt-account-id` on the wire equal to raw workspace `account_id`, and route/request
   invariance across one switch. Asserts wire headers and request paths/counts, never re-runs
   the classifier table.
5. REPL tmux / pty smoke tests (`tests/e2e/harness.py`, `FakeCodex`, mock provider): slash-command
   UX and visible notice lines only (list labels/markers, pin/unpin/remove confirmations, switch
   vs mismatch vs `CODEX_ACCOUNT_CHANGED` visibility, `/usage` active label, `/logout` active-only
   and `--all` rejection). UI smoke only; never duplicates classifier matrices.
6. Deferred live E2E (`.4`): real Codex OAuth backend, coordinated interactively with the user.

Rules:

- HAX unit tests use `tests/harness.h` (`EXPECT`, `EXPECT_STR_EQ`, `T_REPORT`) and `t_tempdir()`
  for temporary state; never raw `mkdtemp` or fixed `/tmp` paths.
- `tests/meson.build` builds `symbol_overrides` to reject tests that redefine library symbols.
  Exercise real functions through public/internal headers, vtable callbacks, temp `cred_store`
  state, and loopback HTTP endpoints — never linker symbol overrides or mocks replacing HAX code.
- UI error capture in C unit tests uses `t_capture_stdout` and `t_strip_sgr` from `tests/output.h`
  (or returned `error_out` strings from pure parsers — preferred): `ui_error` writes to stdout via
  `ui_line`/`vprintf` (`src/terminal/ui.c:25`). `accounts_command()` returns `void`; assert store
  state and captured output, never exit codes.
- External prior-art tests (oh-my-pi, commit cited in design doc) were inspected as source text
  only and NEVER executed. They are never cited as executed verification.

## Current baseline vs oracle

All file and line references below were verified read-only against the staged working tree on
`feature/provider-account-rotation`. Every row is a current WIP deviation that `.2` fixes and
`.3` re-pins. None of these oracle assertions pass on the staged WIP today.

| Area | Current staged WIP behavior (source evidence) | Required oracle and `.3` re-pin action |
| --- | --- | --- |
| Status-only failover trigger | `failover_eligible` in `src/providers/codex_auth.c` (~line 358, called from `codex_auth_failover` ~line 378) returns 1 for `died_midstream`, status 429, 408, and 5xx. `http_auth_ops.failover` (`src/providers/http_provider.h`) and `stream_retry.failover` (`src/providers/stream_retry.h`) pass only `(http_status, died_midstream)`. | Pass `struct http_quota_evidence` and classify via `codex_classify_quota`. Rotate directly only on 429 + `x-codex-rate-limit-reached-type` allow-list, never on `died_midstream`, 408, 5xx, or status 0. |
| Bare-429 fake fixture | `tests/e2e/fake_codex.py:122-123` in mode `"failover"` returns HTTP 429 `{"error": {"message": "rate limited"}}` with NO marker header. `tests/e2e/test_codex_failover.py:42` (`test_failover_recovers_on_next_account`) expects switch to `b`. | Re-point bare-429 fixture into NON-rotating negative e2e `test_bare_429_does_not_failover` (stays on `a`, no switch notice, bounded same-account retry). Positive switch tests use explicit marker modes returning `x-codex-rate-limit-reached-type: workspace_owner_usage_limit_reached` or `workspace_member_usage_limit_reached`. |
| Unbounded A -> B -> A failover | `stream_retry.c` (`stream_retry_run`, lines 14-95) does `attempt--; continue;` whenever `failover` returns non-zero, while `codex_auth_failover` reloads pool (`load_session_pool`) and calls `codex_account_pool_next(&session->pool, from, SIZE_MAX)` with `SIZE_MAX` exclusion and no exhausted marks. | In-memory per-account `quota_exhausted` marks: each credential tried at most once per pass, at most `pool.count - 1` switches before ONE terminal summary error, subsequent subrequests skip marked credentials. |
| RR advance in no-token prepare | `codex_auth_prepare` in `src/providers/codex_auth.c` advances the RR cursor only inside `if (!session->auth.access_token)` when un-pinned and strategy is RR. Once token is loaded, turns never advance. | Remove RR advance from `prepare`. Advance once per non-continued top-level user turn via `provider_begin_user_turn` called in `agent_loop_run` (`src/agent_loop.c:455`, before `loop_run_active` at line 458). |
| Resume applies a hard pin | `agent_session_prepare_resumed` at `src/agent_core.c:561-564` calls `provider_pin_account(provider, recorded->account)` -> `codex_auth_session_pin` (`src/providers/codex_auth.c:679-686`) sets `pin_explicit = 1`; failover returns early on `pin_explicit`. Test `tests/e2e/test_codex_failover.py:71` (`test_resumed_session_keeps_account_on_retryable_failure`) asserts resumed session never fails over. | Resume calls `provider_set_preferred_account` (`pin_explicit = 0`, returns `PROVIDER_PREFERRED_*` enum; `agent_session_prepare_resumed` returns `int`, `-1` on `UNAVAILABLE`). Rewrite the test as `test_resumed_session_preferred_fails_over_on_quota_marker`: resumed `b` gets marker 429, switches to another pool account with one switch notice, saved session `account` stays original `b` binding (D4). |
| `account_id`-only pool dedupe | `codex_account_pool_index`, `codex_accounts_entry_upsert`, and `codex_accounts_entry_remove` in `src/providers/codex_accounts.c` match raw `account_id` only. `tests/providers/test_codex_accounts.c` (`test_pool_multi_and_next`, `test_entry_upsert_remove_active`) constructs entries by `account_id`. | Key all lookups/upserts by canonical pool key (`<len>:<email>\|<account_id>`, bare `account_id` fallback without email). Extend `test_codex_accounts.c` for two users sharing `account_id` and one user in two workspaces. |
| Global-only strategy and silent fallback | `codex_rotation_strategy_current` in `src/providers/codex_accounts.c` reads only global `accounts.strategy` and silently falls back to failover on unrecognized strings. | Honor `providers.<id>.accounts.strategy` override over global `accounts.strategy` per resolved route. Reject explicitly set invalid strings (including `""`) with config error naming key, value, and allowed values. Update `test_rotation_strategy_selection`. |
| `/logout --all` wipes pool | `logout_command` in `src/commands/login.c:141-162` parses `--all` and calls `codex_logout_run(all_accounts)` in `src/providers/codex_login.c`; `codex_logout_run(1)` removes whole store entry. `tests/commands/test_login.c:47-68` (`test_logout_active_vs_all`) asserts `codex_logout_run(1)` clears pool. | Remove `all_accounts` wipe path and parameter (`int codex_logout_run(void)`). `/logout` clears only active binding. `codex_logout_parse_args` rejects `--all` with exact error; store byte-identical. Rewrite `test_logout_active_vs_all`. |
| Missing `/accounts unpin`, raw id resolution | `src/commands/accounts.c` supports `list`/`add`/`remove`/`pin` only; `src/slash.c:252` `/accounts` usage omits `unpin`; targets match raw `account_id` (`accounts.c:63-64`, `135`, `176`). Unknown verb text at `accounts.c:210` lists only four verbs. | Add `codex_accounts_parse_command` (`unpin` included), pool-key-aware matching with ambiguity errors, `unpin` confirmation `codex unpinned`, pin confirmation `codex pinned to account <label>`, and updated `src/slash.c` usage/completions. |

## Deterministic test matrix

Every vector below is deterministic and offline. Expected classifier outcomes use
`ROTATE_DIRECT` (`CODEX_QUOTA_CREDENTIAL_ELIGIBLE`) or `NO` (`CODEX_QUOTA_NOT_ELIGIBLE`).
Exact notice strings referenced throughout:

- Switch notice: `codex: switched to account <label>` (assert exact prefix and label).
- Mismatch notice: `codex: session account unavailable — using <label>` (or disambiguation variant
  starting with exact prefix `codex: session account unavailable` and containing `<label>`).
- `CODEX_ACCOUNT_CHANGED`:
  `"the codex login belongs to a different account — run /login or /provider to switch"`.
- `<label>` in all notices is `email` when known, else raw `account_id` (or env var name for
  static-key pools); never a length-prefixed composite key. D3 transient fail-closed error is
  exact string `"cannot resume saved account %s: temporarily unavailable — retry resume later"`
  formatted with `%s` = saved session `account` string.

### 1. Pure Codex classifier (`codex_classify_quota`)

Layer 1 only (`tests/providers/test_codex_auth.c`). `H` = header `x-codex-rate-limit-reached-type`.

| ID | `status` | `died_midstream` | `H` value | JSON `error_body` | Expected |
| --- | --- | --- | --- | --- | --- |
| T-CL-01 | 429 | 0 | `workspace_owner_usage_limit_reached` | `{"error":{"code":"insufficient_quota","message":"limit"}}` | ROTATE_DIRECT (DIRECT switch, zero refresh call first) |
| T-CL-02 | 429 | 0 | `workspace_member_usage_limit_reached` | `""` or NULL | ROTATE_DIRECT (DIRECT switch, zero refresh call first) |
| T-CL-03 | 429 | 0 | `workspace_owner_credits_depleted` | `{"error":{"code":"workspace_owner_credits_depleted"}}` | NO |
| T-CL-04 | 429 | 0 | `workspace_member_credits_depleted` | `{"error":{"code":"workspace_member_credits_depleted"}}` | NO |
| T-CL-05 | 429 | 0 | `rate_limit_reached` | `{"error":{"code":"rate_limit_exceeded"}}` | NO (repeat with header `rate_limit_exceeded` and `slow_down`, each NO) |
| T-CL-06 | 429 | 0 | (absent / NULL) | `{"error":{"code":"insufficient_quota"}}` | NO |
| T-CL-07 | 429 | 0 | (absent) | `{"error":{"code":"quota_exceeded"}}` | NO |
| T-CL-08 | 429 | 0 | (absent) | `{"error":{"code":"usage_not_included"}}` | NO |
| T-CL-09 | 429 | 0 | (absent) | `{"error":{"message":"rate limited"}}` (also `"You exceeded your current quota"`) | NO |
| T-CL-10 | 429 | 0 | `unknown_future_marker` | `{"error":{"code":"workspace_owner_usage_limit_reached"}}` | NO (unknown header never rescued by body code) |
| T-CL-11 | 429 | 0 | (absent) | `{"error":{"code":"organization_spend_limit_exceeded"}}`, `project_spend_limit_exceeded`, `organization_usage_limit_exceeded`, `credit_balance_exhausted` (each) | NO (every shared/org/project/balance code) |
| T-CL-12 | 429 | 0 | (absent) | malformed JSON `{"error":` or empty body `""` | NO |
| T-CL-13 | 401, 403, 400, 404, 408, 422, 500, 502, 503 | 0 | `workspace_owner_usage_limit_reached` (each status) | matching body or NULL | NO for every status (header never overrides status != 429) |
| T-CL-14 | 0 | 0 | NULL | NULL (transport failure) | NO |
| T-CL-15 | 0 | 1 | NULL | NULL | NO |
| T-CL-16 | 200 | 1 | `workspace_owner_usage_limit_reached` | partial SSE body | NO (mid-stream death never rotates) |
| T-CL-17 | 401 / 403 | 0 | NULL | `{"error":{"code":"invalid_api_key"}}` | NO failover. Same-account OAuth refresh is tested separately at `recover` layer: `recover` on 401/403 refreshes same credential and never switches pool. |

Isolation rule for body-only codes: run each body code with matching `error.type`/`error.message`
mentioning quota as well as `error.code`; none qualifies without the exact allow-listed 429 header.
Null `evidence` pointer also returns `CODEX_QUOTA_NOT_ELIGIBLE` (`NO`).

### 2. Other-route map isolation (disabled by default)

Layer 1 pure route-table lookup, keyed by exact resolved route provider ID (never by wire dialect).
Assert lookup function returns disabled verdict for every non-`codex` route in v1.

| ID | Resolved route ID | Evidence | Expected quota failover |
| --- | --- | --- | --- |
| T-MP-01 | `openai` | 429, body `{"error":{"code":"api_key_spend_limit_exceeded"}}` | NO (candidate only; disabled in v1 — future enablement needs its own separate live verification and explicit user approval, not Codex OAuth `.4`) |
| T-MP-02 | `openai` | 429, body codes `insufficient_quota`, `credit_balance_exhausted`, `organization_spend_limit_exceeded`, `project_spend_limit_exceeded`, `organization_usage_limit_exceeded` (each) | NO for every code |
| T-MP-03 | `openai` | 429 + `H: workspace_owner_usage_limit_reached` | NO (Codex header never enables OpenAI route) |
| T-MP-04 | custom `my-openai` (`providers.my-openai`, `openai-compatible` dialect) | 429 with body `api_key_spend_limit_exceeded` or `insufficient_quota`, or `H: workspace_owner_usage_limit_reached` (each) | NO — custom route never borrows OpenAI or Codex map |
| T-MP-05 | custom `my-anthropic` (`anthropic-compatible` dialect) | 429 with body code `enforced_spend_limit_reached` or `rate_limit_error` | NO |
| T-MP-06 | `anthropic`, `gemini`, `deepseek`, `openrouter`, `opencode-zen`, `opencode-go` (each) | 429 with generic quota/rate-limit codes; OpenRouter HTTP 402 `openrouter_key_limit` (each) | NO |
| T-MP-07 | `llamacpp`, `ollama`, `mock` (each) | any status / error body | NO (N/A) |

### 2b. Static-key pool mechanism (`api_key_pool_env`)

Unit/state assertions at Layer 3 (`tests/providers/test_http_provider.c` and `test_config.c` for
field registration); ONE loopback check for emitted wire auth headers. No classifier duplication.

| ID | Scenario and input | Expected output |
| --- | --- | --- |
| T-KP-01 | `api_key_pool_env` = `" OPENAI_KEY_MAIN , ,OPENAI_KEY_ALT,"` with `OPENAI_KEY_MAIN` unset in env and `OPENAI_KEY_ALT` = `"sk-alt-secret"`. (a) On static-key route without `def->auth_source`; (b) when `api_key_pool_env` is unset or `""`; (c) on route WITH `def->auth_source` (`codex`) | (a) Parses env names `["OPENAI_KEY_MAIN", "OPENAI_KEY_ALT"]` (trimmed, empty tokens skipped); initial selection = first resolving non-empty -> `OPENAI_KEY_ALT`; `http_provider_availability` true. Pool key is `"OPENAI_KEY_ALT"`, never secret bytes. (b) No key-pool auth source attached; legacy `provider_api_key()` / `provider->api_key` behavior 100% unchanged. (c) `api_key_pool_env` ignored; route's own `auth_source` used unchanged. |
| T-KP-02 | Same static-key route with `api_key_pool_env = "K_MAIN,K_ALT"`: (1) availability when neither env var set, (2) both set with `round-robin` then `failover`, (3) `ops->failover` and `ops->recover` called directly with 401 and 429 evidence, (4) `ops->pin_account("K_OTHER")` not in pool and `ops->pin_account("K_ALT")` then next turn plus `set_preferred` | (1) `http_provider_availability` false with reason naming `K_MAIN` and `K_ALT` (not just generic missing-key text). (2) `round-robin` advances once per `begin_user_turn` over currently non-empty env names (`K_MAIN` turn 1 -> `K_ALT` turn 2) and holds that env name across subrequests via `ops->headers`; `failover` keeps current selection. (3) BOTH return `0` (never switch or refresh; 401/403 is plain auth error). (4) `pin_account("K_OTHER")` rejected; `pin_account("K_ALT")` pins across turns until unpin; `set_preferred` sets non-explicit env-name `account_id`. `trace_register_secret` is called for every served key so traces redact secret values. |
| T-KP-03 | Loopback (`tests/loopback.h` or existing `test_http_provider.c` loopback harness) on key pool: Anthropic Messages wire route vs Bearer wire route after switching/pinning to second env key | On Anthropic wire: header `x-api-key` equals newly selected key (never previous env key), `anthropic-version` and extra headers unchanged. On Bearer wire: header `Authorization` equals `Bearer <new key>`. Request path, model ID, and body bytes unchanged across key selection change; served secret values never appear in trace strings. |

### 3. Pool identity, upsert, and persistence

Layer 2 (`tests/providers/test_codex_accounts.c` and `tests/test_cred_store.c`), plus ONE Layer 4
header check in T-ID-07. Two synthetic users `alice@example.com` (len 17) and `bob@example.com`
(len 15) in workspace `W1` (`account_id = "W1"`), plus Alice in `W2` (`account_id = "W2"`).
Canonical pool keys: `17:alice@example.com|W1`, `15:bob@example.com|W1`, `17:alice@example.com|W2`.

| ID | Scenario and input | Expected output |
| --- | --- | --- |
| T-ID-01 | Upsert `(alice@example.com, W1)` token1, then upsert `(alice@example.com, W1)` token2 | Pool `count` stays 1; entry holds token2; canonical pool key unchanged. Round-trip encode/decode returns exact `(email, account_id)` pair. |
| T-ID-02 | Upsert `(alice@example.com, W1)` and `(alice@example.com, W2)` | `count == 2`, keys `17:alice@example.com|W1` and `17:alice@example.com|W2`, both selectable. Same email in two workspaces coexists. |
| T-ID-03 | Upsert `(alice@example.com, W1)` and `(bob@example.com, W1)` | `count == 2`, distinct keys, both selectable. Different emails in same workspace coexist (catches `account_id`-only dedupe bug). |
| T-ID-04 | `email` containing `:` or `|` (synthetic string with non-standard local part) and NULL/empty `email` | Length-prefix encode/decode is exact and collision-free (`len` counts bytes, not code points, with UTF-8 multibyte email case verified); missing/empty `email` yields bare pool key `W1`. Malformed keys (`0:x@y|W`, leading zero `01:...`, truncated email, missing `|`) are rejected cleanly. |
| T-ID-05 | Legacy single-credential `cred_store["codex"]` entry (top-level `access_token`/`refresh_token`/`account_id`, no `accounts`) | Loads into equivalent single-entry view and authenticates identically; reading alone does not rewrite store file bytes. `provider_api_key(const char *config_prefix, const char *api_key_env)` return type (`const char *`) and single-key config resolution unchanged (compile-time signature check plus behavior test). |
| T-ID-06 | Pool mutations (`upsert`, `remove`, `set_active`, token refresh write) via `cred_store_update` | Atomic file replace, file mode is `0600` (`stat`), sidecar lock file used, unrelated top-level fields in `cred_store["codex"]` JSON preserved. Two concurrent child processes calling `cred_store_update` on different accounts lose zero updates. Lock is never held across account selection. |
| T-ID-07 | Layer 4 loopback auth header build after failover from `(alice, W1)` to `(bob, W1)` | Request `Authorization` is `Bearer <bob access_token>` and `chatgpt-account-id` header equals literally `"W1"` — never Bob's pool key `15:bob@example.com|W1` or any composite string. |

### 4. Bounded failover pass and exhaustion

Layer 3 (auth-source state machine) for attempt order, exclusion, error accounting, and store
non-mutation; ONE Layer 4 loopback/`FakeCodex` scenario for end-to-end resend count and headers.
Do not repeat the full status matrix over HTTP.

| ID | Pool setup and scripted provider responses | Expected output |
| --- | --- | --- |
| T-FO-01 | Pool A, B, C (all enabled); all three return 429 + `H: workspace_owner_usage_limit_reached`; start on A | Credentials attempted in order A, B, C — each AT MOST ONCE. Zero token-refresh calls before/between switches (`refresh_count == 0` for this pass). Exactly ONE terminal summary error naming route `codex` and stating all pool credentials are quota-exhausted or unavailable. Never an A -> B -> A fourth attempt. Store `active_account_id` on disk after run still equals A's key; store file byte-identical to pre-run. |
| T-FO-02 | Pool A, B, C; A returns eligible marker 429, B succeeds (200 SSE complete), C never hit | Credentials touched: A once then B once. Follow-up subrequest of same turn goes straight to B (no retry of A first, no C request). `provider_take_notice` drain yields `codex: switched to account <B label>` ONCE; second immediate drain returns NULL. Store `active_account_id` on disk still A. |
| T-FO-03 | Pool A, B, C; A returns 429 `rate_limit_reached` (and separately bare 429 body `rate limited`), then A serves on transport retry | ZERO switches, ZERO switch notices, pool active unchanged. Only bounded same-account transport retry per `src/transport/retry.c` runs. Repeat once each at Layer 3 for 408, 500, 503, and mid-stream SSE drop (`died_midstream = 1`) — all ZERO switches. |
| T-FO-04 | Pool A, B; A returns 401, then token refresh fails with `invalid_grant` | `recover` path only on A: same-account refresh attempted per recover guard, NEVER selects B via failover, no switch notice. Pool entry A marked disabled in memory; store `active_account_id` unchanged. Also test plain 401/403 with successful refresh: stays on A, zero pool switches. |

### 5. Strategy, config precedence, and RR cadence

Layer 3 (pool/auth source cursor math and strategy resolution) + Layer 1 config validation
(`tests/test_config.c`) + `agent_loop` hook unit test (`tests/test_agent_loop.c`).

| ID | Setup | Expected output |
| --- | --- | --- |
| T-RR-01 | Pool configured, neither global nor provider `accounts.strategy` set | Resolved strategy is `failover`. Repeated subrequests and turn boundaries do not cycle credentials in absence of an eligible quota 429. |
| T-RR-02 | Global `accounts.strategy = "round-robin"`; provider key unset (`config_json_node` returns NULL) | Route resolves `round-robin`. Also set env `HAX_ACCOUNTS_STRATEGY=round-robin` with config value unset and confirm global env tier applies. |
| T-RR-03 | Global `accounts.strategy = "round-robin"`, `providers.codex.accounts.strategy = "failover"`, `providers.other.accounts.strategy = "round-robin"` (resolved on `other` pool route) | `codex` route resolves `failover` (provider override wins); `other` route resolves `round-robin`. Each lookup is scoped to its own resolved `providers.<id>` block and never mutates global default. |
| T-RR-04 | Two-route isolation in one process: `opencode-zen` and `opencode-go` pools both with `round-robin` and two keys each, sharing `OPENCODE_API_KEY` env base | Separate `accounts` pools per route provider ID, separate store `active_account_id` values, independent RR cursors and failover marks. Advancing or failing over on `opencode-zen` never moves `opencode-go` cursor or active credential, and `base_url` stays `https://opencode.ai/zen/v1` vs `https://opencode.ai/zen/go/v1` respectively. |
| T-RR-05 | Explicitly set invalid strings: `accounts.strategy = "random"` and `providers.codex.accounts.strategy = "failover-now"` or `""` (explicit empty string) | Resolution fails validation with a clear error containing offending key name, bad value, and both allowed values `failover` and `round-robin`. Unset (`config_json_node` NULL) is the ONLY case falling back (provider unset -> global -> default `failover`). Never silently coerces `""` to failover. |
| T-RR-06 | `round-robin` on pool [A, B, C]; turn 1 runs 3 tool round-trips and 4 model requests including one same-account 500 transport retry | `begin_user_turn` invoked once for turn 1; every model request and retry of turn 1 uses ONE credential (A, cursor start). Same-account 500 transport retry hits A and never advances RR cursor. |
| T-RR-07 | User turns 2 and 3, plus an internal continuation call with `params->continued != 0` | Turn 2 uses B on every request, turn 3 uses C. `agent_loop_run` calls `provider_begin_user_turn` 0 times when `params->continued != 0` and exactly 1 time when `params->continued == 0`. |
| T-RR-08 | Hard pin B set in `round-robin` pool [A, B, C], then user turn starts; later `/accounts unpin` | Hard pin wins: turn uses B regardless of cursor. After `unpin` (`pin_explicit = 0`), next top-level user turn resumes RR movement over enabled entries. |
| T-RR-09 | Two separate processes (`hax -p` child process or fork+exec test child sharing XDG state dir) on same route | Process 2 starts with its own fresh process-local cursor independent of process 1's in-memory cursor. Test explicitly ALLOWS both processes to select account A concurrently and asserts valid serialized store state — never asserts distinct cross-process assignment. |

### 6. Pinning, resume, session metadata, and D3/D4

Layer 3 for state transitions, `account_pin` vs `auth` separation, and notice queue contents;
`tests/test_agent_core.c` + `tests/test_session.c` for resume wiring and v1 session persistence;
ONE Layer 5 REPL resume smoke for visible notice rendering (not duplicating state assertions).
`account_pin` is inspected via `provider_account_id(provider)`; live serving credential via
`Authorization` header token and raw `auth` `account_id` in unit harness.

| ID | Scenario | Expected output |
| --- | --- | --- |
| T-RS-01 | `/accounts pin B` on pool [A, B]; B returns eligible marker 429 (`workspace_owner_usage_limit_reached`) | Hard pin honored: every POST goes to B's `Authorization` token and B's raw `chatgpt-account-id`; account NEVER changes; ZERO switch notices. Do NOT pin exact transport-retry count for 429 here (owned by `src/transport/retry.c` / `tests/transport/test_retry.c`); assert `accounts_seen` set == `{B}`. Hard-pin flag is in memory only. |
| T-RS-02 | Pin B in process 1; exit cleanly; start process 2 with same store (no `/accounts pin` in process 2) | Process 2 starts with `pin_explicit == 0` (no hard pin). Store `active_account_id` on disk was never rewritten by pinning. |
| T-RS-03 | Store default `active_account_id` = A. Save session with `account` = B's composite key `15:bob@example.com\|W1`. Resume via `agent_session_prepare_resumed`. | Returns `0`. Starts on exact `(bob@example.com, W1)` credential (`Authorization` = B's token), NOT store default A; `pin_explicit == 0`. `provider_account_id(provider)` == `"15:bob@example.com\|W1"`, staged session meta `account` == same key, zero mismatch/switch notices. |
| T-RS-04 | Continue T-RS-03: resumed preferred B gets eligible marker 429 on first turn, switches to C (pool [B, A, C] or [A, B, C] with deterministic next order), serves turn | Starts on B, fails over ONCE to next non-exhausted enabled account with exactly ONE switch notice (`codex: switched to account <target label>`). After appending items and running meta writes, session log `account` STILL equals ORIGINAL `"15:bob@example.com\|W1"` (D4) and `provider_account_id()` still returns it. Store `active_account_id` on disk unchanged. Simulated restart + second resume starts from B again as preferred. |
| T-RS-05 | After T-RS-04 failover, run `/accounts pin A` (explicit user selection), then `/accounts unpin` | Explicit user pin updates `account_pin` and staged session meta `account` becomes A's pool key on next write (`pin_explicit = 1`). `unpin` clears `pin_explicit` (`0`), sets `account_pin` to currently serving pool key, updates session meta to that key, and emits `codex unpinned` (not switch notice). Contrast with T-RS-04 where failover alone changed none of them. |
| T-RS-06 | Legacy session `account` = bare `"W1"`, pool has ONLY `(alice@example.com, W1)` on W1 (store default = B on another workspace) | Returns `0`; preferred resolves to `(alice, W1)` (its `Authorization` serves); `pin_explicit == 0`; `provider_account_id()` and next session meta `account` equal Alice's canonical pool key `17:alice@example.com\|W1`; ZERO mismatch or switch notices. |
| T-RS-07 | Legacy session `account` = bare `"W1"`, pool has BOTH `(alice, W1)` and `(bob, W1)`; store `active_account_id` = bob's pool key | Picks store default among matches: preferred `(bob, W1)`, `pin_explicit == 0`, `provider_account_id()` = Bob's pool key. Queues ONE notice containing prefix `codex: session account unavailable` and Bob's label; ZERO notices contain `switched to account`, and notice is NOT `CODEX_ACCOUNT_CHANGED`. Sub-case: store default outside W1 -> picks first enabled W1 match (`alice`) with same mismatch notice family. |
| T-RS-08 | D3 missing preferred: session `account` = `"16:gone@example.com\|W1"` (removed from pool), pool has A on `W1` and B on `W2` (neither has `gone@example.com`), store default = A | Returns `0` (resume continues, does NOT fail closed and does NOT hard-pin). Starts on route default A; `provider_account_id()` and next session meta `account` equal A's pool key `F` (never `recorded->account`). Notice queue has ONE mismatch notice containing `codex: session account unavailable` and A's label; ZERO switch notices; string does NOT equal `CODEX_ACCOUNT_CHANGED`. |
| T-RS-09 | D3 transient refresh failure: preferred B IS in pool with expired `access_token`; fake token endpoint returns HTTP 503 on refresh (sub-cases: connection timeout / refused), later recovers to 200 | `set_preferred` returns `PROVIDER_PREFERRED_UNAVAILABLE` and `agent_session_prepare_resumed` returns `-1` BEFORE `session_log_resume`. Does NOT switch to A or store default (A's `Authorization` never adopted), emits NO mismatch notice and NO switch notice. Caller surfaces exact formatted error `"cannot resume saved account %s: temporarily unavailable — retry resume later"` with `%s` = saved `account` string (assert prefix `cannot resume saved account`, substring `temporarily unavailable`, and `%s` equality). Later resume once endpoint returns 200 returns `0` and serves on B with `provider_account_id()` = B's original composite key. Also verify `invalid_grant` (permanent) on B takes D3 MISSING fallback (A + mismatch notice), NOT `-1`. |
| T-RS-10 | Session format v1 round-trip (`tests/test_session.c`) | `SESSION_FORMAT_VERSION` == `1`. Composite key containing digits, `:`, `@`, `.`, and `\|` round-trips byte-identically through header and `selection` record `account` field. Legacy NULL / absent `account` still loads as NULL without error. |

### 7. Commands, logout, and usage (UI-only and store-level)

Layer 2 pure parser / store-transaction tests (`tests/providers/test_codex_accounts.c`,
`tests/providers/test_codex_login.c`, `tests/commands/test_login.c`) and Layer 5 tmux smoke for UX.
Do not re-assert classifier outcomes in command tests.

| ID | Layer | Scenario | Expected output |
| --- | --- | --- | --- |
| T-CM-01 | Layer 2 (`codex_accounts_parse_command` in `test_codex_accounts.c`) | Parse `""`, `"list"`, `"add"`, `"remove X"`, `"pin X"`, `"unpin"`, `"frobnicate"`, `"remove"`, `"pin"`; plus `codex_accounts_resolve_target` for ambiguous `W1` (matches Alice and Bob on W1) | Exact action enums (`LIST`, `ADD`, `REMOVE`, `PIN`, `UNPIN`). Exact `error_out` strings: remove missing -> exact string `"/accounts remove needs an account — see /accounts list"`; pin missing -> `"/accounts pin needs an account — see /accounts list"`; unknown verb -> contains `"unknown /accounts action 'frobnicate'"` and lists `unpin`. Ambiguous `W1` resolution fails with error listing both pool keys `17:alice@example.com\|W1` and `15:bob@example.com\|W1`; store unchanged. |
| T-CM-02 | Layer 5 (`tests/e2e/test_repl_accounts_codex.py`, tmux) | Preseed pool A (`a@example.com`, ws `a`) and B (`b@example.com`, ws `b`); run `/accounts list`, `/accounts pin b`, `/accounts unpin`, `/accounts remove a`, `/accounts list` | List renders `<email> (<ws>)` prefix plus markers: `a@example.com (a) — active — current` (before switch) and ` — pinned` after pinning B. Pin confirmation contains `codex pinned to account b@example.com`; unpin shows `codex unpinned`; remove shows `removed codex account ...`. Second list omits `a@example.com` and still shows `b@example.com (b)`; B's credential remains in `auth.json` on disk. |
| T-CM-03 | Layer 2 (`test_codex_login.c`) | `install_login_entry` for second Codex login `(bob@example.com, W1)` when `(alice@example.com, W1)` already in pool; then re-login Alice with new tokens | After Bob: `accounts` array count == 2 with keys `17:alice@example.com\|W1` and `15:bob@example.com\|W1`; Alice's tokens NOT overwritten. After Alice re-login: count STILL 2, Alice's tokens updated in place. |
| T-CM-04 | Layer 2 (`test_codex_login.c`, `tests/commands/test_login.c`) | Pool of 3 on disk A (active), B, C. Run `codex_logout_run()` (no args). Repeat on legacy single-credential entry. | Pool store keeps B and C intact with their tokens; A removed; `active_account_id` reassigned to B or C (never A). Best-effort revocation failure (offline fake) does NOT fail local logout. Legacy single-credential entry removes the entry cleanly (returns 1 / removed) and leaves store entry absent as before. |
| T-CM-05 | Layer 2 (`codex_logout_parse_args` in `test_codex_login.c` / `test_login.c`) + ONE Layer 5 REPL smoke | `codex_logout_parse_args` on `"--all"`, `"codex --all"`, `"--all codex"`, `"--bogus"`, `"codex extra"`; Layer 5 sends `/logout --all` then `/logout codex --all` | Layer 2: all `--all` forms return `-1` with exact string `"--all is not supported by /logout; use /accounts remove <account> to remove a specific account"`. `"--bogus"` returns `-1` with `"unknown /logout flag '--bogus'"` (no `use --all` hint). `"codex"` returns `0` with `provider_out == "codex"`. Layer 5 REPL: `ui_error` output shows `--all is not supported` and `/accounts remove`, `auth.json` bytes byte-identical before/after (all 3 pool credentials intact), and prompt `❯` reappears (REPL stays alive). |
| T-CM-06 | Layer 5 / existing `e2e/codex_failover` usage tests (`tests/e2e/test_codex_failover.py:106` `test_usage_labels_codex_account` and `:123` `test_usage_falls_back_to_account_id`) | Pool A (active, email known) and B; run `/usage` or `--usage` once at chosen level; and case without email | Output contains active account A's label (`a@example.com`, or raw `account_id` fallback when no email) and A's usage numbers. Output does NOT contain B's email, B's label, or any all-accounts section. Help/usage surfaces offer no all-accounts flag. Assert once at the existing e2e level — do not duplicate in both tmux and unit. |

### 8. Route and request invariance across failover (Layer 4 loopback)

Use `tests/loopback.h` (or `FakeCodex` recording method, path, headers, and raw body bytes) with a
pool of A and B. A returns 429 + `x-codex-rate-limit-reached-type:
workspace_owner_usage_limit_reached`; B returns a normal 200 SSE stream. Compare A's first request
with B's successful request in ONE end-to-end scenario (not repeated per classifier row).

Assert on every failover attempt:

- Method (`POST`), scheme/host/port, and request path (`base_url` path + endpoint suffix) are
  identical on A and B — same configured `base_url`, never another provider block or URL.
- Request body: `stream_retry` resends `request.body` unchanged. Assert byte-for-byte body equality
  (and field equality on `model`, `instructions`, `input`, `tools`, `tool_choice`, `reasoning`,
  `stream`): model ID, tool definitions, and messages are identical before and after switch.
- Headers that MAY change: ONLY `Authorization` (A's token -> B's token) and `chatgpt-account-id`
  (A's raw workspace `account_id` -> B's raw workspace `account_id`). For same-workspace pool
  A/B sharing `account_id = "W1"`, `chatgpt-account-id` stays `"W1"` on both while `Authorization`
  changes to B's token (proves header uses raw workspace id of active credential, never pool key).
- Headers that must NOT change: `session-id` / `x-client-request-id` (bound to context `session_id`,
  not account), `OpenAI-Beta`, `originator`, `content-type`, and static dialect headers.
- In-process route identity before and after failover: `provider` pointer, `provider->id`
  (`"codex"` or the route's `providers.<id>` id), configured `base_url` string, and
  `provider->model` are unchanged. A quota 429 on a custom pool `providers.p1` (disabled marker
  map) never contacts `openai`'s `base_url` or resolves another `providers.<id>` block.

## Mapping to test files and HAX test runner

`tests/meson.build` derives each unit test name via `fs.stem(src).substring(5)` (drops leading
`test_` from file stem). Example: `tests/commands/test_login.c` -> **`commands/login`** (NOT
`commands/test_login`), and `tests/providers/test_codex_accounts.c` -> `providers/codex_accounts`.
All paths below are existing files in `test_sources` or `e2e_scenarios` unless explicitly marked
conditional NEW; verify `tests/meson.build` before adding any new entry.

| Test file | Meson / `check.py` test name | Owns (matrix IDs) |
| --- | --- | --- |
| `tests/providers/test_codex_auth.c` | `providers/codex_auth` | Pure Codex classifier table T-CL-01..17; Layer 3 failover pass exclusion, `quota_exhausted` marks, exhaustion summary, pin vs preferred separation, `set_preferred` result mapping and D3/D4 `account_pin` vs live auth behavior (T-FO-01..04, T-RS-01/03..09 unit half); notice text equality and once-only drain (`codex: switched to account ...` vs mismatch vs `CODEX_ACCOUNT_CHANGED`). |
| `tests/providers/test_codex_accounts.c` | `providers/codex_accounts` | Pool key encode/decode, fallback, multi-user/multi-workspace coexistence and upsert (T-ID-01..04); legacy pool view (T-ID-05 unit half); strategy resolution/override and pure validation helper (T-RR-03/05 strategy half); `codex_accounts_parse_command` and `codex_accounts_resolve_target` (T-CM-01). Update `test_pool_multi_and_next`, `test_entry_upsert_remove_active`, `test_rotation_strategy_selection`. |
| `tests/providers/test_codex_login.c` | `providers/codex_login` | `install_login_entry` upsert preserving siblings (T-CM-03); `codex_logout_run(void)` active-only removal and `active_account_id` promotion (T-CM-04 unit half); `codex_logout_parse_args` exact errors (T-CM-05 Layer 2 half); permanent (`invalid_grant`) vs transient refresh outcome mapping used by D3 resume. |
| `tests/commands/test_login.c` | `commands/login` | Rewrite `test_logout_active_vs_all`: active-only logout preserves siblings and `/logout --all` path never reaches a wipe (asserts `codex_logout_run()` active-only contract plus `codex_logout_parse_args` `--all` rejection leaving temp store unchanged). |
| `tests/transport/test_http.c` | `transport/http` | Header capture in `http_sse_post` via loopback: exact marker value, mixed-case header name, surrounding OWS trimmed, missing header -> `""`, >63-byte value -> `""` (never truncated into a valid marker), and `Retry-After` + non-2xx `error_body` still captured unchanged. |
| `tests/providers/test_stream_retry.c` | `providers/stream_retry` | `failover` callback receives populated `struct http_quota_evidence` (`status`, `died_midstream`, `rate_limit_marker`, `error_body` readable during callback); `recover` still runs before `failover` and 429 never invokes `recover`; `request.body` resent unchanged; terminal error emitted once when `failover` returns 0. |
| `tests/providers/test_http_provider.c` | `providers/http_provider` | `http_auth_ops` bridge forwards evidence to `failover`, plus `set_preferred` and `begin_user_turn` forwarding (and default `PROVIDER_PREFERRED_OK` when hooks NULL); headers rebuilt per attempt from live auth while `body` and endpoint stay fixed; generic `api_key_pool_env` key pool tests T-KP-01..03 (env parsing, availability reason, RR/failover/pin/preferred, `failover`/`recover` returning 0, loopback `x-api-key` vs `Bearer` headers, `trace_register_secret` redaction). |
| `tests/test_cred_store.c` | `cred_store` | `cred_store_update` mode 0600, atomic replace, unrelated fields preserved, concurrent multi-process updates without lost writes (T-ID-06). |
| `tests/test_config.c` | `config` | `accounts.strategy` default `failover` and choices `failover\|round-robin`; unset vs explicitly set detection (`config_json_node`/`config_source`) and `config_value_valid` rejection of bad values (T-RR-01/02/05 config half); `api_key_pool_env` registered in `PROVIDER_FIELDS` as unpinned scalar string (T-KP-01 config-field half). |
| `tests/test_session.c` | `session` | Session format v1 nullable `account` round-trip for composite pool keys, legacy bare `account_id`, and NULL (T-RS-10). |
| `tests/test_agent_core.c` | `agent_core` | `agent_session_prepare_resumed` calls `provider_set_preferred_account` (recorded on fake `struct provider` vtable) and NEVER `provider_pin_account`; `OK` and `MISSING` return `0` and run `session_log_resume` + staged meta with `provider_account_id(provider)`; `UNAVAILABLE` returns `-1` before `session_log_resume`; fake provider changing its live account without changing `provider_account_id()` leaves staged meta at original binding (D4); update existing non-pool mock calls for `int` return. |
| `tests/test_agent_loop.c` | `agent_loop` | `begin_user_turn` called exactly once per `agent_loop_run` when `params->continued == 0`, 0 times when `params->continued != 0`, and never between tool round-trips inside one turn (T-RR-06/07 hook half). |
| `tests/providers/test_pool_quota.c` (conditional NEW — ONLY if Engineering puts the generic route marker table in a new module; register in `test_sources` in `tests/meson.build`) | `providers/pool_quota` | Route map isolation table T-MP-01..07 at Layer 1. If route table lives in `http_provider.c` or `codex_accounts.c`, place T-MP-01..07 in `test_http_provider.c` or `test_codex_accounts.c` respectively instead — do not add a parallel target. |
| `tests/e2e/fake_codex.py` (fixture helper, not a test file) | (used by `e2e/*`) | Keep `seed_codex_pool` and `jwt_for`. Change bare 429 mode into non-rotating fixture; add modes/cases returning 429 with `x-codex-rate-limit-reached-type` = `workspace_owner_usage_limit_reached` and `workspace_member_usage_limit_reached`, and 429 `workspace_owner_credits_depleted`; per-account scripted response map so A fails and B/C succeed deterministically. Record every POST's `authorization`, `chatgpt-account-id`, path, and raw JSON body, and count token-refresh requests separately from model POSTs. |
| `tests/e2e/test_codex_failover.py` | `e2e/codex_failover` | Rewrite `test_failover_recovers_on_next_account` to marker 429: direct A -> B switch, `refresh_count == 0` before switch, one switch notice, `chatgpt-account-id` == B's raw workspace id, same path/model/body (route invariance check here). Add `test_bare_429_does_not_failover` and credits-depleted non-rotation test. Rewrite `test_resumed_session_keeps_account_on_retryable_failure` into `test_resumed_session_preferred_fails_over_on_quota_marker` with D4 session-file `account` check. Add ONE pool-exhaustion e2e (pool of 3, <=3 model attempts, one summary error, store `active_account_id` unchanged). Keep `test_usage_labels_codex_account` and `test_usage_falls_back_to_account_id`. |
| `tests/e2e/test_repl_accounts_codex.py` | `e2e/repl_accounts_codex` | Extend tmux smoke for `unpin`, ` — pinned` marker, pool-key list identity, and `/logout --all` rejection leaving REPL at prompt and store intact (T-CM-02, Layer 5 half of T-CM-05). Update existing pin smoke to use marker 429 mode so pin non-rotation is proven against an eligible failover trigger. |
| `tests/e2e/test_usage.py` | `e2e/usage` | Leave existing CLI usage coverage as is unless CLI `--usage` label behavior changes; `/usage` active-label oracle lives in `e2e/codex_failover` (T-CM-06 asserted once). |

Focused verification commands for `.2` / `.3` implementer and QA (run ONLY once `.2` code and `.3`
test changes exist — NOT run in this documentation task). `scripts/check.py test` accepts multiple
test names per invocation and runs its build step first:

- `scripts/check.py test providers/codex_accounts providers/codex_auth providers/codex_login`
- `scripts/check.py test commands/login cred_store config session`
- `scripts/check.py test transport/http providers/stream_retry providers/http_provider`
- `scripts/check.py test agent_core agent_loop`
- `scripts/check.py test e2e/codex_failover e2e/repl_accounts_codex e2e/usage`

### Mapping to `hax-hlj.2` and `hax-hlj.3` criteria

`.2` and `.3` state their criteria in their Beads `description` text rather than a structured
`acceptance_criteria` field. Each item below quotes or cites the existing requirement wording and
maps it to concrete tests above (no invented criterion IDs).

`hax-hlj.2` (implementation):

1. Multiple credentials in existing `cred_store` via shared provider-agnostic path, atomic
   `cred_store_update` writes (mode 0600, cross-process advisory lock), legacy single-credential
   entries behave unchanged, `provider_api_key()` `const char *` contract and single-key config
   unchanged, additive resolver/auth source
   -> T-ID-01..07 (`test_codex_accounts.c`, `test_cred_store.c`, loopback T-ID-07).
2. DIRECT failover on provider-classified credential-specific quota-exhaustion 429 without
   same-account refresh first; no rotation on unknown/rate-limit/shared limits, 401/403, status 0,
   408, 5xx, invalid requests, or mid-stream failure
   -> T-CL-01..17, T-MP-01..07 (pure Layer 1), T-FO-03/04 (Layer 3), and Layer 4 marker vs bare-429
   and credits-depleted tests in `tests/e2e/test_codex_failover.py` (asserted once per level).
3. Failover default inside an explicitly configured pool; round-robin opt-in, ONE credential per
   top-level user turn retained across all tool/provider subrequests; global + per-provider strategy
   precedence; process-local per-route cursor
   -> T-RR-01..09 (`test_config.c`, `test_agent_loop.c`, pool/auth tests, `opencode-zen` vs
   `opencode-go` T-RR-04).
4. Each credential tried at most once per failover pass; pool exhaustion stops with ONE summary;
   store default not mutated by failover
   -> T-FO-01..02 (Layer 3 in `test_codex_auth.c` plus one Layer 4 exhaustion check in
   `e2e/codex_failover`).
5. Explicit `/accounts pin` is a HARD PIN; resumed session starts from stored session account as
   PREFERRED and may fail over; D3 missing -> default + distinct mismatch notice, transient ->
   fail closed and later resume succeeds; D4 original session binding; session format v1
   -> T-RS-01..10 (`test_codex_auth.c`, `test_agent_core.c`, `test_session.c`, plus ONE session-file
   resume round-trip in `e2e/codex_failover`).
6. User-visible switch notice as accepted rotation oracle, distinct from mismatch notice and from
   `CODEX_ACCOUNT_CHANGED`
   -> T-FO-02, T-RS-04, T-RS-08, notice equality checks in `tests/providers/test_codex_auth.c`.
7. `/accounts` supports list/add/remove/pin with proper validation and error output (plus `unpin`)
   -> T-CM-01 (`codex_accounts_parse_command` in `tests/providers/test_codex_accounts.c`) and
   T-CM-02 (`e2e/repl_accounts_codex`).
8. D5 `/logout` active/default binding only (no pool wipe, `--all` not supported); D6 `/usage`
   active account only with label, no all-accounts flag
   -> T-CM-04..06 (`test_codex_login.c`, `tests/commands/test_login.c` (`commands/login`),
   `e2e/repl_accounts_codex`, and `test_usage_labels_codex_account` in `e2e/codex_failover`).
9. Same-route invariance (fixed provider ID/config block, `base_url`, wire dialect, model ID, body)
   and raw workspace `chatgpt-account-id` on wire
   -> Layer 4 route/request invariance in `tests/e2e/test_codex_failover.py` and T-ID-07.

`hax-hlj.3` (offline verification):

1. Mock UX smoke (user-visible UX path only — route stays put, notices/status shown), explicitly NOT
   a bare 401/429 trigger oracle -> T-CM-02 in `tests/e2e/test_repl_accounts_codex.py` (tmux).
   Notice exact-text equality stays at Layer 3 (`test_codex_auth.c`); tmux checks visibility only.
2. Unconditional offline coverage: `cred_store` schema and `cred_store_update` atomicity/0600/lock
   and preserve-rest-of-entry; legacy compatibility and unchanged `provider_api_key()`;
   `/accounts` parse/list/errors (pure parser enum plus `t_capture_stdout`/`t_strip_sgr` from
   `tests/output.h` around `ui_error`; never an exit-code oracle for `void accounts_command()`);
   switch vs `CODEX_ACCOUNT_CHANGED` notice; v1 `account` round-trip
   -> T-ID-05/06, T-CM-01, notice tests in `test_codex_auth.c`, T-RS-10 in `tests/test_session.c`.
3. Same-process two-route isolation (`opencode-zen` vs `opencode-go` sharing `OPENCODE_API_KEY`,
   or two custom IDs): separate pools/cursors, no cross-route switch -> T-RR-04 and T-MP-04.
4. Multi-process characterization: separate `hax -p` child processes have independent
   provider/auth/cursor state; shared store writes serialized without lost updates; duplicate
   concurrent selection possible (no cross-process fairness/lease)
   -> T-RR-09 (real child processes) and T-ID-06 (two concurrent `cred_store_update` writers).
5. Session metadata and D3/D4 offline guarantees -> T-RS-03..10 (Layer 3 state machine +
   `tests/test_agent_core.c` + `tests/test_session.c` + ONE session-file round-trip in
   `e2e/codex_failover`).

## Live validation handoff (`hax-hlj.4`)

Everything in this section is DEFERRED to `.4`. `.4` runs interactively together with the user on
the user's real Codex OAuth accounts and quota state — NEVER autonomously by an agent, NEVER as part
of `scripts/check.py`, and ONLY after `.2` implementation is complete and `.3` offline tests pass
on the feature branch.

Prerequisites confirmed with the user before starting `.4`:

- `.3` offline checks green on the exact build under test; no local test-only edits that relax the
  oracle; explicit user consent for which workspace(s) and member accounts may hit usage limits.
- Explicit user confirmation before triggering any limit on a shared workspace; prefer exhausting
  an isolated member/plan cap rather than shared workspace credits.

Checklist `.4` verifies on the real Codex OAuth backend:

1. Marker observation — owner/member usage cap: on HTTP 429 from exhausting the selected account's
   plan/usage limit, record status, exact `x-codex-rate-limit-reached-type` value (if present:
   `workspace_owner_usage_limit_reached` or `workspace_member_usage_limit_reached`), and parsed
   `error.code` / `error.type` / `error.message`. Record explicitly that this is live-backend
   observation, separate from the earlier openai/codex client-source evidence.
2. Scope separation — shared credit depletion vs member cap vs normal rate limit:
   - When shared workspace credits are depleted (`workspace_owner_credits_depleted` or
     `workspace_member_credits_depleted`), HAX does NOT rotate pool accounts.
   - On normal rate limit or slow-down (`rate_limit_reached`, other non-allow-listed header, or
     missing header on 429), HAX does NOT rotate accounts (bounded same-account retry or terminal
     rate-limit error per `src/transport/retry.c`).
3. Direct-switch behavior on eligible marker: an allow-listed 429 on account A switches directly
   to another pool credential WITHOUT a same-account OAuth refresh first (verify via auth-store
   refresh-token/timestamp state or a user-approved local proxy trace that no token-endpoint
   refresh preceded the switch).
4. Header and route integrity during live switch: attempts carry the serving credential's Bearer
   token and raw workspace `chatgpt-account-id` (never composite key); `base_url`, path, model ID,
   and request body are unchanged; `session-id` affinity stays bound to the session; a multi-user
   pool session sharing one `account_id` resumes on its exact saved `(email, account_id)` binding.
5. Notices, pin, and binding affinity: switch notice `codex: switched to account <label>` appears
   once per real switch and never on hard pin (hard pin fails on pinned account at quota
   exhaustion). D3 resume with a removed pool credential shows the mismatch notice; D3 forced
   transient token failure fails closed with the specified error and succeeds on later resume.
   Store `active_account_id` stays unchanged after failover; `/logout` preserves sibling pool
   accounts; `/usage` reports active label only.
6. Round-robin per turn on live backend: with `round-robin` configured for the route, one top-level
   user turn with tool calls stays on one account and the next top-level user turn advances.
7. Policy feedback rule (explicit): `.4` may FLIP a Codex marker OFF. If live evidence shows
   `workspace_owner_usage_limit_reached` or `workspace_member_usage_limit_reached` is shared across
   all users of a workspace rather than specific to the requesting credential/member scope (or
   otherwise fails credential-scope attribution), remove/disable that marker from the enabled
   allow-list (code/policy update + offline classifier vector changed to NO) and report the
   evidence to the user before continuing. Likewise `openai`'s `api_key_spend_limit_exceeded`
   stays DISABLED unless separately verified (independent of Codex OAuth `.4`) as a
   credential-scoped 429 and explicitly approved by the user in a follow-up policy change.
