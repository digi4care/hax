# Provider-account rotation: offline test specification

Status: this file is the test specification and oracle set. It began as the v1 oracle for
`hax-hlj.3` (closed; offline suites ran green on commit `c592f6a`), was hardened by `hax-hlj.8`
(closed; non-destructive retention of pool accounts on refresh rejection and `needs_relogin`
pin handling) and `hax-hlj.9` (closed; per-route `/accounts` dispatch so non-Codex routes never
invoke `codex_login_run()`), and extended by `hax-hlj.10` (closed; reusable account pools
instantiated independently per provider route) and `hax-hlj.11` (closed; lifecycle and
pluggability hardening). `hax-hlj.4` (live validation) is also closed. QA authors and runs tests;
Engineering writes production fixes; QA never weakens tests to pass. Checks listed below are
specified oracles, not claims that they have all been run or re-run against the current tree.

## Coverage overview

These tests verify account pools on individual provider routes — shipped built-in providers (such
as `codex`, `openai`, and `anthropic`) and custom JSON-defined `providers.<id>` routes. Every
configured pool belongs to one resolved route and draws from its configured source: Codex OAuth
`cred_store` accounts (with OAuth login and refresh), environment-named static keys in
`api_key_pool_env`, or static token slots in `cred_store` via `accounts.storage = "cred_store"`.
Pools are opt-in: non-Codex built-ins get a pool when configured with `api_key_pool_env` or
`accounts.storage = "cred_store"`, and custom `providers.<id>` routes use `api_key_pool_env` or
`accounts.storage = "cred_store"`. OAuth login and refresh are Codex-only; custom store pools hold
static token slots. The shared engine in `src/providers/account_pool.c` is instantiated with a
separate `pool_state` per adapter instance and per resolved route.

Test layering is precise about where parameterization runs. `tests/providers/test_pool_model.c`
parameterizes three adapter instantiations — Codex OAuth (`codex_auth`), custom env-key pool
(`key_pool`), and custom store pool (`store_pool`) — driving one independent model against each
adapter's route-local state. Built-in `openai` and `anthropic` key-pool scenarios and other route
scenarios run in separate e2e tests (such as `tests/e2e/test_cross_vendor_pools.py`,
`tests/e2e/test_pool_cross_layer.py`, and `tests/e2e/test_codex_pool_add_routing.py`), not as one
identical scenario executed against every adapter.

Within a route, coverage checks `accounts.strategy` precedence and validation: global default
`failover` with per-route `providers.<id>.accounts.strategy` override. `failover` keeps the
selected account until explicit user selection, preferred-resume rules, or eligible
route-specific quota failover, and `round-robin` advances once per top-level user turn while
holding that account across tool calls, model round-trips, and transport retries. Route-specific
quota classifiers qualify only configured credential-scoped markers: on key and store pools quota
failover requires explicit `accounts.quota_failover=true` plus a valid classifier source (named
profile or typed allow-list), defaults to disabled (fail-closed), and is blocked by a hard pin.
Suites also cover hard pinning, preferred resume bindings (D3/D4), non-destructive refresh and
retention (`needs_relogin` instead of deletion), uncapped cardinality, and exact notices.

Route and request invariance is asserted positively at each scenario's own scope, matching the
implementation where endpoint and `request.body` are built once per `http_provider` stream call
and headers are rebuilt per retry attempt: an account switch changes only credential-bound auth
headers (`Authorization` and `chatgpt-account-id` on Codex OAuth, or `x-api-key` /
`Authorization: Bearer` on key/store pools). The invariance checks vary by test:

- Codex OAuth failover (Section 8 loopback and `tests/e2e/test_codex_failover.py`) asserts request
  path/method/`base_url`, byte-for-byte request body, and session/dialect headers (`session-id` /
  `x-client-request-id`, `OpenAI-Beta`, `originator`, `content-type`) unchanged while
  `Authorization` (and `chatgpt-account-id` across workspaces) follow the serving account.
- Built-in `openai` and `anthropic` key-pool e2e
  (`test_builtin_openai_anthropic_pool_wire_headers_under_pin` in
  `tests/e2e/test_cross_vendor_pools.py`) asserts request path, wire dialect, and model ID
  unchanged across pin selection, with the expected auth header (`x-api-key` or `Authorization`)
  carrying the selected key.
- Custom key-pool round-robin and failover e2e (`tests/e2e/test_pool_cross_layer.py` and custom
  route round-robin checks in `tests/e2e/test_cross_vendor_pools.py`) asserts request path and
  model ID unchanged across round-robin turns and mid-turn quota failover.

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
6. Live E2E protocol (`hax-hlj.4`, closed): real Codex OAuth backend protocol record, coordinated
   interactively with the user; listed oracles here are specifications, not execution claims.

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

### 2. Other-route quota policy and map isolation (fail-closed by default)

Two layers are asserted separately:

1. Pure Codex route-table lookup `codex_route_quota_failover_enabled(route_id)`, keyed by exact
   resolved route provider ID (never by wire dialect): returns `1` for `"codex"` and `0` for every
   non-`codex` route ID and `NULL` (`test_codex_auth.c` unit assertions).
2. Key/store pool `ops->failover` policy (`resolve_quota_policy` + `quota_policy_match` +
   `pool_quota_failover_step`): fail-closed by default (`accounts.quota_failover` unset or `false`,
   or no valid classifier source -> policy `enabled = 0` and `ops->failover` returns `0`), while
   explicit `accounts.quota_failover=true` plus a valid configured source (`accounts.classifier`
   or typed allow-list) enables that route's configured matches. A custom route never implicitly
   inherits Codex's marker table or another route's codes/classifier.

| ID | Resolved route ID | Route config precondition | Evidence | Expected quota failover |
| --- | --- | --- | --- | --- |
| T-MP-01 | `openai` | Key pool with `accounts.quota_failover` unset (default) or `false` | 429, body `{"error":{"code":"api_key_spend_limit_exceeded"}}` | NO (`ops->failover` returns `0`; default fail-closed because `api_key_spend_limit_exceeded` is not configured). Pure route-table lookup `codex_route_quota_failover_enabled("openai")` also returns `0`. Opt-in counterpart: T-MP-08 (with `accounts.quota_failover=true` and `accounts.quota_error_codes="api_key_spend_limit_exceeded"` and no hard pin, YES — `ops->failover` returns `1`) |
| T-MP-02 | `openai` | Key pool with `accounts.quota_failover` unset or `false` | 429, body codes `insufficient_quota`, `credit_balance_exhausted`, `organization_spend_limit_exceeded`, `project_spend_limit_exceeded`, `organization_usage_limit_exceeded` (each) | NO for every code (`ops->failover` returns `0` under default fail-closed config). Opt-in counterpart: with `accounts.quota_failover=true` and that exact code explicitly listed in this route's `accounts.quota_error_codes` (no hard pin), HTTP 429 with that code returns YES (`ops->failover` returns `1`); unlisted codes still return NO |
| T-MP-03 | `openai` | Key pool with `accounts.quota_failover` unset/false and no explicit header/classifier opt-in for this marker | 429 + `H: workspace_owner_usage_limit_reached` (on Codex header name) | NO (header marker not configured for this route and never implicitly borrowed from Codex; `ops->failover` returns `0`). Opt-in counterpart: T-MP-09 (explicit `accounts.quota_header` + `accounts.quota_markers` allow-list with `quota_failover=true` and no hard pin -> YES on matching header marker) |
| T-MP-04 | custom `my-openai` (`providers.my-openai`, `openai-compatible` dialect) | Custom key pool with `accounts.quota_failover` unset/false and no `classifier`, `quota_header`/`quota_markers`, or `quota_error_codes` configured | 429 with body `api_key_spend_limit_exceeded` or `insufficient_quota`, or `H: workspace_owner_usage_limit_reached` (each) | NO — custom route never implicitly borrows OpenAI or Codex markers/codes (`ops->failover` returns `0` for each). Opt-in counterpart: T-MP-11 (`my-openai` with its own `accounts.quota_failover=true` and `accounts.quota_error_codes` containing `api_key_spend_limit_exceeded` -> YES on that code while `other-openai` and `openai` stay NO) |
| T-MP-05 | custom `my-anthropic` (`anthropic-compatible` dialect) | Custom key pool with `accounts.quota_failover` unset/false and no matching allow-list configured | 429 with body code `enforced_spend_limit_reached` or `rate_limit_error` | NO (`ops->failover` returns `0` by default). Opt-in counterpart: on `my-anthropic` with `accounts.quota_failover=true` and its own matching `accounts.quota_error_codes` (or `quota_header` + `quota_markers`) configured and no hard pin, 429 with that exact configured code/marker -> YES (`ops->failover` returns `1`); unconfigured codes still return NO |
| T-MP-06 | `anthropic`, `gemini`, `deepseek`, `openrouter`, `opencode-zen`, `opencode-go` (each) | Each route's key pool configured with `accounts.quota_failover` unset/false | 429 with generic quota/rate-limit codes; OpenRouter HTTP 402 `openrouter_key_limit` (each) | NO (`ops->failover` returns `0` by default; pool quota match also requires `status == 429` and `!died_midstream`, so HTTP 402 never qualifies). Opt-in counterpart: on a route's key pool with `accounts.quota_failover=true` plus matching `accounts.quota_error_codes` or `quota_header` + `quota_markers` and no hard pin, HTTP 429 matching that source -> YES (`1`); HTTP 402 `openrouter_key_limit` remains NO (`0`) even when its code is listed because status != 429 |
| T-MP-07 | `llamacpp`, `ollama`, `mock` (each) | Local/mock routes with no pool configured (or `accounts.quota_failover` unset/false) | any status / error body | NO (N/A — local/mock routes have no provider quota pool and no opt-in provider quota failover) |
| T-MP-08 | `openai` | Key pool with `accounts.quota_failover=true` and `accounts.quota_error_codes="api_key_spend_limit_exceeded"`, no hard pin; control without `quota_failover=true` | 429 `{"error":{"code":"api_key_spend_limit_exceeded"}}` vs 429 unlisted `insufficient_quota` | Configured code with opt-in + no pin: YES — `ops->failover` returns `1`, switches once to next non-exhausted key, leaves other routes untouched. Unlisted code or control lacking `quota_failover=true`: NO (`0`) |
| T-MP-09 | `openai` | Key pool with `accounts.quota_failover=true` and explicit `accounts.quota_header` + `accounts.quota_markers` allow-list (e.g. header `x-codex-rate-limit-reached-type`, marker `workspace_owner_usage_limit_reached`), no hard pin; control with unknown `accounts.classifier` name set alongside it | 429 with matching configured header marker vs 429 with unlisted/missing header marker | Without the unknown-classifier control, matching marker: YES (`ops->failover` returns `1`, switches once). Unlisted/missing marker: NO (`0`). With unknown `accounts.classifier` name present: NO (`0` — unknown profile disables quota failover and warns) |
| T-MP-10 | `openai` env-key pool and a custom `accounts.storage="cred_store"` store pool, each with `quota_failover=true` and a valid matching code/marker source | Hard pin set (`/accounts pin` on pool member) vs after `/accounts unpin` on a fresh non-exhausted candidate | Eligible configured 429 evidence on both runs | Hard pin set: NO (`ops->failover` returns `0`, serving account unchanged, no switch notice). After unpin control: YES (`ops->failover` returns `1`, switches in-memory only; `cred_store` `active_account_id` default is not mutated by failover) |
| T-MP-11 | Custom `my-openai` vs custom `other-openai` (same `base_url` and `api_key_env`, distinct route IDs) and `openai` | `my-openai` has `accounts.quota_failover=true` and `quota_error_codes` containing `api_key_spend_limit_exceeded`; `other-openai` and `openai` have `quota_failover` unset/false | Same 429 `api_key_spend_limit_exceeded` evidence sent independently to each route's pool | Only `my-openai` switches on its own explicit config (YES); `other-openai` and `openai` return NO (`0`) — no implicit inheritance between custom routes or from another route's classifier |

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
| T-RR-04 | Two-route isolation in one process: `opencode-zen` and `opencode-go` pools both with `round-robin` and two keys each, sharing `OPENCODE_API_KEY` env base | Separate route-local selection state per route provider ID (in-memory selection for env-key pools; `cred_store` membership and `active_account_id` only on Codex/store-backed pools), independent RR cursors and failover marks. Advancing or failing over on `opencode-zen` never moves `opencode-go` cursor or active credential, and `base_url` stays `https://opencode.ai/zen/v1` vs `https://opencode.ai/zen/go/v1` respectively. |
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
  `provider->model` are unchanged. A quota 429 on a custom pool `providers.p1` (default-off
  quota policy without route opt-in) never contacts `openai`'s `base_url` or resolves another
  `providers.<id>` block.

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
| `tests/providers/test_codex_auth.c` (existing) and `tests/providers/test_http_provider.c` | `providers/codex_auth` and `providers/http_provider` | T-MP-01..07 route-table isolation assertions (`codex_route_quota_failover_enabled` for non-Codex IDs in `test_codex_auth.c`) and Section 2 default-off `resolve_quota_policy`/`ops->failover` assertions in `test_http_provider.c`, plus T-MP-08..11 opt-in code/marker matches, unknown-classifier fail-closed control, hard-pin blocking, and custom route isolation in `test_http_provider.c` (pool state-machine opt-in cases also run in `test_pool_model.c`). |
| `tests/providers/test_pool_model.c` (shipped in `tests/meson.build`) | `providers/pool_model` | Parameterized model-based state machine and contract suite (`ADAPTER_CODEX`, `ADAPTER_KEY_POOL`, `ADAPTER_STORE_POOL`) driving one independent model against `codex_auth`, custom `key_pool`, and custom `store_pool` via public `http_auth_ops` vtables (T-PLG-01/02/03 families: pins, preferred bindings, RR turns, bounded failover with opt-in `codex-workspace-usage` classifier, hard-pin non-rotation, notice once-only semantics, non-mutation of store default by failover). |
| `tests/e2e/test_cross_vendor_pools.py` (shipped e2e target) | `e2e/cross_vendor_pools` | Separate per-route e2e scenarios for built-in `openai` and `anthropic` key pools via TLS+CONNECT proxy (including `test_builtin_openai_anthropic_pool_wire_headers_under_pin`: path, dialect, and model unchanged across pin switch) and custom route pools, plus cross-route pool isolation. Owns the custom store lifecycle `/accounts add` guidance E2E in `test_store_pool_lifecycle_and_transactions` at the initial add case and the after-empty-pool case (asserting the exact route-named two-line `cred_store`/`auth.json` guidance for `test-vendor` and never running OAuth). |
| `tests/e2e/test_pool_cross_layer.py` (shipped e2e target) | `e2e/pool_cross_layer` | Separate custom `api_key_pool_env` round-robin and failover e2e checks asserting request path and model ID unchanged across rotation turns and quota failover switches. |
| `tests/commands/test_accounts.c` (existing) | `commands/accounts` | T-PLG-04 unit-level `/accounts add` output-string assertions: `ACCOUNTS_POOL_STORE` checks the exact route-specific two-line `cred_store`/`auth.json` guidance string for `storepool` (which excludes `api_key_pool_env`), and `ACCOUNTS_POOL_ENV` checks the exact `api_key_pool_env` guidance string for `envpool`. |
| `tests/e2e/test_codex_pool_add_routing.py` (shipped e2e target) | `e2e/codex_pool_add_routing` | R5 / T-ADD-01 real `FakeCodex` OAuth login 1 -> 2 -> 3, single remove -> 2, and restart persistence on scratch `XDG_STATE_HOME`; R6 non-Codex `/accounts add` and verb scenarios on `api_key_pool_env` env-key pools (`openai`, `anthropic`, custom `fakevendor`) and pool-less routes (never running Codex OAuth on non-Codex routes); does not cover custom `cred_store` store-pool guidance. |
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
   -> T-CL-01..17, T-MP-01..07 (default-off isolation and route-table lookup), T-MP-08..11 (explicit
   per-route opt-in and hard-pin controls, Layer 1/3), T-FO-03/04 (Layer 3), and Layer 4 marker vs bare-429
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

## Mock-first hard gate (user directive: never test real accounts before mocks pass)

Zero live or real-account testing is permitted until the full lifecycle and pluggability suites
pass against scripted fake endpoints in a scratch `XDG_STATE_HOME` via `scripts/check.py test ...`:

- Extend the EXISTING `tests/e2e/fake_codex.py` (`FakeCodex`) rather than inventing a new harness or
  touching real accounts: it already provides `token_status` and `token_payload` on `/oauth/token`
  (lines 70–72 and 206–216), `seed_codex_pool(...)` for arbitrary N synthetic accounts, `jwt_for`,
  per-account `mode` routing (`failover:`, `failover-once:`, `bare-429`), and the
  `/backend-api/wham/usage` mock. Extend `FakeCodex` where needed for per-account refresh failures
  (`invalid_grant` / `refresh_token_reused` / `refresh_token_invalidated` at 400/401/403, HTML WAF
  403, 500, timeout/socket drop), scripted `needs_relogin` markers in `wham/usage` and `/responses`,
  and multi-account add/remove/usage flows. Add zero dependencies.
- Non-Codex built-in pools (e.g. `anthropic` Messages wire with `x-api-key`, `openai`) and custom
  `providers.<id>` pools are driven by equivalent loopback HTTP fakes (existing e2e fake server
  helpers or `tests/loopback.h` — reuse sibling fixtures first, never duplicate). They assert
  dialect-correct headers and bodies per route while proving pool state, pin, RR, failover,
  and `accounts_command` dispatch use the same shared pool engine in
  `src/providers/account_pool.c`.
- `T-ADD-01` (`/accounts add` 1 -> 2 -> 3 -> restart) runs against `FakeCodex` first, alongside
  non-Codex fake routes for env/store pool UX. Live tmux login against real OpenAI OAuth is outside
  `.11` offline acceptance; live-account checks follow only the strict `.4` protocol below
  (`hax-hlj.4`, `.8`, `.9`, `.10`, and `.11` are all closed).

## Pool lifecycle and pluggability hardening gates (`hax-hlj.11`)

These gates specify the regression coverage for the blind spots closed by `hax-hlj.8` and
`hax-hlj.9` and for the per-route pools shipped in `hax-hlj.10` (all closed). They are owned by QA
and remain the offline mock-first gate before any live-account testing.

### Mandatory shared invariant check (`assert_pool_invariants`) after EVERY step

Called in unit, loopback, and restart tests after every add/login, pin/unpin, failover, RR turn,
refresh success/failure, resume, and process restart (never only at end of scenario):

| ID | Invariant asserted after each step |
| --- | --- |
| T-INV-01 | `accounts[]` count in `auth.json` == account row count from `/accounts list` == expected `N` (only explicit user `remove`/active-only `/logout` changes `N`, by the exact removed count) |
| T-INV-02 | Every pool key non-empty and unique; `pin` (if set) and `preferred` bindings resolve to an existing pool key or are NULL (never a dangling key left behind by internal mutation) |
| T-INV-03 | `provider_account_id()` returns a non-NULL pool key and `/usage` does NOT report blanket `not logged in` whenever >=1 enabled (non-`needs_relogin`) pool account exists |
| T-INV-04 | Mutating or refreshing only account A leaves every sibling account JSON object byte-identical; `auth.json` mode remains `0600` |

### Direct `refresh_transaction` loopback tests (closing the `.8` blind spot)

Real loopback token HTTP server via `tests/loopback.h` (never linker symbol overrides —
`symbol_overrides` rejects them). Tests the actual store transaction, not only the pure
`codex_login_refresh_rejected` parser. Pool starts with 3 accounts A, B, C; assert `assert_pool_invariants` after EVERY case.

| ID | Scripted token endpoint response | Required assertion |
| --- | --- | --- |
| T-RTX-01 | 200 with rotated `access_token` + rotated `refresh_token` | Tokens updated ONLY on target account; all 3 accounts still present; siblings byte-identical; second call with fresh token sends the rotated refresh token (never the old one) |
| T-RTX-02 | 400 `{"error":"invalid_grant"}` and 401 `refresh_token_reused` and 403 `refresh_token_invalidated` (each) | Target entry NOT deleted from `auth.json` and NOT removed from `/accounts list`; marked `needs_relogin` with explicit notice naming target `<label>`; store count stays 3; no `CRED_STORE_REMOVE` whole-entry wipe |
| T-RTX-03 | Target of T-RTX-02 is NOT hard-pinned and siblings healthy | Next request/usage falls back to a healthy sibling with a single switch notice (not `not logged in`) |
| T-RTX-04 | Target of T-RTX-02 IS hard-pinned via `/accounts pin` | Hard pin is honored: request fails with explicit per-account needs-relogin error naming target `<label>` (never silent pool wipe, never false `not logged in` while siblings remain) |
| T-RTX-05 | 403 HTML WAF page, 403 NULL body, 500 with `invalid_grant` in body, 429, and socket close/timeout (each) | Transient/non-reject: `needs_relogin` NOT set, all tokens and pool count unchanged, entry still enabled |
| T-RTX-06 | Pre-seed store with account B rotated (`entry_refresh` = `rt-new`); in-memory session holds stale `rt-old` | Token POST body carries `rt-new` (locked store `entry_refresh`), NEVER stale `rt-old` — proves stale session memory cannot trigger `refresh_token_reused` self-eviction |
| T-RTX-07 | Two real child processes share scratch `XDG_STATE_HOME` and refresh account A concurrently | Under `flock` at most one token POST spends `rt-1`; second process adopts rotated entry from store without another POST or any pool loss; all 3 accounts survive |

### Account-pools-per-route contract suite (`hax-hlj.10`) and `/accounts add` routing (`.9`)

Shared model-based contract scenarios run once in C in `tests/providers/test_pool_model.c`
(registered in `tests/meson.build` as `providers/pool_model`), parameterized over three adapter
instantiations: (a) the `codex` OAuth adapter (`codex_auth`), (b) a custom `api_key_pool_env`
env-key pool (`key_pool`), and (c) a custom `accounts.storage = "cred_store"` store-backed pool
(`store_pool`). Each instantiation is a separate resolved route with its own pool instance and
`pool_state` owning that route's accounts and rotation state; parameterization proves the shared
pool engine obeys the common state-machine contract across all three adapters, modulo explicit
adapter capabilities such as label format and store/OAuth row semantics. Built-in `openai` and
`anthropic` static-key scenarios and additional route-isolation cases run in separate e2e tests
(`tests/e2e/test_cross_vendor_pools.py`, `tests/e2e/test_pool_cross_layer.py`, and
`tests/e2e/test_codex_pool_add_routing.py`) rather than inside that parameterized C loop.

| ID | Scenario | Expected |
| --- | --- | --- |
| T-PLG-01 | `pin` -> `unpin` -> preferred `set_preferred` -> eligible quota failover (for classifier-enabled instantiation) -> resume round-trip | Identical pin/preferred/D3/D4 and bounded-pass behavior across every instantiation, modulo adapter label format |
| T-PLG-02 | Custom route `test-vendor` with NO `classify_quota` profile or `quota_failover` unset/false receives 429 carrying Codex `x-codex-rate-limit-reached-type` header OR OpenAI `api_key_spend_limit_exceeded` body code | NO failover (custom route never inherits another vendor's map; fail-closed without explicit config) |
| T-PLG-03 | Custom route `foo` and built-in `openai` (or custom `bar` sharing `foo`'s `base_url`) have separate pools | Pool keys, `cred_store` entry key (route ID), RR cursor, and `quota_exhausted` marks are fully disjoint |
| T-PLG-04 | `accounts_command("add")` on non-Codex routes (`anthropic` key pool and custom `test-vendor` `api_key_pool_env` pool as `ACCOUNTS_POOL_ENV`; custom `test-store` route with `accounts.storage="cred_store"` as `ACCOUNTS_POOL_STORE`; and pool-less route) vs on `codex` | Never invokes `codex_login_run` or prints a Codex OAuth URL on non-Codex routes, and `auth.json` stays byte-identical on add (OAuth `login_add` exists only on `CODEX_VENDOR_OPS`). `ACCOUNTS_POOL_ENV` output keeps `api_key_pool_env` guidance naming the route and `providers.<id>.api_key_pool_env` (unchanged). For `<route>` = `test-store`, `ACCOUNTS_POOL_STORE` output contains the exact lines `test-store uses a cred_store account pool (auth.json is not modified)` and `to add: add an account entry to the cred_store "test-store" accounts array in auth.json, then restart hax` (equivalently `<route> uses a cred_store account pool (auth.json is not modified)` and `to add: add an account entry to the cred_store "<route>" accounts array in auth.json, then restart hax` with `<route>` substituted), and its output excludes `api_key_pool_env`. `codex` keeps its own OAuth login |
| T-ADD-01 | tmux e2e (`tests/e2e/`, scripted fake login/add fixture — no browser): `/accounts add` three times to N=1, N=2, N=3 | After each add: `assert_pool_invariants` holds (`/accounts list` shows 1, 2, then 3 rows; store has 1, 2, then 3). Then explicit `remove` -> N-1 rows; binary killed and restarted on same scratch `XDG_STATE_HOME` -> exact surviving pool keys persist |
| T-ADD-02 | Binary restart after (a) add x3, (b) `/accounts pin`, (c) failover switch, (d) OAuth refresh success and (e) `needs_relogin` outcome | Pool key set unchanged across restart in all five cases; store default untouched by failover; session resume honors D4 original `account` binding |

### Mandatory live `.4` protocol (strict gate before any further live checks)

1. `HAX_TRACE` must be set BEFORE process launch on every live run; assistant verifies trace file
   exists and records traffic before the first `/accounts` or `/usage` command. Trace stays inside
   the isolated scratch home (`/l4home`), never committed and never pasted with tokens into Beads.
2. Before and immediately after EVERY live step (`add`, `pin`, `unpin`, `usage`, user turn, restart),
   snapshot and compare scratch `auth.json` pool key sets and counts. Expected count never drops
   without explicit user `remove`/`/logout`.
3. STOP-ON-ANOMALY: on ANY unexpected pool-count drop, unexpected `not logged in`, or unexpected
   refresh failure, halt live interaction immediately — do not keep clicking or re-pinning to mask
   it. Preserve scratch `auth.json` and trace for root-cause analysis and file a blocking bug.
4. Non-draining rule is absolute: never drive any of the 3 real Codex accounts into a quota cap;
   never touch real `~/.local/state/hax/auth.json` or real config (only the scratch container mount).

## Impact analysis and 100% behavioral claim traceability (`hax-hlj.13`)

### What "100% testing" means here (grounded in HAX docs and philosophy)

Per user directives (m07088: 100% testing is an `EIS`; m07110: impact analysis, happy and bad
paths, every touched function belongs in tests; m07114: follow HAX philosophy; m07124: read the
docs), "100%" is defined by four measurable, falsifiable criteria — never by vague assertion
counts:

1. **Function and caller traceability = 100%**: every production function, callback, config key,
   session field, slash command, CLI flag, and user-facing doc section impacted by the feature
   (impact tables below, derived by inspecting sources and `docs/*.md`) has named tests covering
   every enumerated happy path and every enumerated bad/edge path.
2. **Model state and transition coverage = 100%**: an independent reference state machine (written
   directly from the design contract, never calling production functions to compute expected
   outputs) is explored by exhaustive breadth-first search over ALL reachable states and EVERY
   transition leaving every reachable state, for `failover` and `round-robin`, across pool sizes
   `N = 0..4` and all capability combinations. Long seeded walks (`>=100,000` transition steps
   over `>=10` fixed seeds) cover deep histories on top of BFS.
3. **Measured offline line and branch coverage = 100%** on in-scope functions, measured with `gcov`
   (verified available in `hax-dev:local`, GCC 13.3) in a dedicated coverage build directory
   (`meson setup build-cov -Db_coverage=true` inside the container — never added as a default build
   flag or new dependency). Every excluded branch must be individually listed with `file:line` and
   technical proof of unreachability; "ignore defensive branches" as a blanket rule is forbidden.
4. **Mutation sensitivity = 100% of the mutant set**: every controlled mutation in the mutant table
   below is injected ONLY into a temporary scratch copy of the repo (`cp -a` to a `mktemp -d` dir —
   never mutating working-tree `src/`) and compiled/run there. All mutants must be killed by tests.

Honesty boundary (per `docs/philosophy.md` and oracle-testing limits): these criteria establish
complete traceability of specified behaviors, exhaustive reachable-state/transition checking of
the abstract model, 100% measured line/branch coverage on the named functions, and 100% kill rate
on the stated mutants. They are strong, verifiable evidence — not a claim of mathematical proof
against unknown unknowns.

### HAX philosophy rules for all test code (mandatory)

- **Zero new dependencies.** No property-testing libraries, no hypothesis, no PBT C frameworks, no
  pip installs, no test-runner rewrites. C tests are plain binaries using `tests/harness.h`
  (`EXPECT`, `EXPECT_STR_EQ`, `T_REPORT`), scratch dirs via `t_tempdir()`, and a tiny local `static`
  `splitmix64`/`xorshift64` PRNG function inside the test file for seeded reproducible walks.
  Python e2e scripts use only Python stdlib + `tests/e2e/harness.py`.
- **Pure logic without HTTP or TTY** (AGENTS.md): pure classifiers, parsers, key encode/decode,
  strategy validators, target resolution, and the pool state machine run as in-process C tests
  (milliseconds per 10,000-step run — whole BFS suite runs in seconds).
- **No duplicate-level assertions** (AGENTS.md "Do not assert the same behavior at two levels"):
  - **C unit layer**: pure transitions, classifiers, header capture, target/key resolution, config
    value validation, model-based BFS + long histories.
  - **Loopback C layer** (`tests/loopback.h`, `FakeCodex` for proxy/HTTPS cases): real HTTP +
    `stream_retry` + `http_provider` + `cred_store` + token endpoint interactions (refresh success
    and failures, retry/failover ordering, midstream failures, atomic writes, multi-process `flock`).
  - **Binary e2e layer** (`tests/e2e/`): ONLY behavior visible only from the built binary — real
    `agent_loop_run` tool loop calling `provider_begin_user_turn` only when `!params->continued`
    (`src/agent_loop.c:458-460`), multi-step tool-call turns, slash commands/completions in tmux,
    `/login` simulated browser flow, session files and `--resume` / `-c`, multi-process concurrent
    processes on one store. Do NOT re-run 100 unit error cases through slow tmux sessions.
- **Never touch real user state or real hosts**: all tests run with scratch `XDG_STATE_HOME` and
  scratch `HOME`. `FakeCodex`'s CONNECT proxy MUST refuse every `CONNECT` target not in its explicit
  loopback allow-list (`chatgpt.com`, `auth.openai.com`, `api.openai.com`, `api.anthropic.com`) so a
  misconfigured route cannot ever reach the public internet.
- **Pinned route trap (verified in docs + code)**: built-in `codex`, `openai`, and `anthropic` all
  have `.pinned = 1` in `src/providers/registry.c` (lines 39, 64, 74). Per `docs/configuration.md`
  ("Provider settings"): `base_url` and `api` in their config blocks warn and are IGNORED ("so no
  setting can redirect their key"). Therefore:
  - Testing built-in `openai`/`anthropic` requires TLS + CONNECT proxy interception with cert SANs
    covering `api.openai.com` / `api.anthropic.com` (exact `FakeCodex` pattern, dummy API keys only).
  - Direct plain-HTTP `http://127.0.0.1:<port>` `base_url` overrides in config work on shipped
    NON-pinned built-in routes `openai-compatible` / `anthropic-compatible`
    (`docs/configuration.md` lines 336-345) and on custom `providers.<id>` blocks — NOT on pinned
    `openai`/`anthropic` blocks. Any test asserting a request hit `fake_vendors.py` must verify by
    fake-server request logs that the request actually arrived, never by absence of errors alone.

### Complete impact table: functions, callers, happy paths, bad paths, and test layer

#### A. Turn boundary and user-turn cadence (`agent_loop` -> provider vtable)

| Function / site | Callers & touchpoints | Happy paths | Bad / edge paths (each must be tested) | Layer |
| --- | --- | --- | --- | --- |
| `agent_loop_run` (`src/agent_loop.c:454-461`, calls `provider_begin_user_turn` when `!params->continued`) | `agent` REPL/frontend and `oneshot` via loop params | Fresh user prompt rotates RR once (`continued == 0`) | `continued == 1` continuation (subagent continuation / loop re-entry per `agent_loop.h` contract — verify exact caller that sets `continued=1` in `agent.c`/`oneshot.c` and test that path does NOT advance cursor); inner tool calls and compaction retries inside `loop_run_active` must NOT advance cursor; cancelled/paused turn before first request | E2E binary with scripted tool-call SSE + unit test of loop params if callable without TTY |
| `http_provider_begin_user_turn` (`http_provider.c:407-412`), ctor attach at `:1489-1490` | `agent_loop.c:459` via `provider->base.begin_user_turn` | Forwarded only when `auth->ops->begin_user_turn != NULL` | Provider with NULL ops or NULL `begin_user_turn` hook must not crash or change key (`ops` NULL case in unit test) | C unit |

#### B. Static-key pool vtable (`src/providers/http_provider.c`, all `key_pool_*`)

Each function below must have unit tests directly on the `http_auth_ops` vtable AND (for the subset
observable only through HTTP) loopback/parameterized per-route tests. `key_pool` and `store_pool`
keep adapter-local index/label fields alongside their `pool_state st` in `http_provider.c`, and
`codex_auth` holds its own `pool_state` (`session->sel`); the parameterized `test_pool_model.c`
suite checks all three adapters against the shared model through their public vtables.

| Function (line) | Happy paths | Bad / edge paths | Test oracle IDs |
| --- | --- | --- | --- |
| `key_pool_auth_source` (`:666`) & config parse (`:1119`) | 2+ env names configured, global vs route `accounts.strategy` resolution, `messages_scheme` for anthropic-style routes | Missing `api_key_pool_env`, empty string `""`, whitespace-only, duplicate env names, env names with surrounding spaces, more than 64 env names (pool size N=65+ check), route override `accounts.strategy` vs global `accounts.strategy` vs `HAX_ACCOUNTS_STRATEGY`, invalid strategy value rejected at config load (`config.c` `tier_accounts_strategy_valid`) | `T-KP-INIT-*` (existing `test_key_pool_*` + new cases) |
| `key_pool_env_value` / `key_pool_index_of` (`:430,:436`) | Present non-empty env value found by index/name | Unset env var, env var set to empty string `""` (treated unavailable — verify exact `getenv` check at `:430-434` and pin expected result from source), target name not in `env_names`, duplicate env names resolving to first index | `T-KP-ENV-*` |
| `key_pool_initial_index` (`:446`) | Pinned env present non-empty wins; else preferred present non-empty; else first non-empty env index; else `SIZE_MAX` | Pin env name no longer set in env (unset after pin) -> must not serve NULL; preferred unset; all env vars unset -> `SIZE_MAX`; pin env set to `""` (empty) | `T-KP-INIT-*` |
| `key_pool_prepare` (`:471`) | Returns `0` and sets `current` to pinned or initial non-empty env index | All env vars unset -> returns `-1`; pinned env unset -> returns `-1` (hard pin must NOT silently fall back to another key! verify current `:478-480` behavior: `pin_env` branch checks `pool->pin_env` index and `key_pool_env_value(pool, pool->current)` — if pinned env becomes unset after pin, `:479` `pool->current == SIZE_MAX` is false so it checks `key_pool_env_value` and fails `-1` — verify exact branch with test!) | `T-KP-PREP-*` |
| `key_pool_headers` (`:484-507`) | Correct `Authorization: Bearer <key>` for OpenAI-like scheme; correct `x-api-key: <key>` for `messages_scheme` (Anthropic) and preserved `anthropic-version` header; `session_id` handling | Unset current env mid-session -> falls back via `key_pool_initial_index`; pinned env unset -> must not emit `Bearer (null)` or crash; verify NO other vendor key leaks into headers (custom route must not inherit `OPENAI_API_KEY` per `docs/providers.md:311`) | `T-KP-HDR-*` + loopback `T-LB-KP-*` |
| `key_pool_recover` (`:509`) | Always returns `0` (static keys never refresh) | Returns `0` on 401, 403, 429, 500 — assert `*retried` not incremented / `recover` never retries refresh | `T-KP-REC-*` |
| `key_pool_failover` | Default (`accounts.quota_failover` unset/false): always returns `0` for every marker including Codex `workspace_owner_usage_limit_reached` (preserving `T-KP-02` default-off oracle). With `accounts.quota_failover=true` plus a valid classifier source and no hard pin: returns `1` and switches on an eligible configured marker/code match | Non-matching markers/codes, bare 429, missing classifier source, unknown `accounts.classifier`, `quota_failover=false`, or hard pin all return `0` (never borrow Codex or OpenAI map on an unconfigured route). Default-off and opt-in-on cases assert their respective expected return values separately | `T-KP-FO-*`, `T-PLG-02` |
| `key_pool_missing_reason` / `key_pool_unavailable_message` (`:457,:528`) | Message explains why pool unavailable | All env names unset -> message names missing env var NAMES (e.g. `MISSING_A`) and NEVER prints any env secret value; partially set pool still works; verify exact `"no API key available for account pool (%s)"` format and non-codex surface in `http_provider` request error (`http_provider.c:767`) — must NOT say `codex is not logged in` on an `openai`/`anthropic` pool! | `T-KP-DIAG-*` |
| `key_pool_account_id` (`:537`) | Returns current env-name pool key | All unset / `current == SIZE_MAX` -> returns NULL safely (`:539` checks `pool->current < pool->count`); under pin returns pinned env name | `T-KP-ID-*` |
| `key_pool_pin_account` / `key_pool_is_hard_pinned` (`:543,:560`) | `pin(env)` sets `pin_env` + `current`, `is_hard_pinned=1`; `pin(NULL)` unpins | Unknown env name returns `-1` AND leaves prior pin intact (atomic rejection — never half-clears existing pin on invalid pin!); NULL unpin returns `0`; pin when pool already pinned replaces pin cleanly | `T-KP-PIN-*` |
| `key_pool_set_preferred` (`:565`) | `preferred` set to env name -> `PROVIDER_PREFERRED_OK`, `current` updated if `pin_env == NULL` | Unknown env name -> `PROVIDER_PREFERRED_MISSING` without clobbering previous `preferred_env` (check `:575-577`: on `idx == SIZE_MAX` it returns `MISSING` before freeing `preferred_env` — pin this!); when hard-pinned, `preferred` updates `preferred_env` for after-unpin but does NOT override `pin_env` serving selection; `preferred(NULL)` clears and returns `OK` | `T-KP-PREF-*` |
| `key_pool_begin_user_turn` (`:583-605`) | `failover` strategy: never advances on user turns. `round-robin`: turn 1 holds initial selection and positions `rr_cursor = (current+1) % count`; turn 2 advances; wrap-around modulo `count`; skips unset/empty env slots in one full pass (`step < count`) | Hard pin set: returns immediately without touching `rr_cursor` or `current` (and define/assert post-unpin cursor position rule — see discrepancy note D-PIN-CURSOR below); `count == 0`; all envs unset during loop -> `current` stays unchanged (never `SIZE_MAX` write without guard — check `:592-603` exact tail when loop finds nothing: does it reset `current = SIZE_MAX` or keep stale? Test and record exact contract!); `pin`/`set_preferred` while RR active -> cursor positioning rule | `T-KP-RR-*` + model-based BFS |

#### C. Codex pool state, classifier, failover, RR, and resume (`src/providers/codex_auth.c`, `src/providers/codex_accounts.c`)

| Function / pure helper | Happy paths | Bad / edge paths (each explicitly tested) | Layer / IDs |
| --- | --- | --- | --- |
| `codex_classify_quota` (`codex_auth.c`) | `status==429`, `died_midstream==0`, `rate_limit_marker` exactly `"workspace_owner_usage_limit_reached"` or `"workspace_member_usage_limit_reached"` -> `CODEX_QUOTA_CREDENTIAL_ELIGIBLE` | NULL `evidence`; NULL `rate_limit_marker`; every non-429 status with valid marker (0, 200, 400, 401, 402, 403, 408, 500, 503); `died_midstream=1` with eligible marker; every ineligible marker from matrix (`workspace_owner_credits_depleted`, `workspace_member_credits_depleted`, `rate_limit_reached`, `rate_limit_exceeded`, `slow_down`, `""`); case/whitespace variants (`" Workspace_Owner_Usage_Limit_Reached"`, uppercase); body-only `insufficient_quota` / `quota_exceeded` / `usage_not_included` / `credit_balance_exhausted` / `organization_*` / `project_*` with no header or wrong header -> NEVER eligible; purity check: same `evidence` twice -> identical verdict, struct fields unmodified | C unit (`test_codex_auth.c` pure table — extend exhaustive cross product: statuses x markers x `died_midstream` x body codes — full cross-product test, not sampled!) |
| `codex_route_quota_failover_enabled` | `"codex"` -> `1` | `openai`, `anthropic`, `openai-compatible`, `anthropic-compatible`, custom ids, `""`, `NULL` -> `0` (existing `test_route_failover_enabled` — verify custom route IDs never alias by prefix or case, e.g. `"codex "` or `"Codex"`) | C unit |
| `capture_sse_header` (`src/transport/http.c:216` for `rate_limit_reached_type` in `struct http_response` 64-byte buffer) | Exact `x-codex-rate-limit-reached-type: workspace_owner_usage_limit_reached` captured; mixed-case header name `X-Codex-Rate-Limit-Reached-Type` matched case-insensitively; leading/trailing OWS spaces and tabs trimmed | Empty header value -> `""`; 64-byte value and 200-byte value with 63-byte prefix equal to marker + padding -> must be `""` (REJECTED, NOT truncated into a valid marker — design doc §Internal seams 1 explicitly mandates never truncating!); header repeated twice (which value wins — pin behavior); header buffer NUL-terminated always | C unit (`tests/test_http.c` or owning HTTP header unit test file — find existing `capture_sse_header` tests and extend there) |
| `codex_accounts_pool_key` / `codex_account_pool_key_parse` / `codex_account_cred_pool_key` / `codex_accounts_object_pool_key` (`codex_accounts.h:49-55`) | `(email, account_id)` composite `<len>:<email>\|<account_id>` round-trip; NULL/empty email -> bare `account_id` key (verify exact encoding in `codex_accounts.c` first, assert round-trip) | Emails with `@`, `|`, `:` and multibyte UTF-8 (`len` byte count vs char count — assert parser uses byte length matching encoder); bare legacy key without `<len>:` parse returns `account_id` and NULL email; malformed `<len>:` prefixes (`"abc:"`, `"5:abc"`, negative length, leading zeros, overflow huge length digits) -> safe rejection with NO buffer overread (run under ASan `BUILD_DIR=build-asan`!); empty `account_id` handling | C unit + ASan build |
| `codex_account_pool_from_entry` / `_index` / `_next` (`:44,:65,:69`) | Pool with mixed entries -> ordered pool array; `_next` finds next enabled/non-excluded index with wrap-around | Empty `accounts` array, missing `accounts` key (legacy single-object entry migration via `codex_accounts_entry_migrate` — verify legacy entry NOT rewritten on pure read per design doc line 79!), non-object array elements, entry missing `account_id` (malformed entry must NOT crash or be counted as valid key), `exclude == from`, all entries excluded (`_next` bounded termination — never infinite loop!), duplicate keys in stored JSON | C unit |
| `codex_accounts_entry_migrate` / `_upsert` / `_remove` / `_set_active` / `_find` (`:105-127`) | Upsert new key appends & (verify whether upsert sets `active_account_id` — pin actual contract from design: `/login` sets store active to newly added account, re-login of existing key updates tokens WITHOUT duplicating pool row and preserves other accounts); remove by pool key and by raw `account_id` (verify which `_remove` expects — param name says `account_id` at `:123` but callers may pass pool key! Check `codex_login.c` and `accounts.c` callers and test BOTH forms so a pool key passed to `_remove` never accidentally removes nothing or removes all with same raw id!); set_active to member key updates `active_account_id` | Remove non-existent key -> entry unchanged; remove active when siblings remain -> `active_account_id` reassigned to valid remaining key; remove last member -> `accounts` empty and caller decides store `CRED_STORE_REMOVE` vs empty object consistently; upsert into legacy single-object entry migrates preserving old account as sibling (never drops legacy account when adding 2nd account!); extra unknown fields on entry (`pool_meta` test at `test_codex_failover.py:531`) and on account objects preserved; `active_account_id` pointing to removed key is never left dangling | C unit (`test_codex_accounts.c` + `test_cred_store` integration) |
| `codex_accounts_parse_command` (`:92`) | `""` and `"list"` -> `LIST`, `"add"` -> `ADD`, `"pin X"` -> `PIN` target `"X"`, `"unpin"` -> `UNPIN`, `"remove X"` -> `REMOVE` | Missing target for pin/remove -> exact strings `"/accounts pin needs an account — see /accounts list"` and `"/accounts remove needs an account — see /accounts list"`; unknown verb (`"bogus"`, `"pin=foo"`) -> `INVALID` with exact string `"unknown /accounts action '%s' — use list, add, remove <account>, pin <account>, or unpin"`; leading/trailing/multiple internal spaces; extra args after target (`"pin a b"` — define and test exact handling); ownership of `target_out`/`error_out` freed cleanly | C unit |
| `codex_accounts_resolve_target` (`:98`) | Resolves in priority order: (1) canonical pool key, (2) unique `email`, (3) unique raw `account_id` (per design doc rule) | Target not found -> exact `"no codex account '%s' — see /accounts list"`; ambiguous bare `account_id` (two users same workspace id) -> exact `"ambiguous codex account '%s' — use one of these pool keys: %s"` listing ALL matching canonical pool keys comma-separated; two accounts with same `email` in different workspaces (bare `email` ambiguous -> ambiguous error with pool keys, canonical pool key resolves unambiguously); target that is BOTH one account's label and another's pool key -> canonical key priority tested; disabled/`needs_relogin` target for `pin` rejected with `"no enabled codex account '%s' — see /accounts list"` while `remove` on it still works | C unit |
| `codex_rotation_strategy_current` / `codex_rotation_strategy_for` (`:77,:79`) + `tier_accounts_strategy_valid` / `strategy_failure` (`src/config.c:374-425,1021`) | Global `accounts.strategy` = `failover` or `round-robin`; route `<prefix>.accounts.strategy` overrides global; default when unset = `failover`; `HAX_ACCOUNTS_STRATEGY` env read at startup/config resolution | Exact valid strings only: `""`, `"FAILOVER"`, `"Round-Robin"`, `"failover "`, `" failover"`, `"round_robin"`, `"failover-now"`, non-string JSON (`null`, `true`, `123`, `[]`, `{}`) rejected by `tier_accounts_strategy_valid` with `hax_warn` containing exact `"config: invalid accounts strategy value '%s' for key %s (expected failover or round-robin)"` and correct key name (`accounts.strategy` vs `providers.<id>.accounts.strategy` — test nested `providers` object AND flat dotted `"providers.x.accounts.strategy"` key forms, both tested in `test_codex_accounts.c`/`test_config.c` existing home); custom route without env alias must NOT read another route's env (per `docs/providers.md:311` and `config.c:1021`) | C unit |
| `codex_auth` vtable ops: `prepare`, `headers`, `account_id`, `pin_account`, `is_hard_pinned`, `set_preferred`, `begin_user_turn`, `recover`, `failover`, `take_rotation_notice` (`codex_auth.c`) | Full D3/D4/pin/RR/failover matrix (existing `test_codex_auth.c` cases audited against every rule — add missing combinations rather than assuming existing names cover them): header carries `Authorization: Bearer <access_token>` AND `chatgpt-account-id: <raw workspace account_id>` (never composite pool key on wire!); `account_id()` returns `account_pin` (stable under D4 failover) | Pin to non-existent/disabled entry returns `-1` and leaves prior pin + active unchanged; `pin(NULL)` unpin sets `account_pin` to current serving key per spec; hard pin blocks BOTH RR cursor advance AND quota failover AND D3/MISSING automatic override; D4 failover moves `pool.active`/`auth` but NOT `account_pin` nor `session_log` meta `account`; bounded pass tries each pool key AT MOST ONCE (never A->B->A) and stops with ONE summary error naming route `codex` + all pool credentials quota-exhausted/unavailable when exhausted; `quota_exhausted` marks cleared on restart (new provider instance on same store) and NEVER written to `auth.json`; store `active_account_id` NEVER written by failover; notices drained once via `take_rotation_notice` return exact string (`codex: switched to account <label>` ONLY on real runtime failover — never on pin, unpin, D3 fallback, or legacy disambiguation; mismatch prefix `codex: session account unavailable` exact strings per design doc); `recover` on 429 returns `0` (NO forced token refresh on quota 429!), on 401/403 invokes `codex_login_ensure_fresh` once (bounded `retried` guard) and never pool quota failover; cancelled request never calls `recover` or `failover` (`stream_retry.c:38,59` `!response.cancelled` guard) | C unit (`test_codex_auth.c` with fake store/loopback refresh where needed) + model-based BFS |
| `set_preferred` resume cases 1–4 (D3/D4 at `src/agent_core.c` caller + `codex_auth.c`) | Case 1 canonical key present -> `PROVIDER_PREFERRED_OK`, preferred (`pin_explicit=0`), `account_pin` = pool key, no notice even if store default differs; Case 2 legacy bare `account_id` unique -> OK no notice; multi-match -> picks store default among matches (or first enabled match if default outside set) with ONE disambiguation notice (`codex: session account unavailable — multiple accounts match %s; using <label>`) | Case 3 D3 MISSING -> `PROVIDER_PREFERRED_MISSING`, adopts fallback `F` (`account_pin` = `F`, hard pin NOT set on `F`, meta stages `F` on next write) with ONE mismatch notice `codex: session account unavailable — using <label>` (never `switched to account`); Case 4 D3 TEMPORARILY unavailable (network error, timeout, token endpoint 5xx or 429 during preferred resume refresh — NOT `invalid_grant`) -> returns `PROVIDER_PREFERRED_UNAVAILABLE`, `agent_session_prepare_resumed` returns `-1` BEFORE `session_log_resume` (session file `account` NOT rewritten!), NO fallback account adopted, NO mismatch/switch notice, `account_pin` stays on requested preferred entry, exact error `"cannot resume saved account %s: temporarily unavailable — retry resume later"` with saved `account` string; later resume after fake IdP recovers succeeds on saved account | Loopback C tests (`cred_store` + fake token endpoint via loopback/proxy) for real refresh failures + C unit for state + targeted binary e2e for session file non-rewrite on `PROVIDER_PREFERRED_UNAVAILABLE` (one per fail cause: network/5xx/timeout) |

#### D. Token refresh, login, remove, logout, and store (`codex_login.c`, `accounts.c`, `cred_store.c`)

| Function / module | Happy paths | Bad / edge paths | Layer / IDs |
| --- | --- | --- | --- |
| `refresh_transaction` (`src/providers/codex_login.c` — `.8` target) | 200 valid token JSON -> rotates ONLY target account's `access_token`, `refresh_token`, expiry inside locked `cred_store_update`; adopts sibling-updated fresher valid tokens already in store WITHOUT extra POST (compare/adopt path tested with real second process or direct store write between read and lock!) | Rejected 4xx (`invalid_grant` 400, `refresh_token_reused` 401, `refresh_token_invalidated` 403 — loop all 3): pool count UNCHANGED, entry stays in `auth.json` and `/accounts list` marked `needs_relogin`, NEVER `CRED_STORE_REMOVE` whole-entry wipe (including when it is the ONLY account in store — single-account pool rejected refresh must ALSO keep entry or follow exact single-account contract: state rule explicitly — for pool member keep marked; legacy non-pool single login entry: pin and test exact behavior explicitly, never silent wipe inside pool), siblings byte-identical; transient WAF HTML 403, NULL body 403, 500, 502, 503, 429, connection reset/timeout: `needs_relogin` NOT set, tokens unchanged, pool count unchanged, retriable later (next attempt can succeed after transient clears!); `entry_refresh` from locked store always used over in-memory `current_refresh_token` (`T-RTX-06`); malformed 200 body missing `access_token`/`refresh_token` or non-JSON 200: treat as non-committal failure, do NOT overwrite good store tokens with NULL/empty!; concurrent refresh + `remove` of sibling: remove wins on target sibling only, refreshed account still present; refresh response `expires_in` absent/non-numeric/negative handled safely | Loopback C tests with real HTTP token server + store fixture (T-RTX-01..07 expanded) |
| `codex_login_run` (`codex_login.c`) and upsert path (`codex_accounts_entry_upsert`) | Real simulated OAuth flow against `FakeCodex` (browser redirect via fake browser script): 1st login creates 1-account pool, 2nd login with different synthetic user yields 2 accounts (N=2), 3rd yields 3 (`N` uncapped in code — test N=1,2,3,8 and unit-level N=70 pool array) | Re-login of EXISTING `(email, account_id)` refreshes tokens IN PLACE: count stays N (NOT N+1 duplicate rows), updated tokens stored under canonical key; same `email` in TWO different workspaces = TWO distinct pool keys (count N+1); two DIFFERENT emails sharing ONE workspace `account_id` = TWO distinct pool keys (count N+1) — pool key MUST distinguish both! (Explicit unit + fake OAuth e2e for both collision shapes!); user closes browser without callback / state mismatch CSRF / bad PKCE verifier / callback wrong port -> login aborts cleanly with error, store pool 100% untouched; token endpoint fails during login exchange -> store untouched; revoke URL endpoint unreachable on cancel -> safe cleanup of loopback listener | E2E against `FakeCodex` fake IdP (incl. failure paths!) + C unit for state/CSRF validators |
| `accounts_remove` + `accounts_remove_transaction` (`src/commands/accounts.c`) | Remove non-active member -> only that key removed, active unchanged, live session binding unchanged; remove active/default member -> removed once, another enabled remaining credential promoted to `active_account_id` and live session reloads & reports switch (not reuse of revoked token); remove by pool key / unique email / unique raw `account_id` | Remove non-existent target -> error, store byte-identical; remove ambiguous `account_id`/email -> error listing pool keys, store byte-identical; remove LAST account in pool -> store provider entry deleted cleanly and live session reflects logged-out state (and only HERE deletion happens — explicit user action!); remove hard-pinned or currently serving member -> runtime pin/binding cleared cleanly and live auth reloaded; revocation HTTP call fails (offline fake revoke returns 500/timeout) -> removal STILL completes locally (best-effort offline-safe revoke per design doc!) and store never corrupted; revoke response slow/hangs -> bounded timeout so `/accounts remove` cannot hang REPL indefinitely (pin timeout budget); concurrent `remove` + refresh of DIFFERENT accounts -> both operations preserved, never lose third sibling | C unit (transaction callback with mock revoke) + loopback revoke server + e2e tmux |
| `accounts_pin`, `accounts_unpin`, `accounts_list`, `key_pool_list`, `record_account_binding` (`src/commands/accounts.c`) | Pin sets hard pin + meta update; unpin clears hard pin, sets `account_pin` to serving key, prints `codex unpinned` (Codex) / route-appropriate equivalent for key pools under `.9`/`.10`; list renders exact markers ` — active`, ` — current`, ` — pinned` in documented order (`a@example.com (a) — active — current` etc.) and static-key pools label by env var name without email suffix; `key_pool_list` strategy line shows resolved strategy | Pin unknown target -> exact `ui_error("no enabled codex account '%s' — see /accounts list", target)` (or route-generalized string per `.9`/`.10` spec) and NO switch; pin already-pinned same target -> idempotent, notice behavior pinned; unpin when NOT pinned -> still valid no-op success (`codex unpinned`, `pin_explicit = 0`), never error or crash; list on empty pool -> existing `/accounts add` hint; list on >20 accounts -> ALL rows shown (no truncation cap!); `record_account_binding` uses `session_log_set_meta` preserving session format v1 | C unit with UI capture + tmux e2e (incl. 25-account list completeness test) |
| `accounts_command` & `accounts_argument_choices` + `src/slash.c` (`COMMANDS[]`, `.usage`, `accounts_later_usage`) | All verbs dispatch; completion offers action words (`list`, `add`, `remove`, `pin`, `unpin`) first and canonical pool keys after `pin `/`remove ` | `/accounts` `.usage` is exactly `[list\|add\|remove <account>\|pin <account>\|unpin]`; `accounts_later_usage` matches; completion after partial prefix filters correctly; completion on static-key pool offers env-name pool keys for `pin`/`remove` (or only `pin` if env remove unsupported — verify exact behavior and pin it, never offer keys that fail `remove` silently); `/accounts` on provider with NO pool (e.g. `llamacpp`, `ollama`, `mock`) prints clear message and never touches Codex store! (Impact path `static_key_pool_names` returns 0 and provider != codex — test this third case: pool-less non-codex provider!) | C unit (`completion.c` harness) + e2e |
| `codex_logout_parse_args` / `logout_command` / `logout_transaction` / `codex_logout_run` (`codex_login.c`, `src/commands/login.c:141`, `src/slash.c`) | `/logout` and `/logout codex` and `/logout <explicit-provider>` -> `provider_out` set or NULL; on `-1` `logout_command` prints `ui_error` and touches NEITHER store NOR live auth; REPL stays at prompt; valid logout revokes and removes ONLY active/default account, promotes another stored credential to `active_account_id`, deletes store entry only when it was last, reloads live auth and hard pin | ALL `--all` placements rejected with exact string `"--all is not supported by /logout; use /accounts remove <account> to remove a specific account"`: `/logout --all`, `/logout codex --all`, `/logout --all codex`, `/logout --all --all`, `/logout openai --all`; unknown flags in any position (`-a`, `--force`, `--all-x`, `--`) -> exact `"unknown /logout flag '%s'"`; extra non-flag word after provider (`/logout codex extra`, `/logout a b c`) -> exact `"unexpected /logout argument '%s'"`; `/logout other-provider` (non-active provider argument via `resolve_argument`) must not wipe Codex pool; multiple accounts in pool -> non-active accounts' tokens and labels untouched and NOT revoked (assert fake IdP `/oauth/revoke` log contains revoked token ONLY of removed active account!) | C unit (`test_codex_login.c` + `logout` command tests) + loopback revoke assertion + tmux e2e (`test_logout_all_rejected` extended for all placements!) |
| `cred_store_update` & persistence (`src/cred_store.c:34-49`) | `CRED_STORE_SET` replacement, unchanged (`CRED_STORE_UNCHANGED` — verify exact enumerator name at `cred_store.h:34` and use real enum) skips unnecessary rewrite, `CRED_STORE_REMOVE` removes ONLY named provider key in `auth.json` (other providers' keys in `auth.json` preserved!), atomic write leaves valid JSON + mode `0600` | Other top-level providers in `auth.json` (e.g. an `anthropic` or custom key block alongside `codex`) must SURVIVE every Codex pool login/refresh/remove/failover and be byte-preserved! (Multi-provider coexistence in one `auth.json` — test explicitly: Codex pool changes never wipe custom provider credentials stored in same file!); store entry callback returns replacement `NULL` with `REMOVE` vs `SET` NULL (never writes `"null"` corrupting `auth.json`); write failure / rename failure mid-update -> original `auth.json` still valid and intact; corrupt JSON on disk -> clear error, never overwritten with partial pool; legacy flat `auth.json` Codex entry (no `accounts` array) read without rewrite, then first write migrates cleanly preserving credential | C unit (`tests/test_cred_store.c` — extend existing file, `t_tempdir()`) + forked child process concurrency tests |
| `/usage` and `--usage` (`src/commands/usage.c`, `codex_query_usage`) | `/usage` shows ACTIVE account usage only with active account `<label>` (`email` when known, else `account_id`); `--usage` CLI flag behavior per `docs/usage.md:46` (for `--provider codex` scoped to selected/active account; for non-pool providers unchanged all-configured-providers behavior) | During failover serving account B while store default `active_account_id` is A: `/usage` queries the ACTIVE credential (pin which key A vs B is used and assert consistency with spec "`ACTIVE` account usage" + label) and NEVER queries or prints usage of all 3 accounts at once; when pool account needs relogin -> error names that account or fails cleanly, never silently queries wrong account's usage | C unit/loopback (`FakeCodex` `/backend-api/wham/usage` returns per-token distinct usage body so test proves WHICH token's usage was fetched!) + existing `test_codex_failover.py` usage tests |

#### E. Stream retry, transport retry, and HTTP auth bridges (`stream_retry.c`, `retry.c`, `http_provider.c`, `http.c`)

| Function / mechanism | Verified code facts (read in source) | Required tests (happy + bad) | Layer |
| --- | --- | --- | --- |
| `stream_retry_run` (`src/providers/stream_retry.c:14-107`) | Loop order on each response: (1) `recover` if `!response.cancelled` (line 38) -> if returns true, retry same account; (2) `failover` if `!response.cancelled && failovers < max_failovers` (line 59) -> increment `failovers`, continue; (3) `retry_should_attempt` unless terminal 429 / max_attempts (line 81) -> emit `stream_event` retry via callback and sleep `retry_delay_ms` or `Retry-After` via `retry_sleep_with_tick` (line 107). `max_failovers` hardcoded `const unsigned max_failovers = 64;` at line 19! | CRITICAL IMPACT FINDING (`hax-hlj.14`): fixed `max_failovers = 64` truncates pools with `>64` accounts — with 70 accounts all returning eligible quota 429, only 65 credentials get tried before loop exits, violating uncapped pool cardinality and "each pool credential tried at most once per pass [until none left]". Test with N=70 fake pool credentials: once cap fixed, assert all 70 distinct credentials tried in one pass and exact one summary error when all 70 exhausted (while per-pass pool bound already prevents infinite A->B->A). Order tests: 429 eligible -> `recover` invoked first per `stream_retry` path (must return 0 on 429) then `failover` invoked, and NO backoff `stream_event` retry emitted for that switch; `failover` returning 0 -> falls through to `retry_should_attempt` (terminal 429 codes `usage_limit_reached`, `usage_not_included`, `insufficient_quota`, `quota_exceeded`, `GoUsageLimitError` stop retrying immediately; non-terminal 429 obeys `http.max_retries`); `response.cancelled=1` -> NEITHER `recover` NOR `failover` called; request body pointer/content byte-identical across failover retries (assert via loopback captured request bodies on B and C equal A's original JSON body!); `tick` callback forwarded during failover and backoff sleep so cancellation stays responsive during backoff | Loopback C tests (`test_stream_retry.c` + `test_http_provider.c` loopback server capturing bodies & headers per attempt) + unit |
| `retry_should_attempt` & `TERMINAL_429_CODES` (`src/transport/retry.c:16-47`) | Terminal 429 codes stop transport retries via case-insensitive `strcasecmp` | Eligible Codex marker 429 has `failover` handle switch BEFORE `retry_should_attempt` when failover succeeds; when hard-pinned (failover returns 0) and header marker is `workspace_owner_usage_limit_reached` (header marker is NOT a body `TERMINAL_429_CODE` — pin exact transport retry behavior so it neither loops forever nor fails over): assert bounded attempts (`<= max_attempts`) on pinned account ONLY, zero switch notices, error returned | C unit (`test_retry.c` / existing file — locate owning test file first) + loopback |
| `http_provider` stream wiring (`stream_auth_recover`, `stream_auth_failover` at `:355-370`, headers per retry) | `request.failover` only attached when `provider->auth.ops->failover` non-NULL (`http_provider.c:842-843`); `begin_user_turn` attached only when hook non-NULL (`:1489-1490`); on request error `key_pool_unavailable_message` used (`:767`) | Every HTTP attempt after a switch MUST rebuild `headers` for the NEW credential (Bearer token / `chatgpt-account-id` or `x-api-key` / env key changes to B's, never keeps stale A `Authorization` header or sends duplicate/conflicting auth headers!); error JSON/response body buffer lifetime valid during `failover` call (`error_body` pointer alive, header copied into 64-byte struct storage so it survives `http_response` teardown if needed); providers without `auth.ops` (static single key `provider_api_key` path — llamacpp, ollama, mock, single-key openai with no `api_key_pool_env`) NEVER fail over, NEVER rotate, and `provider_api_key()` signature/return unchanged (explicit regression test: single-key providers behave byte-for-byte as before!) | Loopback C tests (`test_http_provider.c`) |

### Per-route pool parameterization rule (one scenario spec, all adapters)

With the shared pool engine in `src/providers/account_pool.c` implemented, the pool state machine,
model-based BFS explorer, and contract checks are written once rather than copy-pasted per vendor.
`tests/providers/test_pool_model.c` instantiates one parameterized harness for three adapters,
each holding its own route-local `pool_state`:

1. `codex` OAuth adapter (`ADAPTER_CODEX`: stored `(email, account_id)` pool, `chatgpt-account-id`
   header, Codex marker classifier — pin/unpin/remove and `accounts.strategy` behavior);
2. custom env-key `key_pool` adapter (`ADAPTER_KEY_POOL`: `api_key_pool_env` on a custom route —
   env-name pool keys, Bearer vs `x-api-key` header scheme by wire dialect, optional
   `codex-workspace-usage` classifier with `quota_failover` enabled in parameterized cases, no
   `login_add`/`remove` on env vars);
3. custom store-backed pool adapter (`ADAPTER_STORE_POOL`: `accounts.storage = "cred_store"` pool
   slots keyed by route ID (`"spm0del"`) in `cred_store` — static token slots with their own
   route-local `pool_state` and parameterized `codex-workspace-usage` classifier cases, keyed under
   its own route ID rather than `"openai"` or `"codex"`).

Built-in `openai` and `anthropic` static-key pools (mocked via TLS+CONNECT proxy) and wider
multi-route scenarios are exercised in separate e2e tests rather than as additional
`test_pool_model.c` instantiations.

Adapter capability configuration parameterizes ONLY capabilities that genuinely differ by
explicit contract (such as classifier/quota-failover enablement and store vs env backing). Every
rule that is identical across the three parameterized adapters (pin rejection atomicity, RR per
user turn, hard pin blocking RR & failover, D4 meta binding stability, bounded pass, serving
credential auth header values, non-mutation of store `active_account_id` by failover, non-leak of
other routes' keys, notice once-only semantics) is checked against ONE shared independent model.
Route/model/endpoint constancy on the wire is asserted by the loopback and e2e invariance checks
listed in Coverage overview and Section 8.

### Independent model-based state-machine oracle (`hax-hlj.13` item 2)

Model state (small, explicit C struct in `tests/providers/test_pool_model.c` or owning pool test
file — pure data, NO calls to `codex_*` or `http_provider` functions):

- `members[0..N)`: `{ present, enabled, needs_relogin, quota_exhausted, env_set }`
- `pin`: index or `PIN_NONE`; `pin_explicit` (or derived invariant `pin != PIN_NONE` iff hard pin —
  assert model's own invariant!)
- `preferred`: index or `PREF_NONE`
- `serving`: index or `SERVING_NONE` (live active credential)
- `account_pin`: pool key of session meta binding (tracked independently from `serving` to test D4!)
- `rr_cursor`: integer position; `rr_started`: flag
- `store_active`: pool key in simulated `cred_store` (independent byte buffer snapshot compared for
  non-mutation after every non-explicit-store action)
- `session_meta_account`: string snapshot of staged/saved session `account` field
- `notices`: bounded queue of expected exact notice strings (FIFO, drained once by test)

Generator / explorer:
1. **Action alphabet** (each action parameterized with all valid + invalid targets):
   `BEGIN_USER_TURN`, `SUBREQUEST_ATTEMPT` (same user turn, no rotation), `HTTP_RESULT` (from
   exhaustive outcome enum: `OK`, `ELIGIBLE_QUOTA_429_OWNER`, `ELIGIBLE_QUOTA_429_MEMBER`,
   `SHARED_CREDITS_429`, `BARE_429`, `TERMINAL_CODE_429`, `AUTH_401` (recover ok vs fail), `AUTH_403`,
   `HTTP_500`, `MIDSTREAM_DIE_WITH_MARKER`, `CANCELLED`), `PIN_KEY`, `PIN_LABEL`, `PIN_AMBIGUOUS`,
   `PIN_UNKNOWN`, `PIN_ALREADY_PINNED_OTHER`, `UNPIN`, `SET_PREFERRED_OK`, `SET_PREFERRED_MISSING`,
   `RESUME_D3_OK`, `RESUME_D3_LEGACY_UNIQUE`, `RESUME_D3_LEGACY_AMBIG`, `RESUME_D3_MISSING`,
   `RESUME_D3_TEMP_FAIL_NETWORK`, `RESUME_D3_TEMP_FAIL_5XX`, `REMOVE_ACTIVE`, `REMOVE_OTHER`,
   `REMOVE_AMBIG`, `REFRESH_OK`, `REFRESH_INVALID_GRANT`, `REFRESH_REUSED`, `REFRESH_WAF_403`,
   `REFRESH_500`, `RESTART_PROCESS` (clears `pin_explicit`, `quota_exhausted` and in-memory cursors
   per contract; reloads store default + pool), `ENV_UNSET_MEMBER`, `ENV_SET_MEMBER`.
2. **BFS explorer**: hash-cons canonical model states (`visited` hash table in test code using a
   deterministic hash of canonical serialized model state — states differing only in
   indistinguishable member permutation are NOT collapsed unless pool order is explicitly
   irrelevant by contract; keep pool order part of state so cursor indices stay unambiguous).
   For every newly dequeued state and EVERY action in the action alphabet: apply action to a copy
   of the model using ONLY design-doc transition rules AND apply the same action to the real C
   pool/auth-source object (for pure C pool state machines; for HTTP-triggered outcomes drive the
   vtable/stream bridge against a scripted in-memory response queue — still in-process C, fast,
   no network), then compare EVERY observable field and drain queue (`serving`/`account_id()`,
   `account_pin`, `is_hard_pinned`, `store_active` via `cred_store_get` or injected store snapshot,
   exact notice strings + counts, and on HTTP mock level exact set of account credentials attempted
   with no A->B->A repetition). Record `parent_state` + `action` on each newly visited state so
   ANY failure prints and shrinks to the shortest failing action sequence.
3. **Seeded long walks**: 10 fixed seeds x 10,000 steps each = 100,000 random valid/unvalid mixed
   actions (including bursts of `BEGIN_USER_TURN` without requests to catch `prepare`-driven
   rotation bugs, and pin/unpin storms interleaved with failover). Print seed on failure so
   reproducing is one environment variable / command argument.
4. **Pool shapes covered in matrix**: `N=0` (empty), `N=1`, `N=2`, `N=3` standard, `N=3` with two
   different emails sharing one `account_id`, `N=3` with one email across two workspace
   `account_id`s, `N=4` mixed labels (NULL email entries with only `account_id`).

### Mutation calibration set (100% of these mutants MUST be killed in scratch copies)

Run each mutant in a fresh temporary copy (`mktemp -d`), build only affected test binaries with
Meson there, and assert test exit code != 0 (test failure, not build crash — distinguish setup
failure from a killed mutant by requiring the build to succeed and at least one test assertion to
fail!). Record mutant ID -> failing test name.

| Mutant ID | Injected defect (file area) | Law that MUST kill it |
| --- | --- | --- |
| MUT-01 | `agent_loop.c`: remove `!params->continued` guard or call `provider_begin_user_turn` per inner model turn | RR rotates on internal tool subrequest / continuation |
| MUT-02 | RR cursor advances by 2 per user turn, or advances inside `prepare`/`headers` | Turn cadence / tokenless `prepare` invariant |
| MUT-03 | `pin(NULL)` does not clear `pin_explicit` (or keeps `pin_env` in key pool) | Unpin re-enables rotation |
| MUT-04 | Hard pin overridden by quota failover (`failover` ignores `is_hard_pinned`) | Hard pin blocks quota failover |
| MUT-05 | Failover retries A -> B -> A (removes `quota_exhausted` mark on switch or ignores marks) | Bounded single pass, each key once |
| MUT-06 | Failover writes `active_account_id` to store | Store default never mutated by failover |
| MUT-07 | Failover rewrites `account_pin` / session meta `account` to new serving key | D4 original binding stability |
| MUT-08 | `recover` triggers forced token refresh on 429 | Rule 1: no refresh before quota switch |
| MUT-09 | `codex_classify_quota` returns eligible for missing/NULL marker or bare 429 | Fail-closed classification |
| MUT-10 | `codex_classify_quota` accepts `workspace_owner_credits_depleted` (shared credits) | Shared credit codes never rotate |
| MUT-11 | `capture_sse_header` truncates >63-byte value into 63-byte buffer instead of rejecting | Header length guard (64-byte padded marker mutant!) |
| MUT-12 | `codex_auth` allows failover when `died_midstream != 0` | Midstream death never rotates |
| MUT-13 | `refresh_transaction` deletes pool account on `invalid_grant` (current `.8` bug!) | Non-destructive retention `T-RTX-02` |
| MUT-14 | `refresh_transaction` returns `CRED_STORE_REMOVE` when last account rejected | Whole-entry wipe forbidden |
| MUT-15 | `refresh_transaction` spends in-memory `current_refresh_token` over fresher `entry_refresh` | Token lineage `T-RTX-06` |
| MUT-16 | `refresh_transaction` overwrites sibling account tokens or resets sibling fields | Sibling byte-preservation |
| MUT-17 | `codex_logout_run` wipes all accounts / honors `--all` | D5 active-only logout |
| MUT-18 | `codex_logout_parse_args` accepts `/logout codex --all` | Exact flag position rejection |
| MUT-19 | `codex_accounts_resolve_target` picks first match on ambiguous raw `account_id` instead of error | Ambiguity rejection with pool keys |
| MUT-20 | Switch notice queued twice (or emitted on unpin/D3 fallback) | Exact once-only notice strings and triggers |
| MUT-21 | `set_preferred` D3 TEMPORARILY unavailable falls back to route default and overwrites meta instead of returning `UNAVAILABLE` fail-closed | Fail-closed resume contract |
| MUT-22 | `key_pool_headers` sends `x-api-key` to OpenAI wire or Bearer to Anthropic wire / omits `anthropic-version` | Vendor wire header contract |
| MUT-23 | Custom route inherits Codex `classify_quota` or `openai` pool env vars without explicit config | Route isolation / fail-closed custom routes |
| MUT-24 | `accounts_add` calls `codex_login_run` on non-codex route (current `.9` bug!) | Per-route add dispatch `T-PLG-04` |
| MUT-25 | `tier_accounts_strategy_valid` silently ignores invalid `accounts.strategy` string | Config validation fail-closed |

### Offline coverage gate protocol (`gcov`)

- Run inside `hax-dev:local` container with a dedicated build dir (never touching user's `build`):
  `meson setup build-cov -Ddefault_library=shared -Db_coverage=true --buildtype=debug` (plus any
  project-required options matching default `meson setup` — read `scripts/check.py` for standard
  setup flags and mirror them). Build and run ONLY the focused pool/rotation/accounts/login/
  stream_retry/cred_store/http/config test binaries (via `scripts/check.py test <names>` with
  `BUILD_DIR=build-cov` or `meson test -C build-cov <targets>` if check.py hardcodes builddir —
  check `scripts/check.py` for `BUILD_DIR` env support first, it is documented in `AGENTS.md`).
- Before measuring, delete stale `.gcda` files so percentages reflect the exact clean run.
- Run `gcov -b -c` on the corresponding `.gcno` in `build-cov/meson-private`/`src` object dir (use
  `gcov -o <objdir> <source-file>` — locate exact object path via `find build-cov -name '*.gcno'`).
- Target functions/line ranges: every pool/rotation function listed in impact tables B, C, D, E
  plus `codex_accounts.c` (whole file), `accounts.c` (pool command functions), `codex_login.c`
  `refresh_transaction`/`logout_transaction`/`logout_parse_args`/`codex_logout_run`, `agent_loop.c`
  `agent_loop_run` hook call. Report `Lines executed:XX.XX%` AND `Branches executed:XX.XX%` (and
  `Taken at least once`) per function/file in Beads `.13` notes. Target = 100.00% on those
  functions; any residual `#####` line or non-taken branch gets a test added, never silently
  ignored. Combine coverage of unit tests AND loopback tests (running them against the same
  `build-cov` tree merges `.gcda` counters automatically!).

### Open design/contract discrepancies surfaced by impact analysis (must be resolved explicitly, never silently guessed)

- **D-CURSOR (RR cursor position after pin/unpin/preferred/failover) — RULE RECORDED (user may
  override with one word)**: normative rule now stated in `docs/provider-account-rotation-design.md`
  (§Rotation strategy and cadence): after explicit `pin` or preferred adoption, the first user turn
  serves that chosen account; after `unpin`, rotation resumes from the current serving account;
  after an in-turn failover switch, the new account keeps serving for the rest of that user turn;
  and after any of those events the RR cursor tracks the serving account so subsequent user turns
  step to its next enabled, non-exhausted successor (never a stale pre-pin/pre-switch cursor). The
  `test_pool_model.c` reference model checks this rule across the parameterized `codex_auth`,
  `key_pool`, and `store_pool` adapter instantiations against their public vtable observations.
- **D-FAILOVER-64 (`stream_retry.c:19` `max_failovers = 64`)**: filed as Beads bug `hax-hlj.14`.
  Uncapped pool with `>64` members cannot complete one bounded pass because transport loop caps
  switches at 64. Fix: bound switches by pool pass semantics (auth source's own once-per-credential
  `quota_exhausted` marks already bound a pass at `<= N` switches) and raise/derive transport loop
  ceiling from pool size (or pass budget callback) rather than hardcoded 64. Verified red test with
  70-account pool (`T-FO-64`).
- **D-KEYPOOL-DUP (resolved by `hax-hlj.10`)**: `codex_auth`, `key_pool`, and `store_pool` retain
  adapter-specific credential containers and header schemes while sharing `pool_state`, canonical
  pool-key encoding, target resolution, notice FIFO, RR stepping, and bounded quota failover in
  `src/providers/account_pool.c`. `test_pool_model.c` asserts all three against the same model via
  public vtable observations (not internal struct layout).

## Live validation handoff (`hax-hlj.4`)

This section records the live validation protocol and policy checklist for `hax-hlj.4` (closed).
Any further live runs use it interactively together with the user on the user's real Codex OAuth
accounts and quota state — NEVER autonomously by an agent and NEVER as part of `scripts/check.py`.
Listing its checks here records the `.4` protocol, not a claim that every check is re-run here.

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


## AC5 branch-coverage residual exclusions (user-approved 2026-12-25)

Final clean `BUILD_DIR=build-cov` run after wiping all `.gcda` files: **27/27 suites green**, tracking 85 target functions (33 of them non-100% on raw branch count before exclusions). Production `src/` diff hash unchanged (`315fa61cbe079e4485c051ec5db55bbab066ee0cc9cd0bb4e4a8c169c39a1c5f`); no tests staged or committed.

Initial `.13` clean baseline left 56 unhit target branch edges. Per explicit user decision (`cover_and_exclude_55`), `accounts.c:641` (`21->23`) was covered with a real test (`test_accounts_add_live_non_codex_provider_residual` in `tests/commands/test_accounts.c`: custom-id `codex-alt` `http_provider_new` with `codex_auth_source` backed by `start_https_token_mock` device OAuth success, reaching `login_add == 0` with live non-codex provider so L641 `!state->provider` false branch executes). Re-running the full clean 27-suite `build-cov` verification confirmed **55 remaining unhit branch edges** and **11 zero-count lines** (all 11 lines are bodies of those proven-unreachable branches). The user approved excluding all 55 edges and the 11 lines.

### 55 excluded branch edges

| File:line | Branch edge (src->dst block) | Classification | Technical proof |
|---|---|---|---|
| `src/commands/accounts.c:636` | `13->23` | UNREACHABLE | CODEX-only vendor_ops invariant: `resolve_accounts_route` maps `ACCOUNTS_POOL_STORE`/`ACCOUNTS_POOL_ENV`/`ACCOUNTS_POOL_NONE` routes so L627-634 return before L636 (STORE/ENV/other handled at L615-634; L627-634 specifically exits for `route->kind == ACCOUNTS_POOL_NONE`). Only `ACCOUNTS_POOL_CODEX` reaches L636, and for CODEX `resolve_accounts_route` (src/commands/accounts.c:171-172) sets `route.vendor_ops = &CODEX_VENDOR_OPS`. `CODEX_VENDOR_OPS` (src/commands/accounts.c:114-122) has `.capabilities = ... | POOL_CAP_LOGIN | ...` and `.login_add = codex_vendor_login_add` (non-NULL). Fresh CFG confirmed the siblings: `13->14` count 7 (all non-NULL `vendor_ops` executions), `14->15` count 7 (all `POOL_CAP_LOGIN` present), `15->16` count 7 (all `login_add` non-NULL), and `13->23`/`14->23`/`15->23` count 0. Therefore all three false-guard edges are impossible. |
| `src/commands/accounts.c:636` | `14->23` | UNREACHABLE | POOL_CAP_LOGIN present on CODEX_VENDOR_OPS: `resolve_accounts_route` maps `ACCOUNTS_POOL_STORE`/`ACCOUNTS_POOL_ENV`/`ACCOUNTS_POOL_NONE` routes so L627-634 return before L636 (STORE/ENV/other handled at L615-634; L627-634 specifically exits for `route->kind == ACCOUNTS_POOL_NONE`). Only `ACCOUNTS_POOL_CODEX` reaches L636, and for CODEX `resolve_accounts_route` (src/commands/accounts.c:171-172) sets `route.vendor_ops = &CODEX_VENDOR_OPS`. `CODEX_VENDOR_OPS` (src/commands/accounts.c:114-122) has `.capabilities = ... | POOL_CAP_LOGIN | ...` and `.login_add = codex_vendor_login_add` (non-NULL). Fresh CFG confirmed the siblings: `13->14` count 7 (all non-NULL `vendor_ops` executions), `14->15` count 7 (all `POOL_CAP_LOGIN` present), `15->16` count 7 (all `login_add` non-NULL), and `13->23`/`14->23`/`15->23` count 0. Therefore all three false-guard edges are impossible. |
| `src/commands/accounts.c:637` | `15->23` | UNREACHABLE | `login_add` non-NULL on CODEX_VENDOR_OPS: `resolve_accounts_route` maps `ACCOUNTS_POOL_STORE`/`ACCOUNTS_POOL_ENV`/`ACCOUNTS_POOL_NONE` routes so L627-634 return before L636 (STORE/ENV/other handled at L615-634; L627-634 specifically exits for `route->kind == ACCOUNTS_POOL_NONE`). Only `ACCOUNTS_POOL_CODEX` reaches L636, and for CODEX `resolve_accounts_route` (src/commands/accounts.c:171-172) sets `route.vendor_ops = &CODEX_VENDOR_OPS`. `CODEX_VENDOR_OPS` (src/commands/accounts.c:114-122) has `.capabilities = ... | POOL_CAP_LOGIN | ...` and `.login_add = codex_vendor_login_add` (non-NULL). Fresh CFG confirmed the siblings: `13->14` count 7 (all non-NULL `vendor_ops` executions), `14->15` count 7 (all `POOL_CAP_LOGIN` present), `15->16` count 7 (all `login_add` non-NULL), and `13->23`/`14->23`/`15->23` count 0. Therefore all three false-guard edges are impossible. |
| `src/commands/accounts.c:863` | `9->20` | UNREACHABLE | switch default jump-table arm excluded by outer L859-861 guard: `codex_accounts_parse_command` (`src/providers/codex_accounts.c:231-281`) returns action from `enum codex_accounts_action` (`src/providers/codex_accounts.h:84-91`: LIST, ADD, REMOVE, PIN, UNPIN, INVALID). The outer `if` at L859-861 permits only the 5 valid actions to reach `switch (action)` at L863; L863 `switch` has 5 explicit cases (blocks 10, 12, 14, 16, 18 with counts 44, 10, 31, 40, 16) and `default: break;` at L879-880 (block 20). Since action is one of the 5 explicit cases, the `default:` jump-table edge `9->20` (fresh count 0 vs 5 case counts) and default label lines 879-880 never execute. |
| `src/commands/accounts.c:884` | `23->25` | UNREACHABLE | `error` always non-NULL from parse_command INVALID: fresh CFG B23 has `inc=[(7,8)]` and `out=[(24:8 ft=1), (25:0 ft=0)]`; `23->24` is `error != NULL` and `23->25` is `error == NULL` fallback string at L884 `ui_error("%s", error ? error : "invalid /accounts action")`. Reached from `accounts_command` else branch (L883) only when `codex_accounts_parse_command(rest, &action, &error)` returned `CODEX_ACCOUNTS_INVALID`. In `src/providers/codex_accounts.c:231-281`, INVALID is returned only when verb is unknown or missing required operand, and every such path assigns `*error_out = xstrdup(...)` (L268) or `*error_out = xasprintf(...)` (L278) when `error_out` is non-NULL. Caller passes `&error` (non-NULL) and `xstrdup`/`xasprintf` never return NULL (`src/xalloc.c`), so `error` is non-NULL on all INVALID exits (`23->24` c=8 = all 8 calls) and `23->25` cannot be taken. |
| `src/commands/accounts.c:249` | `15->16` | UNREACHABLE | `pool.count == 0` after parse==0 impossible: L249 condition is `if (!entry || codex_account_pool_from_entry(entry, &pool) != 0 || pool.count == 0)` (exact line verified in source). Blocks: B12 `!entry` (`12->13` continue, `12->16` short-circuit to L250), B14 `pool_from_entry != 0` (`14->15` parse==0 c=17, `14->16` parse!=0 c=2), B15 `pool.count == 0` (`15->20` count!=0 c=17, `15->16` count==0 c=0). B15 is reached ONLY after B14 `14->15` where `codex_account_pool_from_entry` returned 0. That function (`src/providers/codex_accounts.c:108-113`) frees pool and returns -1 whenever `out->count == 0`, returning 0 only when `out->count > 0`. Hence `pool.count == 0` is false whenever B15 is evaluated (`15->20` 17/17 times), making `15->16` unreachable. |
| `src/commands/accounts.c:272` | `43->46` | UNREACHABLE | `active_key` never NULL after L256-261 fallback: L272 `int is_active = active_key && strcmp(key, active_key) == 0;` (after L256-261: if `active_key` is NULL/empty, `active_owned = codex_account_cred_pool_key(&pool.accounts[pool.active])` and `active_key = active_owned`). `codex_account_cred_pool_key` -> `codex_account_pool_key` -> `pool_key_encode` returns non-NULL for any non-empty `account_id`, and pool entries have non-empty `account_id` enforced by `cred_from_object` (`src/providers/codex_accounts.c:51-54`). Thus by L272 `active_key` is non-NULL: fresh CFG B43 (`active_key` test) has `43->44` count 39 (`active_key != NULL`) and `43->46` count 0 (`active_key == NULL`). (`44->45` c=17 and `44->46` c=22 are the strcmp equal/unequal arms, which are already hit.) |
| `src/commands/accounts.c:799` | `41->47` | UNREACHABLE | in-memory `entry` unmodified, `resolve_target` guarantees row present: L798 `target_obj = codex_accounts_entry_find(entry, resolved_key);` (L799 `int needs_relogin = target_obj && ...`). L789-790 requires `entry` non-NULL and `codex_accounts_resolve_target(entry, target, &resolved_key, ...) == 0`, which resolved `resolved_key` to the canonical pool key of a row inside `entry`. Between L789 and L798 only `entry_label_for_key(entry, resolved_key, ...)` (read-only) runs — `entry` is an in-memory `json_t *` and no code writes to it. `codex_accounts_entry_find` (`src/providers/codex_accounts.c:349-377`) matches a row by comparing `codex_accounts_object_pool_key(row)` with `resolved_key` (L356-362), so it must find that same row -> `target_obj != NULL`. Fresh B41 `41->42` c=12 (`target_obj != NULL`), `41->47` c=0 (`target_obj == NULL`). |
| `src/commands/accounts.c:717` | `26->28` | UNREACHABLE | `cred_store_file_path()` deterministic & non-NULL proven by L698 `pre`: L716 `path = cred_store_file_path();` inside `if (updated < 0)` at L715; L717 is `path ? path : "the hax state directory"`. `cred_store_file_path()` (`src/cred_store.c:16-24`) deterministically computes the path from process XDG/env state with no global mutable cache that changes between calls. `pre = cred_store_get("codex")` at L698 succeeded non-NULL (mandatory to pass L702 `!pre` guard and reach L713), which itself resolved the same `cred_store_file_path()` to a non-NULL string. Between L698 and L716 this single-threaded path changes no XDG/env variables and runs no code that alters `HOME`/XDG, so `cred_store_file_path()` at L716 returns the same non-NULL path (`26->27` taken, `26->28` `path == NULL` impossible). |
| `src/commands/accounts.c:723` | `31->32` | UNREACHABLE | `ctx.removed == 1` guaranteed in callback absent external writer: Pre-check at `src/commands/accounts.c:698-708` loads `pre = cred_store_get("codex")` (non-NULL) and calls `codex_accounts_resolve_target(pre, target, &resolved_key, ...) == 0`, which returns the canonical pool key `resolved_key` of a row present in `pre`. The only code between `json_decref(pre)` (L710) and `cred_store_update(..., accounts_remove_transaction, &ctx)` (L713) is initializing `struct accounts_remove_ctx ctx = {.pool_key = resolved_key}` (L712). `cred_store_update` (`src/cred_store.c:188-200`) opens/loads root and `entry = json_object_get(root, "codex")` synchronously from that same on-disk file in-process and calls `update(entry, ...)` directly. Under single-process execution with no concurrent external writer modifying `auth.json` in that microsecond window (the unit-test model; `t_tempdir()` per-test store, no other processes touch it), the file content read by `cred_store_update` is identical to `pre`: - `entry` is non-NULL -> callback L658 `!entry` is false (`2->4` c=14 taken, `2->3` never; L659 never executes). - `ctx->pool_key = resolved_key` still matches the row in `entry` via `codex_accounts_entry_find` (`object_pool_key` comparison for canonical composite keys) -> L660 `!account` false (`5->7` |
| `src/commands/accounts.c:658` | `2->3` | UNREACHABLE | `entry` non-NULL from unchanged store read: Pre-check at `src/commands/accounts.c:698-708` loads `pre = cred_store_get("codex")` (non-NULL) and calls `codex_accounts_resolve_target(pre, target, &resolved_key, ...) == 0`, which returns the canonical pool key `resolved_key` of a row present in `pre`. The only code between `json_decref(pre)` (L710) and `cred_store_update(..., accounts_remove_transaction, &ctx)` (L713) is initializing `struct accounts_remove_ctx ctx = {.pool_key = resolved_key}` (L712). `cred_store_update` (`src/cred_store.c:188-200`) opens/loads root and `entry = json_object_get(root, "codex")` synchronously from that same on-disk file in-process and calls `update(entry, ...)` directly. Under single-process execution with no concurrent external writer modifying `auth.json` in that microsecond window (the unit-test model; `t_tempdir()` per-test store, no other processes touch it), the file content read by `cred_store_update` is identical to `pre`: - `entry` is non-NULL -> callback L658 `!entry` is false (`2->4` c=14 taken, `2->3` never; L659 never executes). - `ctx->pool_key = resolved_key` still matches the row in `entry` via `codex_accounts_entry_find` (`object_pool_key` comparison for canonical composite keys) -> L660 `!account` false (`5->7` c=14 taken, `5->6` ne |
| `src/commands/accounts.c:661` | `5->6` | UNREACHABLE | `account` found by canonical `resolved_key`: Pre-check at `src/commands/accounts.c:698-708` loads `pre = cred_store_get("codex")` (non-NULL) and calls `codex_accounts_resolve_target(pre, target, &resolved_key, ...) == 0`, which returns the canonical pool key `resolved_key` of a row present in `pre`. The only code between `json_decref(pre)` (L710) and `cred_store_update(..., accounts_remove_transaction, &ctx)` (L713) is initializing `struct accounts_remove_ctx ctx = {.pool_key = resolved_key}` (L712). `cred_store_update` (`src/cred_store.c:188-200`) opens/loads root and `entry = json_object_get(root, "codex")` synchronously from that same on-disk file in-process and calls `update(entry, ...)` directly. Under single-process execution with no concurrent external writer modifying `auth.json` in that microsecond window (the unit-test model; `t_tempdir()` per-test store, no other processes touch it), the file content read by `cred_store_update` is identical to `pre`: - `entry` is non-NULL -> callback L658 `!entry` is false (`2->4` c=14 taken, `2->3` never; L659 never executes). - `ctx->pool_key = resolved_key` still matches the row in `entry` via `codex_accounts_entry_find` (`object_pool_key` comparison for canonical composite keys) -> L660 `!account` false (`5->7` c=14 taken, `5->6` n |
| `src/commands/accounts.c:664` | `10->13` | UNREACHABLE | resolved pool rows always have non-empty `refresh_token`: L663-664: `const char *token = json_string_value(json_object_get(account, "refresh_token")); if (token && *token)`. Fresh CFG: B9 tests `token` (`9->10` non-NULL / skip), B10 tests `*token` (`10->11` non-zero char -> body c=13; `10->13` `*token == 0` -> L666 c=0). `account` at L660 was found by `codex_accounts_entry_find(entry, ctx->pool_key)` for `ctx->pool_key = resolved_key`, which came from `codex_accounts_resolve_target` on a `codex_account_pool` entry. Pool members are built exclusively by `codex_account_pool_from_entry` from rows passing `cred_from_object` (`src/providers/codex_accounts.c:49-54`), which rejects rows where `refresh_token` is NULL or `*refresh_token == 0`. Therefore every resolvable pool row's `"refresh_token"` JSON string is non-empty, so `*token == 0` (`10->13`) cannot occur. |
| `src/commands/login.c:147` | `4->6` | UNREACHABLE | `codex_logout_parse_args` always sets `*error_out` via xstrdup/xasprintf on `rc != 0`: L146 `int rc = codex_logout_parse_args(argument, &provider_name, &parse_error);` passes non-NULL `&parse_error` as `error_out`; L147 is `ui_error("%s", parse_error ? parse_error : "invalid logout arguments")`. In `codex_logout_parse_args` (`src/providers/codex_login.c:918-987`), `rc = -1` occurs ONLY at `--all` (`*error_out = xstrdup(CODEX_LOGOUT_ALL_MSG)`), unknown `-` flag (`*error_out = xasprintf(...)`), or extra positional argument (`*error_out = xasprintf(...)`); all other exits return 0. Since `xstrdup`/`xasprintf` never return NULL (`src/xalloc.c` aborts on OOM), `rc != 0` at L147 always implies `parse_error != NULL` (`4->5` c=6 taken, `4->6` `parse_error == NULL` count 0). |
| `src/config.c:379` | `2->6` | UNREACHABLE | B2 entry block executes 76 times total and `2->3` count=76 with `inc(B2)=[]`: Source lines 378-379 are `char *rendered = json_is_string(node) ? xstrdup(json_string_value(node))` / `: json_dumps(node, JSON_ENCODE_ANY | JSON_COMPACT);`. Fresh gcov CFG of `strategy_failure`: - B2 has line [379], `inc=[]` (no incoming branch edges from any other block — function entry block, never revisited inside the call), and `out=[(3:76, ft=1), (6:0, ft=0)]`. - B3 has line [378], `inc=[(2,76)]`, `out=[(4:22, ft=1), (6:54, ft=0)]`. B3 is the `json_is_string(node)` condition block (`4` = true -> `xstrdup(json_string_value(node))` c=22, `6` = false -> `json_dumps(...)` c=54; 22 + 54 = 76). B2 is entered once per call with total execution count 76, and all 76 executions leave B2 via `2->3` (`count=76`, 100% of B2 executions) to evaluate `json_is_string` at B3. The alternate block edge `2->6` from entry block B2 directly to block 6 has count 0 and no feasible execution path (every call must pass through B2's sole executed exit `2->3`), so `2->6` is a compiler-emitted redundant CFG edge that cannot be taken; both genuine ternary arms are covered at B3's 22 vs 54 split. |
| `src/config.c:399` | `29->30` | UNREACHABLE | jansson `json_object_iter_value` never returns NULL for valid iterator: Fresh CFG for loop 1 (L399): B26 is `key` test (`26->27` enter body c=41813; `26->30` exit loop c=41758), B29 is second operand `(value = json_object_iter_value(...))` (`29->13` back to body block 13 when non-NULL c=41813; `29->30` exit to L415 loop block 30 when `value == NULL` c=0). For loop 2 (L415): B44 is `name` test (`44->45` c=41985; `44->48` exit c=41904), B47 is `member = json_object_iter_value(...)` (`47->32` back to body block 32 when non-NULL c=41985; `47->48` exit to L425 `return 0` block 48 when `member == NULL` c=0). Per `jansson.h:211,216` and jansson's storage invariant (values stored in objects are always non-NULL `json_t *` pointers; JSON null is `json_null()`), `json_object_iter_value` on any iterator produced by the foreach walk returns a non-NULL pointer -> `29->30` and `47->48` (`value == NULL` / `member == NULL` exits) are impossible. |
| `src/config.c:401` | `13->15` | UNREACHABLE | jansson `json_is_object` NULL operand guarded by loop-value non-NULL: L401 is `if (!json_is_object(block)) continue;`. `json_is_object(block)` = `(block && json_typeof(block) == JSON_OBJECT)` (`jansson.h:81`). Fresh CFG B13 has `inc=[(29, 41813)]` (its ONLY incoming edge is `29->13` from the foreach loop-value block, which only branches to B13 when `value` — i.e., `block` — is non-NULL) and `out=[(14:41813, ft=1), (15:0, ft=0)]`. B13 evaluates the first operand `block != NULL` of `json_is_object(block)`; `13->14` enters the `json_typeof(block) == JSON_OBJECT` check (B14, which splits `14->15` non-object continue c=6 and `14->16` object body c=41807), while `13->15` is the `block == NULL` short-circuit to `continue`. Because `block` came from `json_object_iter_value` and B13 is entered exclusively on `value != NULL` (`29->13`), `block` is provably non-NULL at B13, so `13->15` can never execute. |
| `src/config.c:415` | `47->48` | UNREACHABLE | second `json_object_foreach` iter_value never NULL: Fresh CFG for loop 1 (L399): B26 is `key` test (`26->27` enter body c=41813; `26->30` exit loop c=41758), B29 is second operand `(value = json_object_iter_value(...))` (`29->13` back to body block 13 when non-NULL c=41813; `29->30` exit to L415 loop block 30 when `value == NULL` c=0). For loop 2 (L415): B44 is `name` test (`44->45` c=41985; `44->48` exit c=41904), B47 is `member = json_object_iter_value(...)` (`47->32` back to body block 32 when non-NULL c=41985; `47->48` exit to L425 `return 0` block 48 when `member == NULL` c=0). Per `jansson.h:211,216` and jansson's storage invariant (values stored in objects are always non-NULL `json_t *` pointers; JSON null is `json_null()`), `json_object_iter_value` on any iterator produced by the foreach walk returns a non-NULL pointer -> `29->30` and `47->48` (`value == NULL` / `member == NULL` exits) are impossible. |
| `src/config.c:421` | `36->41` | UNREACHABLE | `object_get_dotted(root, name)` finds top-level `name` via `json_object_get`: L420 `node = object_get_dotted((json_t *)root, name);` and L421 `if (node && !strategy_node_valid(node))`, where `name` is the current key of `json_object_foreach((json_t *)root, name, member)` at L415. `object_get_dotted` (`src/config.c:518-525`) first executes `json_t *value = json_object_get(root, key); if (value) return value;` at lines 523-525. Because `name` is a key currently present at top level of `root` (bound by `json_object_iter_key` in the L415 foreach), `json_object_get(root, name)` returns that exact member `member` — a non-NULL `json_t *` — and `object_get_dotted` returns it immediately at line 525. Hence `node` is always non-NULL at L421: fresh B36 `36->37` (`node != NULL` -> evaluate `strategy_node_valid`, c=4) vs `36->41` (`node == NULL` short-circuit, c=0) — `36->41` is impossible. |
| `src/provider.h:317` | `2->5` | UNREACHABLE (crash-only arm) | Exact `provider == NULL` arm of `if (provider && provider->begin_user_turn)` at `src/agent_loop.c:458-459` (`continued == 0`, header inline at `src/provider.h:317`). `loop_run_active` always enters turn 0 (`src/agent_loop.c:263`, `max_turns <= 0 || turn_n < max_turns`) and `agent_loop_turn_run` unconditionally dereferences `provider` (`resolve_model_info` `src/model_meta.c:505-512`, then `provider->stream(provider, ...)` `src/agent_stream.c:89`), causing guaranteed SIGSEGV (experimentally confirmed by Group C). No non-crashing execution can traverse `2->5`. |
| `src/providers/codex.c:156` | `17->18` | UNREACHABLE | L156 is `if (result != 0 |
| `src/providers/codex.c:183` | `34->36` | UNREACHABLE | L183 is `email && *email ? email : account_id` (`src/providers/codex.c:183`). `34->36` is `email != NULL && *email == 0` (ternary choosing `account_id` from non-NULL empty `email`). `email` comes from `codex_auth_session_email` = `session->auth.email` (`src/providers/codex_auth.c:1174-1176`). Every writer of `session->auth.email` (`src/providers/codex_auth.c:105,117,148`), `cred->email` (`src/providers/codex_auth.c:771`, `src/providers/codex_accounts.c:65`), and `pool.accounts[].email` (`src/providers/codex_auth.c:319,437`, `src/providers/codex_accounts.c:65`) traces back to `codex_jwt_email(...)`. `codex_jwt_email` returns `email && *email ? xstrdup(email) : NULL` (`src/providers/codex_auth.c:63`), i.e. strictly NULL or a non-empty string — never `""`. |
| `src/providers/codex.c:186` | `39->41` | UNREACHABLE | L186 is `if (rate_limit && !json_is_null(rate_limit))` (`src/providers/codex.c:186`). Jansson 2.15.1 defines `#define json_is_null(json) ((json) && json_typeof(json) == JSON_NULL)` (`jansson.h:91`). Block 38 is outer `rate_limit` (`38->39` non-NULL, `38->45` NULL); block 39 is the macro's inner `(json)` operand (`39->40` non-NULL count=5, `39->41` inner NULL count=0); block 40 is `json_typeof != JSON_NULL` (`40->41` body L187 count=3, `40->45` JSON_NULL count=2). `39->41` requires inner `rate_limit == NULL` immediately after outer `rate_limit` already proved non-NULL in the same `&&` expression, with no intervening side effects on `rate_limit`. |
| `src/providers/codex_accounts.c:91` | `26->27` | UNREACHABLE | `codex_account_pool_index` L154-156 already scanned same raw `account_id` match: Source lines 88-93: `size_t index = codex_account_pool_index(out, active);` (L88); `if (index == SIZE_MAX) { for (size_t i = 0; i < out->count; i++) { if (strcmp(out->accounts[i].account_id, active) == 0) {` (L89-91) `index = i; break;` (L92-93). `codex_account_pool_index` (`src/providers/codex_accounts.c:143-158`) FIRST searches pool keys (L147-153) and THEN, in a second loop at L154-156, checks `strcmp(pool->accounts[i].account_id, pool_key) == 0` across every `i` in `0 .. count-1`, returning `i` on the first match. Thus `index == SIZE_MAX` at L88 guarantees NO `pool->accounts[i].account_id` equals `active` anywhere in the array. L90-91 iterates over the same unmodified `out->accounts[0..count-1]` comparing the identical `strcmp(out->accounts[i].account_id, active) == 0`, which must be false on every element -> `26->28` (loop increment) always taken (c=21), `26->27` (`strcmp == 0`) and L92-93 never execute. (Empirical note: we also tried an explicit unit test with an email-keyed pool row and raw `account_id` active — `codex_account_pool_index` matched raw `account_id` directly in its L154-156 loop and L91 was never reached, matching this proof.) |
| `src/providers/codex_accounts.c:398` | `22->25` | UNREACHABLE | `account["account_id"]` copied from non-empty `legacy_id` -> `key` non-NULL: L382 returns early if `entry.accounts` is already an array; L387 requires `legacy_id` = `json_string_value(json_object_get(entry, "account_id"))` non-NULL and non-empty. L389-395 copies fields from `entry` to fresh `account` via `FIELDS` which includes `"account_id"` as its first entry (L389, copy L392-394: `if (value) json_object_set_new(account, FIELDS[i], json_deep_copy(value))`), so `account["account_id"]` is that non-empty string. L397 `key = codex_accounts_object_pool_key(account)` calls `pool_key_encode` which is non-NULL for any non-empty `account_id` (`account_pool.c:24-28`). Hence `key != NULL` at L398 (`22->23` c=5 taken, `22->25` `key == NULL` impossible). |
| `src/providers/codex_accounts.c:575` | `6->7` | UNREACHABLE | `found` from `entry_find` always has non-empty `account_id` -> `key` non-NULL: L571 `found = codex_accounts_entry_find(entry, account_id);` must be non-NULL to pass L572 `if (!found) return -1;`. `codex_accounts_entry_find` (`src/providers/codex_accounts.c:349-377`) returns NULL early for `!account_id || !*account_id` (L351) and otherwise returns a row only if either (i) `codex_accounts_object_pool_key(row)` matched `account_id` (L358-362) — which requires non-NULL `object_pool_key(row)`, hence non-empty string `row.account_id` per `pool_key_encode` — or (ii) `id` (`row.account_id` string) matched `strcmp(id, account_id) == 0` (L366-377), which implies `id` non-NULL and non-empty (since `account_id` is non-empty). In both cases `found` carries a non-empty string `"account_id"`, so `key = codex_accounts_object_pool_key(found)` at L574 is non-NULL at L575 -> `6->8` taken (`key != NULL`), `6->7` (`!key`) and L576 never execute. |
| `src/providers/codex_accounts.c:433` | `25->28` | UNREACHABLE | L423-428 purge leaves only rows with non-empty `account_id` -> `key` non-NULL: In both the pre-loop and later loop over `array`, L423-428 first runs a purge pass removing every element `item` of `array` for which `item_id = json_string_value(json_object_get(item, "account_id"))` is NULL or `!*item_id` (via `json_array_remove(array, i - 1)` at L426). Between that purge (L423-428, `json_array_remove` at L427) and L433 (`int match = key && strcmp(key, pool_key) == 0;`) and the L448-451 loop (`cid` at L450), `array` contents are only read — no `json_array_append`/`insert`/`remove` on `array` occurs on the path to either loop. Therefore every `candidate` inspected has a non-empty string `"account_id"`, so `key = codex_accounts_object_pool_key(candidate)` at L432 and `cid = json_string_value(json_object_get(candidate, "account_id"))` at L450 are always non-NULL -> `25->28` (`key == NULL`) and `44->47` (`cid == NULL`) cannot execute. |
| `src/providers/codex_accounts.c:447` | `37->50` | UNREACHABLE | `in_id` non-NULL implied by non-NULL `pool_key` at L417-420: L417 `pool_key = codex_accounts_object_pool_key(account)` must be non-NULL because L418 `if (!pool_key)` immediately returns NULL at L419-420. `object_pool_key` -> `pool_key_encode` (`src/providers/account_pool.c:24-25`) returns non-NULL only when `account["account_id"]` is a non-NULL string with `*account_id != 0`. `in_id` at L444 is `json_string_value(json_object_get(account, "account_id"))` — the exact same field — so at L447 `in_id != NULL` (`37->38` always taken; `37->50` impossible) and `*in_id != 0` (`38->39` always taken; `38->50` impossible). |
| `src/providers/codex_accounts.c:447` | `38->50` | UNREACHABLE | `*in_id != 0` implied by non-NULL `pool_key` at L417-420: L417 `pool_key = codex_accounts_object_pool_key(account)` must be non-NULL because L418 `if (!pool_key)` immediately returns NULL at L419-420. `object_pool_key` -> `pool_key_encode` (`src/providers/account_pool.c:24-25`) returns non-NULL only when `account["account_id"]` is a non-NULL string with `*account_id != 0`. `in_id` at L444 is `json_string_value(json_object_get(account, "account_id"))` — the exact same field — so at L447 `in_id != NULL` (`37->38` always taken; `37->50` impossible) and `*in_id != 0` (`38->39` always taken; `38->50` impossible). |
| `src/providers/codex_accounts.c:451` | `44->47` | UNREACHABLE | L423-428 purge invariant leaves `candidate.account_id` non-empty -> `cid` non-NULL: In both the pre-loop and later loop over `array`, L423-428 first runs a purge pass removing every element `item` of `array` for which `item_id = json_string_value(json_object_get(item, "account_id"))` is NULL or `!*item_id` (via `json_array_remove(array, i - 1)` at L426). Between that purge (L423-428, `json_array_remove` at L427) and L433 (`int match = key && strcmp(key, pool_key) == 0;`) and the L448-451 loop (`cid` at L450), `array` contents are only read — no `json_array_append`/`insert`/`remove` on `array` occurs on the path to either loop. Therefore every `candidate` inspected has a non-empty string `"account_id"`, so `key = codex_accounts_object_pool_key(candidate)` at L432 and `cid = json_string_value(json_object_get(candidate, "account_id"))` at L450 are always non-NULL -> `25->28` (`key == NULL`) and `44->47` (`cid == NULL`) cannot execute. |
| `src/providers/codex_accounts.c:486` | `79->82` | UNREACHABLE | different-email guard unreachable: matched keys imply equal emails or `in_email == NULL`: Exact fresh block mapping from JSON `block_ids` on lines 481-489 (L486 has blocks `[77,78,79]`, L487 body block `[80,81]`, L489 `free(in_email)` block `[82]`): - B77 = `in_email` test: `77->78` (`in_email != NULL`, c=1991) and `77->82` (`in_email == NULL` -> skip body straight to L489, c=7 — already hit). - B78 = `!cur_email` test: `78->80` (`cur_email == NULL` short-circuit straight to body L487, c=1986) and `78->79` (`cur_email != NULL` -> evaluate `strcmp`, c=5). - B79 = `strcmp(cur_email, in_email) == 0` test: `79->80` (emails equal -> update `id_token`, c=5) and `79->82` (**emails differ** -> skip update to L489, c=0). So `79->82` requires `in_email != NULL` AND `cur_email != NULL` AND `cur_email != in_email` on a row `existing` that was matched as the target of this upsert. That combination is impossible: 1. `pool_key` at L417 is `codex_accounts_object_pool_key(account)` which computes `codex_jwt_email(account.id_token)` -> `in_email` and encodes via `pool_key_encode(in_email, account_id)`. Since `in_email != NULL` here, `pool_key` is the composite `"%zu:%s|%s"` form (`pool_key_encode` L26-27). 2. If `existing` matched by `object_pool_key(candidate) == pool_key` (L431-434), then `candi |
| `src/providers/codex_accounts.c:332` | `36->38` | UNREACHABLE | `key = cred_pool_key_cb` non-NULL for pool creds with non-empty `account_id`: L331-332 formats candidate key `key ? key : ""`. `key` comes from `cred_pool_key_cb(&pool, res.matches[i])` (`cred_pool_key_cb` -> `codex_account_cred_pool_key` -> `pool_key_encode` on pool entry). All pool entries came from `cred_from_object` (`src/providers/codex_accounts.c:49-54`) which enforces non-empty `account_id`, so `pool_key_encode` returns non-NULL (`xstrdup`/`xasprintf`). Therefore `key != NULL` at L332 (`36->37` c=9, `36->38` `key == NULL` impossible). |
| `src/providers/codex_accounts.c:339` | `44->46` | UNREACHABLE | L325 `else` implies AMBIGUOUS with `nmatches >= 2` -> `list` set non-NULL: L325 `else` branch is entered for `pool_target_resolve` status values other than `POOL_TARGET_OK` (0) and `POOL_TARGET_NOT_FOUND` (1). `enum pool_target_status` (`src/providers/account_pool.h:24-28`) has only three enumerators — `OK`, `NOT_FOUND`, `AMBIGUOUS` — and `pool_target_resolve` (`src/providers/account_pool.c:117-120`) sets `POOL_TARGET_AMBIGUOUS` only when `nfound >= 2`, with `.nmatches = nfound` (>=2) and `res.matches` populated. Hence the L327 loop (`for (i = 0; i < res.nmatches; i++)`) executes at least twice, and its first iteration (`if (!list) list = key;` at L329-330) assigns `list` to `key`, which is non-NULL per P21. Therefore `list` is non-NULL at L339's `list ? list : ""` -> `44->45` taken (c=7), `44->46` (`list == NULL`) impossible. |
| `src/providers/codex_accounts.c:221` | `7->10` | UNREACHABLE | B7 is `json_is_string` `node != NULL` operand entered only from L220 `if (node)` true branch `6->7`: L220-221: `if (node) { const char *strategy = json_is_string(node) ? json_string_value(node) : NULL; ... }` (or equivalent `value` assignment — exact semantics confirmed by CFG). `json_is_string(node)` expands (`jansson.h:83`) to `(node && json_typeof(node) == JSON_STRING)`. Fresh CFG: B6 (L220 `if (node)`) has `6->7` c=79457 (`node != NULL`) and `6->13` c=191 (`node == NULL` -> skip to L226 cleanup). B7 on L221 has `inc=[(6,79457)]` (sole incoming edge `6->7`), `out=[(8:79457, ft=1), (10:0, ft=0)]` — B7 is the macro's first operand `node != NULL`, branching to B8 (`json_typeof(node) == JSON_STRING` check: `8->9` string c=79451 and `8->10` non-string c=6, BOTH already hit) when non-NULL and `7->10` only on `node == NULL`. Since B7 is entered only from L220's `node != NULL` arm, `node` is always non-NULL at B7 -> `7->10` unreachable. (`8->10`, the genuine non-string-value arm, is already covered with c=6.) |
| `src/providers/codex_auth.c:497` | `35->36` | UNREACHABLE | - Source: `src/providers/codex_auth.c:494-497`: `if (session->sel.current == SIZE_MAX || session->sel.current >= session->pool.count) sync_current_account(session); size_t from = session->sel.current; if (from == SIZE_MAX || from >= session->pool.count)` - `sync_current_account` (`src/providers/codex_auth.c:339-344`) sets `sel.current = codex_account_pool_index(...)`, which returns only `SIZE_MAX` or a valid index `< session->pool.count` (`codex_account_pool_index` loop over `0..count` in `src/providers/codex_accounts.c`). Nothing mutates `session->pool` between L494 and L497. - Hence at L497 `from` is either `SIZE_MAX` (block 34 true edge `34->36`, count=4 — directly enters L498 assignment block 36) or `< pool.count` (block 35 false edge `35->39`, count=10798). Block 35 is the second operand `from >= session->pool.count`: its true edge `35->36` requires `from >= pool.count` with `from != SIZE_MAX`, which cannot survive L494–L496. |
| `src/providers/codex_auth.c:790` | `6->15` | UNREACHABLE | - Line 790 branch blocks from JSON: `(4,5)` and `(4,15)` on first operand `session->auth.access_token`; `(5,6)` and `(5,15)` on second operand `session->sel.pin_key`; `(6,7)` and `(6,15)` on third operand **`session->auth.account_id`**. - L790 body is entered only from L784 `if (!session->auth.access_token)` after `load_pinned_auth(session, &session->auth)` (`src/providers/codex_auth.c:784-788`), which calls `codex_auth_load_account(out, session->sel.pin_key, NULL)` (`codex_auth.c:775-778`). - `load_pinned_auth` leaves `access_token` non-NULL (required for block 4 `4->5`) only when loading returned `CODEX_AUTH_OK` (`codex_auth.c:166-173`). `CODEX_AUTH_OK` from `codex_auth_from_store_entry` guarantees non-empty non-NULL `account_id`: legacy path explicitly rejects `!account_id || !*account_id` (`src/providers/codex_auth.c:140-143`), and pool path uses `cred_from_object` which rejects `!account_id || !*account_id` (`src/providers/codex_accounts.c:52-53`, sets `xstrdup` at `:58`) and passes it to `cred_to_auth`. If `load_pinned_auth` fails, `access_token` is NULL and block 4 goes `4->15` without ever reaching block 6. Thus block 6 (`account_id` check) is never false when reached. |
| `src/providers/codex_auth.c:792` | `8->11` | UNREACHABLE | - L792 `int same = cur_key && strcmp(cur_key, session->sel.pin_key) == 0;`: block 8 is `cur_key` NULL check (`8->9` non-NULL count=4, `8->11` NULL count=0). `cur_key = auth_pool_key(&session->auth)` (`codex_auth.c:791`), which delegates to `codex_account_pool_key(email, account_id)` -> `pool_key_encode` (`src/providers/codex_auth.c:334-337`, `src/providers/account_pool.c:116-118`). - `pool_key_encode` (`src/providers/account_pool.c:22-29`) returns NULL **only** at `:24-25` `if (!account_id || !*account_id) return NULL;`; otherwise it returns `xasprintf`/`xstrdup` (`:27-28`), and xalloc aborts on OOM rather than returning NULL (`src/xalloc.c`). - Inside L790's body `session->auth.account_id` was just proven non-NULL (and non-empty from `load_pinned_auth` above), so `pool_key_encode` cannot return NULL -> `cur_key` non-NULL -> `8->11` impossible. |
| `src/providers/codex_auth.c:866` | `6->36` | UNREACHABLE | - `enum codex_refresh_result` (`src/providers/codex_login.h:36-41`) has **exactly four** enumerators: `CODEX_REFRESH_FRESH` (=0), `CODEX_REFRESH_TRANSIENT` (=1), `CODEX_REFRESH_DEAD` (=2), `CODEX_REFRESH_REJECTED` (=3). - The `switch (codex_login_ensure_fresh(...))` at `src/providers/codex_auth.c:866-920` has explicit `case` labels for **all four** values and **no `default:` label**: `case CODEX_REFRESH_FRESH:` (`:867`, target block 7 count=6), `case CODEX_REFRESH_TRANSIENT:` (`:874`, target block 9 count=6), `case CODEX_REFRESH_REJECTED:` (`:878`, target block 10 count=9), `case CODEX_REFRESH_DEAD:` (`:917`, `break;` at `:919`, target block 35 count=14), then `}` at `:920`. - GCC emitted a 5-entry jump table for the dense 0..3 switch plus the default-table fallback slot; block 36 (`6->36`) is that compiler-generated default destination for out-of-range enum values. It can be taken only by an enum value outside `{0,1,2,3}`, which cannot occur in defined C execution (`codex_login_ensure_fresh` returns only the four enum constants, e.g. `src/providers/codex_login.c:476` for REJECTED). Not reachable without undefined behavior; there is no source-level `default:` arm to exercise. |
| `src/providers/codex_auth.c:884` | `11->15` | UNREACHABLE | - Inside `case CODEX_REFRESH_REJECTED:`, block 11 is `if (cur_key)` (`cur_key` computed via `auth_pool_key(&session->auth)` -> `pool_key_encode`, NULL iff `session->auth.account_id` is NULL or empty, `src/providers/account_pool.c:24-25`). `11->12` (`cur_key != NULL`) count=9, `11->15` count=0. - `codex_login_ensure_fresh` returns `CODEX_REFRESH_REJECTED` only when `tx.rejected` is set (`src/providers/codex_login.c:472-476`), which happens at `:413` inside POST response handling — **after** `refresh_transaction`'s store-row lookup guard (`src/providers/codex_login.c:371-379`). - `refresh_transaction` initializes `tx->current_pool_key = codex_account_pool_key(auth->email, auth->account_id)` (`src/providers/codex_login.c:462-466`), then at `:377-379` does `json_t *account = codex_accounts_entry_find(entry, tx->current_pool_key); if (!account) return CRED_STORE_KEEP;`. - `codex_accounts_entry_find` immediately returns NULL when `!account_id || !*account_id` (`src/providers/codex_accounts.c:351-352`), and `pool_key_encode` yields NULL/empty only when `auth->account_id` is NULL or empty. Any session reaching POST refresh (and thus `tx->rejected = 1` -> REJECTED) necessarily has non-empty `auth->account_id` and a non-NULL `current_pool_key` -> on return to `recover`, `cur_key` is non-NU |
| `src/providers/codex_auth.c:644` | `25->60` | UNREACHABLE | - L644 branches from JSON: `(24,25)` count=17590 and `(24,60)` count=5730 on block 24 (`parsed == 1`); `(25,26)` count=17590 and `(25,60)` count=0 on block 25 (`account_id`); block 26 is line 645's VLA ternary (`26->27` vs `26->28` proven above). - Therefore `25->60` is the `parsed == 1 && account_id == NULL` arm (`account_id == NULL` jumping to the `else` free block 60). - In `pool_key_decode` (`src/providers/account_pool.c:32-75`), the **only** two `return 1;` paths are `:40-43` (non-digit first char: `*account_id_out = xstrdup(key); return 1;`) and `:49-52` (all-digit key without colon: `*account_id_out = xstrdup(key); return 1;`). Both unconditionally assign a non-NULL `xstrdup` allocation to `*account_id_out` (caller passed `&account_id` non-NULL at `src/providers/codex_auth.c:625`; xalloc aborts on OOM). Hence `parsed == 1` strictly implies `account_id != NULL`, making block 25's false edge `25->60` impossible. |
| `src/providers/codex_auth.c:967` | `13->15` | UNREACHABLE | - Line 967 branches: block 12 is `pool_from_entry(entry, &pool) == 0` (`12->13` count=2 means `pool_from_entry` succeeded, `12->15` count=2 means it failed); block 13 is `pool.count > 0` (`13->14` count=2, `13->15` count=0). - `codex_account_pool_from_entry` returns `0` only after its terminal guard `if (out->count == 0) { free(out->accounts); memset(out, 0, sizeof(*out)); return -1; } return 0;` at `src/providers/codex_accounts.c:108-113`. - Therefore `pool_from_entry(...) == 0` (control reaching block 13) strictly guarantees `pool.count > 0` (and non-zero `pool.accounts`). Block 13's false edge `13->15` (`pool.count == 0`) is unreachable. |
| `src/providers/codex_login.c:410` | `33->36` | UNREACHABLE (libcurl invariant) | L410 `result == 0 && status < 200` in `request_usercode` (`src/providers/codex_login.c:410`) follows `http_post` -> `buffered_request` (`src/transport/http.c:410-486`), which sets `*status_out = result == 0 ? status : 0` and returns `0` only when libcurl `result == CURLE_OK` (0). libcurl only reports `CURLE_OK` with an informational `response_code` if a final non-1xx response follows (updating `response_code`); an EOF after a lone 1xx returns `CURLE_GOT_NOTHING` (52). Verified on this host with loopback servers closing after HTTP 100, 102, and 199: curl exit 52 in all cases, so `result != 0` whenever status would be < 200. |
| `src/providers/http_provider.c:420` | `3->6` | UNREACHABLE | L420 is `if (auth->ops && auth->ops->begin_user_turn)` (`src/providers/http_provider.c:420`); `3->6` is `auth->ops == NULL` skipping to L422. `http_provider_begin_user_turn` is `static` (defined only at `src/providers/http_provider.c:417`, no direct calls anywhere in `src/`) and its address is assigned to `provider->base.begin_user_turn` ONLY at `src/providers/http_provider.c:2399`, nested inside `if (provider->auth.ops)` (`src/providers/http_provider.c:2387`) and `if (provider->auth.ops->begin_user_turn)` (`src/providers/http_provider.c:2398`). `auth->ops` points to static const ops tables and is non-NULL whenever this callback is installed. |
| `src/providers/http_provider.c:420` | `4->6` | UNREACHABLE | Same installation guard `src/providers/http_provider.c:2387-2399` (especially `if (provider->auth.ops->begin_user_turn)` at L2398) guarantees `auth->ops` non-NULL and `auth->ops->begin_user_turn` non-NULL at L420; ops tables are static const and never mutated. Thus `4->6` (`auth->ops->begin_user_turn == NULL`) cannot occur. |
| `src/providers/http_provider.c:764` | `4->5` | UNREACHABLE | L764 is `if (pool->strategy != CODEX_ROTATION_ROUND_ROBIN \ |
| `src/providers/http_provider.c:670` | `14->16` | UNREACHABLE | L670 is `pool->rr_cursor = pool->count ? (next + 1) % pool->count : 0;` (`src/providers/http_provider.c:670`); `14->16` is the `pool->count == 0` `:0` ternary arm. Reaching L670 requires passing `if (next == SIZE_MAX) return 0;` at `src/providers/http_provider.c:667-668`, where `next = pool_quota_failover_step(&pool->st, &hooks, from)` (L666). `pool_quota_failover_step` (`src/providers/account_pool.c:432-447`) computes `count = hooks->count(...)` = `pool->count` and calls `pool_next_usable(hooks, from)` (`L438`), which only returns a non-`SIZE_MAX` index `< count`; with `count == 0` it returns `SIZE_MAX` and `pool_quota_failover_step` returns `SIZE_MAX` (`account_pool.c:446`). Hence `next != SIZE_MAX` implies `pool->count > 0` at L670. |
| `src/providers/http_provider.c:594` | `19->21` | UNREACHABLE | L594 is `if (pool->messages_scheme && pool->version)` (`src/providers/http_provider.c:594`); `19->21` is `messages_scheme` true but `pool->version == NULL`. `pool->version` for a `key_pool` is assigned at `src/providers/http_provider.c:2304` from `provider->version`, which is initialized at `src/providers/http_provider.c:2279` via `xstrdup(version && *version ? version : MESSAGES_DEFAULT_VERSION)`. `xstrdup` never returns NULL on success (aborts on OOM) and the fallback `MESSAGES_DEFAULT_VERSION` is non-NULL, so `provider->version` (and thus `pool->version`) is always non-NULL before any `ops` callback can run (assigned during `http_provider_new` L2297-2304 before the provider is returned). |
| `src/providers/http_provider.c:543` | `2->3` | UNREACHABLE | L543 is `const char *env = pool->pin_env ? pool->pin_env : pool->preferred_env;` (`src/providers/http_provider.c:543`); `2->3` is the ternary TRUE arm `pool->pin_env != NULL`. `key_pool_initial_index` has exactly 4 call sites (`http_provider.c:575, 586, 769, 968`), and ALL 4 guarantee `pool->pin_env == NULL` on entry: (a) L968 in `key_pool_auth_source` runs on a freshly `xcalloc`'d pool (`L959`) before any `pin_env` assignment; (b) L575 is the `else if` of `if (pool->pin_env)` at L572; (c) L769 is reached only after the L764 early `return` on `pool->pin_env` non-NULL; (d) L586 at L585 `if (idx == SIZE_MAX \ |
| `src/providers/http_provider.c:544` | `7->10` | UNREACHABLE | L544 is `if (pool->pin_env \ |
| `src/providers/http_provider.c:719` | `4->7` | UNREACHABLE | L719 is `(pool->count && pool->current != SIZE_MAX) ? (pool->current + 1) % pool->count : 0;` (`src/providers/http_provider.c:719`), inside `if (pool->pin_env)` (L715) of the `!account_id` unpin branch (L714). `4->7` is `pool->count == 0`. `pool->pin_env` is only ever non-NULL after being set at L728, which required `idx = key_pool_index_of(pool, account_id) != SIZE_MAX` (L724-726); `key_pool_index_of` (`src/providers/http_provider.c:535-537`) only returns `i` with `0 <= i < pool->count`. `pin_env` is only cleared to NULL at L717 (never assigned non-NULL elsewhere — sole non-NULL assignment is L728), so `pool->count > idx >= 0` on entry to L715. |
| `src/providers/http_provider.c:719` | `5->7` | UNREACHABLE | `5->7` on L719 is `pool->current == SIZE_MAX` inside the L715 `if (pool->pin_env)` unpin branch. Whenever `pin_env` was set (only at L728), L729 immediately set `pool->current = idx` (a valid index `< pool->count`). While `pool->pin_env` remains non-NULL, every writer of `pool->current` preserves a valid index for `pin_env`: `key_pool_prepare` L573 sets `pool->current = key_pool_index_of(pool, pool->pin_env)` which finds the same immutable `env_names` entry (`!= SIZE_MAX`); all other `pool->current` assignments are guarded against `pin_env` — `key_pool_prepare` L574 `else if` (`!pin_env`), `key_pool_failover` L658-659 (`return 0` when `pool->pin_env`), `key_pool_set_preferred` L752 (`!pool->pin_env`), `key_pool_begin_user_turn` L764 (`return` when `pool->pin_env`). Hence `pool->current != SIZE_MAX` whenever L715 is entered. |
| `src/providers/http_provider.c:754` | `11->13` | UNREACHABLE | L754 is `pool->rr_cursor = pool->count ? (idx + 1) % pool->count : 0;` (`src/providers/http_provider.c:754`); `11->13` is the `pool->count == 0` ternary false arm. Reaching L754 requires `idx != SIZE_MAX` from `idx = key_pool_index_of(pool, account_id)` (L747-749 return `PROVIDER_PREFERRED_MISSING` when `idx == SIZE_MAX`). `key_pool_index_of` (`src/providers/http_provider.c:535-537`) loops `for (size_t i = 0; i < pool->count; i++)` and only returns an in-range `i < pool->count`, so `idx != SIZE_MAX` proves `pool->count > 0`. |
| `src/providers/http_provider.c:351` | `4->8` | UNREACHABLE | L351 is `return (http_status == 401 \ |
| `src/providers/http_provider.c:1538` | `3->5` | UNREACHABLE | L1537-1538 is `if (auth->ops == &KEY_POOL_OPS)` / `pool_size = auth->state ? ((const struct key_pool *)auth->state)->count : 0;` (`src/providers/http_provider.c:1537-1538`). `3->5` is the `auth->state == NULL` ternary `:0` arm when `auth->ops == &KEY_POOL_OPS`. `&KEY_POOL_OPS` is a static address assigned only at `src/providers/http_provider.c:970-971` (`source.ops = &KEY_POOL_OPS; source.state = pool;`) in `key_pool_auth_source`, where `pool` comes from `xcalloc` at L959 (non-NULL; aborts on OOM). `http_provider_new` attaches `pool_auth` to `provider->auth` only when `pool_auth.ops` is non-NULL (`src/providers/http_provider.c:2301-2302`), and the sole caller of `stream_failover_budget` passes `&provider->auth` (`src/providers/http_provider.c:1697`). Thus `ops == &KEY_POOL_OPS` implies `state != NULL`. |
| `src/providers/stream_retry.c:140` | `83->86` | UNREACHABLE | L140 is `if (status_2xx && incomplete && request->parser_usage)` (`src/providers/stream_retry.c:140`), inside the `else` of L123 `if (status_2xx && (result == 0 \ |

### 11 excluded zero-count lines (bodies of excluded branches)

| File:line | Governing excluded branch |
|---|---|
| `src/commands/accounts.c:879` | `src/commands/accounts.c:863` (`9->20`) |
| `src/commands/accounts.c:880` | `src/commands/accounts.c:863` (`9->20`) |
| `src/commands/accounts.c:724` | `src/commands/accounts.c:723` (`31->32`) |
| `src/commands/accounts.c:725` | `src/commands/accounts.c:723` (`31->32`) |
| `src/commands/accounts.c:726` | `src/commands/accounts.c:723` (`31->32`) |
| `src/commands/accounts.c:727` | `src/commands/accounts.c:723` (`31->32`) |
| `src/commands/accounts.c:659` | `src/commands/accounts.c:658` (`2->3`) |
| `src/commands/accounts.c:662` | `src/commands/accounts.c:661` (`5->6`) |
| `src/providers/codex_accounts.c:92` | `src/providers/codex_accounts.c:91` (`26->27`) |
| `src/providers/codex_accounts.c:93` | `src/providers/codex_accounts.c:91` (`26->27`) |
| `src/providers/codex_accounts.c:576` | `src/providers/codex_accounts.c:575` (`6->7`) |
