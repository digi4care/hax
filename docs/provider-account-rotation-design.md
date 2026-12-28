# Provider-account rotation within one route

Status: `hax-hlj.1`–`.4` and `.8`–`.11` are closed, and the account-pool behavior described below is
implemented in the tree. The v1 Codex baseline (`.1`–`.3`) was extended and hardened by
`hax-hlj.8` (non-destructive retention of pool accounts on refresh rejection and explicit
`needs_relogin` handling for pinned accounts) and `hax-hlj.9` (per-route `/accounts` dispatch and
add-routing tests). User directives of 2026-12-24 widened the architecture to one reusable
account-pool mechanism serving shipped built-in providers (`DEFS[]`) and custom JSON-defined
`providers.<id>` routes — with an independent pool per route, an uncapped number of accounts in
code, N logged in = N visible and usable, and hardened lifecycle tests (`hax-hlj.10`) and test
hardening (`hax-hlj.11`). Beads `hax-hlj.4` (live validation), `hax-hlj.10`, and `hax-hlj.11` are
closed.
Companion test oracle: `docs/provider-account-rotation-tests.md`.

The shared route-agnostic pool engine lives in `src/providers/account_pool.c` (declared in
`src/providers/account_pool.h`). Codex OAuth (`src/providers/codex_auth.c`), environment-key pools
(`key_pool` in `src/providers/http_provider.c`), and store-backed pools (`store_pool` in
`src/providers/http_provider.c`) each hold their own `pool_state` per resolved provider route.
The shared account-pool mechanism is instantiated independently for each provider route, and each
instance owns that route's accounts and rotation state.

## Goal and route scope

HAX provides reusable, independent account pools scoped to one resolved provider route. A route is
a shipped built-in provider (such as `codex` or `openai`) or a custom JSON-defined `providers.<id>`
block; each route has its own pool and its own rotation state, and all routes use the same pool
engine. Pools are opt-in per route: Codex OAuth uses its `cred_store` pool, non-Codex built-in
providers get a pool when configured with `api_key_pool_env` or `accounts.storage = "cred_store"`,
and custom `providers.<id>` routes get a pool from `api_key_pool_env` or
`accounts.storage = "cred_store"`. Within a route, `accounts.strategy` (global default `failover`,
overridable per route) chooses how accounts rotate: `failover` stays
on the selected account until an explicit user choice, preferred-resume fallback, or eligible
route-specific quota failover, while `round-robin` advances once per top-level user turn and holds
that account across every tool call, model round-trip, and retry of that turn. An account switch
changes only which credential of that route serves the request and its credential-bound auth
headers (`Authorization` and `chatgpt-account-id` on Codex OAuth, or `x-api-key` /
`Authorization: Bearer` on static-key and store pools). In `http_provider`, endpoint and
`request.body` are built once per stream call and `stream_retry` rebuilds headers on each retry
attempt, so route provider ID, `providers.<id>` config block, `base_url`, endpoint path, wire/API
dialect, model ID, and request payload semantics stay fixed on every switch.

`provider_api_key(const char *config_prefix, const char *api_key_env)` (returning `const char *`,
`src/providers/provider_config.h:57`) keeps its exact signature and single-key config behavior.
Pool resolution is an additive credential/auth-source mechanism alongside it, built on shared
`http_auth_source` / `http_auth_ops` (`src/providers/http_provider.h`) and `stream_retry`
(`src/providers/stream_retry.h`) seams. Provider adapters never grow per-vendor retry or failover
loop rewrites, and providers without a configured pool behave as before.

## Route model

Pools are opt-in per route (Option A): one exists only when configured or stored for that route.
Each pool draws from the source configured for that exact route — stored OAuth credentials in
`cred_store` (for Codex OAuth), static API keys named in `api_key_pool_env` (`key_pool`), or static
token slot rows in `cred_store` via `accounts.storage = "cred_store"` (`store_pool`) on custom
`providers.<id>` and non-Codex built-in routes without their own OAuth `auth_source`. Custom store
pools hold static `access_token` slots and perform no OAuth login or token refresh; OAuth login and
refresh belong to Codex OAuth pools. Distinct provider IDs/config blocks are
distinct routes even when they share an env var or `base_url`: `openai` and a custom
`providers.my-openai` each have their own pool. Key and store pools support explicit selection,
pin/unpin, and `round-robin` per user turn, and enable route-specific quota failover only when
`accounts.quota_failover=true` is set together with a valid classifier source.

Concrete static-key pool config (`api_key_pool_env`):

- Leaf `api_key_pool_env` is added to `PROVIDER_FIELDS` in `src/providers/provider_config.c` as
  `PROVIDER_FIELD_UNPINNED` (scalar string): comma-separated ENV VAR NAMES, e.g.
  `"OPENAI_KEY_MAIN,OPENAI_KEY_ALT"`. Trim whitespace around commas and skip empty tokens.
- Values are env var names ONLY, never secret values. Secrets stay in process environment and
  never enter pool keys, labels, logs, or `cred_store`. Every served key is passed to
  `trace_register_secret(key)` so `HAX_TRACE` redacts it.
- Applies ONLY when `!def->auth_source` (static-key built-ins and custom `providers.<id>` in
  `http_provider_new`). Unset or empty `api_key_pool_env` leaves `provider_api_key()` /
  `provider->api_key` 100% unchanged; routes with own `auth_source` (`codex`, `llamacpp`) ignore it.
- Generic key-pool `http_auth_source` (`ops` hooks, owned state, `destroy`) is attached by
  `http_provider_new`. Pool key is env var name; initial selection is first listed env var resolving
  non-empty. Strategy comes from `providers.<id>.accounts.strategy` then global `accounts.strategy`:
  `round-robin` advances once per top-level user turn via `begin_user_turn` over env names currently
  resolving non-empty (held across subrequests via `ops->headers`); `failover` keeps selection.
- `ops->headers` emits the exact scheme `http_provider` uses today: `x-api-key: <key>` on
  Anthropic Messages wire, `Authorization: Bearer <key>` otherwise; `anthropic-version` and extra
  headers unchanged. `http_provider_availability` is true iff at least one listed env var
  resolves non-empty; when none do, reason names the missing env var names.
- On key pools `ops->recover` ALWAYS returns 0 (static keys never refresh; 401/403 is a plain auth
  error). `ops->failover` returns 0 by default and switches via `pool_quota_failover_step` only
  when `accounts.quota_failover` resolves `true`, a valid classifier source is configured (see
  Error and quota policy), and no hard pin is set. `ops->account_id` returns current
  env-name pool key; `ops->pin_account` hard-pins that env name (rejected if not in pool);
  `ops->set_preferred` restores session `account` env-name binding non-explicitly.

Store-backed pools (`accounts.storage = "cred_store"`):

- Constructed by `store_pool_auth_source` in `http_provider_new` for routes without
  `provider->auth.ops` and without `def->auth_source` when `resolve_route_storage` sees
  `accounts.storage = "cred_store"`. When `accounts.storage` is unset or `"env"`,
  `http_provider_new` selects `key_pool_auth_source` (attached when `api_key_pool_env` lists keys);
  an invalid `accounts.storage` value warns and attaches no pool. Store pool rows come from the
  `cred_store` entry keyed by `provider_canonical_id(name)`; each row supplies its `access_token`
  and pool key (`<len>:<email>|<account_id>` or bare `account_id` fallback).
- Rows are static token slots: `store_pool_recover` returns 0 and requests use the stored
  `access_token` directly without token refresh. `store_pool_failover` follows the same
  `accounts.quota_failover` + classifier-source opt-in and hard-pin rules as `key_pool` via
  `pool_quota_failover_step`.
  Header output uses `pool_headers_for_token` (`x-api-key` with `anthropic-version` on Anthropic
  Messages wire, `Authorization: Bearer` otherwise).

Route isolation: `opencode-zen` (`https://opencode.ai/zen/v1`) and `opencode-go`
(`https://opencode.ai/zen/go/v1`) are separate `providers.<id>` blocks despite sharing
`OPENCODE_API_KEY` and never share a pool, RR cursor, or exclusion state. `openai` and custom
`providers.my-openai` are separate; marker maps never transfer. `llamacpp`, `ollama`, and `mock`
have no provider-quota rotation (N/A).

## Credential pool storage and identity

Codex OAuth and store-backed (`accounts.storage = "cred_store"`) pools live in the existing
provider-agnostic `cred_store` entry (`src/cred_store.h`) keyed by canonical route ID (`"codex"`
for Codex OAuth, and the exact route ID such as `"foo"` for a custom `providers.foo` store pool).
Env-key pools (`api_key_pool_env`) do not have a `cred_store` pool entry. Each `cred_store` entry
holds an `accounts` array plus `active_account_id`
(local pool key of the default account). Legacy single-credential entries (credential fields at
top level, no `accounts` array) load and behave identically and are not rewritten merely by read.

Persistence rules:

- Every store mutation (login/upsert, remove, logout, token-refresh persistence) goes through
  `cred_store_update`: cross-process `flock(LOCK_EX)` on the sidecar lock, read-modify-write of
  only that provider's JSON object, and atomic replace with mode 0600. Pool transforms preserve
  unrelated fields in the provider entry.
- `cred_store` lock protects persistence and refresh transactions only — never account selection,
  account reservation, or RR cursors. Store `active_account_id` changes only via explicit store
  operations (`/login`, Codex OAuth `/accounts add`, `/accounts remove`, `/logout`), never via
  failover; guidance-only `/accounts add` on non-Codex pools never writes it.

Codex pool key is canonical composite identity `(email, account_id)`:

- `email` is decoded from `id_token` (`email` claim or `https://api.openai.com/profile`.email via
  `codex_jwt_email`) when present; `account_id` is workspace `chatgpt_account_id`.
- Non-empty `email`: `<len>:<email>|<account_id>` where `<len>` is decimal UTF-8 byte length of
  `email` without leading zeros. Example: `alice@example.com` (17 bytes) and `ws-123` give
  `17:alice@example.com|ws-123`. Length prefixing is collision-free for `:` or `|` in components.
  Decode reads digits to `:`, requires exact `<len>` email bytes and `|` at that offset, and
  rejects malformed keys (leading zeros, non-digits, bad length, missing `|`).
- Missing/empty `email` (legacy token): pool key falls back to bare `account_id`.

Consequences: same `email` in two workspaces coexists and two emails in one workspace coexist;
identical `(email, account_id)` upsert replaces tokens in place. Pool key is LOCAL identity only:
upstream `chatgpt-account-id` ALWAYS carries raw workspace `account_id` of the serving credential,
never the composite key. `provider_account_id()` (session metadata accessor) returns local pool
key. Static-key pool key is the env var name. Display label is `<email> (<account_id>)` when email
is known and `<account_id>` otherwise (for static-key pool entries label/key is env var name); UI
displays labels while bindings and pins compare canonical pool keys.

## Non-destructive pool lifecycle and uncapped cardinality (`hax-hlj.8`)

Required invariants for every stored pool, independent of vendor:

- Pool cardinality is uncapped in HAX code (dynamic JSON array / `size_t` counts). Logging in or
  adding N distinct accounts yields exactly N entries in `cred_store` `accounts[]` AND exactly N
  rows in `/accounts list`. Only an explicit user `/accounts remove <account>` or active-only
  `/logout` may reduce pool count (by exactly the named/removed entries).
- Token refresh or `recover` failure NEVER silently removes an account and NEVER returns
  `CRED_STORE_REMOVE` on a multi-account store entry from a refresh path (closing the `next == NULL`
  whole-entry deletion hazard in `refresh_transaction`).
- Inside the `cred_store_update` lock, a token refresh POST always spends the locked entry's
  `refresh_token` (`entry_refresh`), never a stale in-memory session refresh token when disk already
  rotated. A refresh success updates ONLY that pool account inside a deep copy of the entry; every
  sibling account object stays byte-identical.
- A definitively rejected refresh (`invalid_grant`, `refresh_token_reused`,
  `refresh_token_invalidated` on 4xx, never on 5xx/HTML WAF/timeout) marks ONLY that account
  `needs_relogin` (preserved in store and `/accounts list` with an explicit marker). It emits a
  visible notice naming `<label>` and how to re-login (`/accounts add`) or remove
  (`/accounts remove <account>`). Network, 5xx, timeout, or WAF errors leave the entry enabled and
  unchanged.
- If the failed account is NOT hard-pinned and other enabled pool accounts exist, HAX falls back
  with a normal switch notice. If it IS hard-pinned (or no other enabled account exists), requests
  fail with an explicit per-account `needs_relogin` error naming `<label>` — NEVER a blanket
  `codex is not logged in — run /login` while other pool members are healthy. Only explicit user
  removal clears a binding to that account, cleanly clearing a runtime pin aimed at it.

## Pluggable account pools per provider route (`hax-hlj.10`)

The shared account-pool mechanism is instantiated independently for each provider route — both
shipped built-in providers and custom JSON-defined `providers.<id>` routes — and each instance
owns its route's accounts and rotation state. Every pool is keyed by its route ID and owns its
own selection and rotation state — serving index, RR cursor, pins, preferred bindings, and
in-memory `quota_exhausted` marks. Codex OAuth and store-backed pools additionally own their
`cred_store` membership and `active_account_id` default in that route's `cred_store` entry;
env-key pools (`api_key_pool_env`) hold their member list from environment variable names in
process configuration rather than `cred_store` rows and do not use an `active_account_id` store
field. Each pool's state belongs to that route's instance alone, even when two routes use the
same `base_url`, wire dialect, or environment variable name.

Inside any one route's pool, `accounts.strategy` selects `failover` or `round-robin` with the
cadence in Rotation strategy and cadence: `round-robin` advances once per top-level user turn and
holds the chosen account across subrequests. Eligible route-specific quota failover changes only
the serving account; the route, endpoint, model, wire dialect, and request body stay the same.
Each route supplies credentials from its configured pool source — Codex OAuth `cred_store` entries
(with OAuth login and refresh), static token slot rows in `cred_store` for
`accounts.storage = "cred_store"` pools, or `api_key_pool_env` static keys — and key/store pools
enable quota failover per route with `accounts.quota_failover=true` plus a valid classifier source.

C-idiomatic plug points: plain structs of function pointers plus declarative config data — one
generic pool engine, per-route adapters around it, no vendor-name branches in pool policy.

1. **Route-scoped pools and storage**: pools belong to the exact resolved route ID. A custom
   `providers.foo` block keys its `cred_store` entry by route ID `"foo"`, separate from `"openai"`,
   `"codex"`, and every other custom route ID even if `base_url`, `api`, or `api_key_env` match.
   Header injection is an auth-source callback: `Authorization: Bearer <token>` plus
   `chatgpt-account-id` = raw workspace `account_id` on Codex OAuth, and `x-api-key` with
   `anthropic-version` on Messages wire (or `Authorization: Bearer` otherwise) on key and store
   pools. Model, endpoint, dialect, and body stay untouched across credential switches.
2. **Generic pool engine + auth-source adapters**: `src/providers/account_pool.c` owns canonical
   pool key encode/decode (`pool_key_encode`/`pool_key_decode`), target resolution
   (`pool_target_resolve`: exact pool key -> unique label -> unique raw id with ambiguity result),
   pin and binding state (`pool_state` with `pin_key`/`pin_explicit`, `pool_state_bind`/
   `pool_state_unpin`), RR turn stepping (`pool_rr_turn_step`), bounded `quota_exhausted` failover
   stepping (`pool_quota_failover_step`), exact-match classifier profiles and typed allow-lists
   (`pool_classifier_find`/`pool_classifier_match` and `pool_allowlist_quota_match`), and the
   rotation notice FIFO. Adapters wrap this engine behind `http_auth_source` / `http_auth_ops`:
   `codex_auth_source` in `codex_auth.c` (holding `session->sel`) and `key_pool_auth_source` and
   `store_pool_auth_source` in `http_provider.c` (each holding `pool->st`), so every pool instance
   has its own `pool_state` per resolved route.
3. **`pool_vendor_ops` descriptors and adapter wiring**: `struct pool_vendor_ops` (declared in
   `src/providers/account_pool.h`) carries a `name`, a `capabilities` bitmask (`POOL_CAP_STORE`,
   `POOL_CAP_ENV`, `POOL_CAP_LOGIN`, `POOL_CAP_REMOVE`, `POOL_CAP_REVOKE`,
   `POOL_CAP_QUOTA_FAILOVER`), JSON row callbacks (`key_of_json`, `label_of_json`, `id_of_json`,
   `is_enabled`, `credential_headers`), and `login_add`, `remove_revoke`, and `classify_quota`
   callbacks. Descriptors are selected and wired by account-command and provider code rather than
   referenced from `struct provider_def`: `http_provider_new` attaches the auth-source adapter
   (`codex_auth_source`, `key_pool_auth_source`, or `store_pool_auth_source`) on the route's
   `http_provider`, and `resolve_accounts_route` in `src/commands/accounts.c` maps each live route
   to `ACCOUNTS_POOL_CODEX`, `ACCOUNTS_POOL_ENV`, `ACCOUNTS_POOL_STORE`, or `ACCOUNTS_POOL_NONE` and
   assigns `CODEX_VENDOR_OPS` (`login_add = codex_vendor_login_add` calling `codex_login_run`) or
   `STORE_VENDOR_OPS` (`POOL_CAP_STORE | POOL_CAP_REMOVE`, `login_add = NULL`). `/accounts add`
   invokes OAuth login only through `CODEX_VENDOR_OPS.login_add`. `ACCOUNTS_POOL_ENV` routes print
   `api_key_pool_env` configuration guidance naming the route and
   `providers.<id>.api_key_pool_env` and leave `auth.json` unmodified on add. `ACCOUNTS_POOL_STORE`
   routes (routes with `accounts.storage = "cred_store"`) print store-specific guidance naming the
   route and its `cred_store` account entries in `auth.json` via exact notes
   `<route> uses a cred_store account pool (auth.json is not modified)` and
   `to add: add an account entry to the cred_store "<route>" accounts array in auth.json, then restart hax`,
   never telling the user to configure `api_key_pool_env`, and likewise leave `auth.json`
   unmodified on add.
4. **Custom `providers.<id>` routes (data-only defs have no C pointers)**: declarative pool config
   is registered in `PROVIDER_FIELDS` under `providers.<id>.accounts.*`: pool source
   (`api_key_pool_env` or `accounts.storage = "cred_store"` pool slots keyed by that exact route
   ID), `accounts.strategy` override, and quota policy keys (`accounts.quota_failover` boolean,
   `accounts.classifier` naming a compiled-in profile from `pool_classifier_find` — currently
   `codex-workspace-usage` — and/or explicit typed allow-lists `accounts.quota_header` +
   `accounts.quota_markers` and `accounts.quota_error_codes` — exact byte-match only, no regex or
   eval). In `resolve_quota_policy`, a configured named `classifier` profile takes precedence over
   custom allow-lists in `quota_policy_match` when both are set. Quota failover is enabled per route
   only when `accounts.quota_failover=true` (invalid non-boolean values warn and count as false) and
   a valid source (known profile, non-empty header + markers pair, or non-empty `error.code` list)
   is present; an unrecognized `accounts.classifier` name warns and disables quota failover even
   when allow-list keys are present, and `quota_failover=true` with no valid source warns and
   disables quota failover. Custom routes use only their configured profile/allow-list
   and never implicitly borrow Codex or OpenAI marker maps; RR and pin/unpin/list work whenever a
   pool exists. Every switch stays strictly inside that route ID.

## Rotation strategy and cadence

- `failover` (default inside a configured pool): serve on selected active credential; change only
  on explicit user selection, D3 resume fallback, or eligible quota failover.
- `round-robin` (opt-in): select one credential per top-level user turn from enabled entries
  (skipping in-memory `quota_exhausted` or dead-grant disabled entries); retain it across every
  tool call, model round-trip, and subrequest of that turn (including same-account transport
  retries); advance once on the next top-level user turn.

Config keys, precedence, and validation (settled):

- Global `accounts.strategy` (env `HAX_ACCOUNTS_STRATEGY`), choices `failover|round-robin`, default
  `failover` (declared in `src/config.c`). Route override `providers.<id>.accounts.strategy`
  belongs to the resolved route's `providers.<id>` block and WINS over global when set. Read
  provider key first; read global `accounts.strategy` only when provider key is unset.
- Unset means `config_json_node(key) != NULL` is false (`src/config.h:47`); `config_source(key)`
  (`src/config.h:202`) is also available. Any explicitly set string other than exact `failover` or
  `round-robin` (including `""`) fails validation with a clear error naming key, value, and choices
  (never silently fall back). Validate global `accounts.strategy` via
  `config_value_valid(config_setting_find(...), v)` (`config.h:199,205`) and exact provider match.

Cursor scope: RR cursor and failover selection are process-local per resolved route, never in
`cred_store` or session files. Cursor advances only in `begin_user_turn`, never in tokenless
`prepare` or per HTTP attempt; hard pin overrides RR. A resumed preferred binding is served on the
first post-resume user turn, and the cursor positions there so turn two advances to its successor.

Cursor alignment after selection changes (`D-CURSOR` rule): the first user turn after an explicit
`pin` or preferred adoption serves that chosen account. After `unpin`, rotation resumes from the
current serving account; after an in-turn failover switch, the newly serving account keeps serving
for the rest of that user turn. After any of `pin`, `unpin`, preferred adoption, or failover switch,
the RR cursor tracks the serving account so subsequent user turns advance to its next enabled,
non-exhausted successor — never a stale pre-pin or pre-switch cursor position.

## Error and quota policy

1. DIRECT failover on provider-classified, credential-specific quota-exhaustion HTTP 429. NO
   same-account forced refresh or recovery before switching: token refresh does not repair quota
   exhaustion and static keys do not refresh. `recover` still runs first on the `stream_retry`
   callback path, but returns 0 for 429 so no refresh happens before `failover`.
2. Classification is explicit, route-specific, credential-scope-matched, and pure over response
   evidence (`status`, `died_midstream`, `x-codex-rate-limit-reached-type` header, bounded
   `response.error_body` / parsed `error.code`, `error.type`, `error.message`) passed through
   `stream_retry` and `http_provider` failover bridge. Bare 429 or generic `"quota"` strings never
   qualify, and `died_midstream` never rotates.
3. Codex OAuth 429 qualifies iff `status == 429 && died_midstream == 0` and header value is exactly
   an allow-listed marker below. Header is necessary and sufficient on 429: body codes never
   qualify alone and non-429 statuses never qualify with the header.

   Key and store pool 429s instead qualify under their own `resolve_quota_policy` policy: on a
   non-pinned account with `accounts.quota_failover=true` and a valid source, the named profile or
   exact typed allow-list (`quota_header` marker values and/or JSON `error.code` strings via
   `pool_allowlist_quota_match`) decides, and `ops->failover` switches via
   `pool_quota_failover_step`. Bare 429s never qualify. When no account remains, key and store
   pools surface the summary error
   `<route_label>: all pool accounts are quota-exhausted or unavailable — retry later or run /accounts`
   using that route's `route_label`.
4. NEVER fail over on: 429 with missing/unknown header or `rate_limit_reached`,
   `rate_limit_exceeded`, or `slow_down` markers; generic or shared quota/billing codes
   (`insufficient_quota` on Codex OAuth, `quota_exceeded`, `usage_not_included`,
   `credit_balance_exhausted`) or shared
   workspace/org/project codes (`workspace_owner_credits_depleted`,
   `workspace_member_credits_depleted`, `organization_spend_limit_exceeded`,
   `project_spend_limit_exceeded`, `organization_usage_limit_exceeded`, other `organization_*` or
   `project_*`); status 0, 408, 5xx, 400/404/422 invalid requests, or mid-stream SSE death. These
   stay on current credential with bounded same-account handling (`src/transport/retry.c`
   `retry_should_attempt` and `TERMINAL_429_CODES`, where terminal quota codes stop with an error).
5. OAuth 401/403 stays ONLY on existing same-account `recover` path (`codex_auth_recover` ->
   `codex_login_ensure_fresh` forced refresh under existing guard) and NEVER triggers quota
   failover on the current account. A definitively rejected refresh grant (`invalid_grant`,
   `refresh_token_reused`, `refresh_token_invalidated` on 4xx, never WAF/5xx/timeout) follows the
   non-destructive lifecycle contract above (`hax-hlj.8`): the entry stays in store and
   `/accounts list` marked `needs_relogin`, never deleted. Runtime behavior on that failure:
   hard-pinned -> explicit per-account `needs_relogin` error naming `<label>` (never silent switch,
   never blanket `not logged in` while healthy siblings exist); non-hard-pinned (including during
   D3 preferred resume where `pin_explicit = 0`) -> exclude that entry for the pass (`disabled` in
   the live pool view until next `recover` attempt or restart), continue on a healthy sibling /
   route default per D3 `PROVIDER_PREFERRED_MISSING` rules with the specified notice. Never quota
   failover from the `invalid_grant` signal itself.
6. Bounded failover pass: each pool credential is tried AT MOST ONCE per pass (never A -> B -> A).
   Eligible quota 429 marks that credential `quota_exhausted` in memory only (never persisted),
   switches once to next enabled non-exhausted credential, rebuilds headers, and resends identical
   `request.body`. Later turns skip `quota_exhausted` marks (cleared on restart). Hard pin NEVER
   switches on quota 429. With none left on Codex OAuth, stop with ONE summary error naming route
   `codex` and stating all pool credentials are quota-exhausted/unavailable (key/store pool summary
   format above). Notice fires once; store default `active_account_id` is never mutated by failover.

## Provider route marker matrix

Default quota failover matrix. Codex OAuth has its `.1` marker allow-list enabled; key and store
pools are fail-closed by default and enable quota failover per route only with explicit
`accounts.quota_failover=true` plus a valid classifier source, and there is no generic fallback
heuristic.

| Route | Default quota failover | Eligible 429 allow-list (when enabled) | Explicitly NOT eligible | Notes |
| --- | --- | --- | --- | --- |
| `codex` (ChatGPT OAuth) | ENABLED | Header `x-codex-rate-limit-reached-type` = `workspace_owner_usage_limit_reached` or `workspace_member_usage_limit_reached` on HTTP 429 | `workspace_owner_credits_depleted`, `workspace_member_credits_depleted` (shared credits); `rate_limit_reached`, `rate_limit_exceeded`, `slow_down`; missing/unknown header; body-only `insufficient_quota`, `quota_exceeded`, `usage_not_included`, `credit_balance_exhausted`, `organization_*` or `project_*` codes; non-429 statuses | OAuth refresh only on 401/403 `recover` |
| `openai` (API-key route) | DISABLED by default | Candidate code available via explicit opt-in: `api_key_spend_limit_exceeded` (per-key spend limit on HTTP 429) in `accounts.quota_error_codes` | By default all 429s; when configured, codes outside the configured list such as `insufficient_quota`, `credit_balance_exhausted`, `organization_spend_limit_exceeded`, `project_spend_limit_exceeded`, `organization_usage_limit_exceeded`, and generic 429s | Key pools, explicit/RR selection, and opt-in `accounts.quota_failover` work per route config; Codex OAuth markers are never applied to key pools |
| Other built-in API-key routes (`anthropic`, `gemini`, `deepseek`, `openrouter`, `opencode-zen`, `opencode-go`, etc.) | DISABLED by default | None by default; per-route `quota_header`/`quota_markers` or `quota_error_codes` if explicitly configured | All 429s unless a matching configured marker/code qualifies (OpenRouter key limit is HTTP 402 `openrouter_key_limit`, not 429) | Explicit, pin/unpin, and RR selection work when `api_key_pool_env` or `cred_store` pool is configured |
| Custom `providers.<id>` (`openai-compatible`, `anthropic-compatible`, config-defined blocks) | DISABLED by default | None by default; own `accounts.classifier` (`codex-workspace-usage`) or own `quota_header`/`quota_markers`/`quota_error_codes` when `quota_failover=true` | Codes/headers not in its configured source; Codex/OpenAI maps are never borrowed implicitly | Supports opt-in RR per turn, explicit `/accounts` selection, pin/unpin, and opt-in quota failover on its own pool |
| Local (`llamacpp`, `ollama`) and `mock` | N/A | None | N/A | No provider-account quota concept |

Codex provenance and marker policy: the two Codex allow-listed markers come from official Codex
client source (openai/codex commit `102fc57e4ac485f7a669d3bc6a8994335c3fbe46`, `src/codex-rs`
protocol `RateLimitReachedType` and `x-codex-rate-limit-reached-type` contract) — client-source
provenance; this document records client-source provenance rather than claiming live-backend
observation. They form the enabled Codex OAuth allow-list behind the response-evidence seam. If
live evidence ever shows either marker is shared across all users of a workspace rather than
specific to the requesting credential/member scope, policy switches that marker off (see the
policy feedback rule in the companion test specification). Both are typed usage/spend-cap markers
distinguished from shared credit depletion; attribution to this credential's response is via
active Bearer token plus `chatgpt-account-id` of the synchronous request, and any new Codex marker
variant stays disabled until proven credential/member-scoped.

OpenAI API keys distinguish per-key spend limit from shared org/project/balance codes (and HTTP 402
key/balance limits elsewhere): only credential-scoped configured 429 signals qualify. Codex OAuth
markers apply only to Codex OAuth; `openai` and other key/store pools start with quota failover
disabled and opt in per route through their own `accounts.*` quota settings.

## Pinning, resume, session metadata, and removal

Three states stay distinct:

1. Hard pin (`/accounts pin <account>`): runtime-only pinned pool key with `pin_explicit = 1`.
   Failover NEVER overrides it, even on eligible quota 429 (error returns on pinned account).
   Never persisted across restart. `/accounts unpin` clears `pin_explicit` in memory.
2. Preferred start (resumed session `account`): initial credential on resume with
   `pin_explicit = 0` — NOT a hard pin; session MAY fail over from it on eligible quota 429.
3. Store default (`active_account_id`): on Codex OAuth and store-backed (`cred_store`) pools,
   fallback pool key when neither hard pin nor preferred binding applies. Failover never changes
   it; env-key pools select from their configured environment variable names and have no
   `active_account_id` store default.

Session metadata (v1) and D4:

- Session format stays v1 (`SESSION_FORMAT_VERSION 1`, `src/session.h` / `src/session.c`) using
  only the existing optional nullable string `account` in header / `selection` record. No new
  field or version bump.
- For Codex pool sessions `account` stores the canonical local pool key (composite string or bare
  `account_id` without email). `provider_account_id()` and `session_log_set_meta` use this pool
  key; wire `chatgpt-account-id` gets raw workspace `account_id`.
- Auth session holds `account_pin` (local pool key) independent of live credential and
  `pin_explicit`. `account_id` returns `account_pin`, so `provider_account_id()` returns it while
  failover moves `auth`/`pool.active`.
- D4 (binding stability): session `account` stays bound to the ORIGINAL saved/resumed binding
  after failover (never rewrites `account_pin` or staged meta). A later resume starts from that
  binding again and may fail over. Explicit pin/unpin updates meta via `session_log_set_meta`.

Resume resolution of saved `account` (replaces hard pin at `src/agent_core.c:561-564`). Here
`<label>` in all notices and pin/remove/unpin notes means `email` when known, else raw
`account_id` (env var name for static-key pools); list rows use `<email> (<account_id>)`:

1. Canonical composite pool key present in pool: restore exact credential as preferred
   (`pin_explicit = 0`), even when store `active_account_id` differs. `account_pin` = that pool
   key; result `PROVIDER_PREFERRED_OK`, no notice.
2. Legacy bare `account_id` (saved key has no `<len>:` prefix; match by raw `account_id`):
   - Exactly one match: use as preferred (`pin_explicit = 0`), `account_pin` = its canonical pool
     key, result `OK`, NO notice.
   - Multiple users on that `account_id`: pick store default (`active_account_id`) among matches
     (or first enabled match if default outside them), `account_pin` = chosen pool key, result
     `OK`, and queue ONE disambiguation mismatch notice containing exact prefix
     `codex: session account unavailable` and chosen `<label>` (never `switched to account`, not
     `CODEX_ACCOUNT_CHANGED`).
3. D3 DEFINITELY missing/removed (key not in stored pool or explicitly removed credential), or
   permanent `invalid_grant` during preferred resume refresh (entry kept in store marked
   `needs_relogin` per `.8` lifecycle contract, disabled in the live pool view):
   continue on route default (or another enabled non-disabled pool account if default disabled),
   `account_pin` = adopted fallback pool key `F`, result `PROVIDER_PREFERRED_MISSING`, and queue
   ONE mismatch notice defined under Notices below (`codex: session account unavailable` prefix,
   never `switched to account`, never `CODEX_ACCOUNT_CHANGED` — literal active-blocked string
   `"the codex login belongs to a different account — run /login or /provider to switch"` at
   `src/providers/codex_auth.c:253`). Hard pin not set on `F`; meta stages `F` on next write.
4. D3 TEMPORARILY unavailable (credential present in pool, token refresh fails with network error,
   timeout, or token-endpoint 5xx/429 — NOT `invalid_grant`): FAIL CLOSED returning
   `PROVIDER_PREFERRED_UNAVAILABLE` -> `agent_session_prepare_resumed` returns `-1` BEFORE
   `session_log_resume`. Do NOT adopt route default or another account, emit NO mismatch and NO
   switch notice, and leave `account_pin` on the requested preferred entry. Surface exact error
   `"cannot resume saved account %s: temporarily unavailable — retry resume later"` formatted
   with the saved `account` string. A later resume after recovery starts on the saved binding.

Removal (`/accounts remove <account>`): resolves `<account>` by canonical pool key, then unique
`email`, then unique raw `account_id`; an ambiguous bare `account_id` is rejected with an error
listing matching pool keys and store stays unchanged. Removes only that credential via
`cred_store_update` with best-effort offline-safe refresh token revocation (existing
`accounts_remove_transaction` pattern in `src/commands/accounts.c`). If it was active/default,
reassign active to another enabled remaining credential; delete store entry only when pool is
empty. If it was hard-pinned or currently serving in memory, clear that runtime pin/binding and
reload live auth without touching other pool entries. `/accounts remove` applies to `cred_store`
pools; env-backed static-key pools have no stored credentials and are controlled via
`pin`/`unpin` and config `api_key_pool_env` (never deleting process env vars).

## User commands, notices, logout, and usage

Slash commands (extending `src/commands/accounts.c` and `src/slash.c`):

- `/accounts` or `/accounts list`: one line per account with label prefix `<email> (<account_id>)`
  (or `account_id` if no email), markers ` — active` (pool key == store `active_account_id`),
  ` — current` (pool key == `provider_account_id()`), and ` — pinned` (hard-pinned). So an active
  current non-pinned row is `a@example.com (a) — active — current` (existing format at
  `accounts.c:54-64` plus ` — pinned` suffix). Empty pool keeps existing `/accounts add` hint.
  For static-key env pools label is `<env-name>` (env var name) without email suffix.
- `/accounts add` (or `/login` / `/login codex` for OAuth): on `codex` (`CODEX_VENDOR_OPS` with
  `login_add = codex_vendor_login_add`) it runs Codex OAuth login and merges by canonical pool key
  via `cred_store_update` (`codex_accounts_entry_upsert` by composite key): a new
  `(email, account_id)` is inserted without overwriting existing entries; re-login of an existing
  key refreshes tokens. On non-Codex routes (`ACCOUNTS_POOL_ENV`, `ACCOUNTS_POOL_STORE`, or
  `ACCOUNTS_POOL_NONE`), `/accounts add` dispatches per route in `accounts.c` without calling
  `codex_login_run` or modifying `auth.json` on add:
  - `ACCOUNTS_POOL_ENV` (environment-key pools) keeps its `api_key_pool_env` guidance: it names
    that route and `providers.<id>.api_key_pool_env` (adding a new environment variable name to
    the comma-separated list and restarting hax), and leaves `auth.json` untouched.
  - `ACCOUNTS_POOL_STORE` (`accounts.storage = "cred_store"` store-backed pools) prints
    store-specific guidance naming that route and its `cred_store` account entries in `auth.json`
    with two `ui_note` lines (`<route>` = that route's ID):
    `<route> uses a cred_store account pool (auth.json is not modified)` and
    `to add: add an account entry to the cred_store "<route>" accounts array in auth.json, then restart hax`.
    This guidance identifies the route's `cred_store` `accounts` array in `auth.json` and must
    NOT mention `api_key_pool_env` or direct the user to configure an env-key pool. `/accounts add`
    remains guidance-only on `ACCOUNTS_POOL_STORE`: it never writes or mutates `auth.json` itself.
  - `ACCOUNTS_POOL_NONE` keeps its existing pool-less route guidance without running OAuth or
    modifying `auth.json`.
- `/accounts remove <account>`: removes only the named credential as above, confirming with
  `ui_note("removed codex account %s", label)` (`src/commands/accounts.c:149`). Confirmation uses
  `<label>` = email when known else `account_id` (existing label helper in `accounts.c`).
- `/accounts pin <account>`: resolves via pool-key/unique-email/unique-`account_id` rule, calls
  `provider_pin_account` (hard pin, `pin_explicit = 1`), sets `account_pin` to pool key, and prints
  `ui_note("codex pinned to account %s", label)` (`label` = email else `account_id`, WIP pattern at
  `accounts.c:176` updated to label). Unknown/disabled target prints
  `ui_error("no enabled codex account '%s' — see /accounts list", target)` without switching.
  Updates session meta via `session_log_set_meta` on next write.
- `/accounts unpin`: clears hard pin (`pin_explicit = 0`), sets `account_pin` to current serving
  pool key, and prints `ui_note("codex unpinned")`; updates session meta on next write. Valid when
  a pool exists even if not currently pinned.
- `src/slash.c` `/accounts` `.usage` (`src/slash.c:252`) becomes
  `[list|add|remove <account>|pin <account>|unpin]`, and `accounts_later_usage` /
  `accounts_argument_choices` include `unpin` and pool keys. `/logout` `.usage` stays `[provider]`.

Pure `/accounts` verb parser and exact error strings:

- `codex_accounts_parse_command(const char *argument, char **target_out, char **error_out)` in
  `src/providers/codex_accounts.c` returns `enum codex_accounts_action` (`CODEX_ACCOUNTS_LIST`,
  `ADD`, `REMOVE`, `PIN`, `UNPIN`, `INVALID`). Empty or `list` -> `LIST`, `add` -> `ADD`, etc.
  `accounts_command` (`void` in `src/commands/accounts.c`) dispatches on it and calls
  `ui_error("%s", error)` on `INVALID`; it never calls `exit()` and has no exit-code return.
- Exact strings: missing remove target ->
  `"/accounts remove needs an account — see /accounts list"`; missing pin target ->
  `"/accounts pin needs an account — see /accounts list"`; unknown verb ->
  `"unknown /accounts action '%s' — use list, add, remove <account>, pin <account>, or unpin"`
  (extends `accounts.c:210` to list `unpin`); target not found ->
  `"no codex account '%s' — see /accounts list"` (`accounts.c:135`); ambiguous target ->
  `"ambiguous codex account '%s' — use one of these pool keys: %s"` listing all matching canonical
  pool keys comma-separated so the user can disambiguate directly.

Notices (all delivered via the single provider notice queue `set_rotation_notice` /
`provider_take_notice` -> `codex_auth_session_take_rotation_notice`, drained once by
`src/agent.c` and `src/oneshot.c`, and also drained on resume right after `session_log_resume`):

- Switch notice: emitted ONLY on actual runtime failover switch, once per applied switch, with
  exact string `codex: switched to account <label>` (`xasprintf` at `codex_auth.c:349`, where
  `<label>` is email when known else `account_id` — existing WIP label). Never emitted on hard
  pin, D3 fallback, unpin, or legacy disambiguation.
- Mismatch notice: `codex: session account unavailable — using <label>` for D3 missing, and
  `"codex: session account unavailable — multiple accounts match %s; using <label>"` formatted
  with the bare `account_id` for legacy multi-match. Both carry `codex: session account unavailable`
  and chosen `<label>`, and neither contains `switched to account`.
- `CODEX_ACCOUNT_CHANGED`: unchanged auth-blocked string cited above.

`/logout` (D5):

- Syntax `/logout [provider]` only. NO `/logout --all` pool-wipe flag in v1.
- Pure validator `int codex_logout_parse_args(const char *argument, char **provider_out,
  char **error_out)` in `src/providers/codex_login.c` (`codex_login.h`): tokenize on whitespace;
  token 0 not starting with `-` is optional `provider` (passed by `logout_command` at
  `src/commands/login.c:141` to `resolve_argument`); all `-` tokens are flags. Any `--all` token
  (`/logout --all`, `/logout codex --all`, `/logout --all codex`) returns `-1` with exact
  `error_out` (single C string literal):
  `"--all is not supported by /logout; use /accounts remove <account> to remove a specific account"`
  Any other flag returns `-1` with `"unknown /logout flag '%s'"` (replacing `use --all` hint at
  `login.c:153`). Extra non-flag words after provider return `-1` with
  `"unexpected /logout argument '%s'"`. On `0` with no provider token `*provider_out = NULL`.
  `logout_command` on `-1` calls `ui_error("%s", error)` (prints to stdout via `ui_line`/`vprintf`,
  `src/terminal/ui.c:25`) and returns without touching store or live auth; REPL stays at prompt.
- Remove `all_accounts` and the pool-wipe branch from `codex_logout_run` (in
  `src/providers/codex_login.c`):
  clean cutover to `int codex_logout_run(void)`; update `codex_login.h` and all callers/tests.
- `codex_logout_run(void)` clears ONLY the active/default binding via `logout_transaction` through
  `cred_store_update`: removes only active credential from pool (best-effort offline-safe token
  revocation), promotes another stored pool credential to `active_account_id`, and deletes store
  entry only when it was the last credential (matching legacy single-credential logout). Other
  pool credentials are never wiped. Live auth and hard pin reload to store state. Removing a
  non-active credential is only done via `/accounts remove`.

`/usage` (D6): `/usage` (`usage_command` at `src/commands/usage.c:17`) and `--usage` show ACTIVE
account usage only, including active account label (`email` when known else `account_id` from
`codex_query_usage` in `src/providers/codex.c`; existing tests
`tests/e2e/test_codex_failover.py:106` `test_usage_labels_codex_account` and `:123`
`test_usage_falls_back_to_account_id`). No all-accounts flag or argument is offered now; all-account
output is documented only as a possible future config variant.

## Multi-process and subagent behavior

Subagents spawned via `hax -p` are separate OS processes (`src/agent_env.c`, `src/cli.c`,
`src/main.c`) with their own `agent_session`, provider instance, pool runtime state, RR cursor,
hard pin (none by default), and `quota_exhausted` marks. Two concurrent processes MAY select or
fail over to the same account — no global fairness, cross-process lease, or scheduler. Shared
`cred_store` `flock` serializes store read-modify-write and token-refresh writes so writers lose
no updates; refresh adopts sibling-updated valid tokens already in store (existing refresh
compare/adopt in `codex_login.c`) and never touches another process's cursor or pin.

## Internal implementation seams

Internal-only, bounded changes; `provider_api_key` signature, provider IDs, base URLs, model IDs,
and wire payloads unchanged. `stream_retry.failover` and `http_auth_ops.failover` are internal
hooks changed cleanly with every caller updated in the same cutover.

1. Marker header capture (`src/transport/http.h`, `src/transport/http.c`):
   - Add `char rate_limit_reached_type[64];` to `struct http_response` and `sse_request_state`
     (fixed storage, no heap allocation), initialized `""` and copied beside `retry_after_ms`.
   - In `capture_sse_header` (`src/transport/http.c:216`) match header name
     `x-codex-rate-limit-reached-type` case-insensitively, trim OWS, and copy trimmed values of
     1..63 bytes NUL-terminated; leave `""` for empty or >63-byte values (never truncated into a
     valid marker). Non-2xx `error_body` capture unchanged.
2. Response evidence bridge (`http.h`, `stream_retry.h/.c`, `http_provider.h/.c`):
   - Define `struct http_quota_evidence` in `src/transport/http.h` with fields `long status`,
     `int died_midstream`, `const char *rate_limit_marker` (NULL when empty), and
     `const char *error_body` (points to `response.error_body`, alive at failover call site).
   - Change `stream_retry.failover` (`src/providers/stream_retry.h`/`stream_retry.c`) to return
     `int` and take `void *ctx`, `const struct http_quota_evidence *evidence`,
     `http_tick_cb tick`, and `void *tick_user` (replacing bare `status` plus error string).
     `stream_retry_run` passes populated evidence, keeping `recover` before `failover`.
   - `http_auth_ops.failover` takes same evidence pointer; `stream_auth_failover`
     (`src/providers/http_provider.c:355`) forwards it. Update comments to credential-quota-only.
3. Pure classifier and route table:
   - In `codex_auth.h`/`codex_auth.c` define `enum codex_quota_verdict` with enumerators
     `CODEX_QUOTA_NOT_ELIGIBLE = 0` and `CODEX_QUOTA_CREDENTIAL_ELIGIBLE = 1`, and pure function
     `enum codex_quota_verdict codex_classify_quota(const struct http_quota_evidence *evidence)`.
     Returns `CODEX_QUOTA_CREDENTIAL_ELIGIBLE` iff non-NULL `evidence` has `status == 429`,
     `died_midstream == 0`, and exact allow-listed `rate_limit_marker`.
   - `codex_route_quota_failover_enabled` enables the Codex marker table for route `"codex"`.
     Key and store pools instead use `resolve_quota_policy(prefix, route_id, ...)` scoped to each
     route's own `accounts.quota_failover` and classifier/allow-list config; custom routes never
     implicitly read Codex or OpenAI marker rows.
4. Preferred vs hard pin seam (`src/provider.h`, `http_provider.h/.c`, `codex_auth.c`,
   `src/agent_core.h/.c`, callers):
   - Keep `provider_pin_account` / `http_auth_ops.pin_account` for explicit `/accounts pin`
     (`pin_explicit = 1`, moves `account_pin`). Passing `NULL` account to `pin_account` clears
     `pin_explicit` to 0 for `/accounts unpin` (exposed via `provider_pin_account(provider, NULL)`),
     without disabling pool entries.
   - Add `enum provider_preferred_result` in `src/provider.h` (`PROVIDER_PREFERRED_OK`,
     `PROVIDER_PREFERRED_MISSING`, `PROVIDER_PREFERRED_UNAVAILABLE`), provider hook
     `set_preferred_account(struct provider *, const char *key)` returning that enum,
     `http_auth_ops.set_preferred(void *auth, const char *key)` (forwarded by `http_provider.c`,
     default `OK` when NULL), and inline `provider_set_preferred_account`.
   - `codex_auth` `set_preferred` implements Section 7's four rules (adopting live `auth` with
     refresh, setting `account_pin` and `pin_explicit = 0`, queuing mismatch notice for `MISSING`
     and multi-match). Non-pool providers default to `OK`.
   - `agent_session_prepare_resumed` (`src/agent_core.h:167`, `src/agent_core.c:556`) changes
     `void` -> `int` (`0` continue, `-1` fail-closed). Replace `provider_pin_account` at 561-564
     with `provider_set_preferred_account` on non-empty `recorded->account` (else `OK`). On
     `UNAVAILABLE`, return `-1` with error BEFORE `session_log_resume` (`:566`). Else run
     `session_log_resume(recorded->account)` and staged `session_log_set_meta` (`:570-572`) with
     `provider_account_id(provider)`; return `0`.
   - Update callers `src/agent.c:592`, `src/agent.c:1079`, `src/oneshot.c:280`, and
     `tests/test_agent_core.c` to abort resume on `-1`, and drain `rotation_notice` after resume
     in interactive and one-shot paths.
5. Top-level turn hook (`src/provider.h`, `http_provider.h/.c`, `src/agent_loop.c:455`):
   - Add `begin_user_turn` on `struct provider` (`provider_begin_user_turn` inline wrapper) and
     `http_auth_ops`, forwarded by `http_provider.c`.
   - In `agent_loop_run` call `provider_begin_user_turn(params->provider)` immediately before
     `loop_run_active(params, result)` (`src/agent_loop.c:458`) only when `!params->continued`.
     Covers interactive (`src/agent.c:1267`) and one-shot `hax -p` without advancing on tool
     round-trips, in-loop compaction, transport retries, or `continued` internal loops.
6. Bounded failover in `codex_auth` (`codex_auth_failover` and `stream_retry.c`):
   - Return 0 when `codex_classify_quota(evidence) != CODEX_QUOTA_CREDENTIAL_ELIGIBLE` or
     `session->pin_explicit`. Otherwise mark current `quota_exhausted` in memory and pick next
     enabled entry not `quota_exhausted` (never `codex_account_pool_next(..., SIZE_MAX)`). At most
     `pool.count` credentials serve per pass, bounding `attempt--; continue;` in `stream_retry.c`.
   - Successful switch calls `adopt_pool_account` (in-memory `pool.active` and live `auth` only),
     sets `rotation_notice` once to `codex: switched to account <label>`, and leaves `account_pin`
     untouched (D4). When none remains, it sets exhaustion state so `error_message` returns the
     single summary error for route `codex` rather than one more raw 429 body. In-memory
     `quota_exhausted` marks are per provider session and persist across turns until restart or
     explicit reload.
7. Key/store pool seams: `key_pool_auth_source` and `store_pool_auth_source` implement the
   `api_key_pool_env` and `accounts.storage = "cred_store"` rules in Route model (constructed in
   `http_provider_new` with their own `pool_state`). Both return 0 from `ops->recover` (static keys
   and static store tokens never refresh), and both gate `ops->failover` on
   `accounts.quota_failover` plus a valid classifier policy and no hard pin via
   `pool_quota_failover_step`.
8. Store/pool helpers: `codex_accounts.c` indexes/upserts/removes by pool key, adds
   `codex_accounts_resolve_target` and `codex_accounts_parse_command`; `codex_login.c` upserts
   composite and `codex_logout_run(void)` is active-only. Method, URL, model, `request.body`, and
   `session-id` stay fixed on wire; only `Authorization`/`chatgpt-account-id` follow serving key.

## Prior art (non-normative)

Concepts and test vectors were compared with oh-my-pi (`can1357/oh-my-pi` commit
`81f4b5a834ee9fa9eb8c17b1489f5910d0c891f0`, TypeScript/Bun); no code is reused. Inspected
reference paths cover composite `(email, workspace)` identity, usage-limit and force-refresh
rotation vectors, rate-limit classification, and in-memory rotation state. Files inspected:

- `packages/ai/test/auth-storage-codex-workspace-identity.test.ts`
- `packages/ai/test/auth-storage-force-refresh-rotate.test.ts`
- `packages/ai/test/rate-limit-utils.test.ts`
- `packages/ai/src/error/rate-limit.ts` and `packages/ai/src/auth/rotation.ts`

Explicitly NOT copied from OMP: bare-429 fallback rotation, persistent cooldown/ranking state
across processes, OMP's session schema, and cross-process account scheduling. External tests were
inspected as source text only, never run, and are not evidence about HAX or live Codex backends.
