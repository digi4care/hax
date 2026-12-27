# Session files and JSON output

hax records conversations as JSONL — one JSON record per line — and exposes the same records in
two places: session files on disk, and the `hax --json` stream on stdout. This document is the
format reference for both.

The format is versioned (`"version": 1` in the header) and is a supported read surface for
scripts and orchestrators. Fields may be added over time, so readers must ignore keys they do not
recognize; existing fields keep their meaning within a version. Records omit absent values
rather than writing `null`.

## Session files

Sessions live under `$XDG_STATE_HOME/hax/sessions/<encoded-cwd>/` (by default
`~/.local/state/hax/sessions/...`), where `<encoded-cwd>` is a readable slug of the working
directory plus a disambiguating hash. Filenames are `<timestamp>_<uuid>.jsonl`; the UUID is the
session id printed by the one-shot banner and accepted by `--resume`. Files are owner-only and
are pruned after `session_retention_days` of inactivity. The same directory holds the working
directory's prompt history, the `history` file behind Up and Ctrl-R; it is not a session and
pruning leaves it alone.

Files are append-only and flushed at each newline, so an in-progress run can be followed with
`tail -f`; nothing already written is ever rewritten, and `/undo` appends a record rather than
truncating. A crash can leave one partial final line; readers should skip lines that do not parse.

## Record types

A line is either a control record, which carries a `type` key, or a conversation item, which
carries `kind` instead. Readers should ignore record types they do not recognize.

### Header (`"type": "session"`)

The first line of a file identifies the session:

| Field | Meaning |
| --- | --- |
| `version` | Record-format version, currently `1`. |
| `hax_version` | The hax build that created the session. |
| `id` | Session UUID, as used by `--resume=ID`. |
| `timestamp` | Creation time, UTC. |
| `cwd` | Directory the session belongs to. |
| `provider`, `model`, `effort`, `preset` | The selection the session started with. |
| `account` | Pool account binding the session started with (canonical pool key or env var name); omitted when none. |
| `model_label` | Display name; present only when it differs from `model`. |
| `git_branch`, `git_commit`, `git_subject` | HEAD at session start, when in a repository. |
| `forked_from` | Source session id on a `/fork`; the copied items carry `inherited`. |

### Selection (`"type": "selection"`)

A complete provider/model/effort/preset/account snapshot, written when the selection changes
mid-session (for example a `/model` switch or an `/accounts pin`). Like the session header, its
fields sit at the top level of the JSON object (`object["account"]`, not inside a nested object).
Absent fields mean "unset", not "unchanged", so an omitted `account` clears any account binding
from an earlier record.

| Field | Meaning |
| --- | --- |
| `provider`, `model`, `effort`, `preset` | Restored provider and model selection fields; omitted when unset. |
| `model_label` | Display name; present only when it differs from `model`. |
| `account` | Preferred pool account key for this session; omitted when no account is bound. |

`account` identifies a pool credential without storing a secret. On Codex pools and custom
store-backed pools it is the canonical pool key: `<len>:<email>|<account_id>` when the account
has an email (`<len>` is the byte length of the email, as in `17:alice@example.com|acct-1`), or
bare `<account_id>` when no email is known. On `api_key_pool_env` environment pools it is the
environment variable name (such as `ACME_KEY_A`), never the API key value. Scripts should treat
`account` as an opaque string and ignore it when absent.

The initial value is stored in the header when a session file is first written. Later metadata
updates — `/accounts pin`, `/accounts unpin`, `/accounts remove` on an attached custom store pool,
provider/model/effort changes, forks, and session resume — stage the current account in the log,
and a new `selection` record is appended just before the next conversation item is written. The
file is append-only and is never rewritten mid-turn, so `account` reflects the binding at the last
staged metadata update. On Codex pools an automatic round-robin or quota-failover switch during a
turn moves the credential serving requests while keeping the session's bound `account` key in
place (and does not itself emit a `selection` record). On environment and custom store pools
`account` at a metadata write reflects the pool's current selection at that write.

### Resuming a saved account

When resuming (`-c`, `--resume`, `/resume`) a session whose latest header or `selection` snapshot
has a non-empty `account`, hax applies that account as a preferred starting binding, never as a
hard pin: a hard `/accounts pin` made during the old run is never restored as a hard pin, and
resuming never rewrites `active_account_id` in `auth.json`. While unpinned, the account is served
first and can still fail over to a sibling on eligible quota exhaustion under the pool's normal
rules (see [providers.md](./providers.md#codex) and
[configuration.md](./configuration.md#credential-pools)).

What happens on Codex pools when the saved account cannot be used as-is:

- Present and refreshable: hax refreshes the account's token if it is near expiry and binds the
  session to it as a preferred (unpinned) account. Later quota failover can move serving to a
  sibling without hard-pinning or changing `active_account_id`.
- Missing, unusable, or permanently rejected on refresh: if the saved pool key is no longer in
  the pool, is marked `needs_relogin` or `disabled`, or fails its resume-time token refresh with a
  terminal grant rejection (which leaves the row in `auth.json` marked `needs_relogin`), hax picks
  a healthy pool sibling — preferring a usable `active_account_id` default and otherwise the
  first usable account — and prints one notice
  `codex: session account unavailable — using <label>`. That fallback binding replaces `account`
  in staged session metadata, so the next session write records the account actually adopted.
  A legacy bare `account_id` matching several stored accounts picks the store default among them
  (else the first match) and instead prints
  `codex: session account unavailable — multiple accounts match <id>; using <label>`. If no
  usable pool account exists at all, resume proceeds without adopting a new binding and later
  requests report the pool's login or quota state.
- Temporarily unavailable on resume: when refreshing the saved account before resume fails
  transiently (network failure, timeout, server error, or gateway interference rather than a
  permanent grant rejection), hax stops and fails closed with
  `cannot resume saved account <account>: temporarily unavailable — retry resume later`.
  Interactive `/resume` checks on a separate temporary provider first, so your current
  conversation and session file are left untouched. Startup `-c`/`--resume` and
  `hax -p --resume=ID` exit nonzero with the same message rather than adopting another account,
  and the recorded `account` in the session file is never overwritten.

On `api_key_pool_env` key pools and custom store pools, a saved `account` that is still present
(and enabled, with a token, for store rows) is selected as a preferred unpinned account on resume.
If it is no longer in the pool's config or `auth.json` list, resume keeps the pool's ordinary
initial selection instead and continues without a Codex-style mismatch notice or retry-later
error. Hard pins from `/accounts pin` remain runtime-only on every pool kind.

### Undo (`"type": "undo"`)

Written by `/undo`: `keep_user_turns` is the number of typed user prompts that remain live. The
items after that many prompts, and the `turn_boundary` before the next one, are no longer part of
the conversation but stay in the file. A reader reconstructing the conversation applies undo
records in order against the items read so far; the count refers to prompts, not lines, so
skipped lines do not shift it.

### User turn (`"type": "user_turn"`)

Written when a user turn finishes: `elapsed_ms` is its wall-clock duration, tool execution
included.

### Items (`"kind": ...`)

Conversation records, in order. `kind` is one of:

| `kind` | Meaning |
| --- | --- |
| `user` | A user message. Synthetic ones carry an `origin`. |
| `assistant` | Assistant message text. |
| `tool_call` | A requested tool invocation: `call_id`, `tool_name`, and `arguments` (raw JSON as a string). |
| `tool_result` | The paired result: `call_id`, `output`, and optionally `images`. |
| `reasoning` | Provider reasoning state (`reasoning_json`/`reasoning_text`) with its `provider`/`model`; `reasoning_field` names the Chat Completions field the text streamed in. |
| `turn_boundary` | Separates provider round-trips ("turns"). The first one precedes the user prompt. |
| `turn_usage` | Token usage, timing, and cost of one round-trip; see below. |

`origin` marks synthetic records: `compact_seed` (a compaction summary), `continuation`,
`interrupted`, `skipped`, `refused`, `summarized`, `task_note` (a background-task report), and
`compaction` (a `turn_usage` record for a summarization request rather than an agent turn).
Items without `origin` are ordinary typed or streamed content. `inherited: true` marks items
`/fork` copied from the source session: context this conversation reads but did not pay for.

A `turn_usage` item carries `provider`, `model`, and a `usage` object: token counts (`input`,
`output`, `cached`, `cache_write`, and `in_tokens` for uncached input), `elapsed_ms`, a cost
breakdown ending in `cost_total` (`cost_estimated: true` when derived from catalog prices),
`context_limit` (the context window in tokens hax counted against for the request, which a
`context_limit` setting overrides), and provenance such as `served_model`, `route`, and
`response_id`. Unknown values are omitted. One `turn_usage` record is written per request the
provider served: an attempt that died mid-stream and was retried gets its own record ahead of the
terminal response's.

## The one-shot `--json` stream

`hax --json` runs one-shot (it implies `-p`) and turns stdout into a live JSONL stream. The
stderr banner and stats are omitted — the stream carries them — while errors and warnings still
go to stderr. The stream is the run's session records as they are appended, framed by two extra
records:

1. A `"type": "session"` record identifying the run — the header fields above, minus
   `timestamp`. `id` is omitted when recording is disabled; on a resumed run the fields describe
   this run rather than the original header.
2. The conversation items this run appends. A resumed run's prior items are not replayed.
3. A closing `"type": "result"` record:

| Field | Meaning |
| --- | --- |
| `outcome` | `complete`, `error`, `interrupted`, `paused`, or `max_turns`. |
| `text` | The final assistant text on `complete`, verbatim — unlike plain output, no trailing newline is appended. |
| `error` | Provider error message, when the run failed. |
| `turns` | Provider round-trips used. |
| `elapsed_ms` | Wall-clock duration of the run. |
| `context_tokens` | Context size of the last round-trip, when reported. |
| `cost` | Total spend in USD, with `cost_estimated: true` when catalog-priced. |
| `session_id` | Resume handle for `hax --resume=ID -p`; with no prompt, the resumed run continues where this one stopped. |

`interrupted` and `paused` report a stop signal (SIGINT/SIGTERM and SIGUSR1 respectively; see
One-shot mode in [usage.md](./usage.md#one-shot-mode)). A startup failure can end the stream before
any result record, so also treat process exit as terminal. The exit status matches plain `-p`: 0 on
`complete`, 130 on a signal-caused `interrupted`, 1 otherwise. When the stream itself becomes
unwritable mid-run (the consumer exited, the disk filled), hax stops the run and exits nonzero
rather than keep working unobserved.

Example — watch tool calls and cost from a script, no state-directory knowledge needed:

```sh
hax --json "run the tests and fix the first failure" |
    jq 'select(.kind == "tool_call" or .type == "result")'
```

The mock provider shows the stream without credentials: `HAX_PROVIDER=mock hax --json hello`.
