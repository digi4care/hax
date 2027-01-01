# Configuration

Configuration is optional: the interactive pickers work without a file and remember provider/model
choices. Add `config.json` for stable defaults, custom providers, presets, or behavior changes.

## Files and resolution

hax follows the XDG Base Directory specification. The table shows the paths used when the
corresponding `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, or `XDG_CACHE_HOME` variable is unset.

| Purpose | Default path |
| --- | --- |
| User configuration | `~/.config/hax/config.json` |
| Remembered interactive selections | `~/.local/state/hax/state.json` |
| Logins made with `/login` | `~/.local/state/hax/auth.json` |
| Sessions and prompt history | `~/.local/state/hax/sessions/<encoded-cwd>/` |
| Model metadata cache | `~/.cache/hax/catalog.json` |

`config.json` expresses durable, user-owned intent. It is suitable for a dotfiles repository or a
symlink from one, provided secrets remain in environment variables. `state.json` is machine-local
convenience state written by hax when you use the interactive selectors; do not edit or version it.
Keeping them separate lets interactive `/provider` and `/model` choices persist without rewriting
your portable configuration.

For an ordinary setting, the first defined value wins:

```text
current-process override → resumed conversation → environment
    → state.json → config.json → default
```

The resumed-conversation tier applies to provider, model, effort, and preset. This ensures `hax -c`
continues on the backend that previously handled the session even when your current default changed.
Explicit CLI selection flags still override it.

Sources behave as follows:

- `--provider`, `--model`, `--effort`, and `--preset` apply only to this process and do not persist.
  A preset is applied first, then explicit selection flags are layered over it.
- `/provider`, `/model`, `/effort`, and `/preset` affect the current process and save the selection in
  `state.json` for later runs.
- `HAX_*` environment variables are useful for per-shell and automated runs. They override saved
  interactive choices.
- `config.json` should hold durable defaults, provider definitions, and presets. Do not edit
  `state.json` by hand.

An effort the model doesn't offer, such as one carried over from another model, becomes the nearest
level in the direction it leans (`xhigh` prefers `max` to `high`), or the provider's default when
none fits. Reasoning is turned off only when you choose `none`.

In the REPL, `/config` shows each registered setting's resolved value, source, and description. It
also identifies settings that can be changed for the running process:

```text
/config                         # pick a setting
/config theme light             # set a process override
/config compact.threshold 75
/config theme default           # clear the process override
```

Provider, model, effort, and preset use their dedicated commands. API keys are displayed only as set
or unset. `/config` tracks only hax's own settings, so a first-party credential variable such as
`OPENAI_API_KEY` authenticates without appearing there. Provider blocks (`providers.<id>.*`) are not
listed either: select a provider with `/provider`, and define its settings through environment
variables or `config.json`. A specific registered key can still be queried by name, for example
`/config providers.openai-compatible.base_url`.

## Config file format

`config.json` is plain JSON without comments or trailing commas. Dotted keys are normally represented
as nested objects:

```json
{
  "provider": "openrouter",
  "model": "anthropic/claude-sonnet-5",
  "theme": "dark",
  "compact": {
    "threshold": 80
  }
}
```

Flat dotted keys such as `"compact.threshold": 80` are also accepted for scalar settings. Keep
structured values such as `providers`, `presets`, `provider_fallbacks`, and `catalog.models`
nested for clarity.

Scalar strings, numbers, and booleans are accepted. Booleans recognize `1/0`, `true/false`,
`yes/no`, and `on/off`, case-insensitively. Durations accept seconds or `ms`, `s`, `m`, and `h`
suffixes. Byte sizes accept plain bytes or `k` and `m` suffixes using 1024-base units; token
counts (`context_limit`, catalog `limit` fields) use decimal `k` and `m`, so `"272k"` means
272000 tokens. Invalid typed values use the setting's default; `/config` rejects invalid runtime
values with an error.

Keep secrets in environment variables where possible:

```sh
export OPENAI_API_KEY=...
export ANTHROPIC_API_KEY=...
export OPENROUTER_API_KEY=...
```

For a custom provider, use `api_key_env` to name its credential variable rather than putting the
credential itself in JSON.

## Common configurations

### Local OpenAI-compatible server

```json
{
  "provider": "vllm",
  "model": "Qwen3-30B",
  "providers": {
    "vllm": {
      "display_name": "vLLM",
      "base_url": "http://127.0.0.1:8000/v1"
    }
  }
}
```

### Ollama on a different port

```json
{
  "provider": "ollama",
  "model": "qwen3:8b",
  "providers": {
    "ollama": {
      "base_url": "http://127.0.0.1:11500/v1"
    }
  }
}
```

### Light terminal theme with restrained notifications

```json
{
  "theme": "light",
  "notify": "off",
  "display_width": 100
}
```

## Presets

A preset is first of all a name for a favorite provider/model/effort selection — useful when you
regularly switch between a daily model, a cheaper alternative, and a stronger model for difficult
work. A preset can also become a role by adding a description, system-prompt instructions, and a
visual tint. Only presets with a description are advertised to the model for subagent delegation;
a favorite that is just a name stays yours alone.

The easiest way to save a favorite is to select it with `/provider`, `/model`, and `/effort`, then run
`/preset-save <name>`. Edit `config.json` when you want to add role-specific fields:

```json
{
  "presets": {
    "daily": {
      "description": "favorite everyday model",
      "provider": "openrouter",
      "model": "deepseek/deepseek-v4-flash-0731",
      "tint": "teal"
    },
    "review": {
      "description": "thorough code review",
      "provider": "codex",
      "model": "gpt-5.6-sol",
      "effort": "high",
      "system_prompt_append": "@prompts/review.md",
      "tint": "rose"
    }
  }
}
```

Model availability, pricing, and data policies change; treat these IDs as examples and prefer choices
shown by your `/model` picker. Apply a preset with `hax daily`, `--preset daily`,
`HAX_PRESET=review`, `/preset review`, or `/new review`. The bare form must come right after `hax`
and only works for a defined preset name. `/preset` offers a picker when no name is given. The
active preset appears in the banner and `/session`.

Preset fields:

| Field | Meaning |
| --- | --- |
| `provider` | Required provider id. |
| `model` | Optional model id; omitted means the provider's own default/discovery. |
| `effort` | Optional provider-specific reasoning effort. |
| `system_prompt` | Replace the built-in base prompt. Prefer appending unless replacement is required. |
| `system_prompt_append` | Add role-specific instructions after the base prompt. |
| `tint` | `teal`, `violet`, `rose`, or `sage`. |
| `description` | Human-readable purpose. Required for the preset to be offered to the model as a delegation target. |

`system_prompt` and `system_prompt_append` accept `@path`; relative paths resolve from the hax config
directory, while absolute paths and `@~/...` work directly. Prefer `system_prompt_append` so updates
to hax's built-in safety and workflow guidance are retained.

A preset is a complete stance rather than a bag of partial defaults: it replaces the previous preset
as a whole, and an explicit provider, model, or effort from a higher-priority source leaves or
suppresses it instead of mixing with it. Endpoint and credential settings are not preset fields;
define those on a custom provider and point the preset to it.

`/preset-save <name> [tint]` writes the current selection to `config.json` as a preset and activates
it. The command preserves other loaded keys but normalizes JSON formatting. Because it rewrites
the configuration loaded at startup, do not edit the file concurrently in another window. Existing
preset names require confirmation before replacement; their description is retained.

## Provider fallback chains

`provider_fallbacks` sets up ordered failover from a primary provider/model route to other
explicitly listed routes when the primary cannot serve a request. It is separate from credential
pools: account rotation and quota failover (`accounts.strategy`, `accounts.quota_failover`) switch
credentials *within* one route, while a fallback chain moves to another provider and/or model
route. Fallback never sends requests to a destination you did not list and never rotates across
providers round-robin.

Set `provider_fallbacks` in `config.json` as a nested object rather than flat dotted keys, because
model IDs can contain dots and slashes. It has no `HAX_*` environment variable.

```json
{
  "provider": "openai",
  "model": "gpt-5.6-sol",
  "provider_fallbacks": {
    "openai/gpt-5.6-sol": [
      "codex/*",
      "openrouter/openai/gpt-5.6-sol"
    ],
    "openai/*": [
      "openrouter/*"
    ]
  }
}
```

Each key of `provider_fallbacks` names a primary route and its array lists fallback targets in the
exact order hax tries them:

- **Selector grammar:** write `provider/model` or `provider/*`, split on the **first** slash. Both
  the provider part and model part must be non-empty. The model part is either a literal model ID
  — which may itself contain slashes, as in `openrouter/openai/gpt-5.6-sol` — or exactly `*`.
  Prefix or partial wildcards such as `gpt-*` and effort suffixes are not accepted.
- **Exact keys beat wildcards; chains never concatenate:** for a primary route, an exact
  `provider/model` key wins over that provider's `provider/*` key, and only the winning key's
  array is used. In the example above, `openai`/`gpt-5.6-sol` uses `codex/*` then
  `openrouter/openai/gpt-5.6-sol`, and `openai/*` is not appended to that chain.
- **Target wildcards keep the primary model ID:** a `provider/model` target names one exact
  route, while a `provider/*` target swaps only the provider and keeps the primary's model ID
  after the first slash (including any slashes inside the model ID). Above, `codex/*` becomes
  `codex/gpt-5.6-sol`, and `openrouter/*` under `openai/*` keeps the selected OpenAI model's ID.
  Use a `provider/*` target only where the target provider serves that model ID.
- **Built-in and custom providers:** keys and targets accept shipped provider ids and custom
  `providers.<id>` names. Custom targets keep their own `base_url`, protocol, and header settings.
- **Deduplication, primary omission, and bounded walks:** targets are canonicalized to
  provider/model, duplicates are collapsed keeping the first occurrence, and any entry that
  resolves back to the primary route itself is omitted. A walk never wraps around to the start,
  and chains never chain recursively: a fallback target's own `provider_fallbacks` entry is
  never followed.

Malformed selectors (a missing slash, an empty provider or model part, a partial `*` wildcard, or an
effort suffix) and unknown provider ids in either keys or targets are configuration errors: hax
rejects them when loading configuration and never treats them as a reason to fall back. Model
existence is different because model discovery is asynchronous: hax does not block config loading
to check every listed model. A configured candidate whose model cannot be resolved or is
unavailable at runtime fails as that candidate and advances only to the next configured target.

### When fallback runs and when it does not

- **After route-local retries and account pools:** once the active route's own transport retries
  and account-pool handling are exhausted, any terminal provider error (such as rate limits,
  quota or server errors, or transport failures) can advance to the chain. Candidates are visited
  in array order, each configured candidate at most once per walk, and the walk stops at the first
  success. Route-local `accounts.strategy` (`failover` or `round-robin`) and pool rules are
  unchanged: a fallback to another model on the same provider reuses that route's provider and
  account pool, while a fallback to another provider uses that provider's own instance,
  credentials, and pool.
- **No-credential preflight before sending:** before sending a request, if the selected valid
  primary route has no usable credential (for example, no API key set and no usable login), hax
  starts walking the configured chain immediately. A configured candidate with no usable
  credential is also skipped in favor of the next configured candidate. Fallback entered for a
  missing primary credential is unpinned and starts no cooldown on the primary (see below).
- **Unavailable candidate models:** a candidate whose model fails runtime resolution or is
  unavailable is skipped to the next configured target, never to an unconfigured route.
- **No replay after visible output or tool calls:** once any non-whitespace answer text or a
  tool-call event from a response has been emitted to output, hax never replays that response
  through another provider, so you do not get partial answers spliced together or repeated tool
  side effects. An attempt that produced only reasoning before failing may be discarded and
  retried on the next candidate; failed reasoning is not added to session history.
- **Never on cancellation, size recovery, config errors, or refusals:** cancelling a request
  stops fallback, and hax checks for cancellation before sending each next candidate. Fallback
  also never initiates or continues during context-window overflow recovery by compaction
  (hax compacts and carries on instead), on malformed `provider_fallbacks` configuration or
  unknown provider selectors, or on an ordinary assistant refusal (a normal reply declining your
  request is a completed response, not a provider failure).

### Context, effort, and credentials sent to fallbacks

Only explicitly configured targets receive fallback requests, and every target receives the same
conversation context, tool definitions, and session reasoning effort as the primary: the system
prompt, project context, conversation history, and tool results are all sent to that target's
provider. Hax keeps the session's `effort` setting and has no per-target effort in fallback
selectors; if the target model does not offer that level, hax applies the nearest-level rule under
[Files and resolution](#files-and-resolution).

Each target uses its own protocol adapter, endpoint, credentials, and account pool — its
`providers.<id>` settings, `api_key`/`api_key_env` or `api_key_pool_env`, or its `/login` session
for `codex` — and never borrows the primary provider's key for a different service. Errors and
diagnostics do not expose secrets. Because fallback providers receive your full request context
and tool outputs, list only providers whose retention, training, and pricing terms you accept for
your prompts and code; see the provider-specific notes in
[providers.md](./providers.md) and [Credential pools](#credential-pools).

### Cooldown, resume, and attribution

- **Provider-error cooldown:** cooldown applies only when fallback was triggered by a terminal
  provider error. The failed primary route cools down according to the provider's `Retry-After`
  response header or hax's existing error-specific timing/backoff; the 5-minute default applies
  only when that provider error gives no usable timing or reason.
- **Stickiness and retrying after a provider error:** an error-triggered fallback that succeeded
  stays active through the rest of that user turn (all of its tool calls and model round-trips)
  and on later user turns while the primary cooldown is still running. Once the cooldown expires,
  hax retries the primary only at the next top-level user-turn boundary (your next new prompt),
  not mid-tool-loop.
- **No-credential preflight is unpinned and has no cooldown:** when fallback started only because
  the primary had no usable credential, hax sets no artificial cooldown on the primary. Instead,
  hax rechecks the primary's credential at each next top-level user turn and returns to the
  primary as soon as a usable credential becomes available.
- **Compaction on the serving route:** compaction uses the active serving route rather than a
  cooled-down or credential-less primary, including its context window limit.
- **Resume starts at primary:** active fallback and cooldown state live in memory only and do not
  rewrite the session's provider/model selection. Resuming a session (`hax -c` or `--resume`)
  starts from the configured primary route (the session's unchanged primary selection), not the
  fallback that last served it.
- **Primary identity vs serving route:** fallback keeps your configured primary selection and the
  session's saved primary metadata unchanged. Separately, hax tracks which route actually served
  each response and attributes token usage, attempt accounting, cost estimates, reasoning
  provenance (the provider/model stored with reasoning items), transcript display, and compaction
  context accounting to that serving route. `/accounts` commands, hard account pins, and
  `active_account_id` defaults are unaffected.

## Setting reference

The tables below cover persistent and environment configuration. `/config` is the best source for
the current binary's resolved values and whether a setting is runtime-tunable. `—` means unset or
provider-dependent.

### Selection and context

| Config key | Environment | Default | Purpose |
| --- | --- | --- | --- |
| `preset` | `HAX_PRESET` | — | Startup preset; an empty environment value disables a config default. |
| `provider` | `HAX_PROVIDER` | auto | Provider id. |
| `model` | `HAX_MODEL` | — | Provider-specific model id. |
| `effort` | `HAX_EFFORT` | — | Provider-specific reasoning effort; empty omits it. |
| `accounts.strategy` | `HAX_ACCOUNTS_STRATEGY` | `failover` | Pool selection strategy (`failover` or `round-robin`); per-route override and rules in [Credential pools](#credential-pools). |
| `provider_fallbacks` | — | unset | Ordered fallback chains across provider/model routes (nested JSON object only); syntax and rules in [Provider fallback chains](#provider-fallback-chains). |
| `system_prompt` | `HAX_SYSTEM_PROMPT` | built in | Replace the base prompt; `@path` reads a file; `(none)` removes the entire system message. |
| `system_prompt_append` | `HAX_SYSTEM_PROMPT_APPEND` | — | Append text or an `@path` file to the base prompt. |
| `no_env` | `HAX_NO_ENV` | off | Omit the Environment section. |
| `no_agents_md` | `HAX_NO_AGENTS_MD` | off | Omit discovered `AGENTS.md` files. |
| `no_skills` | `HAX_NO_SKILLS` | off | Omit skill descriptions. |
| `no_subagents` | `HAX_NO_SUBAGENTS` | off | Omit delegation guidance. |
| `no_tasks` | `HAX_NO_TASKS` | off | Disable managed background tasks. |

`(none)` for `system_prompt` is stronger than an empty string: it sends no system message at all.
`--raw` is usually clearer when the goal is a prompt-only chat with no tools or context.

### Display and behavior

| Config key | Environment | Default | Purpose |
| --- | --- | --- | --- |
| `markdown` | `HAX_MARKDOWN` | on | Render Markdown on terminal output; piped output remains raw. |
| `show_reasoning` | `HAX_SHOW_REASONING` | off | Display reasoning emitted by the provider; does not enable reasoning. |
| `sort_models` | `HAX_SORT_MODELS` | `auto` | Sort model picker newest-first (`on`), keep server order (`off`), or use provider default (sorted unless the provider opts out). |
| `context_limit` | `HAX_CONTEXT_LIMIT` | auto | Override the model context-window size used for display and compaction. |
| `display_width` | `HAX_DISPLAY_WIDTH` | `auto` | `auto`, `terminal`, or an exact width of at least 20 columns. |
| `notify` | `HAX_NOTIFY` | `auto` | How hax calls you back when work ends while you are away: the bell (`auto`), a desktop notification (`osc9`), or nothing (`off`); `bel` rings every time. See [Terminal notifications](./usage.md#terminal-notifications). |
| `program_status` | `HAX_PROGRAM_STATUS` | `auto` | Tell the terminal whether hax is working, waiting for you, done, or failed. `auto` skips terminals that would print the reports. |
| `theme` | `HAX_THEME` | `auto` | `auto`, `dark`, `light`, `ansi`, or `off`. |
| `tint` | `HAX_TINT` | `teal` | Model-output tint: `teal`, `violet`, `rose`, or `sage`. |
| `keep_awake` | `HAX_KEEP_AWAKE` | on | Best-effort idle-sleep inhibition while a turn runs. |
| `compact.auto` | `HAX_COMPACT_AUTO` | on | Automatically summarize the conversation near the context limit. |
| `compact.threshold` | `HAX_COMPACT_THRESHOLD` | `85` | Context percentage that triggers automatic compaction. It triggers sooner when needed to keep 16k tokens, or a quarter of a small window, free. |
| `max_turns` | `HAX_MAX_TURNS` | `0` | Model round-trips per user turn before hax pauses (interactive) or aborts (one-shot). `0` is unlimited. |

`theme=auto` respects `NO_COLOR`, terminal color support, and `COLORFGBG` when available. Terminals
rarely report a light background reliably, so set `light` explicitly if auto detection is wrong.
`theme=ansi` uses the terminal's own 16-color palette; identity tints apply only to dark/light themes.

### Recording

| Config key | Environment | Default | Purpose |
| --- | --- | --- | --- |
| `no_session` | `HAX_NO_SESSION` | `auto` | Skip new sessions and prompt-history writes; auto skips the mock provider. |
| `session_retention_days` | `HAX_SESSION_RETENTION_DAYS` | `30` | Remove inactive sessions after N days; `0` keeps them. |
| `transcript` | `HAX_TRANSCRIPT` | — | Mirror the Ctrl-T transcript to a file. |
| `trace` | `HAX_TRACE` | — | Write an HTTP/SSE diagnostic trace. |
| `event_log` | `HAX_EVENT_LOG` | unset (off) | Append structured, payload-free workflow events to a JSONL file; see [Workflow event log](#workflow-event-log). |

### Workflow event log

Set `HAX_EVENT_LOG` (or `event_log` in `config.json`) to a log file path to record a
versioned JSONL event stream of provider requests and retries, compaction, cross-provider
fallback decisions, and account-pool rotation, failover, and authentication recovery. The
logger is off by default; leaving `HAX_EVENT_LOG` unset or setting it to an empty string
opens or creates nothing. Enabling it only observes decisions and never changes provider
selection, retries, fallback, or round-robin outcomes.

For safe observation without conversation or wire dumps, also set `HAX_NO_SESSION=1` and keep
`HAX_TRACE` and `HAX_TRANSCRIPT` unset or empty (and `trace`/`transcript` unset in
`config.json`). `HAX_NO_SESSION=1` skips new session files and prompt-history writes, so runs
from that session are not resumable later, and it leaves existing sessions untouched. Leaving
`HAX_TRACE` and `HAX_TRANSCRIPT` off prevents the separate trace and transcript files from
recording HTTP traffic and full conversation content; `app.start` only records their on/off
booleans (`trace_on`, `transcript_on`) and the `no_session` mode (`off`/`on`/`auto`), never
paths. Bash-tool child processes receive `HAX_EVENT_LOG=` (empty), alongside cleared
trace/transcript variables, so a nested `hax` started by a tool does not write into the
parent's log unless you opt that child in yourself.

```sh
HAX_NO_SESSION=1 \
HAX_EVENT_LOG="$HOME/.local/state/hax-new-v2/events.jsonl" \
hax-new-v2 -p "your prompt"
```

For a standard `hax` binary, use `hax` in place of `hax-new-v2` and any parent directory you
created yourself. The `hax-new-v2` installation creates `~/.local/state/hax-new-v2` with mode
`0700` for these observation logs. The logger itself never creates parent directories: if
the directory does not exist, opening fails and logging is disabled. Prefer a fresh file path
for each observation run.

**File safety and permissions.** The sink is append-only and never truncates or rotates
an existing file. Create or rotate files only while hax is stopped, and keep them private:

- **New files** are created exclusively with mode `0600` (owner read/write only) and verified
  to be a regular file owned by your effective user, with exactly one hard link and exact
  `0600` permissions even under a restrictive umask.
- **Pre-existing files** are accepted only if they are regular files owned by your effective
  user with exactly one hard link and exact permissions `0600` — no group or other bits, and
  no setuid, setgid, or sticky bits. A pre-existing `0644` file is refused, not repaired: its
  contents and permissions are left unchanged.
- **Symlinks, pipes, and special files:** a symbolic link in the final path component is
  refused, and named pipes (FIFOs), sockets, and devices are refused without blocking or
  writing. Symbolic links in parent directories are followed as usual, and parent directory
  permissions are not checked — a user-owned `0700` parent directory is recommended.

Opening or writing the log never aborts or changes the outcome of your run. On an open
refusal (missing parent, unsafe target, wrong permissions or ownership, or an unwritable
file), hax prints one fixed warning to stderr and disables the logger for the rest of the
process without writing any events. On a non-terminal stderr its exact line is:

```text
hax: cannot open event log; logging disabled
```

On a terminal stderr, ANSI color codes may surround that text. If a write fails mid-run, hax
prints `hax: event log write failed; logging disabled` once and latches the logger off.
Neither warning includes the file path or an operating-system or provider error string.
Complete newline-terminated records written before a write failure stay valid, though a
partial unterminated fragment can remain at the end of the file.

Multiple concurrent hax processes can append to the same path (there is no cross-process
file lock); records separate by `run`, but separate paths per run are easier to inspect.

**What is recorded and what is excluded.** Each line is one compact JSON object with nine
fixed envelope fields: `v` (`1`), `run` (a random 32-character hex identifier per process,
not a session ID), `seq` (per-run sequence number starting at 1), `ts_ms` (Unix wall-clock
milliseconds), `mono_ms` (monotonic milliseconds since logger start), `level` (`info`, `warn`,
or `error`), `event`, `turn` (a
counter that advances on new non-continued user turns and is `0` before the first one; some
pre-turn fallback or rotation records can precede `turn.begin` and carry the prior value),
and `data` with a fixed key set for that event. `app.exit` is written on normal shutdown; a
run killed by a signal may end without it. Exactly 18 event names exist:

| Area | Event names |
| --- | --- |
| Process, session, turn | `app.start`, `app.exit`, `session.init`, `turn.begin` |
| Compaction | `compact.start`, `compact.end` |
| Model requests | `request.start`, `request.retry`, `request.error`, `request.end` |
| Cross-provider fallback | `turn.fallback_gate`, `fallback.turn_reset`, `fallback.preflight`, `fallback.advance` |
| Account pools | `pool.rotate`, `pool.failover`, `pool.auth_recover`, `pool.pin` |

`data` holds only closed enum strings, booleans, and numbers — such as HTTP status codes,
closed error categories (for example `context_overflow` or `length_limit`), retry and cooldown
delays, token counts, chain and pool indices and sizes, `pool_kind` (`none`, `codex`, `env`,
or `store`), and the OS process ID (`pid`) on `app.start` — plus bounded provider and model
identifiers. Provider IDs are 1–64 ASCII characters starting with a letter or digit and
otherwise drawn from `A-Z`, `a-z`, `0-9`, `.`, `_`, `-`. Model IDs are 1–128 bytes of those
characters plus `:`, `/`, and `+`, never containing `//` or `://`. Any provider or model value
that fails those rules is written as JSON `null`, never truncated. Pool slot numbers are
positions in your configured pool, not account identifiers. Fallback preflight logs all six
outcomes, including routine non-switching checks (`primary_available`, `active_serving`), so
not every `fallback.*` record indicates a failure.

The event JSONL never contains prompts, completions, reasoning, tool arguments or results,
HTTP or SSE request/response bodies, headers, or query strings, endpoint URLs, credentials or
other secrets, account emails or account IDs, file paths (including the log's own path),
session IDs, or free-form provider error messages. Two limits remain:

- Provider error text and account-switch notices still appear in ordinary terminal or stderr
  diagnostics. Those diagnostics are outside this schema and are not copied into the event
  JSONL; do not confuse a clean event log with a clean terminal capture.
- Bounded identifiers and timing metadata are not anonymous by themselves: a custom model
  slug made of allowed ASCII characters passes the model-ID rule, timestamps and process IDs
  reveal when runs happened, and someone who knows your pool order can associate slot indices
  with pool members. Treat the JSONL as private operational metadata.

**Inspecting a log.** Use `jq` (or any JSON-lines reader) on complete lines; `fromjson?` skips an unterminated
trailing fragment after a disk-full or file-size failure:

```sh
jq -c . "$HOME/.local/state/hax-new-v2/events.jsonl"
jq -c 'select(.level != "info")' \
  "$HOME/.local/state/hax-new-v2/events.jsonl"
jq -R 'fromjson? | select(.)' \
  "$HOME/.local/state/hax-new-v2/events.jsonl"
```

### Model metadata

| Config key | Environment | Default | Purpose |
| --- | --- | --- | --- |
| `catalog.url` | `HAX_CATALOG_URL` | models.dev | Metadata catalog URL; empty disables fetching. |
| `catalog.refresh` | `HAX_CATALOG_REFRESH` | `24h` | Refresh age; `0` disables fetching. |

hax uses model metadata for context limits, image capability, and estimated spend. It caches
[models.dev](https://models.dev/api.json) data and refreshes it in the background only when needed:
a refresh starts only when a provider with a catalog identity is about to use the data (its first
request, or a `/model` or `/effort` picker), and only when the cache is older than
`catalog.refresh`. Local providers and custom providers without a `catalog_id` never cause a
fetch. A stale cache remains usable. Set `catalog.url` empty or `catalog.refresh` to `0` to prevent
network refreshes; an existing cache may still be read.

Per-model overrides can be placed under `catalog.models`, with costs in USD per million tokens:

```json
{
  "catalog": {
    "models": {
      "openai": {
        "example-model": {
          "cost": {"input": 1.25, "output": 10, "cache_read": 0.125},
          "limit": {"context": 400000, "output": 128000}
        }
      }
    }
  }
}
```

Blocks are keyed by the runtime provider id (the `providers.<id>` name) or by the models.dev
provider key when the two differ; the runtime-id block wins field by field. Configured fields
override both the cached snapshot and metadata the provider reports live; the Codex section of
[providers.md](./providers.md#codex) has a worked context-window override, and its Custom providers
section covers model API overrides for mixed gateways. A `~` on displayed spend means the result is
estimated from token counts and this metadata; check provider billing for authoritative costs.

### Tools and transport

| Config key | Environment | Default | Purpose |
| --- | --- | --- | --- |
| `image_input` | `HAX_IMAGE_INPUT` | `auto` | Auto-detect image support, or force it `on`/`off`. |
| `tool_output_cap` | `HAX_TOOL_OUTPUT_CAP` | `50k` | Maximum tool-output bytes retained for the model. |
| `bash.timeout` | `HAX_BASH_TIMEOUT` | `2m` | Default command timeout before detaching; `0` disables. |
| `bash.timeout_max` | `HAX_BASH_TIMEOUT_MAX` | `30m` | Maximum timeout a model may request; `0` removes the cap. |
| `bash.timeout_grace` | `HAX_BASH_TIMEOUT_GRACE` | `2s` | SIGTERM-to-SIGKILL grace period. |
| `bash.background_yield` | `HAX_BASH_BACKGROUND_YIELD` | `5s` | Initial output window before explicit backgrounding detaches. |
| `bash.shell` | `HAX_BASH_SHELL` | bash/sh | Shell executable used by the bash tool. |
| `task.wait_timeout` | `HAX_TASK_WAIT_TIMEOUT` | `10m` | Default wait for a background task. |
| `task.max_running` | `HAX_TASK_MAX_RUNNING` | `32` | Maximum concurrent background tasks, up to 64. |
| `http.max_retries` | `HAX_HTTP_MAX_RETRIES` | `4` | Additional retries for transient HTTP failures. |
| `http.retry_base` | `HAX_HTTP_RETRY_BASE` | `1s` | Initial retry backoff. |
| `http.idle_timeout` | `HAX_HTTP_IDLE_TIMEOUT` | `10m` | Streaming silence before failure; `0` disables. |

When `no_tasks` is on, reaching `bash.timeout` kills the command instead of detaching it. Standard
`CURL_CA_BUNDLE`, `SSL_CERT_FILE`, and `SSL_CERT_DIR` variables can override TLS certificate lookup.

### Provider settings

Every provider reads settings only from its own `providers.<id>` block; nothing bleeds between
providers. Most shipped hosted providers, such as `openai` and `deepseek`, pin their endpoint,
protocol, and credential variable: `base_url` and `api` in their blocks warn and are ignored, so no
setting can redirect their key or change what it speaks. Their other advanced fields (the same ones
custom providers accept) are honored but rarely needed; a different endpoint is a custom provider,
not a tweak. Codex is pinned the same way, and its credentials come from the ChatGPT login made
with `/login` rather than a key, so `api_key` and `api_key_env` in its block warn and are ignored.

The shipped `openai-compatible` and `anthropic-compatible` providers are configured the same way —
through their own `providers.<name>` blocks — and additionally bind environment variables to those
keys so a one-off endpoint needs no config file.

Keys in the `providers.openai-compatible` block:

| Config key | Environment | Default | Purpose |
| --- | --- | --- | --- |
| `base_url` | `HAX_OPENAI_BASE_URL` | — | Endpoint; required. |
| `api_key` | `HAX_OPENAI_API_KEY` | — | Bearer token. Does not inherit `OPENAI_API_KEY`. |
| `display_name` | `HAX_OPENAI_DISPLAY_NAME` | — | Banner and picker name. |
| `api` | `HAX_OPENAI_API` | `chat` | `chat` (Chat Completions) or `responses`. |
| `reasoning_format` | `HAX_OPENAI_REASONING_FORMAT` | `flat` | Effort request shape: `flat`, `nested`, or `chat-template`. |
| `reasoning_roundtrip` | `HAX_OPENAI_REASONING_ROUNDTRIP` | `auto` | Replay reasoning text: `auto`, `off`, or a field name. |
| `reasoning_required` | `HAX_OPENAI_REASONING_REQUIRED` | `auto` | Send the reasoning field on every assistant message, even empty; `auto` follows the catalog per model. |
| `send_cache_key` | `HAX_OPENAI_SEND_CACHE_KEY` | `auto` | Send a stable prompt-cache key. |
| `system_message` | `HAX_OPENAI_SYSTEM_MESSAGE` | `instructions` | Where a Responses request carries the system prompt: `instructions` or `developer`. |
| `request_cost` | `HAX_OPENAI_REQUEST_COST` | `auto` | Request provider-specific per-response cost data. |
| `cache` | `HAX_OPENAI_CACHE` | `auto` | Send explicit prompt-cache breakpoints. |
| `cache_ttl` | `HAX_OPENAI_CACHE_TTL` | `1h` | Cache TTL: `5m` or `1h`. |

Leave cache and cost controls on `auto` unless the endpoint documents support — the correct
behavior varies by provider and model.

Keys in the `providers.anthropic-compatible` block:

| Config key | Environment | Default | Purpose |
| --- | --- | --- | --- |
| `base_url` | `HAX_ANTHROPIC_BASE_URL` | — | Endpoint; required. |
| `api_key` | `HAX_ANTHROPIC_API_KEY` | — | `x-api-key` token. Does not inherit `ANTHROPIC_API_KEY`. |
| `display_name` | `HAX_ANTHROPIC_DISPLAY_NAME` | — | Banner and picker name. |
| `max_tokens` | `HAX_ANTHROPIC_MAX_TOKENS` | model cap | Maximum output including thinking; clamped to known model limits. |
| `thinking_mode` | `HAX_ANTHROPIC_THINKING_MODE` | `auto` | `auto` follows model metadata; `prefer-adaptive` also assumes adaptive for models the catalog lacks; `adaptive`, `budget`, and `off` pin. Selecting an effort makes an unpinned mode adaptive. |
| `thinking_budget` | `HAX_ANTHROPIC_THINKING_BUDGET` | max minus 1 | Budget-mode thinking tokens. |
| `cache` | `HAX_ANTHROPIC_CACHE` | `auto` | Send prompt-cache breakpoints; `off` for endpoints that reject them. |
| `cache_ttl` | `HAX_ANTHROPIC_CACHE_TTL` | `1h` | Cache TTL: `5m` or `1h`. |
| `version` | `HAX_ANTHROPIC_VERSION` | `2023-06-01` | API version header. |

When model metadata has no output limit, `max_tokens` falls back internally to 32000.

### Credential pools

A provider route can serve requests from a pool of credentials instead of a single key or login.
Pools belong to the exact resolved route id, so each route keeps its own pool selection, hard pin,
round-robin cursor, and in-memory quota-exhausted marks. Two custom routes that share a `base_url`
or `api_key_env` (and shipped routes such as `opencode-zen` and `opencode-go` that share one key
variable) still have separate pools and pins. As noted under
[Provider settings](#provider-settings), pinned shipped routes such as `codex`, `openai`, and
`anthropic` ignore `base_url` and `api` overrides, so a pool on one route is never redirected to
another route's endpoint or protocol.

`api_key_pool_env` and `accounts.*` keys for non-Codex routes live inside `providers.<id>` blocks
and have no environment aliases of their own (apart from global `HAX_ACCOUNTS_STRATEGY`). A route's
`accounts.<key>` in `config.json` or `state.json` overrides the same top-level `accounts.<key>` when
one is set there.

| Route setting (`providers.<id>`) | Purpose |
| --- | --- |
| `api_key_pool_env` | Comma-separated environment variable names holding API keys for an environment key pool. |
| `accounts.strategy` | Per-route override for global `accounts.strategy`: `failover` or `round-robin`. |
| `accounts.storage` | Pool backing: `"env"` (default, uses `api_key_pool_env`) or `"cred_store"` (reads rows from `auth.json`). |
| `accounts.quota_failover` | Boolean opt-in to quota failover on non-Codex pools; default `false`. |
| `accounts.classifier` | Optional named quota classifier profile; currently only `"codex-workspace-usage"`. |
| `accounts.quota_header` | Response header name inspected by `accounts.quota_markers`. |
| `accounts.quota_markers` | Comma-separated exact header values (paired with `accounts.quota_header`) that count as account quota exhaustion. |
| `accounts.quota_error_codes` | Comma-separated exact `error.code` strings in a 429 JSON body that count as account quota exhaustion. |

- `api_key_pool_env` lists variable names, never secret values: commas, spaces, and tabs around
  names are trimmed and empty entries are ignored. The secrets stay in the process environment,
  are never written to `auth.json`, and are never printed by `/accounts list` or pool errors.
  The route counts as available once at least one listed variable has a non-empty value, though
  `/accounts list` lists every configured name. On these pools `/accounts pin <name>` takes an
  exact variable name, `/accounts unpin` releases the pin, `/accounts add` prints how to add a
  variable and restart, and `/accounts remove` refuses (remove the name from config yourself).
  Environment pools support `accounts.strategy` and opt-in quota failover. They apply to
  non-Codex routes; the `codex` route always uses its ChatGPT login pool.
- `accounts.strategy` accepts only the exact strings `failover` (the default) and `round-robin`.
  `failover` sticks with the selected account across turns and only moves on eligible failures
  (quota exhaustion where quota failover is enabled, or auth recovery described below).
  `round-robin` advances once per top-level user turn over usable pool accounts, holding that
  choice across tool calls, model round-trips, compaction subrequests, and same-account retries
  within the turn. Hard `/accounts pin` overrides both. Round-robin advances never rewrite
  `active_account_id` or `auth.json`; cursors and exhaustion marks live only in process memory.
  Precedence has two parts: a per-route `providers.<id>.accounts.strategy` in `state.json` or
  `config.json` wins over the global setting, including `HAX_ACCOUNTS_STRATEGY`. Without a
  per-route key, global `accounts.strategy` follows the normal chain (`/config` process override,
  then `HAX_ACCOUNTS_STRATEGY`, then `state.json`, then `config.json`, then `failover`). Because
  the setting keeps empty values, an explicitly exported empty `HAX_ACCOUNTS_STRATEGY=""` also
  counts as set; an invalid environment value warns
  `invalid value '<value>' for accounts.strategy (expected failover or round-robin)` and runs as
  `failover`. `/config accounts.strategy <value>` rejects invalid values outright. An invalid
  value in a config file (global or per-route, nested or flat dotted, or a non-string value) is
  stricter: hax warns `config: invalid accounts strategy value '<value>' for key <key> (expected
  failover or round-robin)` and rejects that entire configuration file for the run (also warning
  `ignoring malformed config at <path> (expected a JSON object)` for `config.json`, or
  `ignoring malformed state at <path> (expected a JSON object)` for `state.json`) rather than
  ignoring only the one key.
- `accounts.storage` accepts only `"env"` or `"cred_store"`. Leaving it unset (or setting `"env"`)
  uses `api_key_pool_env` when configured and falls back to the route's single `api_key` or
  `api_key_env` otherwise. Any other value (for example `"file"`) warns
  `provider '<id>': invalid accounts.storage value '<value>' — no account pool attached` and
  attaches no account pool at all — it does not fall back to `api_key_pool_env` or a single key.
- With `accounts.storage` set to `"cred_store"` on a non-Codex route, pool rows are read from
  `~/.local/state/hax/auth.json` under that route's exact id as the top-level key (`providers.foo`
  uses `"foo"`, never `"openai"` or `"codex"`). That entry holds an `accounts` array of row
  objects and an optional `active_account_id` store default. Each row uses `account_id` (a
  non-empty id, also read from `id` if `account_id` is absent) and `access_token`, plus optional
  `email` and optional booleans `needs_relogin` and `disabled`. Rows with `needs_relogin: true`
  or `disabled: true` are skipped for serving, pinning, and rotation but still appear in
  `/accounts list` and can be removed. A row's canonical pool key is `<len>:<email>|<account_id>`
  when `email` is non-empty (`<len>` is the byte length of the email, so the key stays unambiguous
  even when the email contains `:` or `|`, as in `17:alice@example.com|acct-1`) and is the bare
  `account_id` when no email is present. Without a pin, the pool starts on `active_account_id`
  when that row is usable and otherwise on the first usable row. `/accounts list`, `/accounts pin`,
  `/accounts unpin`, and `/accounts remove` manage rows under that route key without touching
  other providers' `auth.json` entries; `/accounts remove` never sends tokens to a network
  revocation endpoint. `/accounts pin` on a custom store pool requires that store pool to be
  attached on the currently running provider. `/accounts add` on these pools does not write
  `auth.json` rows or run OAuth: it prints store-specific guidance naming the route and its
  `cred_store` account entries in `auth.json` (first note
  `<route> uses a cred_store account pool (auth.json is not modified)`, then note
  `to add: add an account entry to the cred_store "<route>" accounts array in auth.json, then restart hax`),
  never `api_key_pool_env` setup guidance. Environment-key pools (`accounts.storage` unset or
  `"env"`) keep their `api_key_pool_env` guidance from `/accounts add`.
  Custom store pools support `accounts.strategy` and opt-in quota failover just like key pools.

Quota failover on non-Codex pools is fail-closed: it requires both `accounts.quota_failover`
enabled and a matching classifier profile or explicit allow-list source. The Codex pool is the
exception and does not use these opt-in keys: Codex quota failover is always enabled for
hax-managed Codex pool credentials using the built-in `codex-workspace-usage` markers.

- `accounts.quota_failover` takes JSON booleans `true`/`false` (strings `true`, `false`, `yes`,
  `no`, `on`, `off`, `1`, `0` also work, case-insensitively) and defaults to `false`. An invalid
  value warns `provider '<id>': invalid accounts.quota_failover value '<value>' — expected
  boolean` and leaves failover disabled.
- `accounts.classifier` selects a named built-in profile. Only `"codex-workspace-usage"` exists
  today: it matches non-midstream HTTP 429 responses whose `x-codex-rate-limit-reached-type`
  header is exactly `workspace_owner_usage_limit_reached` or `workspace_member_usage_limit_reached`.
  An unknown name warns
  `provider '<id>': unknown accounts.classifier '<name>' — quota failover disabled`
  and disables quota failover even if custom allow-lists are also set. When a valid profile is
  configured it takes precedence over custom allow-lists on the same route. Non-Codex routes
  never implicitly borrow Codex marker rules unless you explicitly choose this profile. Leave
  `accounts.quota_header` unset with this profile so it checks `x-codex-rate-limit-reached-type`.
- `accounts.quota_header` names the response header to inspect; it must be a non-empty header
  token without whitespace or `:`, and invalid names warn
  `provider '<id>': invalid accounts.quota_header name '<name>' — ignored` and are ignored.
  `accounts.quota_markers` is a comma-separated list of marker values: entries are split on
  commas with surrounding spaces and tabs trimmed and empty entries ignored. Header names are
  matched case-insensitively against `accounts.quota_header` while marker values are matched
  case-sensitively. `quota_markers` entries only count when a valid `quota_header` is set. Leaving
  `quota_header` unset captures the standard `x-codex-rate-limit-reached-type` header, which the
  `codex-workspace-usage` profile uses automatically.
- `accounts.quota_error_codes` is a comma-separated list of strings matched case-sensitively
  against the string `error.code` field inside the top-level `error` object of the 429 JSON
  response body (not `error.type`). It splits and trims like `quota_markers`, ignores empty
  entries, and works on its own or alongside header markers.

For a custom allow-list to count as a failover source it must contain at least one non-empty
marker value paired with a valid `quota_header`, or at least one non-empty `quota_error_codes`
entry. If `accounts.quota_failover` is true with neither a valid profile nor such a source, hax
warns `provider '<id>': accounts.quota_failover is true without a valid classifier or quota
markers/error codes — quota failover disabled` and keeps failover off. Even when enabled, failover
never fires on ordinary rate-limit 429s without a matching marker or code, shared workspace
credit-depletion responses whose markers are
not allow-listed, 5xx responses, timeouts, transport errors, mid-stream failures, 401/403
responses (which go through token refresh first), or cancelled requests. Failover never overrides
a hard `/accounts pin`, never changes `active_account_id`, and never moves off the same provider
route, model, endpoint, or wire format.

Within one failover pass each pool credential is tried at most once (in-memory exhaustion marks
skip accounts already tried, so hax never loops A → B → A). Hax prints one
`<route>: switched to account <label>` notice per account switch; when no usable account remains
it stops retrying that pass and reports
`<route>: all pool accounts are quota-exhausted or unavailable — retry later or run /accounts`.
Switch notices appear in the session view and on stderr as account-switch notices are drained.
Exhaustion marks are memory-only and are never written to `auth.json`. For Codex's non-destructive
refresh and `needs re-login` behavior, see [providers.md](./providers.md#codex).

Credential pools only move between credentials on one provider route. To move between different
provider/model routes when a route fails or has no usable credential, see
[Provider fallback chains](#provider-fallback-chains).

### Provider-specific and development settings

| Config key | Environment | Default | Purpose |
| --- | --- | --- | --- |
| `providers.llamacpp.base_url` | `HAX_LLAMACPP_BASE_URL` | — | Full llama-server URL; overrides the port. |
| `providers.llamacpp.api_key` | `HAX_LLAMACPP_API_KEY` | — | Bearer token when llama-server uses `--api-key`. |
| `providers.llamacpp.port` | `HAX_LLAMACPP_PORT` | `9931` | llama-server port when no base URL is set. |
| `providers.mock.script` | `HAX_MOCK_SCRIPT` | — | Mock-provider script path. |

Custom provider blocks are documented in [providers.md](./providers.md#custom-providers).
