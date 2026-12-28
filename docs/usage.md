# Usage

Run hax from the directory you want it to work in. Sessions, project instructions, file completion,
and the environment shown to the model are all based on the current directory.

## Workflow

1. Start `hax` in the repository and choose a provider/model with `/provider` if needed.
2. State the goal, constraints, and how the result should be verified. Mention relevant files with
   `@path` rather than pasting large files into the prompt.
3. Let hax inspect the project before prescribing an implementation. Put durable build, test,
   formatting, and safety rules in `AGENTS.md`.
4. Press Esc once when you want to pause after the current step and steer. Use Esc twice only when
   the current model request or command must stop immediately.
5. Review the diff and validation results before accepting the work. hax has no per-command approval
   prompts and is not a security boundary; use OS-level isolation for untrusted work.

## Options

With no arguments, hax starts the interactive REPL:

```sh
hax                              # interactive
hax -p "fix the failing test"    # one-shot
printf "explain x" | hax -p      # one-shot prompt from stdin
git diff | hax -p "review"       # one-shot prompt with piped context
hax -c                           # continue the latest session here
hax --resume                     # pick a session for this directory
hax --resume=ID -p "continue"    # resume non-interactively
hax --usage                      # account usage across providers
```

| Option | Purpose |
| --- | --- |
| `-p`, `--print` | Run to completion and print the final assistant message to stdout. |
| `--json` | One-shot (implies `-p`) with stdout as JSON-line conversation records, closed by a `result` record. |
| `-c`, `--continue` | Resume the newest session for the current directory. |
| `--resume[=ID]` | Pick a session, or resume an id/unique prefix. The id form works with `-p`; without a prompt it continues the run. |
| `--no-session` | Do not record this run or add its prompts to persistent recall. |
| `--raw` | Send only the prompt: no system/context sections and no tools. |
| `--bare` | Keep the base prompt, environment, and tools, but omit project/delegation context. |
| `--provider=NAME` | Select a provider for this run. |
| `--model=ID` | Select a model for this run. |
| `--effort=LEVEL` | Select reasoning effort for this run. |
| `--preset=NAME` | Apply a named preset; explicit provider/model/effort flags still win. `hax NAME` is a shortcut for it. |
| `--usage` | Print account usage, as `/usage` does, and exit. Reports on the provider `--provider` or `--preset` selects, or else on every provider that reports usage and has credentials. |
| `--md[=WHEN] [FILE]` | Print a Markdown file, or piped stdin, and exit: formatted on a terminal as in the REPL, with long documents paged; unchanged when piped or redirected. `--md=always` formats it wherever it goes, as for `less -R`. |
| `-h`, `--help` | Show current CLI help. |
| `-v`, `--version` | Show the version. |

A picker needs a terminal, so use `--resume=ID` rather than bare `--resume` with `-p`. `--raw` and
`--bare` still record the conversation; combine either with `--no-session` for a disposable run.

### One-shot mode

In one-shot mode, positional arguments are joined with spaces. Input piped or redirected into hax is
added after them as context; with no arguments, that input is the prompt itself. hax reads that
input until it ends, so redirect from `/dev/null` when hax should not read stdin, such as inside a
`while read` loop or when started by a program that leaves stdin open.

```sh
gh pr diff 123 | hax -p "any issues with these changes?"
hax -p "summarize the failures" <build.log
```

The final answer goes to stdout; the provider banner, usage stats, errors, and resume hint go to
stderr. This makes `hax -p` safe to pipe without losing diagnostics:

```sh
answer=$(hax -p "summarize the public API")
hax -p "produce JSON only" >result.json 2>run.log
```

On a terminal, the answer is shown as formatted Markdown, as in the REPL. Piped or redirected, it
is the model's text without formatting.

For orchestrators and scripts that want to observe a run as it happens — turns, tool calls,
cost — `--json` (which implies `-p`) turns stdout into a JSONL event stream: the run's session
records live as they are appended, closed by a `result` record with the outcome, final text,
usage, and the session id for a follow-up `--resume=ID -p`. The stderr banner and stats are
omitted; errors and warnings still go there. The records are described in
[sessions.md](./sessions.md).

```sh
hax --json "fix the failing test" |
    jq 'select(.kind == "tool_call" or .type == "result")'
```

A one-shot run is unlimited by default; set `max_turns` to abort after that many provider
round-trips.

A one-shot run responds to signals the way the REPL responds to Esc: SIGUSR1 pauses cleanly after
the current step, or at once if the model has not started answering (outcome `paused`), and SIGINT
(Ctrl-C) or SIGTERM interrupts at once, saving completed work (outcome `interrupted`, exit status
130); a second signal kills the process. The session stays resumable: `hax --resume=ID -p`
without a prompt continues where the run stopped, and a new prompt steers it instead.

## REPL commands

Type `/help` for the authoritative live list.

| Command | Purpose |
| --- | --- |
| `/new [preset]` | Start a fresh conversation, optionally with a preset. `/clear` is an alias. |
| `/resume` | Pick a past session for this directory. |
| `/fork [n]` | Create a new session before an earlier prompt; `/fork 0` clones the current tip. |
| `/undo [n]` | Roll the conversation back to before an earlier prompt. |
| `/provider [id]` | Switch provider. |
| `/model [id]` | Switch the current provider's model. |
| `/effort [level]` | Set reasoning effort, when the model supports it. |
| `/preset [name]` | Apply a config-defined preset. |
| `/preset-save <name> [tint]` | Save the current provider/model/effort as a preset. |
| `/config [key [value]]` | Inspect settings or change one for this process. |
| `/compact [focus]` | Summarize older context, optionally emphasizing a focus. |
| `/copy` | Copy the latest assistant response. |
| `/tasks [kill <id>... \| kill all]` | List or stop background tasks. |
| `/session` | Show the session's selection and usage totals. |
| `/accounts [action]` | List or manage accounts in the current route's pool: `list`, `add`, `remove`, `pin`, `unpin`. |
| `/usage` | Query provider usage when supported; on Codex, queries the session's serving credential. |
| `/login [provider]` | Log in to a provider account (ChatGPT/codex); adds the account to the Codex pool. |
| `/logout [provider]` | Revoke and remove a hax-managed login's active account (`codex`); siblings stay. |
| `/help` | List commands and keyboard shortcuts. |

Without an argument, `/provider`, `/model`, and `/effort` open pickers, and the provider and model
pickers continue to the settings that depend on them. With an argument they switch directly:
`/provider <id>` starts on the provider's default model, or none until `/model` picks one, and
`/model <id>` keeps the current effort where the new model allows it. Model ids complete from the
provider's model list, fetched in the background; where that isn't available, open the `/model`
picker once.

Prefer `/fork` when trying an alternative: the original session stays intact. `/undo` has no redo;
the removed user turns still count toward the session's usage totals.

### Account pools

`/accounts` manages the credential pool of the current provider route — the Codex ChatGPT pool,
an `api_key_pool_env` key pool, or a custom store-backed pool. With no provider started yet it
uses the configured `provider` route. It never switches to another route or falls back to the
Codex pool when the current route has no pool. Typing `/accounts` with no argument is the same as
`/accounts list`.

- `/accounts list` prints one line per account. Codex rows show `email (account_id)` (or just
  `account_id` when no email is stored) followed by markers in this order: `active` for the store
  default (`active_account_id` in `auth.json`), `current` for the account bound to the running
  session (the credential serving it in normal operation), `pinned` after `current` when a hard
  pin is active, and `needs re-login` when a stored login expired or was rejected. Custom store
  pools label each row by its email (else `account_id`) and append `active`, `current`, `pinned`,
  `needs-relogin` (hyphenated here), and `disabled`. Environment pools print the environment
  variable name (never its secret value), append `current` on the selected variable and `pinned`
  after it when hard-pinned, and end with a line showing the active `accounts.strategy` value
  (`failover` or `round-robin`). Codex lists print that strategy line too; custom store lists do
  not. Tab completion after `pin` or `remove` offers variable names for environment pools and
  canonical pool keys for Codex and store pools.
- `/accounts add` on the `codex` route runs the same ChatGPT login flow as `/login codex`
  (choosing browser or device-code sign-in, or device flow when not on a terminal) and adds the
  signed-in account to the pool. Signing in again as an account already in the pool updates its
  tokens in place instead of adding a duplicate row, clears any `needs_relogin` mark, and makes
  that account the store default. It also reloads the live Codex login (or starts Codex when no
  provider is selected); reloading replaces a hard pin with that default. On an environment pool
  or a custom store pool `/accounts add` never opens a browser and never writes `auth.json`: an
  environment pool keeps its `api_key_pool_env` guidance to set a new environment variable, add
  its name to `providers.<id>.api_key_pool_env`, and restart hax; a custom store pool prints store-specific
  guidance naming the route's `cred_store` account pool — add an account entry to the `cred_store`
  `"<route>"` `accounts` array in `auth.json`, then restart hax — without referring to
  `api_key_pool_env`. On a route with no pool it explains that only `codex` has an account login
  flow and how to configure `api_key_pool_env`.
- `/accounts pin <account>` hard-pins one enabled account in the current route's pool for this
  process. On Codex and custom store pools `<account>` can be the full canonical pool key, a
  unique email, or a unique raw account id. Target lookup tries the full pool key first, then the
  email label, then the raw id. A target matching more than one account is rejected with the
  candidate pool keys listed, and nothing changes. Environment pools require the exact
  environment variable name. Accounts marked `needs_relogin` or `disabled` cannot be pinned, and
  Codex pinning requires the `codex` provider to be selected (run `/provider codex` first). A
  hard pin blocks both round-robin rotation and quota failover, and is never saved or restored
  as a hard pin across restarts or session resumes. `/accounts unpin` releases the hard pin and
  leaves the session on a preferred (unpinned) account binding.
- `/accounts remove <account>` on the Codex pool or a custom store pool removes only that one
  account (even one marked `needs-relogin` or `disabled`). Ambiguous targets are rejected with
  candidates and change nothing. If the removed account was the store default, another remaining
  account becomes the default; removing the last account deletes that provider's entry from
  `auth.json`. Removing the account that was hard-pinned or reloading the attached pool clears
  the hard pin rather than moving it silently. On the Codex pool, `/accounts remove` also asks
  the server to revoke that account's refresh token on a best-effort basis: local removal works
  offline, and if revocation fails hax notes that the token will expire on its own. On custom
  store pools removal is local only — it never contacts a revocation endpoint and never touches
  other providers' entries in `auth.json`. On an `api_key_pool_env` pool, `/accounts remove`
  refuses to remove the entry: it does not unset environment variables or edit `auth.json`, so
  remove the name from `providers.<id>.api_key_pool_env` in your config and restart hax instead.
- `/logout` or `/logout codex` signs out of hax's ChatGPT-managed login (`/logout` without a
  name shows a confirmation picker when a login exists, and `/logout` only manages `codex`).
  It revokes and removes only the pool's `active` store-default account — which can differ from
  an account temporarily serving the session after failover — and promotes another remaining
  account to `active`. It deletes the `codex` entry from `auth.json` only when that was the last
  account. Like `/accounts remove` on Codex, server-side revocation is best-effort and local
  removal still succeeds offline. Passing `--all` anywhere, as in `/logout --all` or
  `/logout codex --all`, is rejected with
  `--all is not supported by /logout; use /accounts remove <account> to remove a specific
  account`.

On Codex, `/usage` prepares the credential currently serving the session (refreshing its token
first when needed) and reports its subscription windows, labeled with that credential's email
when known and its account id otherwise — even when a preferred account, pin, or failover has
moved serving away from the store's `active` default. See [providers.md](./providers.md#codex) for
how Codex refreshes and rotates credentials, and
[configuration.md](./configuration.md#credential-pools) for pool settings.

## Keyboard shortcuts

The editor supports common readline-style movement and history keys. Notable hax bindings:

| Key | Action |
| --- | --- |
| Enter | Submit; at a paused empty prompt, continue without adding a message. |
| Shift-Enter | Insert a newline in supported terminal setups. Otherwise, use Ctrl-J or Alt-Enter, or configure your terminal to send LF. |
| Up / Down | Recall previous/next prompts. |
| Ctrl-R | Search prompt history. |
| Esc | Pause after the current step so you can steer. |
| Esc Esc | Interrupt the model or running tool immediately. |
| Ctrl-C | Clear the current prompt; twice on an empty prompt quits. |
| Ctrl-D | Quit on an empty prompt. |
| Ctrl-L | Clear the screen and redraw the prompt. |
| Ctrl-G | Edit the prompt in `$VISUAL` or `$EDITOR`. |
| Ctrl-O | Open the rendered conversation in `$PAGER`. |
| Ctrl-T | Open the model-facing transcript in `$PAGER`. |
| Ctrl-V | Paste an image, or clipboard text when no image is available. |
| Tab | Complete a `/` command name or argument. |
| `@` + Tab | Choose a project file with `fzf`. |

Ctrl-O is the best view for reviewing what happened. Ctrl-T includes the system prompt, tool schemas,
model-visible tool calls/results, and post-compaction context; use it when diagnosing why the model
behaved a certain way. Both default to `less -R` when `$PAGER` is unset.

## Project instructions and context

Unless `--raw` is used, hax gives the model:

1. the built-in base prompt, plus configured prompt additions;
2. an Environment section with the working directory, platform, shell, model, Git root, and useful
   command-line tools;
3. discovered `AGENTS.md` instructions and skill descriptions; and
4. tools for reading, editing, writing, and running commands.

`AGENTS.md` is intended for stable instructions, not task-specific prompts. Useful contents include:

- build, test, lint, and formatting commands;
- where important modules live;
- project naming and structure conventions;
- commands or files that must not be changed;
- the expected validation before work is considered complete.

hax loads a global `~/.config/hax/AGENTS.md` first. In a Git worktree, it
then loads files from the repository root down to the current directory, allowing narrower rules to
follow broader ones. Outside Git, it considers only `./AGENTS.md`.

Skills are discovered at `<dir>/.agents/skills/<name>/SKILL.md`, searched in this order:

1. the current directory, then each parent up to the repository root (outside Git, only the current
   directory);
2. `~/.config/hax/skills/`, for skills meant only for hax;
3. `~/.agents/skills/`, the cross-agent location other tools install into and read from.

The directory name is the skill's name, and the first match for a name wins, so a nearer directory
shadows a wider one. hax only reads `~/.agents/skills` and never writes to it. The model sees each
skill's name and the `description` from the YAML front matter that opens its `SKILL.md`, and reads
the whole file when a task matches, so the description should say when to use the skill. A skill
should explain when and how to use a CLI or repeatable workflow; project policy usually belongs in
`AGENTS.md` instead.

Use `--bare` for a task that needs tools but should not receive project instructions, skills, or
subagent guidance. Use `--raw` only when you want a plain model chat with no tools. Individual
context sections can also be turned off with the `no_*` settings in
[configuration.md](./configuration.md).

## Files and images

Mention a file as ordinary prompt text, for example `@src/main.c`. With `fzf` installed, type an
`@`-prefixed fragment and press Tab to search project files. In a Git repository the picker includes
tracked and untracked-but-not-ignored files. `@../`, `@~/`, and absolute prefixes search from the
named directory. Selecting a file inserts its path; the model reads it only if needed.

Ctrl-V copies a clipboard image to a temporary file and inserts its path. On Linux and the BSDs
this requires `wl-paste` (Wayland) or `xclip` (X11); macOS works without an extra utility. If no
image is present, Ctrl-V pastes text. Image understanding also depends on the selected
model/provider; hax detects support when metadata is available, and `image_input` can override
detection.

## Sessions and prompt history

Non-empty conversations are recorded as JSONL session files under:

```text
~/.local/state/hax/sessions/<encoded-cwd>/
```

Sessions are scoped to the current directory. `-c`, `--resume`, and `/resume` therefore list the
sessions for where hax is running, not every repository. Sessions inactive for 30 days are removed
by default; set `session_retention_days` to another value or `0` to keep them indefinitely. The
file format is documented in [sessions.md](./sessions.md) and is safe to read from scripts.

Prompt history (Up, Ctrl-R) is scoped the same way: each directory keeps its own `history` file
beside its session files, so recall stays within the project.

Resuming restores the provider, model, effort, and preset last used by that conversation. A CLI
selection flag deliberately overrides the restored choice:

```sh
hax --resume=ID --model=other-model
hax --resume=ID --preset=review
```

The new selection is recorded in the resumed session. If its old provider or preset is unavailable,
hax reports the problem rather than silently choosing another backend.

When the session recorded an account, resuming prefers that account without hard-pinning it: the
account is tried first and can still fail over on eligible quota exhaustion. A missing or unusable
saved account falls back with a notice on Codex pools, while a temporarily unreachable saved login
stops the resume with a retry-later error instead of silently adopting a sibling. A hard
`/accounts pin` is runtime-only and is never restored as a hard pin by resuming. The exact field
and per-pool rules are described in [sessions.md](./sessions.md).

`--no-session` (or `no_session`) prevents new session and prompt-history writes. It does not hide
existing sessions or disable prompt recall.

## Pausing and steering

The first Esc requests a clean pause. Work already in flight normally finishes, including tool calls
and compaction, and hax returns to a prompt before the next model request. If the compaction ran
for a message you just sent, the message returns to the prompt unsent. At that prompt:

- press Enter on an empty line to continue;
- type a message to add new direction before the next model request; or
- use commands such as `/model`, `/compact`, or `/session` before continuing.

Esc again requests an immediate interrupt. Answer text already shown and completed tool activity
remain visible, but unfinished reasoning is discarded so it cannot confuse the next request. If the
model had not yet produced answer text or a tool call, the conversation is left unchanged; press
Enter on an empty line to retry. `max_turns` provides the same kind of periodic check-in after a
configured number of model round-trips. In one-shot mode, SIGUSR1 and SIGINT request the same
pause and interrupt from outside; see [One-shot mode](#one-shot-mode).

Resuming an interrupted conversation (`--resume`, `-c`, `/resume`) offers the same empty-Enter
continue at the first prompt.

A spinner that only waits, such as fetching models, usage, or model details, has nothing to pause:
the first Esc ends it and returns to the prompt. A message you just sent that was waiting on model
details comes back to the prompt unsent.

## Terminal notifications

hax tells the terminal whether it is working, waiting for you, done, or failed (OSC 7501), so
terminals that show program status can mark the tab that needs you. These reports never include
your prompts or the model's answers. Set `program_status` to `off` to stop them.

When hax finishes or stops after the terminal window lost focus, it also rings the bell. Until the
terminal reports a focus change, hax assumes you are watching, so a terminal that does not report
focus never rings; tmux reports it only with `set -g focus-events on`. Set `notify` to `bel` to ring
every time, to `osc9` for a desktop notification that previews the answer instead, or to `off` for
neither.

## Background tasks and delegation

Long-running commands may detach into managed background tasks instead of being killed at the bash
timeout. `/tasks` shows them. The model can wait for a task, collect its output, or stop it; completed
tasks are reported without polling. Tasks belong to the conversation and are stopped when you leave
it. In one-shot mode, tasks not awaited before the final answer are stopped.

Set `no_tasks` to disable this behavior and make command timeouts kill the command. Related timeout
and concurrency settings are listed under Tools and transport in
[configuration.md](./configuration.md#tools-and-transport).

When explicitly asked to use subagents, hax can run additional `hax -p` processes as background
tasks. They inherit the current provider/model/effort by default. Presets with a `description` are
advertised to the model as named roles; favorite-only presets remain private picker shortcuts. Keep
delegation for independent work that benefits from parallel context — ordinary small tasks are
faster and cheaper in one conversation.

## Context, compaction, and usage

When hax finishes working on a prompt, it shows how long that took, the current context use, and
the conversation's spend so far, as far as the provider or model metadata can supply them. A `~`
marks estimated cost. One-shot runs print the same line on stderr when they finish.

`/session` shows the conversation's totals, including undone user turns and retried requests, with
a token row per model when models were switched; a resumed session shows the same totals. `/usage`
asks the provider for account-level usage, such as subscription limits or remaining credit, when
supported; `hax --usage` does the same without starting a conversation.

Automatic compaction summarizes the older part of the conversation as it nears a known context
window: at 85%, or earlier on a small window to leave room for the summary. It runs only when the
conversation goes on, so a conversation you leave is never summarized for nothing. Use `/compact`
earlier when the conversation has accumulated obsolete exploration, optionally naming what the
summary must preserve. Manual compaction works even when the model's context limit is unknown.

If the conversation outgrows the context window, even one whose size hax does not know, hax
compacts it and carries on; with automatic compaction off, `/compact` recovers it. A conversation
too large to summarize whole is shortened first, oldest detail first, so restate anything from
early on that still matters. If hax does not recognize a server's context-overflow error, add its
wording to the provider's `overflow_phrases` setting (see [providers.md](./providers.md)).

After three automatic compactions fail with none succeeding in between, hax stops trying and says
so. A successful `/compact`, a change of provider, model, effort, or any `/config` setting, `/undo`,
`/fork`, or a new conversation lets it try again.

For local servers, configure a context window large enough for the system prompt, project context,
conversation, and response. A small server-side context often appears as truncated answers rather
than a hax error; see the provider-specific notes in [providers.md](./providers.md).
