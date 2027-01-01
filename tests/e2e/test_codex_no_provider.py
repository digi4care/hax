#!/usr/bin/env python3
""".16 regression: fresh unauthenticated HAX_PROVIDER=codex stays interactive in `no provider`
state with session recording enabled (no SIGSEGV at session_log_open), /accounts add and
/login attach a live codex provider so a real model turn streams from FakeCodex, and `-p`
one-shot with no credentials still exits non-zero without hanging."""

from __future__ import annotations

import json
import re
import subprocess

import fake_codex
import harness
import pool_store


def _plain(text: str) -> str:
    return text.replace("\r", "")


def _strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text).replace("\r", "")


def _run_fake_oauth_picker(term: harness.Terminal, email: str) -> None:
    deadline_marker = "log in to ChatGPT with"
    term.wait_for(deadline_marker, timeout=8)
    term.send("Enter")
    term.wait_for(f"logged in as {email}", timeout=15)
    # Login attaches codex and switches provider before the REPL reads the next prompt; raw mode
    # is only re-enabled inside input_readline, so typing before then loses or mangles Enter.
    term.wait_for_input(timeout=15)


def test_fresh_empty_codex_survives_recording_and_accounts_add_attaches_provider() -> None:
    home, workdir = harness.make_home()
    event_path = workdir / "events.jsonl"
    email, account_id = "first@example.com", "acct-first"
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        fake.queue_identities([(email, account_id)])
        env = fake.install_fake_browser(home / "fake-bin")
        env.update(
            {
                "XDG_STATE_HOME": str(home / "state"),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "HAX_PROVIDER": "codex",
                "HAX_MODEL": "gpt-5",
                # Session recording explicitly ENABLED (the SIGSEGV trigger in .16).
                "HAX_NO_SESSION": "0",
                "HAX_EVENT_LOG": str(event_path),
            }
        )
        assert env.get("HAX_NO_SESSION") != "1"
        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(140, 40))
        try:
            term.wait_for_input(timeout=12)
            screen_before = _plain(term.screen())
            harness.expect(
                "no provider" in screen_before,
                f"expected no-provider banner on fresh unauthenticated codex REPL, "
                f"got:\n{screen_before}",
            )
            term.type("/accounts add")
            term.send("Enter")
            _run_fake_oauth_picker(term, email)
            _wait_one = pool_store.pool_keys(home)
            harness.expect(
                len(_wait_one) == 1, f"expected 1 stored account after add, got {_wait_one}"
            )
            pool_store.assert_pool_invariants(home, 1, expected_keys=set(_wait_one))

            # switch_provider attached codex (`switched to codex · no model — use /model`);
            # pick the FakeCodex model explicitly so the next turn exercises the live provider.
            term.type("/model gpt-5")
            term.send("Enter")
            term.wait_for("switched to codex · gpt-5", timeout=10)
            term.wait_for_input(timeout=10)

            # A real model turn must now reach FakeCodex on the attached provider.
            requests_before = len(fake.requests)
            term.record_output()
            term.type("hi after accounts add")
            term.send("Enter")
            term.wait_output(b"Hello", count=1, timeout=15)
            term.wait_for("❯", timeout=8)
            term.wait_for_input(timeout=10)
        finally:
            term.send("C-d")
            try:
                term.wait_exit(timeout=5)
            except Exception:
                pass
            term.close()

        new_requests = fake.requests[requests_before:]
        posts = [
            r for r in new_requests if r["method"] == "POST" and "/codex/responses" in r["path"]
        ]
        harness.expect(bool(posts), f"no model POST hit FakeCodex after attach: {new_requests!r}")
        # Session recording wrote files inside the scratch XDG_STATE_HOME.
        recorded = [p for p in (home / "state").rglob("*.jsonl") if p.is_file()]
        harness.expect(
            bool(recorded),
            f"no session jsonl recorded under {home / 'state'} despite HAX_NO_SESSION=0",
        )
        harness.expect(event_path.is_file(), "event logger created the configured JSONL file")
        event_log = event_path.read_bytes()
        harness.expect(event_log.endswith(b"\n"), "event log ends with a complete JSONL record")
        event_records = [json.loads(line) for line in event_log.splitlines()]
        session_init = [record for record in event_records if record["event"] == "session.init"]
        harness.expect(bool(session_init), f"event log contains no session.init: {event_records!r}")
        harness.expect(
            any(record["data"]["provider"] is None for record in session_init),
            f"no session.init has provider=null: {session_init!r}",
        )


def test_fresh_empty_codex_login_slash_command_attaches_provider() -> None:
    home, workdir = harness.make_home()
    email, account_id = "second@example.com", "acct-second"
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        fake.queue_identities([(email, account_id)])
        env = fake.install_fake_browser(home / "fake-bin")
        env.update(
            {
                "XDG_STATE_HOME": str(home / "state"),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "HAX_PROVIDER": "codex",
                "HAX_MODEL": "gpt-5",
                "HAX_NO_SESSION": "0",
            }
        )
        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(140, 40))
        try:
            term.wait_for_input(timeout=12)
            term.type("/login codex")
            term.send("Enter")
            _run_fake_oauth_picker(term, email)
            keys = pool_store.pool_keys(home)
            pool_store.assert_pool_invariants(home, 1, expected_keys=set(keys))

            term.type("/model gpt-5")
            term.send("Enter")
            term.wait_for("switched to codex · gpt-5", timeout=10)
            term.wait_for_input(timeout=10)
            requests_before = len(fake.requests)
            term.record_output()
            term.type("hi after slash login")
            term.send("Enter")
            term.wait_output(b"Hello", count=1, timeout=15)
            term.wait_for("❯", timeout=8)
            term.wait_for_input(timeout=10)
        finally:
            term.send("C-d")
            try:
                term.wait_exit(timeout=5)
            except Exception:
                pass
            term.close()

        new_requests = fake.requests[requests_before:]
        posts = [
            r for r in new_requests if r["method"] == "POST" and "/codex/responses" in r["path"]
        ]
        harness.expect(bool(posts), "login_command attach did not produce a codex POST")


def test_oneshot_empty_codex_missing_auth_exits_nonzero() -> None:
    home, workdir = harness.make_home()
    env = harness.hermetic_env(home)
    env.update(
        {
            "XDG_STATE_HOME": str(home / "state"),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "HAX_PROVIDER": "codex",
            "HAX_NO_SESSION": "0",
        }
    )
    proc = subprocess.run(
        [str(harness.hax_binary()), "-p", "hi"],
        cwd=workdir,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    harness.expect(
        proc.returncode != 0,
        f"expected non-zero exit for -p on unauthenticated codex, "
        f"got rc={proc.returncode} stderr={proc.stderr!r}",
    )


def _run_first_attach_case(
    email: str, account_id: str, hax_model: str | None, command: str
) -> None:
    home, workdir = harness.make_home()
    # Explicitly empty config.json (no "model" key) and fresh XDG_STATE_HOME (no state.json).
    config_dir = home / ".config" / "hax"
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / "config.json").write_text("{}\n", encoding="utf-8")
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        fake.queue_identities([(email, account_id)])
        extra_env = fake.install_fake_browser(home / "fake-bin")
        extra_env.update(
            {
                "XDG_STATE_HOME": str(home / "state"),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "HAX_PROVIDER": "codex",
                "HAX_NO_SESSION": "0",
            }
        )
        if hax_model is not None:
            extra_env["HAX_MODEL"] = hax_model
        else:
            extra_env.pop("HAX_MODEL", None)

        term = harness.Terminal("", home=home, workdir=workdir, extra_env=extra_env, size=(140, 40))
        try:
            term.wait_for_input(timeout=15)
            screen_before = _strip_ansi(term.screen())
            harness.expect(
                "no provider" in screen_before,
                f"expected initial no-provider state, got:\n{screen_before}",
            )

            term.type(command)
            term.send("Enter")
            term.wait_for("log in to ChatGPT with", timeout=15)
            term.send("Enter")
            term.wait_for(f"logged in as {email}", timeout=20)
            term.wait_for_input(timeout=20)
            keys = pool_store.pool_keys(home)
            harness.expect(len(keys) == 1, f"expected 1 stored account after {command}, got {keys}")

            term.wait_for("switched to codex", timeout=15)
            screen_after = _strip_ansi(term.screen())
            if hax_model is not None:
                harness.expect(
                    "switched to codex · no model — use /model" not in screen_after,
                    f"first attach ignored HAX_MODEL={hax_model}:\n{screen_after}",
                )
                harness.expect(
                    f"switched to codex · {hax_model}" in screen_after,
                    f"expected switch banner naming {hax_model}, got:\n{screen_after}",
                )

                # Prove the resolved model is actually active on the wire, not just banner text.
                term.wait_for_input(timeout=10)
                requests_before = len(fake.requests)
                term.record_output()
                term.type("hello after attach")
                term.send("Enter")
                term.wait_output(b"Hello", count=1, timeout=15)
                term.wait_for("❯", timeout=15)

                posts = [
                    r
                    for r in fake.requests[requests_before:]
                    if r["method"] == "POST" and "/backend-api/codex/responses" in r["path"]
                ]
                harness.expect(
                    bool(posts),
                    f"no codex responses POST hit FakeCodex after attach: "
                    f"{fake.requests[requests_before:]!r}",
                )
                body = json.loads(posts[-1]["body"])
                harness.expect(
                    body.get("model") == hax_model,
                    f"expected request model {hax_model!r}, got {body.get('model')!r}: {body!r}",
                )
            else:
                harness.expect(
                    "switched to codex · no model — use /model" in screen_after,
                    "expected unchanged no-model switch line when HAX_MODEL "
                    f"unset:\n{screen_after}",
                )
        finally:
            term.send("C-c")
            term.send("C-d")
            try:
                term.wait_exit(timeout=5)
            except Exception:
                pass
            term.close()


def test_no_provider_first_attach_resolves_hax_model() -> None:
    # Subcase 1: HAX_MODEL=gpt-5 env-only (no config/state model) resolves on first attach.
    _run_first_attach_case(
        "attach-model@example.com", "acct-attach-model", "gpt-5", "/accounts add"
    )
    # Subcase 2: HAX_MODEL genuinely unset keeps the `no model — use /model` banner.
    _run_first_attach_case(
        "attach-nomodel@example.com", "acct-attach-nomodel", None, "/login codex"
    )


harness.main(globals())
