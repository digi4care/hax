#!/usr/bin/env python3
"""Wave C cross-vendor and STORE pool lifecycle matrix (mock/loopback only, scratch XDG homes).

Covers hax-hlj.10 Required design #1-#5 and inherited .11 Deliverable 3 across:
  - Custom STORE cred_store pool lifecycle, pin/unpin/remove transaction rules, non-destruction,
    write-fault non-destruction, hard-pin-only-in-memory, active_account_id reassignment, N=70 list,
    exact verb templates and route-keyed tab completion.
  - Route isolation between two custom ENV-pool routes sharing base_url and api_key_pool_env names.
  - Round-robin rotation per user turn held across tool subrequests and hard pin overriding RR.
  - Built-in openai / anthropic api_key_pool_env wire header schemes via TLS + CONNECT proxy.
  - D3/D4 resume preferred binding (pin_explicit=0) vs hard pin on custom STORE pool with quota 429.
  - Bare /logout removing only active Codex pool account and revoking against local FakeCodex only.
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
from pathlib import Path
from typing import Any

import fake_codex
import fake_vendors
import harness
import pool_store


def _check(cond: object, desc: str, ctx: object = "") -> None:
    if cond:
        return
    details = str(ctx) if ctx != "" else ""
    raise harness.ScenarioFailure(desc, details)


ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _plain(raw: bytes | str) -> str:
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    return ANSI_RE.sub("", text).replace("\r", "")


def _run(
    term: harness.Terminal, cmd: str, expect: str, timeout: float = 12.0
) -> tuple[list[str], str]:
    """Run slash command, wait for expected substring, return stripped output lines and screen."""
    term.record_output()
    term.type(cmd)
    term.send("Enter")
    try:
        raw = term.wait_output(expect.encode(), timeout=timeout)
    except Exception as exc:
        raise harness.ScenarioFailure(
            f"command {cmd!r} did not produce {expect!r}: {exc}", term.screen()
        ) from exc
    time.sleep(0.25)
    text = _plain(raw)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return lines, term.screen()


def _posts_for_prompt(
    fv: fake_vendors.FakeVendors, prompt_text: str, timeout: float = 5.0
) -> list[dict[str, Any]]:
    """Poll FakeVendors POST log for turns carrying prompt_text as the final user message."""
    deadline = time.monotonic() + timeout
    found: list[dict[str, Any]] = []
    while True:
        with fv._requests_lock:
            snapshot = [r for r in fv.requests if r.get("method") == "POST"]
        found = []
        for r in snapshot:
            body = r.get("body") or {}
            msgs = body.get("messages") or body.get("input") or []
            if msgs and isinstance(msgs[-1], dict):
                content = msgs[-1].get("content")
                if isinstance(content, list):
                    content = " ".join(
                        str(c.get("text", "")) for c in content if isinstance(c, dict)
                    )
                if isinstance(content, str) and prompt_text in content:
                    found.append(r)
        if found or time.monotonic() >= deadline:
            return found
        time.sleep(0.1)


def _post_requests(fv: fake_vendors.FakeVendors, start: int = 0) -> list[dict[str, Any]]:
    return [r for r in fv.requests[start:] if r.get("method") == "POST"]


def _prompt(term: harness.Terminal, text: str, reply: str = "Hello") -> str:
    term.record_output()
    term.type(text)
    term.send("Enter")
    term.wait_output(reply.encode(), timeout=15)
    time.sleep(0.4)
    return term.screen()


def _prompt_settle(term: harness.Terminal, text: str, timeout: float = 18.0) -> str:
    term.record_output()
    term.type(text)
    term.send("Enter")
    deadline = time.monotonic() + timeout
    last = term.screen()
    last_change = time.monotonic()
    while time.monotonic() < deadline:
        time.sleep(0.3)
        cur = term.screen()
        if cur != last:
            last = cur
            last_change = time.monotonic()
        elif time.monotonic() - last_change >= 1.5 and "❯" in cur:
            return cur
    return term.screen()


def _auth_file(home: Path) -> Path:
    return home / "state" / "hax" / "auth.json"


def _read_auth_raw(home: Path) -> bytes:
    return _auth_file(home).read_bytes()


def _store_mode(home: Path) -> int:
    return stat.S_IMODE(_auth_file(home).stat().st_mode)


def _line_containing(lines: list[str], needle: str) -> str:
    for ln in lines:
        if needle in ln:
            return ln
    raise AssertionError(f"no line containing {needle!r} in {lines!r}")


def _row_line(scr: str, label: str) -> str:
    """Latest /accounts list row for label (ignores earlier screen blocks and command echoes)."""
    matches = []
    for ln in scr.splitlines():
        st = ln.strip()
        if st == label or st.startswith(label + " "):
            matches.append(st)
    assert matches, f"no list row for {label!r} in {scr!r}"
    return matches[-1]


def _row_keys(rows: list[dict[str, str]]) -> list[str]:
    out = []
    for r in rows:
        em = r["email"]
        out.append(f"{len(em.encode('utf-8'))}:{em}|{r['account_id']}")
    return out


def _seed_custom_store(
    home: Path, route_id: str, rows: list[dict[str, Any]], active_key: str | None
) -> tuple[dict[str, Any], dict[str, Any]]:
    auth_path = _auth_file(home)
    auth_path.parent.mkdir(parents=True, exist_ok=True)
    data: dict[str, Any] = (
        json.loads(auth_path.read_text()) if auth_path.exists() else {"version": 1}
    )
    data.setdefault("version", 1)
    data[route_id] = {"accounts": rows, "active_account_id": active_key}
    data["codex"] = {
        "accounts": [
            {
                "account_id": "acct-codex-sentinel",
                "email": "codex-only@sentinel.invalid",
                "access_token": "tok-codex-sentinel",
                "refresh_token": "rt-codex-sentinel",
            }
        ],
        "active_account_id": "acct-codex-sentinel",
    }
    data["openai"] = {"marker": "openai-sentinel-untouched", "nested": {"k": [1, 2, 3]}}
    tmp = auth_path.with_name("auth.json.seedtmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, auth_path)
    return data["codex"], data["openai"]


def _store_row(acct_id: str, email: str, token: str, note: str) -> dict[str, Any]:
    return {
        "account_id": acct_id,
        "email": email,
        "access_token": token,
        "note": note,
    }


def _close_term(term: harness.Terminal | None) -> None:
    if term is not None:
        term.send("C-c")
        term.close()


# 1. Full STORE lifecycle: pin/unpin/remove, transaction non-destruction, faults, restart, add
def test_store_pool_lifecycle_and_transactions() -> None:
    home, workdir = harness.make_home()
    rows = [
        _store_row("acct-A", "alice@example.com", "token-a", "keep-alice"),
        _store_row("acct-B", "bob@example.com", "token-b", "keep-bob"),
        _store_row("acct-C", "carol@example.com", "token-c", "keep-me"),
    ]
    alice_key, bob_key, carol_key = _row_keys(rows)
    routes = {
        "test-vendor": {
            "dialect": "openai-completions",
            "models": ["test-model"],
            "prefix": "/v1",
        }
    }
    labels = {"token-a": "tv-a", "token-b": "tv-b", "token-c": "tv-c"}

    with fake_vendors.FakeVendors(routes=routes, key_labels=labels) as fv:
        codex_sent, openai_sent = _seed_custom_store(home, "test-vendor", rows, alice_key)
        for tok in ("token-a", "token-b", "token-c"):
            fv.register_key(tok, labels[tok])
        fv.set_default_scenario({"type": "ok", "text": "Hello"})
        cfg = {
            "model": "test-model",
            "http": {"max_retries": 0},
            "providers": {
                "test-vendor": {
                    "base_url": f"{fv.base_url}/v1",
                    "api": "openai-completions",
                    "accounts": {"storage": "cred_store"},
                }
            },
        }
        pool_store.write_hax_config(home, cfg)
        event_path = workdir / "store-pool-events.jsonl"
        env = {
            "HAX_MOCK_SCRIPT": "",
            "HAX_EVENT_LOG": str(event_path),
            "XDG_STATE_HOME": str(home / "state"),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "HAX_PROVIDER": "test-vendor",
            "HAX_MODEL": "test-model",
        }

        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(180, 50))
        try:
            term.wait_for("❯", timeout=15)
            # (1) Initial list: 3 labels, Alice carries active + current markers,
            # NO strategy trailer.
            lines, _ = _run(term, "/accounts list", "carol@example.com")
            list_block = (
                lines[lines.index("▌ /accounts list") + 1 :]
                if "▌ /accounts list" in lines
                else lines
            )
            clean = [
                ln
                for ln in list_block
                if any(
                    e in ln for e in ("alice@example.com", "bob@example.com", "carol@example.com")
                )
            ]
            _check(len(clean) == 3, "initial STORE list has 3 rows", str(lines))
            _check(
                " — active — current" in clean[0], "Alice is active and current initially", clean
            )
            _check(
                not any("strategy:" in ln for ln in lines),
                "STORE list has no strategy trailer",
                lines,
            )
            _check(all("pinned" not in ln for ln in clean), "no pinned marker initially", clean)

            # (2) Pin Bob by email -> exact note, Bob current+pinned, store
            # active_account_id still Alice.
            lines, _ = _run(
                term,
                "/accounts pin bob@example.com",
                "test-vendor pinned to account bob@example.com",
            )
            _check(
                "test-vendor pinned to account bob@example.com" in lines, "exact pin note", lines
            )
            event_records = [
                json.loads(line) for line in event_path.read_text(encoding="utf-8").splitlines()
            ]
            _check(
                any(
                    record["event"] == "pool.pin"
                    and record["data"]["pool_kind"] == "store"
                    and record["data"]["op"] == "pin"
                    and record["data"]["result"] == "ok"
                    for record in event_records
                ),
                "cred_store account pin emits a successful store-pool event",
            )
            _, scr = _run(term, "/accounts list", "carol@example.com")
            bline = _row_line(scr, "bob@example.com")
            aline = _row_line(scr, "alice@example.com")
            _check(" — current — pinned" in bline, "Bob shows current and pinned", bline)
            _check(
                "pinned" not in aline and "active" in aline,
                "Alice stays active but unpinned",
                aline,
            )

            n0 = len(_post_requests(fv))
            _prompt(term, "prompt while Bob pinned")
            posts = _posts_for_prompt(fv, "prompt while Bob pinned")
            _check(len(posts) >= 1, "pinned prompt hit loopback", str(posts))
            r0 = posts[0]
            _check(
                r0["bearer_present"] and not r0["x_api_key_present"],
                "STORE wire uses Authorization Bearer",
                str(r0),
            )
            _check(r0["bearer_label"] == "tv-b", "pinned prompt serves Bob's token", str(posts))
            _check(
                "chatgpt-account-id" not in r0["headers"], "no chatgpt-account-id on STORE wire", r0
            )
            _check(r0["model"] == "test-model", "request model unchanged", str(r0))
            _check(r0["path"].endswith("/chat/completions"), "wire path unchanged", str(r0))
            st_now = json.loads(_read_auth_raw(home))
            _check(
                st_now["test-vendor"]["active_account_id"] == alice_key,
                "hard pin never rewrites store active_account_id",
                st_now["test-vendor"],
            )
            _check(st_now["test-vendor"]["accounts"] == rows, "pin+prompt leaves rows unchanged")

            # (3) Unpin -> exact note, no pinned row.
            lines, _ = _run(term, "/accounts unpin", "test-vendor unpinned")
            _check("test-vendor unpinned" in lines, "exact unpin note", lines)
            _, scr = _run(term, "/accounts list", "carol@example.com")
            _check(
                all(
                    " — pinned" not in _row_line(scr, lbl)
                    for lbl in ("alice@example.com", "bob@example.com", "carol@example.com")
                ),
                "no pinned marker after unpin",
                scr,
            )

            # STORE add: exact 2-line guidance, zero store writes, zero browser/OAuth strings.
            before_add = _read_auth_raw(home)
            n_before_add = len(_post_requests(fv))
            lines, scr = _run(term, "/accounts add", "restart hax")
            _check(
                "test-vendor uses a cred_store account pool (auth.json is not modified)" in lines
                and 'to add: add an account entry to the cred_store "test-vendor" '
                "accounts array in auth.json, then restart hax"
                in lines,
                "STORE add prints exact route-named cred_store guidance",
                lines,
            )
            _check(
                "auth.openai.com" not in scr and "logged in as" not in scr,
                "STORE add never starts Codex OAuth",
                scr,
            )
            _check(_read_auth_raw(home) == before_add, "STORE add leaves auth.json byte-identical")
            _check(len(_post_requests(fv)) == n_before_add, "STORE add makes zero HTTP POSTs")
        finally:
            _close_term(term)

        # (4) Add Dan sharing workspace acct-B with Bob, plus pin missing-target & ambiguous cases.
        extra_row = _store_row("acct-B", "dan@example.com", "token-dan", "keep-dan")
        all4 = [*rows, extra_row]
        fv.register_key("token-dan", "tv-dan")
        codex_sent, openai_sent = _seed_custom_store(home, "test-vendor", all4, alice_key)
        dan_key = _row_keys([extra_row])[0]

        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(180, 50))
        try:
            term.wait_for("❯", timeout=15)
            # Missing arg and missing target exact templates; failed pin keeps previous pin.
            lines, _ = _run(term, "/accounts pin", "/accounts pin needs an account")
            _check(
                "/accounts pin needs an account — see /accounts list" in lines,
                "exact pin missing-arg error",
                lines,
            )
            lines, _ = _run(term, "/accounts remove", "/accounts remove needs an account")
            _check(
                "/accounts remove needs an account — see /accounts list" in lines,
                "exact remove missing-arg error",
                lines,
            )
            _run(
                term,
                "/accounts pin carol@example.com",
                "test-vendor pinned to account carol@example.com",
            )
            lines, _ = _run(term, "/accounts pin no-such-acct", "no enabled test-vendor account")
            _check(
                "no enabled test-vendor account 'no-such-acct' — see /accounts list" in lines,
                "exact pin missing-target error",
                lines,
            )
            lines, _ = _run(term, "/accounts remove no-such-acct", "no test-vendor account")
            _check(
                "no test-vendor account 'no-such-acct' — see /accounts list" in lines,
                "exact remove missing-target error",
                lines,
            )
            _, scr = _run(term, "/accounts list", "carol@example.com")
            _check(
                " — current — pinned" in _row_line(scr, "carol@example.com"),
                "failed pin/remove leave Carol's previous pin intact",
                scr,
            )

            # Ambiguous workspace acct-B: both pin and remove rejected with
            # candidates, bytes unchanged.
            before_amb = _read_auth_raw(home)
            lines, _ = _run(term, "/accounts pin acct-B", "ambiguous")
            amb_pin_line = _line_containing(lines, "ambiguous")
            _check(
                amb_pin_line.startswith("ambiguous test-vendor account 'acct-B' — use one of: ")
                and bob_key in amb_pin_line
                and dan_key in amb_pin_line,
                "ambiguous pin lists route, target and both pool keys",
                amb_pin_line,
            )
            lines, _ = _run(term, "/accounts remove acct-B", "ambiguous")
            amb_rm_line = _line_containing(lines, "ambiguous")
            _check(
                amb_rm_line.startswith("ambiguous test-vendor account 'acct-B' — use one of: ")
                and bob_key in amb_rm_line
                and dan_key in amb_rm_line,
                "ambiguous remove lists route, target and both pool keys",
                amb_rm_line,
            )
            _check(_read_auth_raw(home) == before_amb, "ambiguous pin/remove never write store")

            # Pin Dan via full canonical pool key (disambiguates shared acct-B).
            lines, _ = _run(
                term, f"/accounts pin {dan_key}", "test-vendor pinned to account dan@example.com"
            )
            _check(
                "test-vendor pinned to account dan@example.com" in lines,
                "canonical pool key pins Dan",
                lines,
            )
            n0 = len(_post_requests(fv))
            _prompt(term, "prompt on Dan via composite key")
            posts = _posts_for_prompt(fv, "prompt on Dan via composite key")
            _check(
                bool(posts) and all(p["bearer_label"] == "tv-dan" for p in posts),
                "canonical pool key pin serves Dan's distinct token",
                str(
                    [
                        (p["bearer_label"], p.get("body", {}).get("messages", [{}])[-1])
                        for p in _post_requests(fv, n0)
                    ]
                ),
            )
            _check(
                all("chatgpt-account-id" not in p["headers"] for p in posts),
                "no chatgpt-account-id even when account_id collides",
                str(posts),
            )

            # (5) Remove unpinned Bob: sibling rows + note fields untouched,
            # sentinels intact, 0 HTTP.
            before_remove_bob = pool_store.accounts(home, route="test-vendor")
            snap_by_key = dict(
                zip(pool_store.pool_keys(home, route="test-vendor"), before_remove_bob)
            )
            _pre_auth = json.loads(_read_auth_raw(home))
            n0_all = len(fv.requests)
            lines, scr = _run(
                term, "/accounts remove bob@example.com", "removed test-vendor account"
            )
            _check(
                "removed test-vendor account bob@example.com" in lines,
                "exact remove unpinned confirmation (single line)",
                lines,
            )
            rm_line_count = sum(
                1 for line in lines if line.startswith("removed test-vendor account")
            )
            _check(rm_line_count == 1, "remove emits exactly one confirmation line", lines)
            _check(
                len(fv.requests) == n0_all,
                "STORE remove makes zero HTTP requests (incl. models)",
                str(fv.requests[n0_all:]),
            )
            post_auth = json.loads(_read_auth_raw(home))
            post_rows = post_auth["test-vendor"]["accounts"]
            post_keys = pool_store.pool_keys(home, route="test-vendor")
            _check(
                len(post_rows) == 3 and bob_key not in post_keys,
                "Bob removed leaving 3 rows with no pool key collision issue",
                str(post_keys),
            )
            for k in post_keys:
                _check(
                    post_rows[post_keys.index(k)] == snap_by_key[k],
                    f"sibling {k} row byte-for-byte unchanged",
                    str(post_rows),
                )
            _check(
                post_auth["codex"] == codex_sent and post_auth["openai"] == openai_sent,
                "codex and openai sentinel entries byte-identical after remove",
                str(post_auth.keys()),
            )
            _check(
                post_auth["test-vendor"]["active_account_id"] == alice_key,
                "active_account_id unchanged when non-active Bob removed",
            )
            _check(_store_mode(home) == 0o600, "store mode remains 0600")
            lines, scr = _run(term, "/accounts list", "alice@example.com")
            _check(
                "bob@example.com" not in scr.split("▌ /accounts list")[-1]
                or sum("bob@example.com" in line and "▌" not in line for line in scr.splitlines())
                == 0,
                "/accounts list no longer lists Bob",
                scr,
            )
            _check(
                " — pinned" in _row_line(scr, "dan@example.com"),
                "removing unpinned Bob preserves Dan's hard pin",
                scr,
            )

            # Write-fault non-destruction: .lock directory blocks lock open even as root.
            lock_dir = Path(str(_auth_file(home)) + ".lock")
            if lock_dir.exists() and not lock_dir.is_dir():
                lock_dir.unlink()
            lock_dir.mkdir()
            before_fault = _read_auth_raw(home)
            try:
                lines, scr = _run(term, "/accounts remove alice@example.com", "cannot update")
            finally:
                os.rmdir(lock_dir)
            _check(
                any(line.startswith("cannot update ") for line in lines),
                "write-fault remove emits route/store update error and no success note",
                lines,
            )
            _check(
                "removed test-vendor account alice@example.com" not in lines,
                "failed store write never prints remove success",
                lines,
            )
            _check(_read_auth_raw(home) == before_fault, "store bytes unchanged on write fault")
            _, scr = _run(term, "/accounts list", "alice@example.com")
            _check(
                " — pinned" in _row_line(scr, "dan@example.com"),
                "Dan's live pin survives failed remove transaction",
                scr,
            )

            # (6) Remove hard-pinned Dan by canonical pool key -> pin cleared
            # silently, live serving recovers.
            before_rm_dan = {
                r["account_id"]: r for r in pool_store.accounts(home, route="test-vendor")
            }
            n0_all = len(fv.requests)
            lines, _ = _run(term, f"/accounts remove {dan_key}", "removed test-vendor account")
            _check(
                "removed test-vendor account dan@example.com" in lines,
                "removing hard-pinned Dan prints confirmation",
                lines,
            )
            _check(len(fv.requests) == n0_all, "removing pinned Dan makes zero HTTP calls")
            _, scr = _run(term, "/accounts list", "carol@example.com")
            last_block = scr.rsplit("▌ /accounts list", 1)[-1]
            _check(" — pinned" not in last_block, "pin cleared after removing hard-pinned row", scr)
            _check(
                not any(
                    "dan@example.com" in line and "▌" not in line
                    for line in last_block.splitlines()
                ),
                "Dan no longer listed on /accounts list",
                scr,
            )
            n0 = len(_post_requests(fv))
            _prompt(term, "immediate prompt after removing pinned Dan")
            posts = _posts_for_prompt(fv, "immediate prompt after removing pinned Dan")
            _check(
                posts and posts[0]["bearer_label"] in ("tv-a", "tv-c"),
                "immediate prompt without restart uses a surviving account token",
                str(posts),
            )
            after_rows = pool_store.accounts(home, route="test-vendor")
            _check(len(after_rows) == 2, "2 rows remain after removing Dan", str(after_rows))
            for r in after_rows:
                _check(r == before_rm_dan[r["account_id"]], "surviving row unchanged", str(r))
            _check(
                _store_mode(home) == 0o600
                and json.loads(_read_auth_raw(home))["codex"] == codex_sent,
                "mode 0600 and codex sentinel intact after removals",
            )
        finally:
            _close_term(term)

        # (7) Restart on same scratch home preserves removals and never persists hard pin.
        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(180, 50))
        try:
            term.wait_for("❯", timeout=15)
            _, scr = _run(term, "/accounts list", "carol@example.com")
            listed = [
                line for line in scr.splitlines() if "@example.com" in line and "▌" not in line
            ]
            _check(
                len(listed) == 2 and "alice@example.com" in scr and "carol@example.com" in scr,
                "restart list shows exact surviving 2 rows",
                scr,
            )
            _check(" — pinned" not in scr, "hard pin not persisted across restart", scr)

            # (8) Remove store active_account_id owner Alice -> active reassigned
            # to surviving Carol.
            lines, _ = _run(
                term, "/accounts remove alice@example.com", "removed test-vendor account"
            )
            _check(
                "removed test-vendor account alice@example.com" in lines,
                "Alice removal confirmed",
                lines,
            )
            st_after_a = json.loads(_read_auth_raw(home))
            _check(
                st_after_a["test-vendor"]["active_account_id"] == carol_key,
                "active_account_id reassigned to surviving Carol key",
                str(st_after_a["test-vendor"]),
            )
            _check(
                st_after_a["test-vendor"]["accounts"][0] == rows[2]
                and st_after_a["test-vendor"]["accounts"][0]["note"] == "keep-me",
                "Carol row and note:'keep-me' preserved intact",
                str(st_after_a),
            )
            _check(
                st_after_a["codex"] == codex_sent and st_after_a["openai"] == openai_sent,
                "sentinels untouched",
            )
            n0 = len(_post_requests(fv))
            _prompt(term, "prompt on Carol after Alice removed")
            posts = _posts_for_prompt(fv, "prompt on Carol after Alice removed")
            _check(
                posts and all(p["bearer_label"] == "tv-c" for p in posts),
                "remaining Carol token serves prompt",
                str(posts),
            )

            # (9) Remove last row Carol -> top-level 'test-vendor' entry deleted,
            # sentinels stay, exact empty note.
            lines, _ = _run(
                term, "/accounts remove carol@example.com", "removed test-vendor account"
            )
            _check(
                "removed test-vendor account carol@example.com" in lines,
                "last row removal confirmed",
                lines,
            )
            st_empty = json.loads(_read_auth_raw(home))
            _check(
                "test-vendor" not in st_empty,
                "CRED_STORE_REMOVE deletes top-level test-vendor key on last row",
                list(st_empty.keys()),
            )
            _check(
                st_empty.get("codex") == codex_sent and st_empty.get("openai") == openai_sent,
                "codex and openai sentinels survive 0-row deletion",
                str(st_empty),
            )
            _check(_store_mode(home) == 0o600, "store file mode remains 0600")
            lines, _ = _run(term, "/accounts list", "no accounts in pool")
            empty_expected = (
                "test-vendor: no accounts in pool — seed providers.test-vendor credential store "
                "or configure api_key_pool_env"
            )
            _check(empty_expected in lines, "exact empty STORE pool list string", lines)
            term.wait_for("❯", timeout=5)
            # REPL still interactive after pool emptied.
            lines, _ = _run(term, "/accounts add", "restart hax")
            _check(
                "test-vendor uses a cred_store account pool (auth.json is not modified)" in lines
                and 'to add: add an account entry to the cred_store "test-vendor" '
                "accounts array in auth.json, then restart hax"
                in lines,
                "STORE add still works after pool deleted",
                lines,
            )
        finally:
            _close_term(term)


# 2. Tab completion for STORE emits pool keys and never Codex labels.
def test_store_pool_tab_completion_and_route_keys() -> None:
    home, workdir = harness.make_home()
    rows = [
        _store_row("acct-A", "alice@example.com", "token-a", "n1"),
        _store_row("acct-C", "carol@example.com", "token-c", "n3"),
    ]
    alice_key, carol_key = _row_keys(rows)
    _seed_custom_store(home, "test-vendor", rows, alice_key)
    pool_store.write_hax_config(
        home,
        {
            "model": "test-model",
            "providers": {
                "test-vendor": {
                    "base_url": "http://127.0.0.1:1/v1",
                    "api": "openai-completions",
                    "accounts": {"storage": "cred_store"},
                }
            },
        },
    )
    env = {
        "HAX_MOCK_SCRIPT": "",
        "XDG_STATE_HOME": str(home / "state"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "HAX_PROVIDER": "test-vendor",
        "HAX_MODEL": "test-model",
    }
    term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(180, 50))
    try:
        term.wait_for("❯", timeout=15)
        for verb in ("pin", "remove"):
            term.type(f"/accounts {verb} ")
            term.send("Tab", "Tab")
            time.sleep(0.5)
            scr = term.screen()
            _check(
                alice_key in scr and carol_key in scr,
                f"/accounts {verb} completion lists STORE canonical pool keys",
                scr,
            )
            _check(
                "codex-only@sentinel.invalid" not in scr and "acct-codex-sentinel" not in scr,
                f"/accounts {verb} completion never lists Codex sentinel accounts",
                scr,
            )
            term.send("C-c")
            time.sleep(0.2)
    finally:
        _close_term(term)


# 3. N=70 STORE list cardinality without truncation.
def test_store_pool_list_n70_cardinality() -> None:
    home, workdir = harness.make_home()
    rows = [
        _store_row(f"u-{i:02d}", f"u{i:02d}@example.com", f"tok-{i}", f"note-{i}")
        for i in range(70)
    ]
    k0 = _row_keys(rows[:1])[0]
    _seed_custom_store(home, "test-vendor", rows, k0)
    pool_store.write_hax_config(
        home,
        {
            "model": "test-model",
            "providers": {
                "test-vendor": {
                    "base_url": "http://127.0.0.1:1/v1",
                    "api": "openai-completions",
                    "accounts": {"storage": "cred_store"},
                }
            },
        },
    )
    env = {
        "HAX_MOCK_SCRIPT": "",
        "XDG_STATE_HOME": str(home / "state"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "HAX_PROVIDER": "test-vendor",
        "HAX_MODEL": "test-model",
    }
    term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(200, 120))
    try:
        term.wait_for("❯", timeout=15)
        term.record_output()
        term.type("/accounts list")
        term.send("Enter")
        raw = term.wait_output(b"u69@example.com", timeout=10)
        time.sleep(0.3)
        txt = _plain(raw)
        row_lines = [ln for ln in txt.splitlines() if "@example.com" in ln and "▌" not in ln]
        _check(
            len(row_lines) == 70,
            "all 70 STORE rows listed with no truncation",
            f"got {len(row_lines)} rows: {txt[-1200:]}",
        )
        for needle in ("u00@example.com", "u33@example.com", "u64@example.com", "u69@example.com"):
            _check(needle in txt, f"row {needle} present in 70-row list", txt[-1200:])
        _check(
            "strategy:" not in txt and "codex" not in txt.lower(),
            "STORE list has no codex trailer/strings",
            txt[:600],
        )
        _check(_store_mode(home) == 0o600, "store file mode remains 0600")
    finally:
        _close_term(term)


# 4. Custom route isolation foo vs bar sharing base_url and api_key_pool_env
# across /provider switch.
def test_route_isolation_two_custom_routes() -> None:
    home, workdir = harness.make_home()
    routes = {
        "foo": {"dialect": "openai-completions", "models": ["test-model"], "prefix": "/v1"},
        "bar": {"dialect": "openai-completions", "models": ["test-model"], "prefix": "/v1"},
    }
    labels = {"k-one": "k-one", "k-two": "k-two", "k-three": "k-three"}
    with fake_vendors.FakeVendors(routes=routes, key_labels=labels) as fv:
        for k, lbl in labels.items():
            fv.register_key(k, lbl)
        fv.set_default_scenario({"type": "ok", "text": "Hello"})
        cfg = {
            "model": "test-model",
            "providers": {
                "foo": {
                    "base_url": f"{fv.base_url}/v1",
                    "api": "openai-completions",
                    "api_key_env": "SHARED_DEFAULT",
                    "api_key_pool_env": "SHARED_K1,SHARED_K2,SHARED_K3",
                    "accounts": {"strategy": "round-robin"},
                },
                "bar": {
                    "base_url": f"{fv.base_url}/v1",
                    "api": "openai-completions",
                    "api_key_env": "SHARED_DEFAULT",
                    "api_key_pool_env": "SHARED_K1,SHARED_K2,SHARED_K3",
                    "accounts": {"strategy": "round-robin"},
                },
            },
        }
        pool_store.write_hax_config(home, cfg)
        env = {
            "HAX_MOCK_SCRIPT": "",
            "XDG_STATE_HOME": str(home / "state"),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "HAX_PROVIDER": "foo",
            "HAX_MODEL": "test-model",
            "SHARED_DEFAULT": "k-one",
            "SHARED_K1": "k-one",
            "SHARED_K2": "k-two",
            "SHARED_K3": "k-three",
        }
        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(160, 50))
        try:
            term.wait_for("❯", timeout=15)
            _run(term, "/accounts pin SHARED_K2", "pinned to account")
            _, scr_foo = _run(term, "/accounts list", "SHARED_K3")
            _check(
                " — pinned" in _row_line(scr_foo, "SHARED_K2"),
                "foo pins SHARED_K2",
                scr_foo,
            )
            n0 = len(fv.requests)
            _prompt(term, "foo pinned prompt")
            foo_posts = _post_requests(fv, n0)
            _check(
                foo_posts and foo_posts[0]["bearer_label"] == "k-two",
                "foo pinned request serves k-two",
                str(foo_posts),
            )

            _run(term, "/provider bar", "switched to bar", timeout=15)
            _run(term, "/model test-model", "test-model", timeout=15)
            _, scr_bar = _run(term, "/accounts list", "SHARED_K3")
            _check(
                all(" — pinned" not in _row_line(scr_bar, f"SHARED_K{i}") for i in (1, 2, 3))
                and " — current" in _row_line(scr_bar, "SHARED_K1")
                and " — current" not in _row_line(scr_bar, "SHARED_K2"),
                "bar is NOT hard-pinned by foo's pin",
                scr_bar,
            )
            n0 = len(fv.requests)
            _prompt(term, "bar turn A")
            _prompt(term, "bar turn B")
            _prompt(term, "bar turn C")
            bar_posts = _post_requests(fv, n0)
            used = {p["bearer_label"] for p in bar_posts}
            _check(len(bar_posts) >= 3, "bar prompts reached loopback", str(bar_posts))
            _check(
                len(used) >= 2,
                "bar RR advances independently instead of inheriting foo's hard pin",
                str(used),
            )
            _check(
                all(p["model"] == "test-model" for p in bar_posts),
                "model unchanged across routes and switches",
                str(bar_posts),
            )
        finally:
            _close_term(term)


# 5. Round-robin advances once per user turn, held across tool subrequests; hard pin overrides RR.
def test_round_robin_tool_subrequests_and_hard_pin() -> None:
    home, workdir = harness.make_home()
    (workdir / "README.md").write_text("loopback tool fixture\n", encoding="utf-8")
    labels = {"k-rr-1": "rr-k1", "k-rr-2": "rr-k2", "k-rr-3": "rr-k3"}
    with fake_vendors.FakeVendors(
        routes={"rr": {"dialect": "openai-completions", "models": ["test-model"], "prefix": "/v1"}},
        key_labels=labels,
    ) as fv:
        for k, lbl in labels.items():
            fv.register_key(k, lbl)
            fv.set_scenario(k, [{"type": "tool"}, {"type": "ok", "text": "tool done"}])
        cfg = {
            "model": "test-model",
            "providers": {
                "rr": {
                    "base_url": f"{fv.base_url}/v1",
                    "api": "openai-completions",
                    "api_key_pool_env": "RR_K1,RR_K2,RR_K3",
                    "accounts": {"strategy": "round-robin"},
                }
            },
        }
        pool_store.write_hax_config(home, cfg)
        env = {
            "HAX_MOCK_SCRIPT": "",
            "XDG_STATE_HOME": str(home / "state"),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "HAX_PROVIDER": "rr",
            "HAX_MODEL": "test-model",
            "RR_K1": "k-rr-1",
            "RR_K2": "k-rr-2",
            "RR_K3": "k-rr-3",
        }
        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(160, 50))
        try:
            term.wait_for("❯", timeout=15)
            turn_labels: list[str] = []
            for turn in (1, 2, 3):
                n_before = len(_post_requests(fv))
                _prompt(term, f"tool turn {turn}", reply="tool done")
                posts = _post_requests(fv)
                turn_posts = posts[n_before:]
                _check(
                    len(turn_posts) >= 2,
                    f"turn {turn} made tool subrequest + continuation",
                    str(len(turn_posts)),
                )
                lbls = [p["bearer_label"] for p in turn_posts]
                _check(
                    len(set(lbls)) == 1,
                    f"turn {turn} holds ONE pool credential across all subrequests: {lbls}",
                    str(lbls),
                )
                _check(
                    all(p["model"] == "test-model" for p in turn_posts),
                    "model held fixed across turns",
                    str(turn_posts),
                )
                _check(
                    all("chatgpt-account-id" not in p["headers"] for p in turn_posts),
                    "no chatgpt-account-id on RR env pool",
                    str(turn_posts),
                )
                turn_labels.append(lbls[0])
            _check(
                len(set(turn_labels)) == 3,
                f"RR rotates across all 3 keys across 3 user turns: {turn_labels}",
                str(turn_labels),
            )

            # Hard pin overrides RR.
            _run(term, "/accounts pin RR_K2", "rr pinned to account RR_K2")
            n_before = len(_post_requests(fv))
            _prompt(term, "hard pinned turn 1", reply="tool done")
            _prompt(term, "hard pinned turn 2", reply="tool done")
            pin_posts = _post_requests(fv)[n_before:]
            _check(
                pin_posts and all(p["bearer_label"] == "rr-k2" for p in pin_posts),
                f"hard pin RR_K2 holds all turns on rr-k2: "
                f"{[p['bearer_label'] for p in pin_posts]}",
                str(pin_posts),
            )
        finally:
            _close_term(term)


# 6. Built-in openai and anthropic api_key_pool_env header schemes on pool pin switch (TLS proxy).
def test_builtin_openai_anthropic_pool_wire_headers_under_pin() -> None:
    for kind, p1, p2, mdl, exp_path, exp_dialect in (
        ("openai", "OA_POOL_ONE", "OA_POOL_TWO", "gpt-5.1", "/responses", "openai-responses"),
        (
            "anthropic",
            "AN_POOL_ONE",
            "AN_POOL_TWO",
            "claude-sonnet-4-5",
            "/messages",
            "anthropic-messages",
        ),
    ):
        home, workdir = harness.make_home()
        k1, k2 = f"{kind}-pool-key-alpha-1111", f"{kind}-pool-key-beta-2222"
        labels = {k1: f"{kind}-key-one", k2: f"{kind}-key-two"}
        routes = {
            kind: {
                "dialect": exp_dialect,
                "models": [mdl],
                "prefix": "",
            }
        }
        with (
            fake_vendors.FakeVendors(routes=routes, key_labels=labels) as fv,
            fake_codex.FakeCodex(home, mode="ok", vendor_proxy_port=fv.port) as proxy,
        ):
            for k, lbl in labels.items():
                fv.register_key(k, lbl)
            fv.set_default_scenario({"type": "ok", "text": "Hello"})
            cfg = {
                "model": mdl,
                "providers": {kind: {"api_key_pool_env": f"{p1},{p2}"}},
            }
            pool_store.write_hax_config(home, cfg)
            extra_env = dict(proxy.env)
            extra_env.update(
                {
                    "XDG_STATE_HOME": str(home / "state"),
                    "XDG_CONFIG_HOME": str(home / ".config"),
                    "HAX_PROVIDER": kind,
                    "HAX_MODEL": mdl,
                    p1: k1,
                    p2: k2,
                }
            )
            extra_env["HAX_MOCK_SCRIPT"] = ""
            term = harness.Terminal(
                "", home=home, workdir=workdir, extra_env=extra_env, size=(160, 50)
            )
            try:
                term.wait_for("❯", timeout=20)
                n0 = len(fv.requests)
                _prompt(term, f"{kind} unpinned prompt")
                first = _post_requests(fv, n0)
                _check(first, f"{kind} unpinned prompt hit loopback via proxy")
                r_first = first[0]
                _check(
                    r_first["path"].endswith(exp_path) and r_first["dialect"] == exp_dialect,
                    f"{kind} dialect/path unchanged",
                    str(r_first),
                )

                lines, _ = _run(term, f"/accounts pin {p2}", f"{kind} pinned to account {p2}")
                _check(
                    f"{kind} pinned to account {p2}" in lines,
                    f"{kind} pin by env name succeeded",
                    lines,
                )
                n0 = len(fv.requests)
                _prompt(term, f"{kind} pinned prompt")
                second = _post_requests(fv, n0)
                _check(second, f"{kind} pinned prompt hit loopback via proxy")
                r_second = second[0]
                _check(
                    r_second["model"] == r_first["model"] == mdl
                    and r_second["path"] == r_first["path"],
                    f"{kind} model and path unchanged across credential switch",
                    f"{r_first} vs {r_second}",
                )
                if kind == "openai":
                    _check(
                        r_second["bearer_present"]
                        and not r_second["x_api_key_present"]
                        and r_second["bearer_label"] == f"{kind}-key-two",
                        "openai pool switch sends pinned Bearer key and no x-api-key",
                        str(r_second),
                    )
                else:
                    _check(
                        r_second["x_api_key_present"]
                        and not r_second["bearer_present"]
                        and r_second["x_api_key_label"] == f"{kind}-key-two"
                        and bool(r_second["anthropic_version"]),
                        "anthropic pool switch sends pinned x-api-key + "
                        "anthropic-version and no Bearer",
                        str(r_second),
                    )
                for r in (r_first, r_second):
                    _check(
                        "chatgpt-account-id" not in r["headers"],
                        f"no chatgpt-account-id header on {kind} pool requests",
                        str(r["headers"]),
                    )
            finally:
                _close_term(term)


# 7. D3/D4 resume on custom STORE pool: preferred binding vs hard pin on explicit allow-list 429.
def test_store_resume_preferred_binding_and_hard_pin_quota_behavior() -> None:
    for hard_pin in (False, True):
        home, workdir = harness.make_home()
        rows = [
            _store_row("acct-A", "alice@example.com", "token-a", "ka"),
            _store_row("acct-B", "bob@example.com", "token-b", "kb"),
            _store_row("acct-C", "carol@example.com", "token-c", "kc"),
        ]
        _alice_key, bob_key, carol_key = _row_keys(rows)
        labels = {"token-a": "tv-a", "token-b": "tv-b", "token-c": "tv-c"}
        routes = {
            "test-vendor": {
                "dialect": "openai-completions",
                "models": ["test-model"],
                "prefix": "/v1",
            }
        }
        with fake_vendors.FakeVendors(routes=routes, key_labels=labels) as fv:
            _seed_custom_store(home, "test-vendor", rows, carol_key)
            for k, lbl in labels.items():
                fv.register_key(k, lbl)
            fv.set_default_scenario({"type": "ok", "text": "Hello"})
            cfg = {
                "model": "test-model",
                "http": {"max_retries": 0},
                "providers": {
                    "test-vendor": {
                        "base_url": f"{fv.base_url}/v1",
                        "api": "openai-completions",
                        "accounts": {
                            "storage": "cred_store",
                            "quota_failover": True,
                            "quota_header": "x-quota-limit",
                            "quota_markers": "user-limit",
                        },
                    }
                },
            }
            pool_store.write_hax_config(home, cfg)
            env = {
                "HAX_MOCK_SCRIPT": "",
                "XDG_STATE_HOME": str(home / "state"),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "HAX_PROVIDER": "test-vendor",
                "HAX_MODEL": "test-model",
                "HAX_NO_SESSION": "0",
            }

            if not hard_pin:
                # Session A: create session + selection meta, set saved account = Bob's pool key,
                # while store default active_account_id stays Carol's key.
                term = harness.Terminal(
                    "", home=home, workdir=workdir, extra_env=env, size=(160, 50)
                )
                try:
                    term.wait_for("❯", timeout=15)
                    _prompt(term, "initial session turn for resume")
                finally:
                    _close_term(term)
                files = list((home / "state").rglob("*.jsonl"))
                _check(files, "session JSONL recorded with HAX_NO_SESSION=0")
                sfile = max(files, key=lambda p: p.stat().st_mtime)
                recs = [json.loads(ln) for ln in sfile.read_text().splitlines() if ln.strip()]
                _check(
                    recs and recs[0].get("type") == "session",
                    "session header present",
                    str(recs[:1]),
                )
                recs[0]["account"] = bob_key
                recs[0]["model"] = "test-model"
                recs[0]["provider"] = "test-vendor"
                sel_count = 0
                for rec in recs:
                    if rec.get("type") == "selection":
                        rec["account"] = bob_key
                        rec["model"] = "test-model"
                        rec["provider"] = "test-vendor"
                        sel_count += 1
                if not sel_count:
                    recs.append(
                        {
                            "type": "selection",
                            "account": bob_key,
                            "model": "test-model",
                            "provider": "test-vendor",
                        }
                    )
                sfile.write_text("\n".join(json.dumps(r) for r in recs) + "\n")
                _check(
                    json.loads(_read_auth_raw(home))["test-vendor"]["active_account_id"]
                    == carol_key,
                    "store default active_account_id remains Carol's key",
                )

                # Bob returns explicit allow-list 429 user-limit (non-hard-pinned
                # resume -> may fail over).
                fv.set_scenario(
                    "tv-b",
                    {"type": "header-quota-429", "header": "x-quota-limit", "marker": "user-limit"},
                )
                term = harness.Terminal(
                    "", ["--continue"], home=home, workdir=workdir, extra_env=env, size=(160, 50)
                )
                try:
                    term.wait_for("❯", timeout=15)
                    n0 = len(fv.requests)
                    scr = _prompt_settle(
                        term, "resumed turn triggers Bob 429 then failover", timeout=25
                    )
                    posts = _post_requests(fv, n0)
                    _check(
                        posts and posts[0]["bearer_label"] == "tv-b",
                        f"resumed session's first request uses preferred Bob token "
                        f"(not store Carol default): {posts}",
                        scr,
                    )
                    labels_used = [p["bearer_label"] for p in posts]
                    _check(
                        len(labels_used) > 1
                        and labels_used[-1] in ("tv-a", "tv-c")
                        and "Hello" in scr,
                        f"non-hard-pinned resumed binding fails over to sibling on "
                        f"eligible 429 and streams: {labels_used}",
                        scr,
                    )
                    _check(
                        "test-vendor" in scr and "switched" in scr.lower(),
                        "switch notice names test-vendor route",
                        scr,
                    )
                    st_after = json.loads(_read_auth_raw(home))
                    _check(
                        st_after["test-vendor"]["active_account_id"] == carol_key,
                        "failover never rewrites store active_account_id default",
                        str(st_after),
                    )
                    _check(
                        " — pinned" not in scr or "pinned to account" not in scr,
                        "resume preferred binding is not a hard pin",
                    )
                finally:
                    _close_term(term)
            else:
                # Fresh process: explicit hard pin on Bob -> eligible 429 must NOT fail over.
                term = harness.Terminal(
                    "", home=home, workdir=workdir, extra_env=env, size=(160, 50)
                )
                try:
                    term.wait_for("❯", timeout=15)
                    _run(
                        term,
                        "/accounts pin bob@example.com",
                        "test-vendor pinned to account bob@example.com",
                    )
                    fv.set_scenario(
                        "tv-b",
                        {
                            "type": "header-quota-429",
                            "header": "x-quota-limit",
                            "marker": "user-limit",
                        },
                    )
                    n0 = len(fv.requests)
                    scr = _prompt_settle(term, "hard pinned Bob hits 429 user-limit", timeout=25)
                    posts = _post_requests(fv, n0)
                    labels_used = {p["bearer_label"] for p in posts}
                    _check(
                        posts and labels_used == {"tv-b"},
                        f"hard-pinned Bob quota 429 NEVER fails over to siblings: {labels_used}",
                        scr,
                    )
                    _, scr_list = _run(term, "/accounts list", "carol@example.com")
                    _check(
                        " — pinned" in _row_line(scr_list, "bob@example.com"),
                        "hard pin preserved on Bob after failed quota turn",
                        scr_list,
                    )
                    _check(
                        "codex is not logged in" not in scr.lower(),
                        "hard-pin 429 failure never prints blanket codex not logged in",
                        scr,
                    )
                    st_after = json.loads(_read_auth_raw(home))
                    _check(
                        st_after["test-vendor"]["active_account_id"] == carol_key,
                        "hard-pin failure never mutates store active_account_id",
                    )
                finally:
                    _close_term(term)


# 8. Bare /logout on Codex pool removes ONLY active account and revokes against local FakeCodex.
def test_codex_bare_logout_removes_only_active_pool_account() -> None:
    home, workdir = harness.make_home()
    now = int(time.time())
    accts = []
    for email, acct, rt in (
        ("alice@example.com", "acct-LA", "rt-logout-A"),
        ("bob@example.com", "acct-LB", "rt-logout-B"),
        ("carol@example.com", "acct-LC", "rt-logout-C"),
    ):
        accts.append(
            {
                "account_id": acct,
                "email": email,
                "access_token": fake_codex.jwt_for(email, acct, exp=now + 3600),
                "refresh_token": rt,
                "id_token": fake_codex.jwt_for(email, acct, exp=now + 3600),
            }
        )
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        fake.stateful_tokens = True
        fake.revoke_status = 200
        fake.seed_codex_pool(home, accts, active="acct-LA")
        before = pool_store.read_auth(home)
        before_rows = before["codex"]["accounts"]
        _a_row = next(r for r in before_rows if r.get("account_id") == "acct-LA")
        bc_snaps = [r for r in before_rows if r.get("account_id") in ("acct-LB", "acct-LC")]

        extra_env = dict(fake.env)
        extra_env.update(
            {
                "XDG_STATE_HOME": str(home / "state"),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "HAX_PROVIDER": "codex",
                "HAX_MODEL": "gpt-5",
                "HAX_MOCK_SCRIPT": "",
            }
        )
        term = harness.Terminal("", home=home, workdir=workdir, extra_env=extra_env, size=(160, 50))
        try:
            term.wait_for("❯", timeout=15)
            term.type("/logout")
            term.send("Enter")
            # Bare /logout shows confirmation picker even for the sole logged-in method
            # (src/commands/login.c:170); first picker item is codex.
            term.wait_for("log out of", timeout=8)
            term.record_output()
            term.send("Enter")
            term.wait_output(b"logged out of", timeout=12)
            time.sleep(0.4)
        finally:
            _close_term(term)

        after = pool_store.read_auth(home)
        codex_after = after.get("codex") or {}
        remaining = codex_after.get("accounts") or []
        acct_ids = {r.get("account_id") for r in remaining}
        _check(
            len(remaining) == 2
            and "acct-LA" not in acct_ids
            and acct_ids == {"acct-LB", "acct-LC"},
            "bare /logout removes ONLY active account A leaving B and C",
            str(acct_ids),
        )
        _check(
            sorted(remaining, key=lambda r: r["account_id"]) == bc_snaps,
            "surviving Codex sibling rows B and C unchanged",
            str(remaining),
        )
        active_after = codex_after.get("active_account_id") or ""
        surviving_keys = {pool_store.row_pool_key(r) for r in remaining}
        _check(
            active_after in acct_ids or active_after in surviving_keys,
            "store active_account_id reassigned to a surviving account",
            str(active_after),
        )
        _check(_store_mode(home) == 0o600, "auth.json mode stays 0600 after /logout")
        _check(
            fake._refresh_tokens["rt-logout-A"]["revoked"] is True,
            "revoked token sent to local FakeCodex /oauth/revoke only",
        )


harness.main(globals())
