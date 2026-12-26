#!/usr/bin/env python3
"""Non-destructive refresh tests for hax-hlj.11 items 1 & 2 (mock-only, loopback FakeCodex).

Item 1: socket read timeout on /oauth/token (server accepts and stalls past the
30s CODEX_LOGIN_HTTP_TIMEOUT_S) is transient — never evicts or marks needs_relogin,
never touches tokens, preserves hard pin/active and file mode 0600.

Item 2: two real hax processes sharing one scratch XDG_STATE_HOME concurrently
refresh the same expired pool account A — strict single-use rotating fake IdP
proves each token is spent at most once, loser adopts store credential,
pool/pin/siblings survive and neither process reports logged out.
"""

from __future__ import annotations

import re
import threading
import time
from pathlib import Path
from typing import Any

import fake_codex
import harness
import pool_store

PEOPLE = [
    ("alice@example.com", "acct-A"),
    ("bob@example.com", "acct-B"),
    ("carol@example.com", "acct-C"),
]


def _account(email: str, acct_id: str, rt: str, exp: int) -> dict[str, Any]:
    return {
        "account_id": acct_id,
        "access_token": fake_codex.jwt_for(email, acct_id, exp=exp),
        "refresh_token": rt,
        "id_token": fake_codex.jwt_for(email, acct_id, exp=max(exp, int(time.time()) + 3600)),
    }


def _seed_pool(
    fake: fake_codex.FakeCodex, home: Path, a_expired: bool = True
) -> tuple[list[str], dict[str, dict[str, Any]]]:
    now = int(time.time())
    accts = [
        _account(PEOPLE[0][0], PEOPLE[0][1], "rt-A-1", now - 120 if a_expired else now + 3600),
        _account(PEOPLE[1][0], PEOPLE[1][1], "rt-B-1", now + 3600),
        _account(PEOPLE[2][0], PEOPLE[2][1], "rt-C-1", now + 3600),
    ]
    fake.stateful_tokens = True
    fake.seed_codex_pool(home, accts, active="acct-A")
    keys = pool_store.pool_keys(home)
    snaps = {k: pool_store.accounts(home)[i] for i, k in enumerate(keys)}
    return keys, snaps


def _env(home: Path, fake: fake_codex.FakeCodex) -> dict[str, str]:
    env = dict(fake.env)
    env.update(
        {
            "XDG_STATE_HOME": str(home / "state"),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "HAX_PROVIDER": "codex",
            "HAX_MODEL": "gpt-5",
        }
    )
    return env


def _plain(raw: bytes) -> str:
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", raw.decode("utf-8", "replace")).replace("\r", "")


def _list_codex(term: harness.Terminal) -> tuple[int, str]:
    term.record_output()
    term.type("/accounts list")
    term.send("Enter")
    raw = term.wait_output(b"strategy:", timeout=10)
    plain = _plain(raw)
    plain = plain.split("▌ /accounts list")[-1]
    rows = sum(1 for ln in plain.splitlines() if "(acct-" in ln)
    return rows, plain


def _prompt_wait(term: harness.Terminal, text: str, timeout: float = 50.0) -> tuple[bool, str]:
    term.record_output()
    term.type(text)
    term.send("Enter")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        scr = term.screen()
        low = scr.lower()
        if (
            "hello" in low
            or "codex is not logged in" in low
            or (
                "refresh" in low
                and (
                    "fail" in low
                    or "error" in low
                    or "timed out" in low
                    or "timeout" in low
                    or "expired" in low
                )
            )
            or ("timed out" in low)
        ):
            time.sleep(1.0)
            scr = term.screen()
            return ("hello" in scr.lower()), scr
        time.sleep(0.25)
    return ("hello" in term.screen().lower()), term.screen()


# ---- Item 1: token POST socket READ TIMEOUT is transient and non-destructive ----
def _timeout_subcase(pinned: bool, results: dict[str, Any], tag: str) -> None:
    started = time.monotonic()
    home, workdir = harness.make_home()
    try:
        with fake_codex.FakeCodex(home, mode="ok") as fake:
            before_keys, snaps_by_key = _seed_pool(fake, home, a_expired=True)
            # Server accepts and stalls 32s without responding or closing (client timeout is 30s).
            fake.refresh_overrides.append({"status": 200, "stall_s": 32.0})

            term = harness.Terminal(
                "", home=home, workdir=workdir, extra_env=_env(home, fake), size=(140, 40)
            )
            try:
                term.wait_for("❯", timeout=15)
                if pinned:
                    term.type("/accounts pin alice@example.com")
                    term.send("Enter")
                    term.wait_for("codex pinned to account", timeout=8)

                t_turn = time.monotonic()
                _ok, pane = _prompt_wait(
                    term, f"stall-refresh-{'pinned' if pinned else 'unpinned'}", timeout=55
                )
                elapsed = time.monotonic() - t_turn
                rows, list_text = _list_codex(term)
            finally:
                term.send("C-c")
                term.close()
            problems: list[str] = []
            try:
                pool_store.assert_pool_invariants(
                    home,
                    3,
                    list_output=rows,
                    expected_keys=set(before_keys),
                    snapshots=snaps_by_key,
                )
            except AssertionError as exc:
                problems.append(f"store/pool invariant changed on read timeout: {exc}")
            for a in pool_store.accounts(home):
                if a.get("needs_relogin"):
                    problems.append(
                        f"needs_relogin marked on {a.get('account_id')} after transient timeout"
                    )
            combined = (pane + "\n" + list_text).lower()
            if "codex is not logged in" in combined:
                problems.append(
                    "blanket 'codex is not logged in' emitted after transient read timeout"
                )
            if pinned and "pinned" not in list_text.lower():
                problems.append(f"hard pin lost after transient read timeout:\n{list_text}")
            if elapsed < 27.0:
                problems.append(
                    f"turn returned in {elapsed:.1f}s, before expected 30s token "
                    "timeout (stall may not have run full client timeout)"
                )
            stalls = [e for e in fake.refresh_events if e.get("event") == "stall"]
            if not stalls:
                problems.append(
                    f"fake IdP never saw a stalled refresh POST (events={fake.refresh_events!r})"
                )
            results[tag] = (elapsed, problems, pane[-1200:])
    except Exception as exc:
        results[tag] = (
            time.monotonic() - started,
            [f"subcase exception: {type(exc).__name__}: {exc}"],
            "",
        )


def test_token_read_timeout_is_transient_unpinned_and_pinned() -> None:
    results: dict[str, Any] = {}
    threads = [
        threading.Thread(target=_timeout_subcase, args=(False, results, "unpinned")),
        threading.Thread(target=_timeout_subcase, args=(True, results, "hard_pinned")),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)

    failures = []
    for tag in ("unpinned", "hard_pinned"):
        if tag not in results:
            failures.append(f"[{tag}] subcase did not finish within 120s")
            continue
        elapsed, problems, tail = results[tag]
        print(f"read-timeout {tag} elapsed={elapsed:.2f}s problems={len(problems)}", flush=True)
        for p in problems:
            failures.append(f"[{tag} {elapsed:.2f}s] {p}")
        if problems and tail:
            failures.append(f"[{tag}] last pane:\n{tail}")
    if failures:
        raise harness.ScenarioFailure(
            "Token read-timeout transient guard failed:\n" + "\n".join(failures)
        )


# ---- Item 2: two processes concurrently refreshing same expired account A ----
def test_two_process_concurrent_refresh_single_spend_and_store_adopt() -> None:
    home, workdir = harness.make_home()
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        before_keys, snaps_by_key = _seed_pool(fake, home, a_expired=True)
        _a_key = next(k for k in before_keys if k.endswith("|acct-A"))
        b_key = next(k for k in before_keys if k.endswith("|acct-B"))
        c_key = next(k for k in before_keys if k.endswith("|acct-C"))
        sibling_snaps = {b_key: snaps_by_key[b_key], c_key: snaps_by_key[c_key]}

        # Synchronize concurrent token POSTs so both arrive together if the
        # store lock did not serialize.
        fake.token_gate = threading.Barrier(2, timeout=4.0)
        env = _env(home, fake)
        t1 = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(140, 40))
        t2 = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(140, 40))
        outcomes: dict[str, tuple[bool, str]] = {}
        try:
            t1.wait_for("❯", timeout=15)
            t2.wait_for("❯", timeout=15)

            def run_turn(term: harness.Terminal, tag: str) -> None:
                outcomes[tag] = _prompt_wait(term, f"concurrent-{tag}-turn", timeout=25)

            th1 = threading.Thread(target=run_turn, args=(t1, "p1"))
            th2 = threading.Thread(target=run_turn, args=(t2, "p2"))
            th1.start()
            th2.start()
            th1.join(timeout=30)
            th2.join(timeout=30)
            pane1 = t1.screen()
            pane2 = t2.screen()
            rows1, list1 = _list_codex(t1)
            rows2, list2 = _list_codex(t2)
        finally:
            for term in (t1, t2):
                term.send("C-c")
                term.close()

        problems: list[str] = []
        for label, rows in (("p1", rows1), ("p2", rows2)):
            try:
                pool_store.assert_pool_invariants(
                    home,
                    3,
                    list_output=rows,
                    expected_keys=set(before_keys),
                    snapshots=sibling_snaps,
                )
            except AssertionError as exc:
                problems.append(f"{label} pool invariant/sibling violation: {exc}")

        accs = pool_store.accounts(home)
        by_acct = {a.get("account_id"): a for a in accs}
        for acct_id, a in by_acct.items():
            if a.get("needs_relogin"):
                problems.append(
                    f"{acct_id} marked needs_relogin after concurrent single-token refresh race"
                )
        a_rt_after = by_acct.get("acct-A", {}).get("refresh_token")
        if not a_rt_after or a_rt_after == "rt-A-1":
            problems.append(
                f"account A refresh_token was not rotated in surviving store: {a_rt_after!r}"
            )
        elif a_rt_after not in fake._refresh_tokens:
            problems.append(
                f"account A surviving refresh_token not issued by fake IdP: {a_rt_after!r}"
            )

        lineage = list(fake.token_lineage)
        presented = list(fake.refresh_tokens_presented)
        old_tokens = [e["old"] for e in lineage]
        if len(old_tokens) != len(set(old_tokens)):
            problems.append(
                f"DOUBLE-SPEND: same refresh token granted successfully more than "
                f"once: lineage={lineage!r}"
            )
        if presented.count("rt-A-1") > 1:
            problems.append(
                f"initial rt-A-1 presented {presented.count('rt-A-1')} times to token "
                f"endpoint instead of loser adopting store: presented={presented!r}"
            )
        dupes = sorted({tok for tok in presented if presented.count(tok) > 1})
        if dupes:
            problems.append(
                f"duplicate refresh tokens presented concurrently (loser did not "
                f"adopt store first): {dupes!r} (presented={presented!r})"
            )
        if not lineage:
            problems.append("no successful token rotation recorded at all")

        combined = pane1 + "\n" + pane2 + "\n" + list1 + "\n" + list2
        if "codex is not logged in" in combined:
            problems.append(
                "blanket 'codex is not logged in' shown on screen during concurrent refresh"
            )
        if "refresh_token_reused" in combined:
            problems.append("session surfaced refresh_token_reused error after concurrent refresh")
        if "alice@example.com" not in list1 or "alice@example.com" not in list2:
            problems.append(
                "account A missing from /accounts list output on one of the two processes"
            )
        if not (outcomes.get("p1", (False, ""))[0] or outcomes.get("p2", (False, ""))[0]):
            problems.append(
                f"neither process streamed assistant reply from refreshed "
                f"credentials: outcomes={outcomes!r}\n"
                f"--- p1 tail ---\n{pane1[-1500:]}\n--- p2 tail ---\n{pane2[-1500:]}"
            )

        print(
            f"concurrent-refresh: lineage={len(lineage)} "
            f"presented={presented!r} "
            f"a_rt_after={a_rt_after!r} p1_ok={outcomes.get('p1', (False, ''))[0]} "
            f"p2_ok={outcomes.get('p2', (False, ''))[0]}",
            flush=True,
        )
        if problems:
            raise harness.ScenarioFailure(
                "Concurrent two-process refresh failed:\n"
                + "\n".join(problems)
                + f"\nlineage={lineage!r}\npresented={presented!r}\n"
                f"--- p1 pane ---\n{pane1[-1200:]}\n--- p2 pane ---\n{pane2[-1200:]}"
            )


harness.main(globals())
