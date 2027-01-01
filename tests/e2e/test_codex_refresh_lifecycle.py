#!/usr/bin/env python3
"""Regression tests for pool lifecycle bugs hax-hlj.8 / T-RTX-02,04,05,06.

See docs/provider-account-rotation-tests.md.

All traffic goes to loopback FakeCodex via its TLS server + HTTP CONNECT proxy and scratch CA;
XDG_STATE_HOME/XDG_CONFIG_HOME/HOME are isolated scratch dirs per subcase. No real accounts or
network endpoints are ever contacted.

RED on unmodified production code (expected to fail until hax-hlj.8 is fixed):
  R1 (T-RTX-02 unpinned): rejected refresh deletes account A from auth.json (3 -> 2).
  R2 (T-RTX-04 hard-pinned): rejected refresh of hard-pinned A deletes A and reports not logged in.
RED (or factual observed result) on stale lineage:
  R4 (T-RTX-06): refresh_transaction prefers stale in-memory refresh token over
  locked store entry_refresh.
Guards expected GREEN:
  R3 (T-RTX-05): transient 403 WAF HTML, 500 body, and connection drop never evict or mark A.
"""

from __future__ import annotations

import http.client
import json
import os
import ssl
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

import fake_codex
import harness
import pool_store

CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
PEOPLE = [
    ("alice@example.com", "acct-A"),
    ("bob@example.com", "acct-B"),
    ("carol@example.com", "acct-C"),
]


def _account(email: str, acct_id: str, rt: str, exp: int | None = None) -> dict[str, Any]:
    now = int(time.time())
    return {
        "account_id": acct_id,
        "access_token": fake_codex.jwt_for(email, acct_id, exp=exp or (now + 3600)),
        "refresh_token": rt,
        "id_token": fake_codex.jwt_for(email, acct_id, exp=now + 3600),
    }


def _snaps_by_key(home: Path, snap_list: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {k: snap_list[i] for i, k in enumerate(pool_store.pool_keys(home))}


def _seed_three(fake: fake_codex.FakeCodex, home: Path) -> list[str]:
    accts = [
        _account(PEOPLE[0][0], PEOPLE[0][1], "rt-A-1"),
        _account(PEOPLE[1][0], PEOPLE[1][1], "rt-B-1"),
        _account(PEOPLE[2][0], PEOPLE[2][1], "rt-C-1"),
    ]
    fake.stateful_tokens = True
    fake.seed_codex_pool(home, accts, active="acct-A")
    return pool_store.pool_keys(home)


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


def _list_codex(term: harness.Terminal) -> tuple[int, str]:
    term.record_output()
    term.type("/accounts list")
    term.send("Enter")
    raw = term.wait_output(b"strategy:", timeout=8)
    import re

    plain = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", raw.decode("utf-8", "replace")).replace("\r", "")
    plain = plain.split("▌ /accounts list")[-1]
    rows = sum(1 for ln in plain.splitlines() if "(acct-" in ln)
    return rows, plain


def _check_pool_or_fail(home: Path, expected_n: int, expected_keys: Any, context: str) -> None:
    try:
        pool_store.assert_pool_invariants(
            home, expected_n, expected_keys=set(expected_keys) if expected_keys else None
        )
    except AssertionError as exc:
        raise harness.ScenarioFailure(f"{context}: {exc}") from exc


def _prompt(
    term: harness.Terminal, text: str, want_hello: bool, timeout: float = 10.0
) -> tuple[bool, str]:
    term.type(text)
    term.send("Enter")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        scr = term.screen()
        low = scr.lower()
        if (
            "Hello" in scr
            or "codex is not logged in" in scr
            or ("login" in low and ("fail" in low or "error" in low or "refresh" in low))
            or (
                "refresh" in low
                and ("fail" in low or "error" in low or "expired" in low or "rejected" in low)
            )
        ):
            time.sleep(1.2)
            scr = term.screen()
            return ("Hello" in scr), scr
        time.sleep(0.2)
    scr = term.screen()
    return ("Hello" in scr), scr


def _run_subcases(label: str, cases: list[tuple[str, Callable[[], Any]]]) -> None:
    failures = []
    for name, fn in cases:
        try:
            fn()
        except Exception as exc:
            msg = (
                str(exc)
                if isinstance(exc, harness.ScenarioFailure)
                else f"{type(exc).__name__}: {exc}"
            )
            failures.append(f"[{name}] {msg}")
    if failures:
        raise harness.ScenarioFailure(
            f"{label}: {len(failures)}/{len(cases)} subcases failed\n\n" + "\n\n".join(failures)
        )


# ---- R1: T-RTX-02 unpinned rejected refresh must NOT delete A ----
def _r1_subcase(status: int, code: str) -> None:
    home, workdir = harness.make_home()
    event_path = workdir / "auth-events.jsonl"
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        before_keys = _seed_three(fake, home)
        before_snap = pool_store.snapshot_accounts(home)
        before_snap_map = _snaps_by_key(home, before_snap)
        b_key = next(k for k in before_snap_map if k.endswith("|acct-B"))
        c_key = next(k for k in before_snap_map if k.endswith("|acct-C"))
        fake.account_status = {"acct-A": 401}
        fake.token_status = status
        fake.token_payload = {"error": code}

        env = _env(home, fake)
        env["HAX_EVENT_LOG"] = str(event_path)
        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(140, 40))
        try:
            term.wait_for("❯", timeout=10)
            _ok_turn, pane = _prompt(term, f"trigger-{code}", want_hello=False, timeout=10)
            rows, list_text = _list_codex(term)
        finally:
            term.send("C-c")
            term.close()

        problems = []
        try:
            pool_store.assert_pool_invariants(
                home,
                3,
                list_output=rows,
                expected_keys=set(before_keys),
                snapshots={b_key: before_snap_map[b_key], c_key: before_snap_map[c_key]},
            )
        except AssertionError as exc:
            problems.append(f"pool invariant violated: {exc}")
        emails_in_list = sum(1 for e, _ in PEOPLE if e in list_text)
        if emails_in_list != 3:
            problems.append(
                f"/accounts list shows {emails_in_list}/3 emails (rows={rows}):\n{list_text}"
            )
        records = (
            [json.loads(line) for line in event_path.read_text(encoding="utf-8").splitlines()]
            if event_path.exists()
            else []
        )
        if not any(
            record["event"] == "pool.auth_recover"
            and record["data"]["stage"] == "stream_recover"
            and record["data"]["outcome"] == "switched_sibling"
            and record["data"]["from_slot"] == 0
            and record["data"]["to_slot"] in {1, 2}
            for record in records
        ):
            problems.append("event log omits the rejected-refresh switch to a healthy sibling")
        combined = pane + "\n" + list_text
        if "codex is not logged in" in combined:
            problems.append(
                "blanket 'codex is not logged in' emitted while B and C are healthy in pool"
            )
        # Expected fixed behavior: explicit notice naming A and fallback to
        # healthy sibling (T-RTX-03).
        named_a = "alice@example.com" in pane or "acct-A" in pane
        if not named_a:
            problems.append(
                "no explicit per-account notice naming target alice@example.com / acct-A"
            )
        if "Hello" not in pane:
            problems.append(
                "no fallback to healthy sibling B/C (no streamed 'Hello' reply observed)"
            )

        if problems:
            raise harness.ScenarioFailure(
                f"R1 rejected refresh {status} {code}:\n"
                + "\n".join(problems)
                + f"\n--- output ---\n{pane}"
            )


def test_r1_rtx02_unpinned_rejected_refresh_retains_account() -> None:
    _run_subcases(
        "R1 (T-RTX-02 unpinned)",
        [
            ("400 invalid_grant", lambda: _r1_subcase(400, "invalid_grant")),
            ("401 refresh_token_reused", lambda: _r1_subcase(401, "refresh_token_reused")),
            (
                "403 refresh_token_invalidated",
                lambda: _r1_subcase(403, "refresh_token_invalidated"),
            ),
        ],
    )


# ---- R2: T-RTX-04 hard-pinned rejected refresh must NOT delete A nor say not logged in ----
def _r2_subcase(status: int, code: str) -> None:
    home, workdir = harness.make_home()
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        before_keys = _seed_three(fake, home)
        before_snap = pool_store.snapshot_accounts(home)
        before_snap_map = _snaps_by_key(home, before_snap)
        b_key = next(k for k in before_snap_map if k.endswith("|acct-B"))
        c_key = next(k for k in before_snap_map if k.endswith("|acct-C"))

        term = harness.Terminal(
            "", home=home, workdir=workdir, extra_env=_env(home, fake), size=(140, 40)
        )
        try:
            term.wait_for("❯", timeout=10)
            term.type("/accounts pin alice@example.com")
            term.send("Enter")
            term.wait_for("codex pinned to account", timeout=8)

            fake.account_status = {"acct-A": 401}
            fake.token_status = status
            fake.token_payload = {"error": code}
            _ok_turn, pane = _prompt(term, f"pinned-{code}", want_hello=False, timeout=10)
            rows, list_text = _list_codex(term)
            pin_pane = term.screen()
        finally:
            term.send("C-c")
            term.close()

        problems = []
        try:
            pool_store.assert_pool_invariants(
                home,
                3,
                list_output=rows,
                expected_keys=set(before_keys),
                snapshots={b_key: before_snap_map[b_key], c_key: before_snap_map[c_key]},
            )
        except AssertionError as exc:
            problems.append(f"pool invariant violated: {exc}")
        combined = pane + "\n" + list_text + "\n" + pin_pane
        if "codex is not logged in" in combined:
            problems.append(
                "blanket 'codex is not logged in' emitted on hard-pinned A while B/C exist"
            )
        if "alice@example.com" not in pane and "acct-A" not in pane:
            problems.append(
                "no explicit per-account failure naming hard-pinned A (alice@example.com)"
            )
        if "— pinned" not in pin_pane and "pinned" not in pin_pane:
            problems.append("hard pin marker missing in REPL after rejected refresh")

        if problems:
            raise harness.ScenarioFailure(
                f"R2 hard-pinned rejected refresh {status} {code}:\n"
                + "\n".join(problems)
                + f"\n--- output ---\n{pane}"
            )


def test_r2_rtx04_hard_pinned_rejected_refresh_retains_pin_and_account() -> None:
    _run_subcases(
        "R2 (T-RTX-04 hard-pinned)",
        [
            ("400 invalid_grant", lambda: _r2_subcase(400, "invalid_grant")),
            ("401 refresh_token_reused", lambda: _r2_subcase(401, "refresh_token_reused")),
            (
                "403 refresh_token_invalidated",
                lambda: _r2_subcase(403, "refresh_token_invalidated"),
            ),
        ],
    )


# ---- R3: T-RTX-05 transient token failures must never evict or mark needs_relogin ----
TRANSIENT_OVERRIDES = [
    ("403-html-waf", {"status": 403, "body": "<html><body>Cloudflare WAF challenge</body></html>"}),
    ("500-internal", {"status": 500, "body": {"error": "temporarily_unavailable"}}),
    ("socket-drop", {"drop": True}),
]


def _r3_sequence(pinned: bool) -> None:
    home, workdir = harness.make_home()
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        before_keys = _seed_three(fake, home)
        before_snap = pool_store.snapshot_accounts(home)
        _before_snap_map = _snaps_by_key(home, before_snap)

        term = harness.Terminal(
            "", home=home, workdir=workdir, extra_env=_env(home, fake), size=(140, 40)
        )
        try:
            term.wait_for("❯", timeout=10)
            if pinned:
                term.type("/accounts pin alice@example.com")
                term.send("Enter")
                term.wait_for("codex pinned to account", timeout=8)

            problems = []
            for tag, ov in TRANSIENT_OVERRIDES:
                fake.refresh_overrides.clear()
                fake.refresh_overrides.append(dict(ov))
                fake.account_status = {"acct-A": 401}
                _prompt(term, f"transient-{tag}", want_hello=False, timeout=10)
                rows, _list_text = _list_codex(term)
                try:
                    pool_store.assert_pool_invariants(
                        home,
                        3,
                        list_output=rows,
                        expected_keys=set(before_keys),
                        snapshots=before_snap,
                    )
                except AssertionError as exc:
                    problems.append(
                        f"{tag}: pool/tokens/mode changed or needs_relogin marked: {exc}"
                    )
            if problems:
                raise harness.ScenarioFailure(
                    f"R3 {'pinned' if pinned else 'unpinned'} transient guard failed:\n"
                    + "\n".join(problems)
                )
        finally:
            term.send("C-c")
            term.close()


def test_r3a_rtx05_transient_unpinned() -> None:
    _r3_sequence(pinned=False)


def test_r3b_rtx05_transient_hard_pinned() -> None:
    _r3_sequence(pinned=True)


# ---- R4: T-RTX-06 stale in-memory refresh token must never beat rotated store entry_refresh ----
def _out_of_band_refresh(fake: fake_codex.FakeCodex, rt: str) -> str:
    body = urllib.parse.urlencode(
        {"grant_type": "refresh_token", "refresh_token": rt, "client_id": CLIENT_ID}
    ).encode()
    proxy_url = urllib.parse.urlparse(fake.env["https_proxy"])
    assert proxy_url.hostname is not None
    ctx = ssl.create_default_context(cafile=fake.env["SSL_CERT_FILE"])
    conn = http.client.HTTPSConnection(proxy_url.hostname, proxy_url.port, context=ctx, timeout=10)
    conn.set_tunnel("auth.openai.com", 443)
    conn.request(
        "POST",
        "/oauth/token",
        body=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    if resp.status != 200:
        raise harness.ScenarioFailure(
            f"out-of-band rotation failed: status={resp.status} body={raw!r}"
        )
    data = json.loads(raw.decode("utf-8"))
    return data["refresh_token"]


def test_r4_rtx06_uses_locked_store_refresh_token_not_stale_memory() -> None:
    home, workdir = harness.make_home()
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        accts = [
            _account("alice@example.com", "acct-A", "rt-A-1"),
            _account("bob@example.com", "acct-B", "rt-B-1"),
        ]
        fake.stateful_tokens = True
        fake.seed_codex_pool(home, accts, active="acct-A")
        before_keys = pool_store.pool_keys(home)
        before_snap = pool_store.snapshot_accounts(home)
        before_snap_map = _snaps_by_key(home, before_snap)
        b_key = next(k for k in before_snap_map if k.endswith("|acct-B"))

        term = harness.Terminal(
            "", home=home, workdir=workdir, extra_env=_env(home, fake), size=(140, 40)
        )
        try:
            term.wait_for("❯", timeout=10)
            ok1, pane1 = _prompt(term, "first-turn-prime-session", want_hello=True, timeout=12)
            harness.expect(ok1, f"priming turn on A failed: {pane1}")

            # Out-of-band process rotates A's refresh token and writes rotated rt-A-2
            # into store alongside an access token whose exp is OLDER than session
            # memory's exp, so entry_as_fresh=0
            # and entry_differs=1 — the exact branch that wrongly picks tx->current_refresh_token.
            new_rt = _out_of_band_refresh(fake, "rt-A-1")
            p = pool_store.auth_path(home)
            data = json.loads(p.read_text(encoding="utf-8"))
            for a in data["codex"]["accounts"]:
                if a["account_id"] == "acct-A":
                    a["refresh_token"] = new_rt
                    a["access_token"] = fake_codex.jwt_for(
                        "alice@example.com", "acct-A", exp=int(time.time()) - 100
                    )
            tmp = p.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(data) + "\n", encoding="utf-8")
            os.chmod(tmp, 0o600)
            os.replace(tmp, p)

            fake.refresh_tokens_presented.clear()
            fake.account_status = {"acct-A": 401}
            term.wait_for_input()
            term.record_output()
            term.type("second-turn-after-external-rotation")
            term.send("Enter")
            out2 = b""
            try:
                out2 = term.wait_output(b"login expired", timeout=30)
                ok2 = True
            except Exception:
                ok2 = False
            time.sleep(0.8)
            pane2 = term.screen()
        finally:
            term.send("C-c")
            term.close()

        presented = list(fake.refresh_tokens_presented)
        problems = []
        try:
            pool_store.assert_pool_invariants(
                home,
                2,
                expected_keys=set(before_keys),
                snapshots={b_key: before_snap_map[b_key]},
            )
        except AssertionError as exc:
            problems.append(f"pool invariant violated: {exc}")
        if "rt-A-1" in presented:
            problems.append(
                "HAX presented STALE in-memory refresh token 'rt-A-1' instead of store token"
            )
        if new_rt not in presented:
            problems.append(
                f"HAX never presented rotated store refresh token {new_rt!r}; "
                f"presented={presented!r}"
            )
        if "refresh_token_reused" in pane2:
            problems.append("session hit 'refresh_token_reused' by replaying superseded token")
        if "switched to account" in pane2:
            problems.append(
                "turn 2 failed over to a sibling account despite the no-failover-on-401 policy"
            )
        if b"Hello" in out2:
            problems.append(
                "turn 2 unexpectedly produced an assistant reply "
                "(sibling failover) instead of ending in 401"
            )
        if not ok2:
            problems.append(
                "second turn did not settle on 'login expired' error after the 401 "
                f"(refresh_events={fake.refresh_events!r}):\n{pane2[-1200:]}"
            )

        if problems:
            raise harness.ScenarioFailure("R4 (T-RTX-06):\n" + "\n".join(problems))


# ---- hax-hlj.17: real refresh returning non-empty id_token without email claim ----
def _missing_email_id_token(acct_id: str) -> str:
    import base64

    def b64(obj: dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    payload = {
        "sub": f"sub-{acct_id}",
        "exp": int(time.time()) + 3600,
        "https://api.openai.com/auth": {"chatgpt_account_id": acct_id},
    }
    return f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(payload)}.sig"


def _jwt_claims(jwt: str) -> dict[str, Any]:
    import base64

    part = jwt.split(".")[1]
    part += "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part))


def test_hax17_missing_email_id_token_refresh_preserves_key_active_and_pin() -> None:
    sub_failures: list[str] = []
    for pinned in (False, True):
        home, workdir = harness.make_home()
        tag = "hard-pinned" if pinned else "unpinned"
        try:
            with fake_codex.FakeCodex(home, mode="ok") as fake:
                now = int(time.time())
                accts = [
                    {
                        "account_id": "acct-A",
                        "access_token": fake_codex.jwt_for(PEOPLE[0][0], "acct-A", exp=now - 120),
                        "refresh_token": "rt-A-1",
                        "id_token": fake_codex.jwt_for(PEOPLE[0][0], "acct-A", exp=now + 3600),
                    },
                    _account(PEOPLE[1][0], PEOPLE[1][1], "rt-B-1"),
                    _account(PEOPLE[2][0], PEOPLE[2][1], "rt-C-1"),
                ]
                fake.stateful_tokens = True
                fake.seed_codex_pool(home, accts, active="acct-A")
                before_keys = pool_store.pool_keys(home)
                snaps = {k: pool_store.accounts(home)[i] for i, k in enumerate(before_keys)}
                a_key = next(k for k in before_keys if k.endswith("|acct-A"))

                new_at = fake_codex.jwt_for(PEOPLE[0][0], "acct-A", exp=now + 7200)
                new_rt = "rt-A-rotated-noemail"
                fake.stateful_tokens = False
                fake.refresh_overrides.append(
                    {
                        "status": 200,
                        "body": {
                            "access_token": new_at,
                            "refresh_token": new_rt,
                            "id_token": _missing_email_id_token("acct-A"),
                        },
                    }
                )

                term = harness.Terminal(
                    "", home=home, workdir=workdir, extra_env=_env(home, fake), size=(140, 40)
                )
                try:
                    term.wait_for("❯", timeout=10)
                    if pinned:
                        term.type("/accounts pin alice@example.com")
                        term.send("Enter")
                        term.wait_for("codex pinned to account", timeout=8)
                    _ok, pane = _prompt(term, f"hax17-{tag}-refresh", want_hello=True, timeout=12)
                    rows, list_text = _list_codex(term)
                finally:
                    term.send("C-c")
                    term.close()

                problems: list[str] = []
                b_key = next(k for k in before_keys if k.endswith("|acct-B"))
                c_key = next(k for k in before_keys if k.endswith("|acct-C"))
                try:
                    pool_store.assert_pool_invariants(
                        home,
                        3,
                        list_output=rows,
                        expected_keys=set(before_keys),
                        snapshots={b_key: snaps[b_key], c_key: snaps[c_key]},
                    )
                except AssertionError as exc:
                    problems.append(f"pool invariant failed: {exc}")

                codex_store = pool_store.read_auth(home).get("codex", {})
                if codex_store.get("active_account_id") != a_key:
                    problems.append(
                        f"active_account_id {codex_store.get('active_account_id')!r} "
                        f"!= A key {a_key!r}"
                    )
                cur_keys = pool_store.pool_keys(home)
                if a_key not in cur_keys:
                    problems.append(
                        f"A canonical pool key {a_key!r} re-keyed; current keys={cur_keys!r}"
                    )
                a_dict = next(
                    (
                        x
                        for x in pool_store.accounts(home)
                        if (
                            x.get("id_token")
                            and _jwt_claims(x["id_token"]).get("email") == PEOPLE[0][0]
                        )
                        or x.get("refresh_token") == new_rt
                    ),
                    None,
                )
                if a_dict is None:
                    problems.append("refreshed account A entry not found in store")
                else:
                    if _jwt_claims(a_dict["id_token"]).get("email") != PEOPLE[0][0]:
                        problems.append(
                            f"A id_token lost email claim: {_jwt_claims(a_dict['id_token'])}"
                        )
                    if a_dict.get("refresh_token") != new_rt:
                        problems.append(
                            f"A refresh_token not updated by refresh: "
                            f"{a_dict.get('refresh_token')!r} != {new_rt!r}"
                        )
                    if a_dict.get("access_token") != new_at:
                        problems.append("A access_token not updated by refresh")
                    if a_dict.get("needs_relogin"):
                        problems.append("A marked needs_relogin after valid 200 refresh")
                combined = (pane + "\n" + list_text).lower()
                if "codex is not logged in" in combined:
                    problems.append("blanket 'codex is not logged in' printed during .17 refresh")
                if pinned and "pinned" not in list_text.lower():
                    problems.append(f"hard pin lost during .17 refresh:\n{list_text}")

                if problems:
                    sub_failures.append(f"[{tag}] " + "\n".join(problems))
        except Exception as exc:
            sub_failures.append(f"[{tag}] exception: {type(exc).__name__}: {exc}")

    if sub_failures:
        raise harness.ScenarioFailure(
            "hax-hlj.17 refresh missing-email id_token:\n\n" + "\n\n".join(sub_failures)
        )


harness.main(globals())
