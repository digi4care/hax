#!/usr/bin/env python3
"""Cross-layer binary-visible pool contracts (tool-turn RR cadence, Codex D3 session resume
matrix, hard-pin non-persistence across restart, active-only /logout revocation & promotion,
/usage active-serving targeting, and multi-process auth.json consistency).

All traffic stays on loopback FakeVendors / FakeCodex (TLS + CONNECT proxy for pinned hosts),
with scratch HOME/XDG_STATE_HOME/XDG_CONFIG_HOME per scenario. Companion scenarios registered in
tests/meson.build under test name 'pool_cross_layer'.

Intentionally not duplicated here (already asserted elsewhere, verified by reading source):
  - Pure `agent_loop_run` continued hook unit behavior (covered at unit level; here binary-only).
  - Default-path `/v1` + `test-model` RR tool-turn hold & hard-pin override:
    test_cross_vendor_pools.py::test_round_robin_tool_subrequests_and_hard_pin.
  - Custom STORE pool hard-pin-only-in-memory across restart:
    test_cross_vendor_pools.py::test_store_pool_lifecycle_and_transactions (step 7). Codex pin
    restart is NOT covered there, so covered below for Codex.
  - Existing Codex D3 coverage:
    - test_codex_failover.py::test_resumed_session_keeps_account_on_retryable_failure
    - test_codex_failover.py::test_resumed_second_starts_preferred
    - test_codex_failover.py::test_resume_unavailable_startup_exits_1 (exit 1 + substring only,
      no recovery / store-byte identity / -c coverage)
    - test_codex_failover.py::test_interactive_resume_abort_keeps_session_and_live_binding
    - test_cross_vendor_pools.py::test_store_resume_preferred_binding_and_hard_pin_quota_behavior
    - test_repl_resume.py only has test_shows_recorded_limit (context limit label,
      zero account cases).
  - Bare `/logout` via picker removing only active account + revoked flag on FakeCodex:
    test_cross_vendor_pools.py::test_codex_bare_logout_removes_only_active_pool_account. Direct
    `/logout codex` dispatch, exact revoke request count/body (B & C NOT revoked),
    non-codex sentinel
    preservation, exact promoted active_account_id, and live session using promoted B are not
    covered there.
  - `/usage` label formatting on single-account pool:
    test_codex_failover.py::test_usage_labels_codex_account and test_usage_falls_back_to_account_id.
    Failover serving account != store active_account_id and needs_relogin account error are missing.
  - `/accounts` on no-pool (`mock`) route route-specific message, zero OAuth traffic and Codex store
    sentinel untouched: test_codex_pool_add_routing.py::test_r6_none_add_and_verbs_on_mock_route
    (and custom poolless / api-key-env-only variants via the same `_run_none_route` harness).
"""

from __future__ import annotations

import copy
import json
import re
import stat
import subprocess
import time
from pathlib import Path
from typing import Any

import fake_codex
import fake_vendors
import harness
import pool_store

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

QUOTA_MARKER = "workspace_owner_usage_limit_reached"


def _plain(raw: bytes | str) -> str:
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    return ANSI_RE.sub("", text).replace("\r", "")


def _check(cond: object, desc: str, ctx: object = "") -> None:
    if cond:
        return
    details = str(ctx) if ctx != "" else ""
    raise harness.ScenarioFailure(desc, details)


def _close_term(term: harness.Terminal | None) -> None:
    if term is None:
        return
    try:
        term.send("C-d")
        time.sleep(0.15)
    except Exception:
        pass
    try:
        term.close()
    except Exception:
        pass


def _run_slash(term: harness.Terminal, cmd: str, expect: str, timeout: float = 12.0) -> str:
    term.record_output()
    term.type(cmd)
    term.send("Enter")
    raw = term.wait_output(expect.encode(), timeout=timeout)
    time.sleep(0.25)
    return _plain(raw)


def _prompt(term: harness.Terminal, text: str, reply: str = "Hello") -> str:
    term.record_output()
    term.type(text)
    term.send("Enter")
    raw = term.wait_output(reply.encode(), timeout=20)
    time.sleep(0.3)
    return _plain(raw)


def _post_requests(fv: fake_vendors.FakeVendors, start: int = 0) -> list[dict[str, Any]]:
    return [r for r in fv.requests[start:] if r.get("method") == "POST"]


def _wait_posts(
    fv: fake_vendors.FakeVendors, start: int, count: int, timeout: float = 10.0
) -> list[dict[str, Any]]:
    """Bounded state polling for exact expected round-trip count on FakeVendors."""
    deadline = time.monotonic() + timeout
    posts = _post_requests(fv, start)
    while len(posts) < count and time.monotonic() < deadline:
        time.sleep(0.05)
        posts = _post_requests(fv, start)
    time.sleep(0.2)
    return _post_requests(fv, start)


def _pool_key(email: str, account_id: str) -> str:
    return f"{len(email.encode('utf-8'))}:{email}|{account_id}"


def _codex_row(email: str, account_id: str, rt: str, exp: int | None = None) -> dict[str, str]:
    kwargs = {} if exp is None else {"exp": exp}
    tok = fake_codex.jwt_for(email, account_id, **kwargs)
    idt = fake_codex.jwt_for(email, account_id, **kwargs)
    return {
        "account_id": account_id,
        "email": email,
        "access_token": tok,
        "refresh_token": rt,
        "id_token": idt,
    }


def _codex_env(
    home: Path, fake: fake_codex.FakeCodex, extra: dict[str, str] | None = None
) -> dict[str, str]:
    env = harness.hermetic_env(home)
    env.update(fake.env)
    env["XDG_STATE_HOME"] = str(home / "state")
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    if extra:
        env.update(extra)
    return env


def _run_hax(
    home: Path,
    workdir: Path,
    fake: fake_codex.FakeCodex,
    args: list[str],
    extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(harness.hax_binary()), *args],
        cwd=workdir,
        env=_codex_env(home, fake, extra),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )


def _codex_chat_posts(fake: fake_codex.FakeCodex) -> list[dict[str, Any]]:
    return [
        r
        for r in fake.requests
        if r.get("method") == "POST"
        and str(r.get("path", "")).startswith("/backend-api/codex/responses")
    ]


def _session_files(home: Path) -> list[Path]:
    return sorted((home / "state").rglob("*.jsonl"))


def _read_session_records(path: Path) -> list[dict[str, Any]]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _set_session_saved_account(path: Path, account: str) -> None:
    recs = _read_session_records(path)
    _check(
        bool(recs) and recs[0].get("type") == "session", "real session header present", str(path)
    )
    recs[0]["account"] = account
    for rec in recs:
        if rec.get("type") == "selection":
            rec["account"] = account
    path.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")


def _last_recorded_account(path: Path) -> Any:
    recs = _read_session_records(path)
    value = recs[0].get("account") if recs else None
    for rec in recs:
        if rec.get("type") == "selection" and "account" in rec:
            value = rec["account"]
    return value


# 1. Non-pinned custom route: non-default path prefix + non-default model +
# multi-step tool RR cadence.
def test_custom_route_nondefault_path_tool_rr() -> None:
    home, workdir = harness.make_home()
    (workdir / "README.md").write_text("loopback tool fixture\n", encoding="utf-8")
    labels = {"k-rr-1": "rr-k1", "k-rr-2": "rr-k2", "k-rr-3": "rr-k3"}
    with fake_vendors.FakeVendors(
        routes={
            "foo": {
                "dialect": "openai-completions",
                "models": ["my-custom-model-v2"],
                "prefix": "/custom/prefix/v1",
            }
        },
        key_labels=labels,
    ) as fv:
        reply_for_label = {lbl: f"tool-finished-{lbl}" for lbl in labels.values()}
        for k, lbl in labels.items():
            fv.register_key(k, lbl)
            fv.set_scenario(k, [{"type": "tool"}, {"type": "ok", "text": reply_for_label[lbl]}])
        cfg = {
            "model": "my-custom-model-v2",
            "providers": {
                "foo": {
                    "base_url": fv.base_url_for("foo", ""),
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
            "HAX_PROVIDER": "foo",
            "HAX_MODEL": "my-custom-model-v2",
            "HAX_NO_SESSION": "1",
            "RR_K1": "k-rr-1",
            "RR_K2": "k-rr-2",
            "RR_K3": "k-rr-3",
        }
        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(180, 50))
        try:
            term.wait_for("❯", timeout=15)
            turn_labels: list[str] = []
            header_fingerprints: set[tuple[str, tuple[bool, str]]] = set()
            expected_order = ["rr-k1", "rr-k2", "rr-k3"]
            for turn, exp_lbl in zip((1, 2, 3), expected_order):
                start = len(fv.requests)
                term.record_output()
                term.type(f"custom rr turn {turn}")
                term.send("Enter")
                term.wait_output(reply_for_label[exp_lbl].encode(), timeout=15)
                posts = _wait_posts(fv, start, 2)
                _check(
                    len(posts) >= 2,
                    f"turn {turn} made initial + tool continuation POSTs",
                    str(len(posts)),
                )
                lbls = {p["bearer_label"] for p in posts}
                _check(
                    len(lbls) == 1,
                    f"turn {turn} holds ONE Bearer key across subrequests: {lbls}",
                    str(posts),
                )
                _check(
                    all(p["model"] == "my-custom-model-v2" for p in posts),
                    "model ID my-custom-model-v2 constant on every round-trip",
                    str([p["model"] for p in posts]),
                )
                _check(
                    all(p["path"] == "/custom/prefix/v1/chat/completions" for p in posts),
                    "custom non-default endpoint path constant on every POST",
                    str([p["path"] for p in posts]),
                )
                for p in posts:
                    ct = str(p["headers"].get("content-type", ""))
                    header_fingerprints.add(
                        (ct, ("chatgpt-account-id" in p["headers"], p["route_id"]))
                    )
                turn_labels.append(next(iter(lbls)))
            _check(
                turn_labels == ["rr-k1", "rr-k2", "rr-k3"],
                f"turns advance K1 -> K2 -> K3 (got {turn_labels})",
                str(turn_labels),
            )
            fp_vals = next(iter(header_fingerprints))
            _check(
                len(header_fingerprints) == 1 and fp_vals[0] != "" and fp_vals[1][1] == "foo",
                "wire headers content-type and non-codex header shape identical across turns",
                str(header_fingerprints),
            )
        finally:
            _close_term(term)


# 1b. Failover-mid-tool-turn on allow-listed custom route: once switched K1 -> K2, remaining turn 1
# round-trips stay on K2 and turn 2 steps from K2 (K3) per D-CURSOR.
def test_custom_route_failover_mid_tool_turn_cursor() -> None:
    home, workdir = harness.make_home()
    (workdir / "README.md").write_text("loopback tool fixture\n", encoding="utf-8")
    labels = {"k-rr-1": "rr-k1", "k-rr-2": "rr-k2", "k-rr-3": "rr-k3"}
    with fake_vendors.FakeVendors(
        routes={
            "foo": {
                "dialect": "openai-completions",
                "models": ["my-custom-model-v2"],
                "prefix": "/custom/prefix/v1",
            }
        },
        key_labels=labels,
    ) as fv:
        for k, lbl in labels.items():
            fv.register_key(k, lbl)
        fv.set_scenario(
            "k-rr-1",
            [{"type": "header-quota-429", "header": "x-quota-limit", "marker": "user-limit"}],
        )
        fv.set_scenario("k-rr-2", [{"type": "tool"}, {"type": "ok", "text": "failover-t1-done"}])
        fv.set_scenario("k-rr-3", [{"type": "tool"}, {"type": "ok", "text": "failover-t2-done"}])
        cfg = {
            "model": "my-custom-model-v2",
            "http": {"max_retries": 0},
            "providers": {
                "foo": {
                    "base_url": fv.base_url_for("foo", ""),
                    "api": "openai-completions",
                    "api_key_pool_env": "RR_K1,RR_K2,RR_K3",
                    "accounts": {
                        "strategy": "round-robin",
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
            "HAX_PROVIDER": "foo",
            "HAX_MODEL": "my-custom-model-v2",
            "HAX_NO_SESSION": "1",
            "RR_K1": "k-rr-1",
            "RR_K2": "k-rr-2",
            "RR_K3": "k-rr-3",
        }
        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(180, 50))
        try:
            term.wait_for("❯", timeout=15)
            start1 = len(fv.requests)
            term.record_output()
            term.type("failover mid tool turn 1")
            term.send("Enter")
            raw1 = term.wait_output(b"failover-t1-done", timeout=15)
            time.sleep(0.2)
            out1 = _plain(raw1)
            posts1 = _wait_posts(fv, start1, 3)
            _check(
                len(posts1) >= 3,
                f"turn 1 had K1 attempt + K2 initial + tool continuation: {len(posts1)}",
                str(posts1),
            )
            _check(
                posts1[0]["bearer_label"] == "rr-k1",
                "turn 1 starts on K1",
                str(posts1[0]["bearer_label"]),
            )
            k2_posts = [p for p in posts1 if p["bearer_label"] == "rr-k2"]
            _check(
                len(k2_posts) >= 2,
                f"at least 2 round-trips served by K2 after failover: {len(k2_posts)}",
                str(posts1),
            )
            _check(
                posts1[-1]["bearer_label"] == "rr-k2",
                "final tool continuation of turn 1 stays on K2 (no bounce back to K1)",
                str([p["bearer_label"] for p in posts1]),
            )
            after_k1 = posts1[1:]
            _check(
                all(p["bearer_label"] == "rr-k2" for p in after_k1),
                "every post-failover round-trip of turn 1 is on K2",
                str([p["bearer_label"] for p in after_k1]),
            )
            _check(
                "switched to account RR_K2" in out1, "switch notice names promoted key RR_K2", out1
            )
            _check(
                all(
                    p["path"] == "/custom/prefix/v1/chat/completions"
                    and p["model"] == "my-custom-model-v2"
                    for p in posts1
                ),
                "path and model unchanged across mid-turn failover",
                str([(p["path"], p["model"]) for p in posts1]),
            )

            start2 = len(fv.requests)
            term.record_output()
            term.type("failover cursor turn 2")
            term.send("Enter")
            term.wait_output(b"failover-t2-done", timeout=15)
            posts2 = _wait_posts(fv, start2, 2)
            _check(
                len(posts2) >= 2, "turn 2 also makes tool subrequest round-trips", str(len(posts2))
            )
            _check(
                all(p["bearer_label"] == "rr-k3" for p in posts2),
                f"turn 2 steps from K2 cursor to K3 and holds K3 across tool loop: "
                f"{[p['bearer_label'] for p in posts2]}",
                str(posts2),
            )
        finally:
            _close_term(term)


# 2a. Legacy bare account_id: unique match (C, account_id "W2") vs multi-match
# ("W" shared by A & B).
def test_codex_resume_legacy_bare_account_id_unique_and_shared() -> None:
    home, workdir = harness.make_home()
    workdir_c = home / "work-continue"
    workdir_c.mkdir()
    a = _codex_row("a@example.com", "W", "rt-A-ws")
    b = _codex_row("b@example.com", "W", "rt-B-ws")
    c = _codex_row("c@example.com", "W2", "rt-C-uniq")
    key_a = _pool_key("a@example.com", "W")
    key_c = _pool_key("c@example.com", "W2")

    with fake_codex.FakeCodex(home, mode="ok") as fake:
        fake.seed_codex_pool(home, [a, b, c], active=key_a)
        # Build two real sessions on C and store default A respectively.
        store = pool_store.read_auth(home)
        store["codex"]["active_account_id"] = key_c
        pool_store.write_auth(home, store)
        r1 = _run_hax(
            home,
            workdir,
            fake,
            ["-p", "seed unique session", "--provider=codex"],
            {"HAX_NO_SESSION": "0"},
        )
        harness.expect(r1.returncode == 0, "seed session 1 exits 0", harness.Result(r1, workdir))

        store = pool_store.read_auth(home)
        store["codex"]["active_account_id"] = key_a
        pool_store.write_auth(home, store)
        r2 = _run_hax(
            home,
            workdir,
            fake,
            ["-p", "seed shared session", "--provider=codex"],
            {"HAX_NO_SESSION": "0"},
        )
        harness.expect(r2.returncode == 0, "seed session 2 exits 0", harness.Result(r2, workdir))

        rc = _run_hax(
            home,
            workdir_c,
            fake,
            ["-p", "seed continue session", "--provider=codex"],
            {"HAX_NO_SESSION": "0"},
        )
        harness.expect(
            rc.returncode == 0, "seed session in workdir_c exits 0", harness.Result(rc, workdir_c)
        )

        files_main = _session_files(home)
        # Resolve the two sessions in workdir by their recorded user message.
        s1_path = next(
            p for p in files_main if "seed unique session" in p.read_text(encoding="utf-8")
        )
        s2_candidates = [p for p in files_main if p != s1_path and p.parent == s1_path.parent]
        _check(
            len(s2_candidates) == 1, "exactly two session files in main workdir", str(files_main)
        )
        s2_path = s2_candidates[0]
        s1_id = _read_session_records(s1_path)[0]["id"]
        s2_id = _read_session_records(s2_path)[0]["id"]

        # Unique legacy bare account_id "W2" -> C, zero mismatch notice.
        _set_session_saved_account(s1_path, "W2")
        store_bytes_before = (home / "state" / "hax" / "auth.json").read_bytes()
        fake.requests.clear()
        ru = _run_hax(
            home,
            workdir,
            fake,
            ["--resume=" + s1_id, "-p", "resume unique bare", "--provider=codex"],
            {"HAX_NO_SESSION": "0"},
        )
        _check(ru.returncode == 0, "unique bare account_id resume exits 0", ru.stderr)
        posts_u = _codex_chat_posts(fake)
        _check(len(posts_u) >= 1, "unique bare resume sent chat requests", fake.requests)
        _check(
            all(p["authorization"] == f"Bearer {c['access_token']}" for p in posts_u),
            "unique bare account_id W2 resumed on C's access token",
            [p["authorization"] for p in posts_u],
        )
        _check(
            all(p["account"] == "W2" for p in posts_u), "chatgpt-account-id header is W2", posts_u
        )
        comb_u = ru.stdout + ru.stderr
        _check(
            "session account unavailable" not in comb_u,
            "no disambiguation notice for uniquely matching legacy account_id",
            comb_u,
        )
        _check(
            (home / "state" / "hax" / "auth.json").read_bytes() == store_bytes_before,
            "store auth.json byte-unchanged by preferred resume",
        )

        # Multi-match legacy bare account_id "W" shared by A & B -> store default A with ONE notice.
        # Use -c in isolated workdir_c to cover -c flag with legacy bare multi-match too.
        files_c = [p for p in _session_files(home) if p.parent != s1_path.parent]
        _check(len(files_c) == 1, "one session in workdir_c", str(files_c))
        sc_path = files_c[0]
        _set_session_saved_account(sc_path, "W")
        fake.requests.clear()
        rm = _run_hax(
            home,
            workdir_c,
            fake,
            ["-c", "-p", "resume shared bare via continue", "--provider=codex"],
            {"HAX_NO_SESSION": "0"},
        )
        _check(rm.returncode == 0, "shared bare -c resume exits 0", rm.stderr)
        posts_m = _codex_chat_posts(fake)
        _check(len(posts_m) >= 1, "shared bare resume sent chat requests", fake.requests)
        _check(
            all(p["authorization"] == f"Bearer {a['access_token']}" for p in posts_m),
            "multi-match bare W resumes on store default A token (not B)",
            [p["authorization"] for p in posts_m],
        )
        expected_notice = (
            "codex: session account unavailable — multiple accounts match W; using a@example.com"
        )
        comb_m = _plain(rm.stdout + rm.stderr)
        _check(
            comb_m.count(expected_notice) == 1,
            f"exact disambiguation notice appears exactly once "
            f"(count={comb_m.count(expected_notice)})",
            comb_m,
        )
        _check(
            pool_store.active_account_id(home, "codex") == key_a,
            "store active_account_id stays A after multi-match fallback",
        )
        # Also exercise --resume=<id2> multi-match on session 2 in main workdir.
        _set_session_saved_account(s2_path, "W")
        fake.requests.clear()
        rm2 = _run_hax(
            home,
            workdir,
            fake,
            ["--resume=" + s2_id, "-p", "resume shared bare via resume id", "--provider=codex"],
            {"HAX_NO_SESSION": "0"},
        )
        _check(rm2.returncode == 0, "shared bare --resume=<id> exits 0", rm2.stderr)
        _check(
            all(
                p["authorization"] == f"Bearer {a['access_token']}" for p in _codex_chat_posts(fake)
            ),
            "--resume=<id> multi-match also serves on A token",
            [p["authorization"] for p in _codex_chat_posts(fake)],
        )
        _check(
            _plain(rm2.stdout + rm2.stderr).count(expected_notice) == 1,
            "--resume=<id> emits exact multi-match notice once",
            _plain(rm2.stdout + rm2.stderr),
        )


# 2b. D3 MISSING: saved composite pool key not in pool -> fallback per D3, ONE
# exact mismatch notice,
# next session write records fallback account in selection while NOT hard-pinning fallback and
# leaving store auth.json byte-unchanged.
def test_codex_resume_missing_account_fallback_recorded_unpinned() -> None:
    home, workdir = harness.make_home()
    a = _codex_row("a@example.com", "WA-1", "rt-MA")
    b = _codex_row("b@example.com", "WB-2", "rt-MB")
    c = _codex_row("c@example.com", "WC-3", "rt-MC")
    key_a = _pool_key("a@example.com", "WA-1")
    key_b = _pool_key("b@example.com", "WB-2")
    gone_key = _pool_key("gone@example.com", "W-gone")

    with fake_codex.FakeCodex(home, mode="ok") as fake:
        fake.seed_codex_pool(home, [a, b, c], active=key_a)
        # Seed session originally bound to B.
        store = pool_store.read_auth(home)
        store["codex"]["active_account_id"] = key_b
        pool_store.write_auth(home, store)
        r = _run_hax(
            home,
            workdir,
            fake,
            ["-p", "seed missing target session", "--provider=codex"],
            {"HAX_NO_SESSION": "0"},
        )
        harness.expect(r.returncode == 0, "seed session exits 0", harness.Result(r, workdir))
        store["codex"]["active_account_id"] = key_a
        pool_store.write_auth(home, store)

        files = _session_files(home)
        _check(len(files) == 1, "one session file recorded", str(files))
        sfile = files[0]
        sid = _read_session_records(sfile)[0]["id"]
        _set_session_saved_account(sfile, gone_key)

        store_path = home / "state" / "hax" / "auth.json"
        store_before = store_path.read_bytes()
        fake.requests.clear()
        res = _run_hax(
            home,
            workdir,
            fake,
            ["--resume=" + sid, "-p", "resume missing account fallback", "--provider=codex"],
            {"HAX_NO_SESSION": "0"},
        )
        _check(res.returncode == 0, "missing account resume falls back and exits 0", res.stderr)
        posts = _codex_chat_posts(fake)
        _check(len(posts) >= 1, "fallback resume sent chat posts", fake.requests)
        _check(
            all(
                p["authorization"] == f"Bearer {a['access_token']}" and p["account"] == "WA-1"
                for p in posts
            ),
            "fallback resume serves on store default A (WA-1), never missing key",
            [(p["authorization"], p["account"]) for p in posts],
        )
        expected_notice = "codex: session account unavailable — using a@example.com"
        comb = _plain(res.stdout + res.stderr)
        _check(
            comb.count(expected_notice) == 1,
            f"exact MISSING notice emitted once (count={comb.count(expected_notice)})",
            comb,
        )
        _check(
            store_path.read_bytes() == store_before,
            "auth.json byte-unchanged by D3 MISSING fallback",
        )
        recorded_after = _last_recorded_account(sfile)
        _check(
            recorded_after in (key_a, "WA-1"),
            f"next session write records fallback account in selection (got {recorded_after!r})",
            str(_read_session_records(sfile)[-3:]),
        )
        _check(
            recorded_after != gone_key,
            "session no longer records missing account",
            str(recorded_after),
        )

        # Binary proof fallback binding is NOT hard-pinned: interactive resume of
        # the updated session
        # followed by /accounts list shows no `pinned` marker.
        term = harness.Terminal(
            "",
            ["--resume=" + sid],
            home=home,
            workdir=workdir,
            extra_env=_codex_env(home, fake, {"HAX_NO_SESSION": "0", "HAX_MOCK_SCRIPT": ""}),
            size=(180, 50),
        )
        try:
            term.wait_for("❯", timeout=15)
            lines, _scr = _run_slash_lines(term, "/accounts list", "WA-1")
            _check(
                all("pinned" not in ln for ln in lines),
                "resumed fallback session has no hard-pin marker in /accounts list",
                str(lines),
            )
        finally:
            _close_term(term)


def _run_slash_lines(term: harness.Terminal, cmd: str, expect: str) -> tuple[list[str], str]:
    term.record_output()
    term.type(cmd)
    term.send("Enter")
    raw = term.wait_output(expect.encode(), timeout=12)
    time.sleep(0.3)
    text = _plain(raw)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return lines, term.screen()


# 2c. D3 TEMP_UNAVAILABLE: exact full error, NO fallback adopted, session & store untouched, and
# after FakeCodex recovers a later -c resume starts on ORIGINAL saved B
# (Bearer == refreshed B token).
def test_codex_resume_temp_unavailable_fail_closed_and_recovers() -> None:
    home, workdir = harness.make_home()
    a = _codex_row("a@example.com", "W-A", "rt-TA")
    c = _codex_row("c@example.com", "W-C", "rt-TC")
    key_a = _pool_key("a@example.com", "W-A")
    key_b = _pool_key("b@example.com", "W-B")

    with fake_codex.FakeCodex(home, mode="ok") as fake:
        # Seed pool with non-expired B first so seeding session works cleanly.
        b_fresh = _codex_row("b@example.com", "W-B", "rt-TB")
        fake.seed_codex_pool(home, [a, b_fresh, c], active=key_a)
        store = pool_store.read_auth(home)
        store["codex"]["active_account_id"] = key_b
        pool_store.write_auth(home, store)
        r = _run_hax(
            home,
            workdir,
            fake,
            ["-p", "seed temp unavailable session", "--provider=codex"],
            {"HAX_NO_SESSION": "0"},
        )
        harness.expect(r.returncode == 0, "seed session on B exits 0", harness.Result(r, workdir))

        store_path = home / "state" / "hax" / "auth.json"
        store = pool_store.read_auth(home)
        store["codex"]["active_account_id"] = key_a
        for row in store["codex"]["accounts"]:
            if row["account_id"] == "W-B":
                row["access_token"] = fake_codex.jwt_for("b@example.com", "W-B", exp=1000)
        pool_store.write_auth(home, store)

        files = _session_files(home)
        _check(len(files) == 1, "one session recorded for temp-unavailable test", str(files))
        sfile = files[0]
        sid = _read_session_records(sfile)[0]["id"]
        _check(
            _read_session_records(sfile)[0].get("account") == key_b,
            "session saved account is B composite key",
        )
        session_before = sfile.read_bytes()
        store_before = store_path.read_bytes()

        fake.token_status = 500
        fake.token_payload = {"error": "internal_error"}
        fake.requests.clear()

        exact_err = (
            f"cannot resume saved account {key_b}: temporarily unavailable — retry resume later"
        )

        # Interactive startup --resume=<id> path fails closed on stderr.
        r_int = _run_hax(
            home,
            workdir,
            fake,
            ["--resume=" + sid, "--provider=codex"],
            {"HAX_NO_SESSION": "0"},
        )
        _check(
            r_int.returncode == 1,
            "interactive --resume exits 1 on TEMP_UNAVAILABLE",
            (r_int.returncode, r_int.stderr),
        )
        comb_int = _plain(r_int.stdout + r_int.stderr)
        _check(
            comb_int.count(exact_err) == 1,
            "exact TEMP_UNAVAILABLE error string on stderr once",
            comb_int,
        )
        _check(
            "switched to account" not in comb_int and "session account unavailable" not in comb_int,
            "no fallback or switch notice emitted",
            comb_int,
        )

        # Oneshot -c path also fails closed with exact error and zero chat requests.
        r_c = _run_hax(
            home,
            workdir,
            fake,
            ["-c", "-p", "must not run while down", "--provider=codex"],
            {"HAX_NO_SESSION": "0"},
        )
        _check(
            r_c.returncode == 1,
            "oneshot -c exits 1 on TEMP_UNAVAILABLE",
            (r_c.returncode, r_c.stderr),
        )
        comb_c = _plain(r_c.stdout + r_c.stderr)
        _check(
            comb_c.count(exact_err) == 1,
            "exact TEMP_UNAVAILABLE error string on -c stderr once",
            comb_c,
        )
        _check(
            len(_codex_chat_posts(fake)) == 0,
            "ZERO chat requests sent on A, B, or C during outage",
            _codex_chat_posts(fake),
        )
        _check(
            sfile.read_bytes() == session_before, "session JSONL untouched after fail-closed resume"
        )
        _check(
            store_path.read_bytes() == store_before,
            "auth.json byte-unchanged by transient failure (no needs_relogin)",
        )

        # Recovery: token endpoint returns 200 with a fresh non-expired B access token.
        b_new_tok = fake_codex.jwt_for("b@example.com", "W-B", exp=int(time.time()) + 3600)
        fake.token_status = 200
        fake.token_payload = {
            "access_token": b_new_tok,
            "id_token": fake_codex.jwt_for("b@example.com", "W-B", exp=int(time.time()) + 3600),
            "refresh_token": "rt-TB-rotated",
            "token_type": "Bearer",
        }
        fake.requests.clear()
        rec = _run_hax(
            home,
            workdir,
            fake,
            ["-c", "-p", "resume after recovery", "--provider=codex"],
            {"HAX_NO_SESSION": "0"},
        )
        _check(rec.returncode == 0, "later -c resume succeeds after recovery", rec.stderr)
        posts_rec = _codex_chat_posts(fake)
        _check(len(posts_rec) >= 1, "recovered resume sent chat requests", fake.requests)
        _check(
            posts_rec[0]["authorization"] == f"Bearer {b_new_tok}"
            and posts_rec[0]["account"] == "W-B",
            f"recovered resume starts on ORIGINAL saved B with refreshed token, "
            f"not store default A: {posts_rec[0]}",
            posts_rec[0],
        )
        _check(
            pool_store.active_account_id(home, "codex") == key_a,
            "store active_account_id still A (original default untouched)",
        )


# 3. Codex /accounts pin hard pin does NOT survive process restart (store
# active_account_id stays A).
def test_codex_hard_pin_not_restored_on_restart() -> None:
    home, workdir = harness.make_home()
    a = _codex_row("a@example.com", "W-A", "rt-PA")
    b = _codex_row("b@example.com", "W-B", "rt-PB")
    key_a = _pool_key("a@example.com", "W-A")

    with fake_codex.FakeCodex(home, mode="ok") as fake:
        fake.seed_codex_pool(home, [a, b], active=key_a)
        env = _codex_env(home, fake, {"HAX_NO_SESSION": "1", "HAX_MOCK_SCRIPT": ""})

        term1 = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(180, 50))
        try:
            term1.wait_for("❯", timeout=15)
            _run_slash(term1, "/accounts pin b@example.com", "pinned to account")
            out_list1 = _run_slash(term1, "/accounts list", "W-B")
            _check(
                "pinned" in out_list1, "REPL 1 shows pinned marker after /accounts pin", out_list1
            )
            fake.requests.clear()
            _prompt(term1, "pinned B prompt before restart")
            posts1 = _codex_chat_posts(fake)
            _check(
                len(posts1) == 1
                and posts1[0]["account"] == "W-B"
                and posts1[0]["authorization"] == f"Bearer {b['access_token']}",
                "REPL 1 prompt served by pinned account B",
                posts1,
            )
            term1.send("C-d")
            time.sleep(0.3)
        finally:
            _close_term(term1)

        _check(
            pool_store.active_account_id(home, "codex") == key_a,
            "pin did not rewrite store active_account_id",
        )

        term2 = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(180, 50))
        try:
            term2.wait_for("❯", timeout=15)
            term2.record_output()
            term2.type("/accounts list")
            term2.send("Enter")
            time.sleep(0.6)
            scr = term2.screen()
            _check(
                "— pinned" not in scr and "pinned" not in _plain(scr).replace("/accounts pin", ""),
                "REPL 2 /accounts list shows NO pinned marker after restart",
                scr,
            )
            fake.requests.clear()
            _prompt(term2, "unpinned prompt after restart")
            posts2 = _codex_chat_posts(fake)
            _check(
                len(posts2) == 1
                and posts2[0]["account"] == "W-A"
                and posts2[0]["authorization"] == f"Bearer {a['access_token']}",
                "REPL 2 serves store default A (hard pin not restored)",
                posts2,
            )
        finally:
            _close_term(term2)


# 4. /logout codex direct dispatch: revokes ONLY removed active A's refresh token (B/C untouched),
# preserves non-codex sentinel and sibling rows, mode 0600, promotes B, and live session uses B.
def test_logout_codex_direct_active_only_revoke_promote_live() -> None:
    home, workdir = harness.make_home()
    a = _codex_row("a@example.com", "W-LA", "rt-log-A")
    b = _codex_row("b@example.com", "W-LB", "rt-log-B")
    c = _codex_row("c@example.com", "W-LC", "rt-log-C")
    key_a = _pool_key("a@example.com", "W-LA")
    key_b = _pool_key("b@example.com", "W-LB")
    key_c = _pool_key("c@example.com", "W-LC")

    with fake_codex.FakeCodex(home, mode="ok") as fake:
        fake.revoke_status = 200
        fake.seed_codex_pool(home, [a, b, c], active=key_a)

        auth_path = home / "state" / "hax" / "auth.json"
        store = pool_store.read_auth(home)
        sentinel = {"api_key": "sk-sentinel-untouched", "nested": {"n": 7, "arr": [1, 2, 3]}}
        store["openai-test-sentinel"] = sentinel
        pool_store.write_auth(home, store)
        store_snap = pool_store.read_auth(home)
        b_snap = copy.deepcopy(store_snap["codex"]["accounts"][1])
        c_snap = copy.deepcopy(store_snap["codex"]["accounts"][2])
        _check(
            b_snap["account_id"] == "W-LB" and c_snap["account_id"] == "W-LC", "row order sanity"
        )

        env = _codex_env(home, fake, {"HAX_NO_SESSION": "1", "HAX_MOCK_SCRIPT": ""})
        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(200, 50))
        try:
            term.wait_for("❯", timeout=15)
            fake.requests.clear()
            # /logout codex direct method arg — no picker, no browser flow.
            term.record_output()
            term.type("/logout codex")
            term.send("Enter")
            raw_logout = term.wait_output(b"logged out of", timeout=15)
            time.sleep(0.3)
            out_logout = _plain(raw_logout)
            _check(
                "log out of codex" not in out_logout and "Log out of" not in out_logout,
                "direct /logout codex bypasses confirmation picker",
                out_logout,
            )
            _check(
                "logged out of" in out_logout, "logout confirmation note shown on pane", out_logout
            )

            after = pool_store.read_auth(home)
            remaining = after["codex"]["accounts"]
            keys_after = {pool_store.row_pool_key(r) for r in remaining}
            _check(
                keys_after == {key_b, key_c},
                f"pool now has exactly B and C pool keys: {keys_after}",
                str(keys_after),
            )
            by_acct = {r["account_id"]: r for r in remaining}
            _check(
                by_acct["W-LB"] == b_snap and by_acct["W-LC"] == c_snap,
                "sibling rows B and C dicts unchanged",
            )
            _check(
                after.get("openai-test-sentinel") == sentinel, "non-codex sentinel entry preserved"
            )
            _check(
                after["codex"].get("active_account_id") == key_b,
                f"active_account_id promoted to B's pool key "
                f"(got {after['codex'].get('active_account_id')!r})",
            )
            _check(stat.S_IMODE(auth_path.stat().st_mode) == 0o600, "auth.json mode is 0600")

            revokes = [
                r
                for r in fake.requests
                if r["method"] == "POST" and str(r["path"]).startswith("/oauth/revoke")
            ]
            _check(
                len(revokes) == 1,
                f"exactly ONE /oauth/revoke POST to FakeCodex (got {len(revokes)})",
                revokes,
            )
            rbody = json.loads(revokes[0]["body"])
            _check(
                rbody.get("token") == "rt-log-A"
                and rbody.get("token_type_hint") == "refresh_token",
                "revoke request carries removed account A's refresh token and refresh_token hint",
                rbody,
            )
            _check(
                fake._refresh_tokens.get("rt-log-A", {}).get("revoked") is True,
                "FakeCodex marked rt-log-A revoked",
            )
            _check(
                fake._refresh_tokens.get("rt-log-B", {}).get("revoked") is False,
                "B refresh token NOT revoked",
            )
            _check(
                fake._refresh_tokens.get("rt-log-C", {}).get("revoked") is False,
                "C refresh token NOT revoked",
            )

            # Promoted account B visible on pane list and used live by subsequent prompt.
            term2_lines, _scr_after = _run_slash_lines(term, "/accounts list", "b@example.com")
            list_text = "\n".join(term2_lines)
            _check(
                "b@example.com" in list_text and "— active" in list_text,
                "pane /accounts list shows promoted B active and names promoted account",
                list_text,
            )
            _check("a@example.com" not in list_text, "removed A no longer listed", list_text)

            fake.requests.clear()
            _prompt(term, "live prompt after logout")
            live_posts = _codex_chat_posts(fake)
            _check(
                len(live_posts) == 1
                and live_posts[0]["account"] == "W-LB"
                and live_posts[0]["authorization"] == f"Bearer {b['access_token']}",
                "live session subsequent prompt served by promoted account B "
                "(Bearer + account header)",
                live_posts,
            )
        finally:
            _close_term(term)


# 5a. /usage targets ONLY the active serving account B during failover (B != store default A).
def test_usage_targets_failover_serving_account_not_store_default() -> None:
    home, workdir = harness.make_home()
    a = _codex_row("alpha-user@example.com", "W-UA", "rt-UA")
    b = _codex_row("beta-user@example.com", "W-UB", "rt-UB")
    c = _codex_row("gamma-user@example.com", "W-UC", "rt-UC")
    key_a = _pool_key("alpha-user@example.com", "W-UA")

    with fake_codex.FakeCodex(home, mode=f"failover:W-UA:{QUOTA_MARKER}") as fake:
        fake.seed_codex_pool(home, [a, b, c], active=key_a)
        fake.usage_overrides["W-UA"] = (
            200,
            {
                "plan_type": "alpha-plan-only",
                "rate_limit": {
                    "primary_window": {
                        "used_percent": 5,
                        "reset_at": 1893456000,
                        "limit_window_seconds": 604800,
                    }
                },
            },
        )
        fake.usage_overrides["W-UB"] = (
            200,
            {
                "plan_type": "beta-pro-plan-only",
                "rate_limit": {
                    "primary_window": {
                        "used_percent": 7,
                        "reset_at": 1893456000,
                        "limit_window_seconds": 604800,
                    }
                },
            },
        )
        fake.usage_overrides["W-UC"] = (
            200,
            {
                "plan_type": "gamma-plan-only",
                "rate_limit": {
                    "primary_window": {
                        "used_percent": 9,
                        "reset_at": 1893456000,
                        "limit_window_seconds": 604800,
                    }
                },
            },
        )

        env = _codex_env(home, fake, {"HAX_NO_SESSION": "1", "HAX_MOCK_SCRIPT": ""})
        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(200, 50))
        try:
            term.wait_for("❯", timeout=15)
            _prompt(term, "fail over from A to B", reply="Hello")
            chat = _codex_chat_posts(fake)
            _check(
                [p["account"] for p in chat[:2]] == ["W-UA", "W-UB"],
                f"chat failed over from A to B (accounts={[p['account'] for p in chat]})",
                chat,
            )
            _check(
                pool_store.active_account_id(home, "codex") == key_a,
                "store active_account_id still A after failover to B",
            )

            def usage_gets() -> list[dict[str, Any]]:
                return [
                    r
                    for r in fake.requests
                    if r.get("method") == "GET"
                    and str(r.get("path", "")).startswith("/backend-api/wham/usage")
                ]

            n_u_before = len(usage_gets())
            term.record_output()
            term.type("/usage")
            term.send("Enter")
            raw_u = term.wait_output(b"beta-pro-plan-only", timeout=15)
            time.sleep(0.3)
            text_u = _plain(raw_u)

            new_usage = usage_gets()[n_u_before:]
            _check(
                len(new_usage) == 1,
                f"/usage made exactly ONE usage GET (got {len(new_usage)})",
                new_usage,
            )
            u_req = new_usage[0]
            _check(
                u_req["authorization"] == f"Bearer {b['access_token']}",
                "usage GET Authorization header is B's token, not A's",
                u_req["authorization"],
            )
            _check(
                u_req["account"] == "W-UB",
                "usage GET chatgpt-account-id header is W-UB",
                u_req["account"],
            )
            _check(
                "beta-user@example.com" in text_u and "beta-pro-plan-only" in text_u,
                "pane /usage shows B's email label and B's plan",
                text_u,
            )
            for forbidden in (
                "alpha-plan-only",
                "gamma-plan-only",
                "alpha-user@example.com",
                "gamma-user@example.com",
            ):
                _check(
                    forbidden not in text_u,
                    f"/usage output does NOT contain other account's {forbidden!r}",
                    text_u,
                )
            _check(
                pool_store.active_account_id(home, "codex") == key_a,
                "store active_account_id still A after /usage",
            )
        finally:
            _close_term(term)


# 5b. /usage on a needs_relogin account (hard-pinned so refresh rejection cannot switch sibling):
# fails cleanly with exact account-specific error and marks only A needs_relogin in store.
def test_usage_needs_relogin_hard_pinned_error_names_account() -> None:
    home, workdir = harness.make_home()
    a = _codex_row("a@example.com", "W-UA", "rt-dead-A", exp=1000)  # expired access token
    b = _codex_row("b@example.com", "W-UB", "rt-good-B")
    key_a = _pool_key("a@example.com", "W-UA")

    with fake_codex.FakeCodex(home, mode="ok") as fake:
        fake.seed_codex_pool(home, [a, b], active=key_a)
        b_before = next(r for r in pool_store.accounts(home, "codex") if r["account_id"] == "W-UB")

        env = _codex_env(home, fake, {"HAX_NO_SESSION": "1", "HAX_MOCK_SCRIPT": ""})
        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(260, 50))
        try:
            term.wait_for("❯", timeout=15)
            # Hard-pin A first so a rejected refresh on /usage cannot silently move to B.
            _run_slash(term, f"/accounts pin {key_a}", "pinned to account")
            fake.token_status = 400
            fake.token_payload = {"error": "invalid_grant"}
            fake.usage_overrides["W-UA"] = (401, {"error": "unauthorized"})
            fake.requests.clear()

            term.record_output()
            term.type("/usage")
            term.send("Enter")
            term.wait_output(b"session expired", timeout=15)
            time.sleep(0.3)
            scr = _plain(term.screen())

            expected_msg = (
                "codex: account a@example.com (W-UA) session expired — refresh "
                "rejected (login required); "
                "run /accounts add to re-login or /accounts unpin to allow another account"
            )
            _check(
                expected_msg in scr, "pane shows exact relogin_rejected_message for account A", scr
            )
            _check(
                "switched to account" not in scr,
                "hard-pinned /usage rejection never switches to B",
                scr,
            )

            usage_reqs = [
                r
                for r in fake.requests
                if str(r.get("path", "")).startswith("/backend-api/wham/usage")
            ]
            _check(
                all(r["account"] == "W-UA" for r in usage_reqs) and usage_reqs,
                "no /usage request ever carried B's account id",
                usage_reqs,
            )
            chat_posts = _codex_chat_posts(fake)
            _check(
                all(p["account"] != "W-UB" for p in chat_posts),
                "no chat request went to B",
                chat_posts,
            )

            accounts_after = pool_store.accounts(home, "codex")
            a_after = next(r for r in accounts_after if r["account_id"] == "W-UA")
            b_after = next(r for r in accounts_after if r["account_id"] == "W-UB")
            _check(
                a_after.get("needs_relogin") is True,
                "account A persisted needs_relogin=True in auth.json",
            )
            _check(b_after == b_before, "healthy account B row unchanged by A's rejected refresh")
            _check(
                pool_store.active_account_id(home, "codex") == key_a,
                "store active_account_id stays A",
            )
        finally:
            _close_term(term)


# 6. 5 concurrent `hax -p` processes sharing one scratch auth.json.
def test_codex_multiprocess_five_oneshot_store_consistent() -> None:
    home, workdir = harness.make_home()
    rows = [
        _codex_row("mp-a@example.com", "W-MA", "rt-MPA"),
        _codex_row("mp-b@example.com", "W-MB", "rt-MPB"),
        _codex_row("mp-c@example.com", "W-MC", "rt-MPC"),
    ]
    key_a = _pool_key("mp-a@example.com", "W-MA")

    with fake_codex.FakeCodex(home, mode="ok") as fake:
        fake.seed_codex_pool(home, rows, active=key_a)
        auth_path = home / "state" / "hax" / "auth.json"
        orig_rows = {r["account_id"]: copy.deepcopy(r) for r in pool_store.accounts(home, "codex")}
        orig_keys = set(pool_store.pool_keys(home, "codex"))
        expected_tokens = {r["account_id"]: r["access_token"] for r in rows}

        env = _codex_env(home, fake, {"HAX_NO_SESSION": "1"})
        procs: list[subprocess.Popen[str]] = []
        results: list[tuple[int, str, str]] = []
        try:
            for i in range(5):
                procs.append(
                    subprocess.Popen(
                        [
                            str(harness.hax_binary()),
                            "-p",
                            f"concurrent prompt {i}",
                            "--provider=codex",
                        ],
                        cwd=workdir,
                        env=env,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                )
            for p in procs:
                out, err = p.communicate(timeout=30)
                results.append((p.returncode if p.returncode is not None else -999, out, err))
        finally:
            for p in procs:
                if p.poll() is None:
                    p.kill()
                    try:
                        p.wait(timeout=5)
                    except Exception:
                        pass

        for idx, (rc, out, err) in enumerate(results):
            _check(rc == 0, f"process {idx} exited 0 (rc={rc})", f"stdout={out}\nstderr={err}")
            _check("Hello" in out, f"process {idx} printed FakeCodex reply", out)

        token_posts = [
            r
            for r in fake.requests
            if r["method"] == "POST" and str(r["path"]).startswith("/oauth/token")
        ]
        _check(
            len(token_posts) == 0,
            f"ZERO /oauth/token refresh calls for non-expired tokens (got {len(token_posts)})",
            token_posts,
        )

        chat = _codex_chat_posts(fake)
        _check(
            len(chat) >= 5, f"at least 5 chat POSTs reached FakeCodex (got {len(chat)})", len(chat)
        )
        for p in chat:
            acct = p["account"]
            _check(
                acct in expected_tokens, f"chatgpt-account-id {acct!r} belongs to seeded pool", chat
            )
            _check(
                p["authorization"] == f"Bearer {expected_tokens[acct]}",
                f"request Authorization Bearer matches account {acct} token (consistent pair)",
                (p["authorization"], acct),
            )

        raw_after = auth_path.read_bytes()
        _check(
            stat.S_IMODE(auth_path.stat().st_mode) == 0o600,
            "auth.json mode remains 0600 after 5 concurrent processes",
        )
        after_json = json.loads(raw_after.decode("utf-8"))
        after_accounts = after_json["codex"]["accounts"]
        _check(
            {pool_store.row_pool_key(r) for r in after_accounts} == orig_keys,
            "all exact original 3 pool keys still present in auth.json",
            after_accounts,
        )
        by_acct_after = {r["account_id"]: r for r in after_accounts}
        for acct, snap in orig_rows.items():
            _check(
                by_acct_after[acct] == snap,
                f"account row {acct} fields not clobbered by concurrent runs",
                by_acct_after[acct],
            )
        _check(after_json["codex"]["active_account_id"] == key_a, "active_account_id unchanged")


if __name__ == "__main__":
    harness.main(globals())
