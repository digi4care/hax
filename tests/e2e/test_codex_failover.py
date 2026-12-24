#!/usr/bin/env python3
"""Binary-visible Codex account behavior against the pinned chatgpt.com endpoints, via the
test-only TLS+CONNECT-proxy fixture in fake_codex.py.

These scenarios assert what a user can observe: which account header each request carried, the
usage report's account label, and that a retry-class failure rotates a fresh session to the
sibling account when the failover seam fires."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import fake_codex
import harness


def codex_env(
    home: Path, fake: fake_codex.FakeCodex, extra: dict[str, str] | None = None
) -> dict[str, str]:
    env = harness.hermetic_env(home)
    env.update(fake.env)
    env["XDG_STATE_HOME"] = str(home / "state")
    if extra:
        env.update(extra)
    return env


def run_hax(
    home: Path,
    workdir: Path,
    fake: fake_codex.FakeCodex,
    args: list[str],
    extra: dict[str, str] | None = None,
) -> harness.Result:
    proc = subprocess.run(
        [str(harness.hax_binary()), *args],
        cwd=workdir,
        env=codex_env(home, fake, extra),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    return harness.Result(proc, workdir)


def test_failover_recovers_on_next_account() -> None:
    home, workdir = harness.make_home()
    fake_codex.seed_codex_pool(
        home,
        [
            {
                "account_id": "a",
                "access_token": "tokenA",
                "refresh_token": "refreshA",
                "id_token": fake_codex.jwt_for("a@example.com", "a"),
            },
            {
                "account_id": "b",
                "access_token": "tokenB",
                "refresh_token": "refreshB",
                "id_token": fake_codex.jwt_for("b@example.com", "b"),
            },
        ],
        active="a",
    )
    with fake_codex.FakeCodex(home, mode="failover:workspace_owner_usage_limit_reached") as fake:
        result = run_hax(home, workdir, fake, ["-p", "hi"])
        harness.expect(result.returncode == 0, "the run succeeds after failover", result)
        posts = [r for r in fake.requests if r["method"] == "POST"]
        harness.expect(len(posts) == 2, "the 429 is retried once on the next account", result)
        harness.expect(
            posts[0]["account"] == "a", "the first attempt uses the active account", result
        )
        harness.expect(
            posts[0]["authorization"] == "Bearer tokenA", "the first attempt carries tokenA", result
        )
        harness.expect(
            posts[1]["account"] == "b", "the retry is routed to the sibling account", result
        )
        harness.expect(
            posts[1]["authorization"] == "Bearer tokenB", "the retry carries tokenB", result
        )
        harness.expect("Hello" in result.stdout, "the retried stream is rendered", result)
        combined = result.stdout + result.stderr
        harness.expect(
            "switched to account b@example.com" in combined,
            "the account-switch notice is shown once",
            result,
        )
        harness.expect(
            "switched to account b@example.com"
            not in combined.replace("switched to account b@example.com", "", 1),
            "the switch notice appears only once",
            result,
        )


def test_bare_429_does_not_failover() -> None:
    home, workdir = harness.make_home()
    fake_codex.seed_codex_pool(
        home,
        [
            {
                "account_id": "a",
                "access_token": "tokenA",
                "refresh_token": "refreshA",
                "id_token": fake_codex.jwt_for("a@example.com", "a"),
            },
            {
                "account_id": "b",
                "access_token": "tokenB",
                "refresh_token": "refreshB",
                "id_token": fake_codex.jwt_for("b@example.com", "b"),
            },
        ],
        active="a",
    )
    with fake_codex.FakeCodex(home, mode="bare-429") as fake:
        # bare-429 mode not marker; set mode manually to 429 no marker
        fake.mode = "bare-429"
        result = run_hax(home, workdir, fake, ["-p", "hi"])
        posts = [r for r in fake.requests if r["method"] == "POST"]
        combined = result.stdout + result.stderr
        harness.expect(len(posts) >= 1, "bare-429 makes attempts", result)
        harness.expect(
            all(p["authorization"] == "Bearer tokenA" for p in posts), "bare 429 stays on A", result
        )
        harness.expect(combined.count("switched to account") == 0, "no switch on bare 429", result)
        harness.expect(result.returncode != 0, "bare 429 run fails", result)


def test_resumed_session_keeps_account_on_retryable_failure() -> None:
    home, workdir = harness.make_home()
    fake_codex.seed_codex_pool(
        home,
        [
            {
                "account_id": "a",
                "access_token": "tokenA",
                "refresh_token": "refreshA",
                "id_token": fake_codex.jwt_for("a@example.com", "a"),
            },
            {
                "account_id": "b",
                "access_token": "tokenB",
                "refresh_token": "refreshB",
                "id_token": fake_codex.jwt_for("b@example.com", "b"),
            },
        ],
        active="a",
    )
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        first = run_hax(home, workdir, fake, ["-p", "hi"])
        harness.expect(first.returncode == 0, "the first run succeeds", first)
        sessions = list(home.rglob("*.jsonl"))
        harness.expect(len(sessions) == 1, "the first run records one session", first)
        header = json.loads(sessions[0].read_text(encoding="utf-8").splitlines()[0])
        session_id = header.get("id")
        harness.expect(bool(session_id), "the session records its resume id", first)
        harness.expect(
            header.get("account") == "13:a@example.com|a",
            "the session records the composite account key",
            first,
        )
        fake.requests.clear()
        fake.mode = "failover"
        fake.marker = "workspace_owner_usage_limit_reached"

        result = run_hax(home, workdir, fake, ["--resume=" + session_id, "-p", "hi"])
        posts = [r for r in fake.requests if r["method"] == "POST"]
        harness.expect(len(posts) == 2, "the resumed run fails over once", result)
        harness.expect(posts[0]["account"] == "a", "resumed starts on preferred a", result)
        harness.expect(posts[1]["account"] == "b", "resumed fails over to b", result)
        combined = result.stdout + result.stderr
        harness.expect(
            "switched to account b@example.com" in combined,
            "one switch notice on preferred failover",
            result,
        )
        # D4: session file account unchanged
        sessions = list(home.rglob("*.jsonl"))
        header = json.loads(sessions[0].read_text(encoding="utf-8").splitlines()[0])
        harness.expect(
            header.get("account") == "13:a@example.com|a",
            "session account stays at original binding",
            result,
        )


def test_usage_labels_codex_account() -> None:
    home, workdir = harness.make_home()
    fake_codex.seed_codex_pool(
        home,
        [
            {
                "account_id": "acc-1",
                "access_token": "tokenA",
                "refresh_token": "refreshA",
                "id_token": fake_codex.jwt_for("user@example.com", "acc-1"),
            }
        ],
        active="acc-1",
    )
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        result = run_hax(home, workdir, fake, ["--usage", "--provider=codex"])
        harness.expect(result.returncode == 0, "--usage exits 0", result)
        harness.expect("codex" in result.stdout, "the report names the provider", result)
        harness.expect("user@example.com" in result.stdout, "the email labels the account", result)
        harness.expect("plus" in result.stdout, "the plan is printed", result)


def test_usage_falls_back_to_account_id() -> None:
    home, workdir = harness.make_home()
    fake_codex.seed_codex_pool(
        home,
        [{"account_id": "acc-2", "access_token": "tokenA", "refresh_token": "refreshA"}],
        active="acc-2",
    )
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        result = run_hax(home, workdir, fake, ["--usage", "--provider=codex"])
        harness.expect(result.returncode == 0, "--usage exits 0", result)
        harness.expect(
            "acc-2" in result.stdout, "the authoritative account id labels the account", result
        )


def test_member_usage_limit_marker_switches_account() -> None:
    home, workdir = harness.make_home()
    fake_codex.seed_codex_pool(
        home,
        [
            {
                "account_id": "a",
                "access_token": "tokenA",
                "refresh_token": "refreshA",
                "id_token": fake_codex.jwt_for("a@example.com", "a"),
            },
            {
                "account_id": "b",
                "access_token": "tokenB",
                "refresh_token": "refreshB",
                "id_token": fake_codex.jwt_for("b@example.com", "b"),
            },
        ],
        active="a",
    )
    with fake_codex.FakeCodex(home, mode="failover:workspace_member_usage_limit_reached") as fake:
        result = run_hax(home, workdir, fake, ["-p", "hi"])
        harness.expect(result.returncode == 0, "run succeeds after member-marker failover", result)
        posts = [r for r in fake.requests if r["method"] == "POST"]
        harness.expect(len(posts) == 2, "one switch produces two model POSTs", result)
        harness.expect(posts[0]["account"] == "a", "first attempt on a", result)
        harness.expect(posts[1]["account"] == "b", "second attempt on b", result)
        # wire invariance: path, method, raw body, session-id/openai-beta/originator/content-type
        # unchanged
        harness.expect(posts[0]["path"] == posts[1]["path"], "request path unchanged", result)
        harness.expect(
            posts[0]["raw_body"] == posts[1]["raw_body"], "raw body bytes unchanged", result
        )
        harness.expect(
            posts[0]["session_id"] == posts[1]["session_id"], "session-id unchanged", result
        )
        harness.expect(
            posts[0]["openai_beta"] == posts[1]["openai_beta"], "openai-beta unchanged", result
        )
        harness.expect(
            posts[0]["originator"] == posts[1]["originator"], "originator unchanged", result
        )
        harness.expect(
            posts[0]["content_type"] == posts[1]["content_type"], "content-type unchanged", result
        )
        # only authorization and chatgpt-account-id change
        harness.expect(posts[0]["authorization"] == "Bearer tokenA", "first auth tokenA", result)
        harness.expect(posts[1]["authorization"] == "Bearer tokenB", "second auth tokenB", result)
        harness.expect(posts[0]["account"] != posts[1]["account"], "account header changes", result)
        combined = result.stdout + result.stderr
        harness.expect(
            "switched to account b@example.com" in combined, "switch notice present", result
        )
        harness.expect(
            combined.count("switched to account b@example.com") == 1, "switch notice once", result
        )


def test_same_workspace_pool_chatgpt_account_id_raw() -> None:
    home, workdir = harness.make_home()
    fake_codex.seed_codex_pool(
        home,
        [
            {
                "account_id": "W1",
                "access_token": "tokenA",
                "refresh_token": "refreshA",
                "id_token": fake_codex.jwt_for("a@example.com", "W1"),
            },
            {
                "account_id": "W1",
                "access_token": "tokenB",
                "refresh_token": "refreshB",
                "id_token": fake_codex.jwt_for("b@example.com", "W1"),
            },
        ],
        active="13:a@example.com|W1",
    )
    with fake_codex.FakeCodex(
        home, mode="failover-once:workspace_member_usage_limit_reached"
    ) as fake:
        result = run_hax(home, workdir, fake, ["-p", "hi"])
        posts = [r for r in fake.requests if r["method"] == "POST"]
        harness.expect(len(posts) == 2, "switch produces two posts", result)
        harness.expect(posts[0]["authorization"] == "Bearer tokenA", "A token first", result)
        harness.expect(posts[0]["account"] == "W1", "A chatgpt-account-id raw W1", result)
        harness.expect(posts[1]["authorization"] == "Bearer tokenB", "B token second", result)
        harness.expect(posts[1]["account"] == "W1", "B chatgpt-account-id raw W1", result)
        harness.expect(posts[0]["raw_body"] == posts[1]["raw_body"], "body bytes unchanged", result)
        harness.expect(result.returncode == 0, "run succeeds", result)


def test_credits_depleted_does_not_failover() -> None:
    home, workdir = harness.make_home()
    fake_codex.seed_codex_pool(
        home,
        [
            {
                "account_id": "a",
                "access_token": "tokenA",
                "refresh_token": "refreshA",
                "id_token": fake_codex.jwt_for("a@example.com", "a"),
            },
            {
                "account_id": "b",
                "access_token": "tokenB",
                "refresh_token": "refreshB",
                "id_token": fake_codex.jwt_for("b@example.com", "b"),
            },
        ],
        active="a",
    )
    with fake_codex.FakeCodex(home, mode="failover:workspace_owner_credits_depleted") as fake:
        result = run_hax(home, workdir, fake, ["-p", "hi"])
        posts = [r for r in fake.requests if r["method"] == "POST"]
        combined = result.stdout + result.stderr
        harness.expect(len(posts) >= 1, "credits-depleted makes attempts", result)
        harness.expect(
            all(p["authorization"] == "Bearer tokenA" for p in posts),
            "credits-depleted stays on A",
            result,
        )
        harness.expect(
            combined.count("switched to account") == 0, "no switch on credits-depleted", result
        )
        harness.expect(result.returncode != 0, "credits-depleted run fails", result)
        # store active unchanged

        store = json.loads((home / "state" / "hax" / "auth.json").read_text())
        harness.expect(
            store["codex"]["active_account_id"] in ("a", "13:a@example.com|a"),
            "active unchanged",
            result,
        )


def test_pool_exhaustion_stops_with_summary() -> None:
    home, workdir = harness.make_home()
    fake_codex.seed_codex_pool(
        home,
        [
            {
                "account_id": "a",
                "access_token": "tokenA",
                "refresh_token": "refreshA",
                "id_token": fake_codex.jwt_for("a@example.com", "a"),
            },
            {
                "account_id": "b",
                "access_token": "tokenB",
                "refresh_token": "refreshB",
                "id_token": fake_codex.jwt_for("b@example.com", "b"),
            },
            {
                "account_id": "c",
                "access_token": "tokenC",
                "refresh_token": "refreshC",
                "id_token": fake_codex.jwt_for("c@example.com", "c"),
            },
        ],
        active="a",
    )
    store_before = json.loads((home / "state" / "hax" / "auth.json").read_text())["codex"][
        "active_account_id"
    ]
    with fake_codex.FakeCodex(
        home, mode="failover-all:workspace_owner_usage_limit_reached"
    ) as fake:
        result = run_hax(home, workdir, fake, ["-p", "hi"])
        posts = [r for r in fake.requests if r["method"] == "POST"]
        combined = result.stdout + result.stderr
        harness.expect(len(posts) == 3, "exactly 3 model attempts", result)
        tokens = [p["authorization"] for p in posts]
        harness.expect(
            tokens == ["Bearer tokenA", "Bearer tokenB", "Bearer tokenC"],
            "credentials tried once in order A->B->C",
            result,
        )
        harness.expect(
            combined.count("switched to account") == 2,
            "exactly 2 switches",
            result,
        )
        harness.expect(
            combined.count(
                "codex: all pool accounts are quota-exhausted or unavailable — retry later or "
                "run /accounts"
            )
            == 1,
            "exhaustion summary once",
            result,
        )
        harness.expect(
            "retrying in" not in combined, "no transport retries after exhaustion", result
        )
        harness.expect(result.returncode != 0, "exhausted run fails", result)
        store_after = json.loads((home / "state" / "hax" / "auth.json").read_text())
        harness.expect(
            store_after["codex"]["active_account_id"] == store_before,
            "active unchanged after exhaustion",
            result,
        )
        harness.expect(
            len(store_after["codex"]["accounts"]) == 3, "all 3 accounts remain on disk", result
        )


def test_resumed_second_starts_preferred() -> None:
    home, workdir = harness.make_home()
    fake_codex.seed_codex_pool(
        home,
        [
            {
                "account_id": "a",
                "access_token": "tokenA",
                "refresh_token": "refreshA",
                "id_token": fake_codex.jwt_for("a@example.com", "a"),
            },
            {
                "account_id": "b",
                "access_token": "tokenB",
                "refresh_token": "refreshB",
                "id_token": fake_codex.jwt_for("b@example.com", "b"),
            },
        ],
        active="a",
    )
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        first = run_hax(home, workdir, fake, ["-p", "hi"])
        harness.expect(first.returncode == 0, "first run succeeds", first)
        sessions = list(home.rglob("*.jsonl"))
        harness.expect(len(sessions) == 1, "one session recorded", first)
        header = json.loads(sessions[0].read_text(encoding="utf-8").splitlines()[0])
        session_id = header.get("id")
        harness.expect(
            header.get("account") == "13:a@example.com|a", "session records A key", first
        )

        store_path = home / "state" / "hax" / "auth.json"
        store = json.loads(store_path.read_text())
        store["codex"]["active_account_id"] = "13:b@example.com|b"
        store_path.write_text(json.dumps(store) + "\n")

        fake.requests.clear()
        fake.mode = "failover"
        fake.fail_account = "a"
        fake.marker = "workspace_owner_usage_limit_reached"

        result = run_hax(home, workdir, fake, ["--resume=" + session_id, "-p", "hi"])
        posts = [r for r in fake.requests if r["method"] == "POST"]
        harness.expect(len(posts) == 2, "resumed fails over once", result)
        harness.expect(posts[0]["account"] == "a", "resumed starts on preferred A", result)
        harness.expect(posts[1]["account"] == "b", "resumed fails over to B", result)
        sessions = list(home.rglob("*.jsonl"))
        header = json.loads(sessions[0].read_text(encoding="utf-8").splitlines()[0])
        harness.expect(
            header.get("account") == "13:a@example.com|a", "session binding unchanged", result
        )


def account_key(email: str, acct_id: str) -> str:
    return f"{len(email.encode())}:{email}|{acct_id}"


def session_files(home: Path) -> list[Path]:
    return sorted((home / "state").rglob("*.jsonl"))


def model_posts(fake: fake_codex.FakeCodex) -> list[dict[str, object]]:
    return [
        r
        for r in fake.requests
        if r["method"] == "POST" and str(r["path"]).startswith("/backend-api/codex/responses")
    ]


def test_oauth_refresh_preserves_pool_and_uses_new_bearer() -> None:
    """F1: a real 2xx token refresh on a 2-account pool updates the on-disk pool atomically,
    adopts the refreshed access token in memory for model requests, and exits clean under LSan."""
    home, workdir = harness.make_home()
    key_a = account_key("a@example.com", "a")
    id_token_a = fake_codex.jwt_for("a@example.com", "a")
    fake_codex.seed_codex_pool(
        home,
        [
            {
                "account_id": "a",
                "access_token": fake_codex.jwt_for("a@example.com", "a", exp=1000),
                "refresh_token": "refreshA",
                "id_token": id_token_a,
                "note": "meta-a",
            },
            {
                "account_id": "b",
                "access_token": "tokenB",
                "refresh_token": "refreshB",
                "id_token": fake_codex.jwt_for("b@example.com", "b"),
                "note": "meta-b",
            },
        ],
        active="a",
    )
    store_path = home / "state" / "hax" / "auth.json"
    store_doc = json.loads(store_path.read_text(encoding="utf-8"))
    store_doc["codex"]["pool_meta"] = "keep-pool-meta"
    store_path.write_text(json.dumps(store_doc) + "\n", encoding="utf-8")

    refreshed_at = fake_codex.jwt_for("a@example.com", "a", exp=4102444800)
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        fake.token_payload = {
            "access_token": refreshed_at,
            "refresh_token": "rotated-refreshA",
        }
        result = run_hax(home, workdir, fake, ["-p", "hi"], {"HAX_NO_SESSION": "0"})
        harness.expect(result.returncode == 0, "refreshing run exits 0", result)
        harness.expect(
            "AddressSanitizer" not in (result.stderr + result.stdout)
            and "LeakSanitizer" not in (result.stderr + result.stdout),
            "no ASan/LSan report",
            result,
        )
        token_posts = [r for r in fake.requests if str(r["path"]).startswith("/oauth/token")]
        harness.expect(len(token_posts) == 1, "exactly one token refresh POST", result)
        harness.expect(fake.refresh_count == 1, "fixture saw one refresh", result)
        refresh_body = json.loads(token_posts[0]["body"])
        harness.expect(
            refresh_body.get("grant_type") == "refresh_token"
            and refresh_body.get("refresh_token") == "refreshA",
            "refresh request used account a's refresh token",
            result,
        )

        posts = model_posts(fake)
        harness.expect(len(posts) >= 1, "model request was made", result)
        harness.expect(
            all(p["authorization"] == "Bearer " + refreshed_at for p in posts),
            "model requests use the refreshed access token",
            result,
        )
        harness.expect(
            all(p["account"] == "a" for p in posts),
            "model requests stay on pool account a",
            result,
        )

        persisted = json.loads(store_path.read_text(encoding="utf-8"))["codex"]
        harness.expect(
            persisted["active_account_id"] == key_a and persisted["pool_meta"] == "keep-pool-meta",
            "store active binding and entry metadata intact",
            result,
        )
        accounts = {a["account_id"]: a for a in persisted["accounts"]}
        harness.expect(len(accounts) == 2, "both pool accounts remain on disk", result)
        harness.expect(
            accounts["a"]["access_token"] == refreshed_at
            and accounts["a"]["refresh_token"] == "rotated-refreshA"
            and accounts["a"]["id_token"] == id_token_a
            and accounts["a"]["note"] == "meta-a",
            "account a tokens updated and metadata/id_token preserved",
            result,
        )
        harness.expect(
            accounts["b"]["access_token"] == "tokenB"
            and accounts["b"]["refresh_token"] == "refreshB"
            and accounts["b"]["note"] == "meta-b",
            "sibling account b untouched",
            result,
        )


def test_resume_unavailable_startup_exits_1() -> None:
    """F3: startup --resume on an unavailable recorded account fails closed with exit 1."""
    home, workdir = harness.make_home()
    key_a = account_key("a@example.com", "a")
    key_b = account_key("b@example.com", "b")
    fake_codex.seed_codex_pool(
        home,
        [
            {
                "account_id": "a",
                "access_token": "tokenA",
                "refresh_token": "refreshA",
                "id_token": fake_codex.jwt_for("a@example.com", "a"),
            },
            {
                "account_id": "b",
                "access_token": "tokenB",
                "refresh_token": "refreshB",
                "id_token": fake_codex.jwt_for("b@example.com", "b"),
            },
        ],
        active="b",
    )
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        first = run_hax(home, workdir, fake, ["-p", "target-prompt"], {"HAX_NO_SESSION": "0"})
        harness.expect(first.returncode == 0, "target run succeeds", first)
        files = session_files(home)
        harness.expect(len(files) == 1, "one target session recorded", first)
        target_path = files[0]
        before_lines = target_path.read_text(encoding="utf-8").splitlines()
        header = json.loads(before_lines[0])
        harness.expect(header.get("account") == key_b, "target session recorded B binding", first)

        store_path = home / "state" / "hax" / "auth.json"
        store = json.loads(store_path.read_text(encoding="utf-8"))
        store["codex"]["active_account_id"] = key_a
        for acct in store["codex"]["accounts"]:
            if acct["account_id"] == "b":
                acct["access_token"] = fake_codex.jwt_for("b@example.com", "b", exp=1000)
        store_path.write_text(json.dumps(store) + "\n", encoding="utf-8")

        fake.token_status = 500
        fake.token_payload = {"error": "internal_error"}
        fake.requests.clear()
        result = run_hax(home, workdir, fake, ["--resume=" + header["id"]], {"HAX_NO_SESSION": "0"})
        harness.expect(
            result.returncode == 1,
            "startup --resume exits 1 on unavailable account instead of entering REPL",
            result,
        )
        combined = result.stdout + result.stderr
        harness.expect(
            "cannot resume saved account" in combined,
            "startup reports unavailable resume error",
            result,
        )
        harness.expect(
            len(model_posts(fake)) == 0, "no model request sent on failed resume", result
        )
        harness.expect(
            target_path.read_text(encoding="utf-8").splitlines() == before_lines,
            "target session log untouched",
            result,
        )


def test_interactive_resume_abort_keeps_session_and_live_binding() -> None:
    """F3: interactive /resume abort for an unavailable account leaves the prior session log
    open/unchanged and does not poison the live provider's account binding for later turns."""
    home, workdir = harness.make_home()
    key_a = account_key("a@example.com", "a")
    key_b = account_key("b@example.com", "b")
    fake_codex.seed_codex_pool(
        home,
        [
            {
                "account_id": "a",
                "access_token": "tokenA",
                "refresh_token": "refreshA",
                "id_token": fake_codex.jwt_for("a@example.com", "a"),
            },
            {
                "account_id": "b",
                "access_token": "tokenB",
                "refresh_token": "refreshB",
                "id_token": fake_codex.jwt_for("b@example.com", "b"),
            },
        ],
        active="b",
    )
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        first = run_hax(home, workdir, fake, ["-p", "target-prompt"], {"HAX_NO_SESSION": "0"})
        harness.expect(first.returncode == 0, "target run succeeds", first)
        files = session_files(home)
        harness.expect(len(files) == 1, "one target session recorded", first)
        target_path = files[0]
        target_before = target_path.read_bytes()
        target_header = json.loads(target_before.split(b"\n", 1)[0])
        harness.expect(target_header.get("account") == key_b, "target bound to B", first)

        store_path = home / "state" / "hax" / "auth.json"
        store = json.loads(store_path.read_text(encoding="utf-8"))
        store["codex"]["active_account_id"] = key_a
        for acct in store["codex"]["accounts"]:
            if acct["account_id"] == "b":
                acct["access_token"] = fake_codex.jwt_for("b@example.com", "b", exp=1000)
        store_path.write_text(json.dumps(store) + "\n", encoding="utf-8")
        fake.token_status = 500
        fake.token_payload = {"error": "internal_error"}

        term = harness.Terminal(
            "",
            home=home,
            workdir=workdir,
            extra_env=codex_env(home, fake, {"HAX_NO_SESSION": "0"}),
        )
        term.wait_for("❯")
        term.record_output()
        term.type("prior-turn")
        term.send("Enter")
        term.wait_output(b"Hello", count=1, timeout=15)
        term.wait_for("❯")

        current_files = [p for p in session_files(home) if p != target_path]
        harness.expect(len(current_files) == 1, "one live session file", first)
        current_path = current_files[0]
        current_before = current_path.read_bytes()
        harness.expect(b"prior-turn" in current_before, "live session recorded prior turn", first)

        refreshes_before = fake.refresh_count
        fake.requests.clear()
        term.type("/resume")
        term.send("Enter")
        term.wait_for("resume a conversation")
        term.send("Enter")
        term.wait_output(b"cannot resume saved account", count=1, timeout=15)
        term.wait_for("❯")
        harness.expect(
            fake.refresh_count > refreshes_before,
            "preflight attempted to refresh the unavailable target account",
            first,
        )

        # Send a follow-up turn on the SAME session: must still run on account A.
        fake.requests.clear()
        term.type("after-abort")
        term.send("Enter")
        term.wait_output(b"Hello", count=2, timeout=15)
        term.wait_for("❯")

        followup_posts = model_posts(fake)
        harness.expect(len(followup_posts) >= 1, "follow-up model request made", first)
        harness.expect(
            all(
                p["authorization"] == "Bearer tokenA" and p["account"] == "a"
                for p in followup_posts
            ),
            "live provider binding still serves account A after aborted resume",
            first,
        )
        harness.expect(
            current_path.read_bytes().count(b"prior-turn") >= 1
            and b"after-abort" in current_path.read_bytes(),
            "follow-up recorded into original prior session log",
            first,
        )
        harness.expect(
            target_path.read_bytes() == target_before,
            "target session log never adopted or appended",
            first,
        )
        term.send("C-d")
        term.close()


harness.main(globals())
