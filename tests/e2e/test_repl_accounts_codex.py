#!/usr/bin/env python3
"""Binary-visible /accounts management against a preseeded codex pool and the fake chatgpt.com
fixture (so /login-model startup can reach its pinned model probe). Pool transforms themselves
stay covered by tests/providers/test_codex_accounts.c; here the assertions are the rendered
list marks, pin confirmation, and remove confirmation visible from the REPL."""

import json

import fake_codex
import harness


def test_accounts_list_pin_remove() -> None:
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
        env = dict(fake.env)
        env["XDG_STATE_HOME"] = str(home / "state")
        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env)
        term.wait_for("❯")

        term.type("/accounts list")
        term.send("Enter")
        term.wait_for("a@example.com (a) — active — current")
        term.wait_for("b@example.com (b)")

        term.type("/accounts pin b")
        term.send("Enter")
        term.wait_for("codex pinned to account b")

        # An explicit /accounts pin is a hard pin: even retry-class failures must not move the
        # request to another account or emit the switch notice.
        fake.requests.clear()
        fake.mode = "failover-once:workspace_owner_usage_limit_reached"
        term.record_output()
        term.type("hi")
        term.send("Enter")
        output = term.wait_output(b"Hello", timeout=10)
        posts = [r for r in fake.requests if r["method"] == "POST"]
        assert len(posts) == 1, f"expected one pinned prompt request, got {posts!r}"
        assert posts[0]["account"] == "b", f"explicit pin left account b: {posts[0]!r}"
        assert posts[0]["authorization"] == "Bearer tokenB", f"wrong pinned token: {posts[0]!r}"
        assert b"switched to account" not in output, output.decode("utf-8", "replace")
        fake.mode = "ok"
        fake.fail_account = "a"

        term.type("/accounts unpin")
        term.send("Enter")
        term.wait_for("codex unpinned")

        term.type("/accounts list")
        term.send("Enter")
        term.wait_for("b@example.com (b)")
        # pinned marker gone
        screen = term.screen()
        assert " — pinned" not in screen, screen

        term.type("/accounts remove a")
        term.send("Enter")
        term.wait_for("removed codex account a")
        term.wait_for("could not revoke the token server-side — it expires on its own")
        term.wait_for("❯")

        term.type("/accounts list")
        term.send("Enter")
        term.wait_for("b@example.com (b) — active")
        term.close()


def test_logout_all_rejected() -> None:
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
    store_path = home / "state" / "hax" / "auth.json"
    before = store_path.read_bytes()
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        env = dict(fake.env)
        env["XDG_STATE_HOME"] = str(home / "state")
        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env)
        term.wait_for("❯")

        term.type("/logout --all")
        term.send("Enter")
        term.wait_for("--all is not supported")
        term.wait_for("/accounts remove")

        term.type("/logout codex --all")
        term.send("Enter")
        term.wait_for("--all is not supported")

        term.type("/accounts list")
        term.send("Enter")
        term.wait_for("b@example.com (b)")
        term.close()
    after = store_path.read_bytes()
    assert before == after, "auth.json must be byte-identical after rejected --all"


harness.main(globals())
