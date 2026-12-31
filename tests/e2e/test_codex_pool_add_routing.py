#!/usr/bin/env python3
"""Regression tests for /accounts add pool cardinality and per-route add dispatch.

R5 (T-ADD-01): real simulated OAuth login + /accounts add 1 -> 2 -> 3, then explicit remove of
ONE target -> N-1, then binary restart on the same scratch XDG_STATE_HOME -> exact surviving
pool keys persist and mode stays 0600. Expected GREEN on current Codex path.
R6 (T-PLG-04, bug hax-hlj.9): /accounts on non-Codex routes (ENV pools on openai/fakevendor
and NONE pool-less routes) must NOT run Codex OAuth, must never print auth.openai.com login
URLs, must name the resolved route in guidance/messages, and must not mutate Codex store.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

import fake_codex
import fake_vendors
import harness
import pool_store

CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"


def _plain(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text).replace("\r", "")


def _list_codex_rows(term: harness.Terminal) -> tuple[int, str]:
    term.wait_for_input()
    term.record_output()
    term.type("/accounts list")
    term.send("Enter")
    raw = term.wait_output(b"strategy:", timeout=8)
    plain = _plain(raw.decode("utf-8", "replace"))
    rows = sum(1 for ln in plain.splitlines() if "(acct-" in ln)
    return rows, plain


def _wait_pool_count(home: Path, expected: int, timeout: float = 12.0) -> None:
    deadline = time.monotonic() + timeout
    last = -1
    while time.monotonic() < deadline:
        try:
            last = len(pool_store.accounts(home))
        except Exception:
            last = -1
        if last == expected:
            return
        time.sleep(0.1)
    raise harness.ScenarioFailure(
        f"timed out waiting for pool count {expected}; "
        f"last={last} auth={pool_store.read_auth(home)!r}"
    )


def test_r5_add_1_2_3_remove_and_restart_roundtrip() -> None:
    home, workdir = harness.make_home()
    identities = [
        ("one@example.com", "acct-one"),
        ("two@example.com", "acct-two"),
        ("three@example.com", "acct-three"),
    ]
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        fake.revoke_status = 200
        fake.queue_identities(identities)
        env = fake.install_fake_browser(home / "fake-bin")
        env.update(
            {
                "XDG_STATE_HOME": str(home / "state"),
                "XDG_CONFIG_HOME": str(home / ".config"),
                # Fresh empty codex route stays interactive in no-provider state (.16);
                # add runs OAuth.
                "HAX_PROVIDER": "codex",
                "HAX_MODEL": "gpt-5",
            }
        )

        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(140, 40))
        try:
            term.wait_for("❯", timeout=10)
            for n, (email, _) in enumerate(identities, start=1):
                siblings_snap = {}
                if n > 1:
                    prev_keys = pool_store.pool_keys(home)
                    prev_snap = pool_store.snapshot_accounts(home)
                    siblings_snap = {k: prev_snap[i] for i, k in enumerate(prev_keys)}
                term.type("/accounts add")
                term.send("Enter")
                term.wait_for("log in to ChatGPT with", timeout=6)
                term.send("Enter")
                term.wait_for(f"logged in as {email}", timeout=12)
                _wait_pool_count(home, n)
                time.sleep(0.4)
                rows, plain = _list_codex_rows(term)
                pool_store.assert_pool_invariants(
                    home, n, list_output=rows, snapshots=siblings_snap
                )
                harness.expect(
                    email in plain, f"account {email} missing from list at N={n}:\n{plain}"
                )

            before_remove_keys = set(pool_store.pool_keys(home))
            # Remove ONE explicit target: three@example.com -> 2 rows remain, N-1 invariant.
            removed_key = next(k for k in before_remove_keys if "three@example.com" in k)
            term.record_output()
            term.type("/accounts remove three@example.com")
            term.send("Enter")
            term.wait_for("removed codex account three@example.com", timeout=8)
            _wait_pool_count(home, 2)
            expected_after_remove = before_remove_keys - {removed_key}
            rows_after, _plain_after = _list_codex_rows(term)
            pool_store.assert_pool_invariants(
                home, 2, list_output=rows_after, expected_keys=expected_after_remove
            )
        finally:
            term.send("C-d")
            try:
                term.wait_exit(timeout=5)
            except Exception:
                pass
            term.close()

        term2 = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(140, 40))
        try:
            term2.wait_for("❯", timeout=10)
            rows2, _plain2 = _list_codex_rows(term2)
            pool_store.assert_pool_invariants(
                home, 2, list_output=rows2, expected_keys=expected_after_remove
            )
        finally:
            term2.close()


def _run_r6_route(route_id: str) -> None:
    home, workdir = harness.make_home()
    fv_routes = {
        route_id: {
            "dialect": "anthropic-messages" if route_id == "anthropic" else "openai-responses",
            "models": [f"fake-{route_id}-m1"],
        }
    }
    keys = (f"sk-r6-{route_id}-1", f"sk-r6-{route_id}-2")
    with fake_vendors.FakeVendors(
        routes=fv_routes, key_labels={keys[0]: "k1", keys[1]: "k2"}
    ) as fv:
        if route_id in ("openai", "anthropic"):
            block = {"api_key_pool_env": f"R6_K1_{route_id.upper()},R6_K2_{route_id.upper()}"}
            pool_store.write_hax_config(
                home,
                {"providers": {route_id: block}},
                env={"XDG_CONFIG_HOME": str(home / ".config")},
            )
        else:
            block = {
                "api": "openai-completions",
                "base_url": f"{fv.base_url}/v1",
                "api_key_pool_env": "R6_FV_K1,R6_FV_K2",
            }
            pool_store.write_hax_config(
                home,
                {"providers": {"fakevendor": block}},
                env={"XDG_CONFIG_HOME": str(home / ".config")},
            )
            # Keep route-specific dialect openai-completions for fakevendor.
            fv.routes[route_id]["dialect"] = "openai-completions"

        with fake_codex.FakeCodex(home, mode="ok", vendor_proxy_port=fv.port) as fake:
            # Install fake browser + queue identity: if buggy /accounts add invokes codex_login_run,
            # it auto-completes OAuth against FakeCodex quickly (no 10-minute hang) and visibly
            # hits the fake token endpoint + mutates Codex auth.json.
            fake.add_login_identity("intruder-codex@example.com", "acct-intruder")
            env = fake.install_fake_browser(home / "fake-bin")
            env.update(
                {
                    "XDG_STATE_HOME": str(home / "state"),
                    "XDG_CONFIG_HOME": str(home / ".config"),
                    "HAX_PROVIDER": route_id,
                    "HAX_MODEL": f"fake-{route_id}-m1",
                    f"R6_K1_{route_id.upper()}": keys[0],
                    f"R6_K2_{route_id.upper()}": keys[1],
                    "R6_FV_K1": keys[0],
                    "R6_FV_K2": keys[1],
                }
            )

            # Pre-existing legitimate Codex pool must remain untouched by /accounts add
            # on another route.
            fake.seed_codex_pool(
                home,
                [
                    {
                        "account_id": "acct-existing",
                        "access_token": fake_codex.jwt_for("existing@example.com", "acct-existing"),
                        "refresh_token": "rt-existing-codex",
                        "id_token": fake_codex.jwt_for("existing@example.com", "acct-existing"),
                    }
                ],
                active="acct-existing",
            )
            codex_before = pool_store.read_auth(home).get("codex")
            before_codex_keys = set(pool_store.pool_keys(home))
            term = harness.Terminal(
                "",
                args=[f"--provider={route_id}"],
                home=home,
                workdir=workdir,
                extra_env=env,
                size=(150, 40),
            )
            screen = ""
            try:
                term.wait_for("❯", timeout=12)
                term.type("/accounts add")
                term.send("Enter")
                deadline = time.monotonic() + 10.0
                picker_confirmed = False
                while time.monotonic() < deadline:
                    screen = _plain(term.screen())
                    if "log in to ChatGPT with" in screen and not picker_confirmed:
                        term.send("Enter")
                        picker_confirmed = True
                        time.sleep(0.3)
                        continue
                    if (
                        "api_key_pool_env" in screen
                        or "logged in as" in screen
                        or "approve the login in your browser" in screen
                    ):
                        time.sleep(1.5)
                        screen = _plain(term.screen())
                        break
                    time.sleep(0.2)
            finally:
                term.send("C-c")
                time.sleep(0.2)
                term.close()

            codex_after = pool_store.read_auth(home).get("codex")
            token_posts = [
                r
                for r in fake.requests
                if r["method"] == "POST" and r["path"].startswith("/oauth/token")
            ]
            opened = fake.opened_urls()
            auth_urls = (
                fake.added_urls
                if hasattr(fake, "added_urls")
                else [u for u in fake.opened_urls() if "auth.openai.com" in u]
            )
            authorize_hits = [r for r in fake.requests if r["path"].startswith("/oauth/authorize")]

            problems = []
            if (
                "auth.openai.com" in screen
                or "approve the login in your browser" in screen
                or auth_urls
                or authorize_hits
                or "log in to ChatGPT with" in screen
            ):
                problems.append(
                    "Codex OAuth flow/URL was triggered on non-Codex route "
                    f"(browser URLs opened={len(opened)}, authorize hits={len(authorize_hits)})"
                )
            if token_posts:
                problems.append(
                    f"{len(token_posts)} requests hit fake Codex /oauth/token during non-Codex add"
                )
            if "api_key_pool_env" not in screen:
                problems.append(
                    "missing actionable api_key_pool_env config guidance in REPL output"
                )
            if codex_before != codex_after:
                problems.append(
                    f"Codex credential pool in auth.json was modified: count "
                    f"{len(codex_before['accounts']) if codex_before else 0} -> "
                    f"{len(codex_after['accounts']) if codex_after else 0}"
                )
            try:
                pool_store.assert_pool_invariants(home, 1, expected_keys=before_codex_keys)
            except AssertionError as exc:
                problems.append(f"assert_pool_invariants on untouched Codex pool failed: {exc}")

            if problems:
                raise harness.ScenarioFailure(
                    f"R6 (T-PLG-04 / .9) on route '{route_id}':\n"
                    + "\n".join(problems)
                    + f"\n--- REPL pane after /accounts add ---\n{screen}"
                )


def test_r6_add_on_builtin_openai_pool_does_not_run_codex_oauth() -> None:
    _run_r6_route("openai")


def test_r6_add_on_builtin_anthropic_pool_does_not_run_codex_oauth() -> None:
    _run_r6_route("anthropic")


def test_r6_add_on_custom_fakevendor_pool_does_not_run_codex_oauth() -> None:
    _run_r6_route("fakevendor")


def _assert_sentinel_codex_untouched(
    home: Path,
    keys: set[str],
    snaps: dict[str, dict[str, Any]],
    codex_entry_before: dict[str, Any] | None,
) -> None:
    pool_store.assert_pool_invariants(home, 1, expected_keys=keys, snapshots=snaps)
    after = pool_store.read_auth(home).get("codex")
    harness.expect(
        after == codex_entry_before,
        f"Codex entry in auth.json changed on non-Codex /accounts verbs: "
        f"before={codex_entry_before!r} after={after!r}",
    )


def _seed_sentinel(
    fake: fake_codex.FakeCodex, home: Path
) -> tuple[set[str], dict[str, dict[str, Any]], dict[str, Any] | None]:
    fake.seed_codex_pool(
        home,
        [
            {
                "account_id": "acct-sentinel",
                "access_token": fake_codex.jwt_for("sentinel@example.com", "acct-sentinel"),
                "refresh_token": "rt-sentinel",
                "id_token": fake_codex.jwt_for("sentinel@example.com", "acct-sentinel"),
            }
        ],
        active="acct-sentinel",
    )
    keys = set(pool_store.pool_keys(home))
    snap_list = pool_store.snapshot_accounts(home)
    snaps = {k: snap_list[i] for i, k in enumerate(pool_store.pool_keys(home))}
    codex_entry_before = pool_store.read_auth(home).get("codex")
    return keys, snaps, codex_entry_before


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", _plain(text))


def _send_line(term: harness.Terminal, line: str, marker: str, timeout: float = 8) -> str:
    term.record_output()
    term.type(line)
    term.send("Enter")
    term.wait_output(marker.encode(), timeout=timeout)
    time.sleep(0.25)
    return _norm(term.screen())


def _run_none_route(route_id: str, with_api_key_env: bool) -> None:
    home, workdir = harness.make_home()
    fv_routes: dict[str, dict[str, Any]] = {}
    cfg: dict[str, object] = {"provider": route_id}
    if route_id != "mock":
        block: dict[str, str] = {"base_url": "http://127.0.0.1:1/v1"}
        fv_routes[route_id] = {
            "dialect": "openai-completions",
            "models": [f"fake-{route_id}-m1"],
        }
        block["api"] = "openai-completions"
        if with_api_key_env:
            block["api_key_env"] = f"KEY_ENV_{route_id.upper()}"
        cfg["providers"] = {route_id: block}
    with fake_vendors.FakeVendors(routes=fv_routes, key_labels={}) as fv:
        if "providers" in cfg:
            provs = cfg["providers"]
            assert isinstance(provs, dict)
            provs[route_id]["base_url"] = f"{fv.base_url}/v1"
        pool_store.write_hax_config(home, cfg, env={"XDG_CONFIG_HOME": str(home / ".config")})
        with fake_codex.FakeCodex(home, mode="ok", vendor_proxy_port=fv.port) as fake:
            fake.add_login_identity("intruder@example.com", "acct-intruder")
            env = fake.install_fake_browser(home / "fake-bin")
            env.update(
                {
                    "XDG_STATE_HOME": str(home / "state"),
                    "XDG_CONFIG_HOME": str(home / ".config"),
                    "HAX_PROVIDER": route_id,
                    "HAX_NO_SESSION": "1",
                }
            )
            env["HAX_MODEL"] = "mock-model" if route_id == "mock" else f"fake-{route_id}-m1"
            if with_api_key_env and route_id != "mock":
                env[f"KEY_ENV_{route_id.upper()}"] = f"sk-single-{route_id}"

            keys, snaps, codex_entry_before = _seed_sentinel(fake, home)
            term = harness.Terminal(
                "",
                args=[f"--provider={route_id}"],
                home=home,
                workdir=workdir,
                extra_env=env,
                size=(160, 45),
            )
            try:
                term.wait_for("❯", timeout=12)
                pane_all = _send_line(term, "/accounts add", "has no account login flow")
                pane_all += _send_line(term, "/accounts list", "configured for")
                pane_all += _send_line(term, "/accounts pin foo", "pin an account")
                pane_all += _send_line(term, "/accounts unpin", "nothing to unpin")
                pane_all += _send_line(term, "/accounts remove foo", "cannot remove 'foo'")
            finally:
                term.send("C-c")
                time.sleep(0.2)
                term.close()

            pane_all = _norm(pane_all)
            problems = []
            expected_fragments = [
                f"route {route_id} has no account login flow",
                f"providers.{route_id}.api_key_pool_env",
                f"no credential pool (api_key_pool_env) configured for {route_id}",
                f"no credential pool (api_key_pool_env) is configured for {route_id}",
                "cannot remove 'foo'",
            ]
            for frag in expected_fragments:
                if frag not in pane_all:
                    problems.append(f"missing expected fragment {frag!r} in NONE verb output")

            forbidden = [
                "log in to ChatGPT with",
                "logged in as",
                "approve the login in your browser",
                "auth.openai.com",
                "no hax-managed codex accounts",
                "codex pinned to account",
                "codex unpinned",
                "removed codex account",
            ]
            for bad in forbidden:
                if bad in pane_all:
                    problems.append(
                        f"hardcoded Codex/OAuth notice leaked on {route_id} NONE route: {bad!r}"
                    )
            if fake.opened_urls():
                problems.append(f"fake browser opened on NONE route: {fake.opened_urls()!r}")
            token_posts = [
                r
                for r in fake.requests
                if r["method"] == "POST" and r["path"].startswith("/oauth/token")
            ]
            authorize_hits = [r for r in fake.requests if r["path"].startswith("/oauth/authorize")]
            if token_posts or authorize_hits:
                problems.append(
                    f"OAuth traffic hit fake IdP on NONE route: "
                    f"token={len(token_posts)} authorize={len(authorize_hits)}"
                )
            try:
                _assert_sentinel_codex_untouched(home, keys, snaps, codex_entry_before)
            except (AssertionError, harness.ScenarioFailure) as exc:
                problems.append(str(exc))
            if problems:
                raise harness.ScenarioFailure(
                    f"NONE route /accounts matrix failed on '{route_id}':\n"
                    + "\n".join(problems)
                    + f"\n--- captured output ---\n{pane_all[-4000:]}"
                )


def test_r6_none_add_and_verbs_on_custom_api_key_env_only_route() -> None:
    _run_none_route("custom", with_api_key_env=True)


def test_r6_none_add_and_verbs_on_poolless_custom_route() -> None:
    _run_none_route("customempty", with_api_key_env=False)


def test_r6_none_add_and_verbs_on_mock_route() -> None:
    _run_none_route("mock", with_api_key_env=False)


def _run_env_verb_matrix(route_id: str) -> None:
    home, workdir = harness.make_home()
    fv_routes = {
        route_id: {
            "dialect": "anthropic-messages" if route_id == "anthropic" else "openai-completions",
            "models": [f"fake-{route_id}-m1"],
        }
    }
    keys = (f"sk-env-mx-{route_id}-1", f"sk-env-mx-{route_id}-2")
    env_names = (
        ("ENV_MX_FV_K1", "ENV_MX_FV_K2")
        if route_id == "fakevendor"
        else (f"ENV_MX_K1_{route_id.upper()}", f"ENV_MX_K2_{route_id.upper()}")
    )
    with fake_vendors.FakeVendors(
        routes=fv_routes, key_labels={keys[0]: "k1", keys[1]: "k2"}
    ) as fv:
        if route_id == "openai":
            block = {"api_key_pool_env": f"{env_names[0]},{env_names[1]}"}
        else:
            block = {
                "api": "openai-completions",
                "base_url": f"{fv.base_url}/v1",
                "api_key_pool_env": f"{env_names[0]},{env_names[1]}",
            }
        pool_store.write_hax_config(
            home,
            {"providers": {route_id: block}},
            env={"XDG_CONFIG_HOME": str(home / ".config")},
        )
        with fake_codex.FakeCodex(home, mode="ok", vendor_proxy_port=fv.port) as fake:
            env = fake.install_fake_browser(home / "fake-bin")
            env.update(
                {
                    "XDG_STATE_HOME": str(home / "state"),
                    "XDG_CONFIG_HOME": str(home / ".config"),
                    "HAX_PROVIDER": route_id,
                    "HAX_MODEL": f"fake-{route_id}-m1",
                    env_names[0]: keys[0],
                    env_names[1]: keys[1],
                    "HAX_NO_SESSION": "1",
                }
            )
            sk, ssnaps, codex_before = _seed_sentinel(fake, home)
            term = harness.Terminal(
                "",
                args=[f"--provider={route_id}"],
                home=home,
                workdir=workdir,
                extra_env=env,
                size=(150, 40),
            )
            try:
                term.wait_for("❯", timeout=12)
                out_list = _send_line(term, "/accounts list", "strategy:")
                out_pin = _send_line(
                    term, f"/accounts pin {env_names[0]}", "pinned to account", timeout=8
                )
                out_pin_bad = _send_line(
                    term, "/accounts pin NOT_A_POOL_ENV", "has no account pool env var", timeout=8
                )
                out_unpin = _send_line(term, "/accounts unpin", "unpinned", timeout=8)
                out_remove = _send_line(
                    term,
                    f"/accounts remove {env_names[1]}",
                    "cannot be removed via /accounts remove",
                    timeout=8,
                )
            finally:
                term.send("C-c")
                time.sleep(0.2)
                term.close()

            problems = []
            if (
                env_names[0] not in out_list
                or env_names[1] not in out_list
                or "strategy:" not in out_list
            ):
                problems.append(f"ENV list did not show env names and strategy:\n{out_list}")
            want_pin = f"{route_id} pinned to account {env_names[0]}"
            if want_pin not in out_pin:
                problems.append(f"expected {want_pin!r} in pin output, got:\n{out_pin}")
            if f"{route_id} has no account pool env var 'NOT_A_POOL_ENV'" not in out_pin_bad:
                problems.append(f"unexpected bad-pin message:\n{out_pin_bad}")
            if f"{route_id} unpinned" not in out_unpin:
                problems.append(f"expected '{route_id} unpinned', got:\n{out_unpin}")
            want_remove = (
                f"{route_id} static-key pool credentials come from api_key_pool_env config "
                "and cannot be removed via /accounts remove"
            )
            if want_remove not in _norm(out_remove):
                problems.append(f"expected {want_remove!r} in remove output, got:\n{out_remove}")
            try:
                _assert_sentinel_codex_untouched(home, sk, ssnaps, codex_before)
            except (AssertionError, harness.ScenarioFailure) as exc:
                problems.append(str(exc))
            if fake.opened_urls():
                problems.append(f"browser opened on ENV route: {fake.opened_urls()!r}")
            if problems:
                raise harness.ScenarioFailure(
                    f"ENV verb matrix failed on '{route_id}':\n"
                    + "\n".join(problems)
                    + f"\n--- list ---\n{out_list}\n--- pin ---\n"
                    f"{out_pin}\n--- remove ---\n{out_remove}"
                )


def test_r6_env_verb_matrix_builtin_openai() -> None:
    _run_env_verb_matrix("openai")


def test_r6_env_verb_matrix_custom_fakevendor() -> None:
    _run_env_verb_matrix("fakevendor")


harness.main(globals())
