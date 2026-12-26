#!/usr/bin/env python3
"""Harness self-test: real simulated OAuth login via FakeCodex + fake browser, stateful refresh
token rotation/lineage, scripted overrides, /oauth/revoke, and device-code endpoints.

MUST pass GREEN on unmodified production code: this proves the mock-first fixtures and the
existing Codex login/upsert paths work before regression tests rely on them.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import fake_codex
import harness
import pool_store

CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"


def _proxy_https_opener(fake: fake_codex.FakeCodex) -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context(cafile=fake.env["SSL_CERT_FILE"])
    proxy = fake.env["https_proxy"]
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({"https": proxy, "http": proxy}),
        urllib.request.HTTPSHandler(context=ctx),
    )


def _post_form(
    opener: urllib.request.OpenerDirector, url: str, params: dict[str, Any]
) -> tuple[int, dict[str, Any] | bytes]:
    body = urllib.parse.urlencode(params).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST")
    try:
        with opener.open(req, timeout=10) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw.decode("utf-8"))
        except Exception:
            return e.code, raw


def _post_json_direct(
    opener: urllib.request.OpenerDirector, url: str, obj: dict[str, Any]
) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(
        url,
        data=json.dumps(obj).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _list_codex_rows(term: harness.Terminal) -> tuple[int, str]:
    term.record_output()
    term.type("/accounts list")
    term.send("Enter")
    raw = term.wait_output(b"strategy:", timeout=8)
    text = raw.decode("utf-8", "replace")
    import re

    plain = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text).replace("\r", "")
    rows = sum(1 for ln in plain.splitlines() if "(acct-" in ln)
    return rows, plain


def _wait_pool_count(home: Path, expected: int, timeout: float = 8.0) -> None:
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
        f"timed out waiting for codex pool count {expected}; "
        f"last observed {last} in {pool_store.read_auth(home)!r}"
    )


def test_real_oauth_login_add_1_2_3_and_restart() -> None:
    home, workdir = harness.make_home()
    identities = [
        ("alpha.one@example.com", "acct-alpha"),
        ("bravo.two@example.com", "acct-bravo"),
        ("charlie.three@example.com", "acct-charlie"),
    ]
    env_extra = {
        "XDG_STATE_HOME": str(home / "state"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "HAX_PROVIDER": "codex",
    }
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        fake.queue_identities(identities)
        bin_dir = home / "fake-bin"
        env = fake.install_fake_browser(bin_dir)
        env.update(env_extra)

        term = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(140, 40))
        try:
            term.wait_for("❯", timeout=10)

            # /accounts add -> codex_login_run() picker -> Enter chooses browser
            # flow -> fake browser completes.
            def _do_add(n: int, email: str) -> None:
                term.type("/accounts add")
                term.send("Enter")
                term.wait_for("log in to ChatGPT with", timeout=6)
                term.send("Enter")
                term.wait_for(f"logged in as {email}", timeout=12)
                _wait_pool_count(home, n, timeout=12)
                time.sleep(0.4)

            _do_add(1, identities[0][0])
            keys_seen = []
            for n, (email, acct_id) in enumerate(identities, start=1):
                if n > 1:
                    _do_add(n, email)
                rows, plain = _list_codex_rows(term)
                try:
                    pool_store.assert_pool_invariants(home, n, list_output=rows)
                except AssertionError as exc:
                    raise harness.ScenarioFailure(
                        f"after add #{n}: {exc}\nlist output:\n{plain}"
                    ) from exc
                harness.expect(
                    email in plain and acct_id in plain,
                    f"step N={n}: expected {email} ({acct_id}) in /accounts list:\n{plain}",
                )
                cur_keys = sorted(pool_store.pool_keys(home))
                harness.expect(len(cur_keys) == n, f"unique pool keys at N={n}: {cur_keys}")
                keys_seen = cur_keys

            harness.expect(
                sorted(os.stat(pool_store.auth_path(home)).st_mode & 0o777 for _ in [0]) == [0o600],
                "auth.json mode is 0600 after adds",
            )
            term.send("C-d")
            term.wait_exit(timeout=5)
        finally:
            term.close()

        # Binary restart on the same scratch XDG_STATE_HOME must preserve all 3 pool keys and 0600.
        term2 = harness.Terminal("", home=home, workdir=workdir, extra_env=env, size=(140, 40))
        try:
            term2.wait_for("❯", timeout=10)
            rows, plain = _list_codex_rows(term2)
            pool_store.assert_pool_invariants(
                home, 3, list_output=rows, expected_keys=set(keys_seen)
            )
            harness.expect(rows == 3, f"restart /accounts list rows: {rows}\n{plain}")
        finally:
            term2.close()


def test_stateful_refresh_rotation_replay_and_overrides() -> None:
    home, _ = harness.make_home()
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        fake.stateful_tokens = True
        opener = _proxy_https_opener(fake)
        rt1 = "rt-self-seed-0001"
        fake.register_refresh_token(rt1, "rotate@example.com", "acct-rot")

        st, body = _post_form(
            opener,
            "https://auth.openai.com/oauth/token",
            {"grant_type": "refresh_token", "refresh_token": rt1, "client_id": CLIENT_ID},
        )
        harness.expect(
            st == 200
            and isinstance(body, dict)
            and bool(body.get("refresh_token"))
            and body.get("refresh_token") != rt1,
            f"first refresh must rotate rt1: status={st} body={body!r}",
        )
        assert isinstance(body, dict)
        rt2 = body["refresh_token"]
        harness.expect(
            len(fake.token_lineage) == 1
            and fake.token_lineage[0]["old"] == rt1
            and fake.token_lineage[0]["new"] == rt2,
            f"token lineage recorded: {fake.token_lineage!r}",
        )

        # Replay of superseded rt1 -> 401 refresh_token_reused, rt2 stays valid.
        st_replay, body_replay = _post_form(
            opener,
            "https://auth.openai.com/oauth/token",
            {"grant_type": "refresh_token", "refresh_token": rt1, "client_id": CLIENT_ID},
        )
        harness.expect(
            st_replay == 401
            and isinstance(body_replay, dict)
            and body_replay.get("error") == "refresh_token_reused",
            f"replay of rotated token must be 401 refresh_token_reused, "
            f"got {st_replay} {body_replay!r}",
        )

        # Never-issued token -> 400 invalid_grant.
        st_unknown, body_unknown = _post_form(
            opener,
            "https://auth.openai.com/oauth/token",
            {
                "grant_type": "refresh_token",
                "refresh_token": "rt-never-issued",
                "client_id": CLIENT_ID,
            },
        )
        harness.expect(
            st_unknown == 400
            and isinstance(body_unknown, dict)
            and body_unknown.get("error") == "invalid_grant",
            f"unknown refresh token must be 400 invalid_grant, got {st_unknown} {body_unknown!r}",
        )

        # Scripted WAF 403 HTML override must NOT consume or invalidate rt2 in the token table.
        fake.refresh_overrides.append({"status": 403, "body": "<html>WAF challenge block</html>"})
        st_ov, body_ov = _post_form(
            opener,
            "https://auth.openai.com/oauth/token",
            {"grant_type": "refresh_token", "refresh_token": rt2, "client_id": CLIENT_ID},
        )
        raw_ov = body_ov if isinstance(body_ov, bytes) else json.dumps(body_ov).encode()
        harness.expect(
            st_ov == 403 and b"WAF" in raw_ov, f"scripted WAF 403 override: {st_ov} {body_ov!r}"
        )

        st_rt2, body_rt2 = _post_form(
            opener,
            "https://auth.openai.com/oauth/token",
            {"grant_type": "refresh_token", "refresh_token": rt2, "client_id": CLIENT_ID},
        )
        harness.expect(
            st_rt2 == 200 and isinstance(body_rt2, dict) and bool(body_rt2.get("refresh_token")),
            f"rt2 must survive overridden WAF 403 and rotate normally: {st_rt2} {body_rt2!r}",
        )
        assert isinstance(body_rt2, dict)
        rt3 = body_rt2["refresh_token"]

        # /oauth/revoke (form-encoded, matching real HAX revoker) revokes rt3
        # server-side in fake state.
        fake.revoke_status = 200
        st_rev, _ = _post_form(
            opener,
            "https://auth.openai.com/oauth/revoke",
            {"token": rt3, "client_id": CLIENT_ID},
        )
        harness.expect(st_rev == 200, f"/oauth/revoke should return 200, got {st_rev}")
        st_after, body_after = _post_form(
            opener,
            "https://auth.openai.com/oauth/token",
            {"grant_type": "refresh_token", "refresh_token": rt3, "client_id": CLIENT_ID},
        )
        harness.expect(
            st_after in (400, 401),
            f"revoked rt3 must not refresh: {st_after} {body_after!r}",
        )


def test_device_code_and_authorization_code_pkce_exchange() -> None:
    home, _ = harness.make_home()
    with fake_codex.FakeCodex(home, mode="ok") as fake:
        fake.stateful_tokens = True
        opener = _proxy_https_opener(fake)

        # Device-code flow.
        fake.add_login_identity("device.user@example.com", "acct-device")
        st_u, user = _post_json_direct(
            opener,
            "https://auth.openai.com/api/accounts/deviceauth/usercode",
            {"client_id": CLIENT_ID},
        )
        harness.expect(
            st_u == 200 and "device_auth_id" in user and "user_code" in user,
            f"usercode: {st_u} {user!r}",
        )
        st_p, poll = _post_json_direct(
            opener,
            "https://auth.openai.com/api/accounts/deviceauth/token",
            {"device_auth_id": user["device_auth_id"], "user_code": user["user_code"]},
        )
        harness.expect(
            st_p == 200 and "authorization_code" in poll and "code_verifier" in poll,
            f"device poll: {st_p} {poll!r}",
        )
        st_t, tok = _post_form(
            opener,
            "https://auth.openai.com/oauth/token",
            {
                "grant_type": "authorization_code",
                "code": poll["authorization_code"],
                "code_verifier": poll["code_verifier"],
                "redirect_uri": "https://auth.openai.com/deviceauth/callback",
                "client_id": CLIENT_ID,
            },
        )
        harness.expect(
            st_t == 200
            and isinstance(tok, dict)
            and all(tok.get(k) for k in ("access_token", "id_token", "refresh_token")),
            f"device code exchange: {st_t} {tok!r}",
        )

        # Direct authorization_code + S256 PKCE single-use check against fake authorize endpoint.
        verifier = "test-verifier-string-with-enough-entropy-0123456789abcdef"
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        fake.add_login_identity("pkce.user@example.com", "acct-pkce")
        redir = "http://127.0.0.1:54321/auth/callback"
        authorize_url = "https://auth.openai.com/oauth/authorize?" + urllib.parse.urlencode(
            {
                "client_id": CLIENT_ID,
                "redirect_uri": redir,
                "response_type": "code",
                "state": "state-123",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        # Follow authorize without allowing external proxy on loopback redirect:
        # inspect 302 directly.
        ctx = ssl.create_default_context(cafile=fake.env["SSL_CERT_FILE"])
        import http.client

        proxy_url = urllib.parse.urlparse(fake.env["https_proxy"])
        conn = http.client.HTTPSConnection(
            "auth.openai.com",
            443,
            context=ctx,
            timeout=10,
        )
        # Use tunnel via proxy explicitly with set_tunnel so no external socket is opened.
        assert proxy_url.hostname is not None
        conn = http.client.HTTPSConnection(
            proxy_url.hostname, proxy_url.port, context=ctx, timeout=10
        )
        conn.set_tunnel("auth.openai.com", 443)
        conn.request(
            "GET",
            urllib.parse.urlsplit(authorize_url).path
            + "?"
            + urllib.parse.urlsplit(authorize_url).query,
        )
        resp = conn.getresponse()
        loc = resp.getheader("Location") or ""
        resp.read()
        conn.close()
        harness.expect(
            resp.status == 302 and loc.startswith(redir + "?"),
            f"authorize 302 to loopback: {resp.status} {loc!r}",
        )
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)
        code = qs["code"][0]

        st_pkce, tok_pkce = _post_form(
            opener,
            "https://auth.openai.com/oauth/token",
            {
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": verifier,
                "redirect_uri": redir,
                "client_id": CLIENT_ID,
            },
        )
        harness.expect(
            st_pkce == 200 and isinstance(tok_pkce, dict) and bool(tok_pkce.get("refresh_token")),
            f"PKCE exchange: {st_pkce} {tok_pkce!r}",
        )
        st_reuse, body_reuse = _post_form(
            opener,
            "https://auth.openai.com/oauth/token",
            {
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": verifier,
                "redirect_uri": redir,
                "client_id": CLIENT_ID,
            },
        )
        harness.expect(
            st_reuse == 400, f"authorization code must be single-use, got {st_reuse} {body_reuse!r}"
        )


harness.main(globals())
