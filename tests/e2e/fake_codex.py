#!/usr/bin/env python3
"""Test-only fake for the pinned ChatGPT/Codex endpoints."""

from __future__ import annotations

import base64
import hashlib
import http.client
import http.server
import json
import os
import socket
import ssl
import subprocess
import threading
import urllib.parse
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]

ALLOWED_HOSTS = {"chatgpt.com", "auth.openai.com", "api.openai.com", "api.anthropic.com"}
VENDOR_PATHS = {
    "/v1/models",
    "/models",
    "/v1/chat/completions",
    "/chat/completions",
    "/v1/responses",
    "/responses",
    "/v1/messages",
    "/messages",
}


def _openssl(*args: str) -> None:
    subprocess.run(
        ["openssl", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def jwt_for(email: str, account_id: str, exp: int = 9999999999) -> str:
    header = _b64url(b'{"alg":"none","typ":"JWT"}')
    payload = _b64url(
        json.dumps(
            {
                "email": email,
                "https://api.openai.com/auth": {"chatgpt_account_id": account_id},
                "exp": exp,
            },
            separators=(",", ":"),
        ).encode()
    )
    return f"{header}.{payload}.sig"


def pool_key(email: str, account_id: str) -> str:
    return f"{len(email.encode())}:{email}|{account_id}"


def _parse_form(raw: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in urllib.parse.parse_qsl(raw.decode("utf-8", "replace"), keep_blank_values=True):
        out[k] = v
    return out


def _parse_body(raw: bytes, content_type: str) -> tuple[dict[str, Any], str]:
    ct = (content_type or "").lower()
    if "application/json" in ct:
        try:
            return json.loads(raw or b"{}"), "json"
        except Exception:
            return {}, "json"
    if "application/x-www-form-urlencoded" in ct:
        return _parse_form(raw), "form"
    # try json then form
    try:
        return json.loads(raw or b"{}"), "json"
    except Exception:
        return _parse_form(raw), "form"


class FakeCodex:
    def __init__(self, home: Path, mode: str = "ok", vendor_proxy_port: int | None = None) -> None:
        self.home = home
        self.mode = mode
        self.marker: str | None = None
        self.fail_account: str = "a"
        self.fail_all: bool = False
        self.fail_once: bool = False
        self._fail_once_done: bool = False
        if mode.startswith("failover-all:"):
            self.marker = mode[len("failover-all:") :]
            self.fail_all = True
            self.mode = "failover"
        elif mode.startswith("failover-once:"):
            self.marker = mode[len("failover-once:") :]
            self.fail_once = True
            self.mode = "failover"
        elif mode.startswith("failover:"):
            rest = mode[len("failover:") :]
            parts = rest.split(":", 1)
            if len(parts) == 1:
                self.marker = parts[0] if parts[0] else None
            else:
                self.fail_account = parts[0]
                self.marker = parts[1] if parts[1] else None
            self.mode = "failover"
        elif mode == "bare-429":
            self.mode = "bare-429"

        self.refresh_count = 0
        self.revoke_status = 404
        self.token_status = 200
        self.token_payload: dict[str, Any] | None = None
        self.token_status_explicit = False
        self.token_payload_explicit = False
        self.requests: list[dict[str, Any]] = []
        self.dir = home / "fake-codex"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.stateful_tokens: bool = False
        self.identity_queue: list[tuple[str, str] | dict[str, str]] = []
        self.auto_approve_device: bool = True
        self.auto_default_identity: bool = True
        self.account_status: dict[str, int] = {}
        self.usage_overrides: dict[str, tuple[int, dict[str, Any]]] = {}
        self.response_text: str = "Hello"
        self.response_scenario: dict[str, str] = {}  # account/email/token -> scenario
        self.response_overrides: list[dict[str, Any]] = []  # next-N scripted
        self.refresh_overrides: list[dict[str, Any]] = []
        self._issued_codes: dict[str, dict[str, Any]] = {}
        self._refresh_tokens: dict[str, dict[str, Any]] = {}
        self._token_lock = threading.RLock()
        self.token_gate: threading.Barrier | None = None
        self._issued_refresh: set[str] = set()
        self._device_sessions: dict[str, dict[str, Any]] = {}
        self.token_lineage: list[dict[str, Any]] = []
        self.refresh_events: list[dict[str, Any]] = []
        self.refresh_tokens_presented: list[str] = []
        self.opened_urls_file = self.dir / "opened_urls.txt"
        self.opened_urls_file.write_text("", encoding="utf-8")
        self.refused_connects: list[str] = []
        self.vendor_proxy_port = vendor_proxy_port
        self.vendor_proxy_url = None
        self._request_counter = 0
        self._tool_call_done = False
        self._cert_files()
        self._servers()

    # ---- identity queue helpers ----
    def queue_identities(self, identities: Iterable[tuple[str, str] | dict[str, str]]) -> None:
        self.identity_queue.extend(identities)

    def add_login_identity(self, email: str, account_id: str) -> None:
        self.identity_queue.append((email, account_id))

    def register_refresh_token(
        self,
        token: str,
        email: str | None = None,
        account_id: str | None = None,
        access_token: str | None = None,
    ) -> None:
        self._refresh_tokens[token] = {
            "email": email or "",
            "account_id": account_id or "",
            "access_token": access_token,
            "used": False,
            "revoked": False,
            "superseded_by": None,
        }

    def seed_codex_pool(self, home: Path, accounts: list[dict[str, str]], active: str) -> None:
        seed_codex_pool(home, accounts, active)
        for a in accounts:
            rt = a.get("refresh_token")
            email = a.get("email") or ""
            if not email:
                try:
                    import base64
                    import json as _json

                    parts = (a.get("id_token") or "").split(".")
                    claims = _json.loads(
                        base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
                    )
                    email = claims.get("email") or ""
                except Exception:
                    email = ""
            if rt:
                self.register_refresh_token(rt, email, a.get("account_id"), a.get("access_token"))

    def _next_identity(self) -> tuple[str, str]:
        if self.identity_queue:
            item = self.identity_queue.pop(0)
            if isinstance(item, dict):
                return item.get("email", "fake@example.com"), item.get("account_id", "fakeacct")
            return item[0], item[1]
        if self.auto_default_identity:
            return "fake@example.com", "fakeacct"
        raise RuntimeError("no identity queued")

    def opened_urls(self) -> list[str]:
        try:
            return [x for x in self.opened_urls_file.read_text().splitlines() if x.strip()]
        except FileNotFoundError:
            return []

    def install_fake_browser(self, bin_dir: Path | None = None) -> dict[str, str]:
        if bin_dir is None:
            bin_dir = self.home / "fake-bin"
        return install_fake_browser(self, bin_dir)

    def _cert_files(self) -> None:
        ca_key = self.dir / "ca.key"
        ca_crt = self.dir / "ca.crt"
        srv_key = self.dir / "server.key"
        srv_csr = self.dir / "server.csr"
        srv_crt = self.dir / "server.crt"
        ext = self.dir / "server.ext"
        _openssl(
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=hax-test-ca",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_crt),
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-addext",
            "subjectKeyIdentifier=hash",
        )
        _openssl(
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=chatgpt.com",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
        )
        ext.write_text(
            "subjectAltName=DNS:chatgpt.com,DNS:auth.openai.com,DNS:api.openai.com,DNS:api.anthropic.com\n"
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
        )
        _openssl(
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_crt),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            str(ext),
            "-out",
            str(srv_crt),
        )
        self.ca_bundle = ca_crt
        self.server_cert = srv_crt
        self.server_key = srv_key

    def _servers(self) -> None:
        fixture = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def _record(self) -> tuple[dict[str, Any], bytes]:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length else b""
                entry = {
                    "method": self.command,
                    "path": self.path,
                    "authorization": self.headers.get("Authorization"),
                    "account": self.headers.get("chatgpt-account-id"),
                    "session_id": self.headers.get("session-id")
                    or self.headers.get("x-client-request-id"),
                    "openai_beta": self.headers.get("OpenAI-Beta")
                    or self.headers.get("openai-beta"),
                    "originator": self.headers.get("originator"),
                    "content_type": self.headers.get("Content-Type"),
                    "body": raw.decode("utf-8", "replace"),
                    "raw_body": raw,
                    "request_index": fixture._request_counter,
                }
                fixture._request_counter += 1
                fixture.requests.append(entry)
                return entry, raw

            def _json(self, status: int, payload: Any) -> None:
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _forward_vendor(self, entry: dict[str, Any], raw: bytes) -> None:
                port = fixture.vendor_proxy_port
                if not port:
                    self.send_error(404)
                    return
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                    headers = {}
                    for k, v in self.headers.items():
                        lk = k.lower()
                        if lk in (
                            "host",
                            "content-length",
                            "connection",
                            "proxy-connection",
                            "transfer-encoding",
                        ):
                            continue
                        headers[k] = v
                    conn.request(
                        self.command, self.path, body=raw if raw else None, headers=headers
                    )
                    resp = conn.getresponse()
                    data = resp.read()
                    self.send_response(resp.status)
                    for k, v in resp.getheaders():
                        lk = k.lower()
                        if lk in ("content-length", "connection", "transfer-encoding"):
                            continue
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    conn.close()
                except Exception as e:
                    self.send_error(502, str(e))

            def do_GET(self) -> None:
                entry, raw = self._record()
                path = self.path.split("?", 1)[0]
                if path.startswith("/oauth/authorize"):
                    self._handle_authorize(self.path)
                    return
                if path == "/backend-api/wham/usage":
                    acct = self.headers.get("chatgpt-account-id")
                    if acct in fixture.usage_overrides:
                        st, payload = fixture.usage_overrides[acct]
                        self._json(st, payload)
                        return
                    self._json(
                        200,
                        {
                            "plan_type": "plus",
                            "rate_limit": {
                                "primary_window": {
                                    "used_percent": 12,
                                    "reset_at": 1893456000,
                                    "limit_window_seconds": 604800,
                                }
                            },
                        },
                    )
                    return
                if path.startswith("/backend-api/codex/models"):
                    self._json(
                        200,
                        {
                            "models": [
                                {
                                    "slug": "gpt-5",
                                    "context_window": 100000,
                                    "max_context_window": 100000,
                                    "description": "fake codex model",
                                },
                                {
                                    "slug": "fake-codex-m2",
                                    "context_window": 100000,
                                    "max_context_window": 100000,
                                    "description": "fake codex model 2",
                                },
                            ]
                        },
                    )
                    return
                if path in VENDOR_PATHS:
                    self._forward_vendor(entry, raw)
                    return
                self.send_error(404)

            def do_POST(self) -> None:
                entry, raw = self._record()
                path = self.path.split("?", 1)[0]
                ct = self.headers.get("Content-Type", "")
                if path == "/oauth/token":
                    self._handle_token(raw, ct)
                    return
                if path == "/oauth/revoke":
                    body, _ = _parse_body(raw, ct)
                    tok = body.get("token")
                    st = fixture.revoke_status
                    if st == 200 and tok in fixture._refresh_tokens:
                        fixture._refresh_tokens[tok]["revoked"] = True
                    self._json(st, {})
                    return
                if path == "/api/accounts/deviceauth/usercode":
                    try:
                        body = json.loads(raw or b"{}")
                    except Exception:
                        body = {}
                    email, account_id = fixture._next_identity()
                    daid = "dev-" + uuid.uuid4().hex[:8]
                    ucode = "ABCD-EFGH"
                    fixture._device_sessions[daid] = {
                        "email": email,
                        "account_id": account_id,
                        "user_code": ucode,
                    }
                    self._json(
                        200,
                        {
                            "device_auth_id": daid,
                            "user_code": ucode,
                            "usercode": ucode,
                            "interval": "5",
                        },
                    )
                    return
                if path == "/api/accounts/deviceauth/token":
                    try:
                        body = json.loads(raw or b"{}")
                    except Exception:
                        body = {}
                    daid = body.get("device_auth_id")
                    sess = fixture._device_sessions.get(daid)
                    if not sess or body.get("user_code") != sess["user_code"]:
                        self._json(404, {"error": "authorization_pending"})
                        return
                    if fixture.auto_approve_device:
                        code = "devcode-" + uuid.uuid4().hex[:8]
                        verifier = "devverifier-" + uuid.uuid4().hex[:16]
                        fixture._issued_codes[code] = {
                            "client_id": "app_EMoamEEZ73f0CkXaXp7hrann",
                            "redirect_uri": "https://auth.openai.com/deviceauth/callback",
                            "code_challenge": None,
                            "identity": (sess["email"], sess["account_id"]),
                            "used": False,
                        }
                        self._json(200, {"authorization_code": code, "code_verifier": verifier})
                        return
                    self._json(403, {"error": "authorization_pending"})
                    return
                if path.startswith("/backend-api/codex/responses"):
                    # account_status override
                    acct = self.headers.get("chatgpt-account-id")
                    if acct in fixture.account_status and fixture.account_status[acct] != 200:
                        st = fixture.account_status[acct]
                        self._json(st, {"error": {"message": "invalid or expired access token"}})
                        return
                    # scripted response overrides (next-N)
                    if fixture.response_overrides:
                        ov = fixture.response_overrides.pop(0)
                        self._apply_response_override(ov, entry)
                        return
                    # per-account scenario
                    scen = None
                    auth = self.headers.get("Authorization", "")
                    for key in (acct,):
                        if key in fixture.response_scenario:
                            scen = fixture.response_scenario[key]
                    if scen is None:
                        # match by token
                        if auth in fixture.response_scenario:
                            scen = fixture.response_scenario[auth]
                    fail = False
                    if fixture.mode in ("failover", "bare-429"):
                        if fixture.fail_all:
                            fail = True
                        elif fixture.fail_once:
                            if not fixture._fail_once_done:
                                fail = True
                                fixture._fail_once_done = True
                        elif entry["account"] == fixture.fail_account:
                            fail = True
                    if fail:
                        body = json.dumps({"error": {"message": "rate limited"}}).encode()
                        self.send_response(429)
                        self.send_header("Content-Type", "application/json")
                        if fixture.marker:
                            self.send_header("x-codex-rate-limit-reached-type", fixture.marker)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    # scenario handling
                    if scen == "bare-429":
                        body = json.dumps({"error": {"message": "rate limited"}}).encode()
                        self.send_response(429)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    if scen and scen.startswith("header-quota-429:"):
                        marker = scen.split(":", 1)[1]
                        body = json.dumps({"error": {"message": "rate limited"}}).encode()
                        self.send_response(429)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("x-codex-rate-limit-reached-type", marker)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    if scen in ("401",):
                        self._json(401, {"error": {"message": "unauthorized"}})
                        return
                    if scen in ("403",):
                        self._json(403, {"error": {"message": "forbidden"}})
                        return
                    if scen in ("500",):
                        self._json(500, {"error": {"message": "server error invalid_grant"}})
                        return
                    if scen == "slow":
                        import time

                        time.sleep(2)
                        self._ok_response()
                        return
                    if scen == "midstream-after":
                        self._sse_midstream(after=True)
                        return
                    if scen == "midstream-before":
                        self._sse_midstream(after=False)
                        return
                    # tool-call scenario: first request emits function_call, subsequent plain text
                    if scen == "tool-call":
                        if not getattr(fixture, "_tool_call_done", False):
                            fixture._tool_call_done = True
                            self._sse_tool_call()
                            return
                    body = (
                        b"event: response.output_text.delta\n"
                        b'data: {"type":"response.output_text.delta","delta":"'
                        + fixture.response_text.encode()
                        + b'"}\n\n'
                        b"event: response.completed\n"
                        b'data: {"type":"response.completed","response":{"usage":{}}}\n\n'
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if path in VENDOR_PATHS:
                    self._forward_vendor(entry, raw)
                    return
                self.send_error(404)

            def _ok_response(self) -> None:
                body = (
                    b"event: response.output_text.delta\n"
                    b'data: {"type":"response.output_text.delta","delta":"Hello"}\n\n'
                    b"event: response.completed\n"
                    b'data: {"type":"response.completed","response":{"usage":{}}}\n\n'
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _sse_tool_call(self) -> None:
                body = (
                    b"event: response.output_item.added\n"
                    b'data: {"type":"response.output_item.added","item":{"type":"function_call",'
                    b'"name":"read","arguments":"{\\"path\\": \\"/tmp/x\\"}"}}\n\n'
                    b"event: response.completed\n"
                    b'data: {"type":"response.completed","response":{"usage":{}}}\n\n'
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _sse_midstream(self, after: bool) -> None:
                if after:
                    chunk = (
                        b"event: response.output_text.delta\n"
                        b'data: {"type":"response.output_text.delta","delta":"Hi"}\n\n'
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(chunk)))
                    self.end_headers()
                    self.wfile.write(chunk)
                    # close without completed event
                    return
                # before any chunk: 500
                self._json(500, {"error": {"message": "boom"}})

            def _apply_response_override(self, ov: dict[str, Any], entry: dict[str, Any]) -> None:
                # ov: dict with status, body (str or bytes), headers, delay, drop, etc.
                import time

                if ov.get("delay"):
                    time.sleep(ov["delay"])
                if ov.get("drop"):
                    # close connection without response
                    self.close_connection = True
                    return
                status = ov.get("status", 200)
                headers = ov.get("headers", {})
                body = ov.get("body", "")
                if isinstance(body, str):
                    body = body.encode()
                if ov.get("content_type"):
                    headers = dict(headers)
                    headers["Content-Type"] = ov["content_type"]
                if "Content-Type" not in headers and status != 204:
                    headers["Content-Type"] = "application/json"
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                if body:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def _handle_authorize(self, full_path: str) -> None:
                parsed = urllib.parse.urlparse(full_path)
                qs = urllib.parse.parse_qs(parsed.query)
                redirect_uri = qs.get("redirect_uri", [""])[0]
                state = qs.get("state", [""])[0]
                client_id = qs.get("client_id", [""])[0]
                code_challenge = qs.get("code_challenge", [""])[0]
                # validate redirect_uri loopback
                ru = urllib.parse.urlparse(redirect_uri)
                host = (ru.hostname or "").lower()
                if (
                    ru.scheme != "http"
                    or host not in ("localhost", "127.0.0.1")
                    or ru.path != "/auth/callback"
                ):
                    self.send_error(400, "bad redirect_uri")
                    return
                # if queue empty and no default, serve form
                if not fixture.identity_queue and not fixture.auto_default_identity:
                    html = b"<html><body><form></form></body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(html)))
                    self.end_headers()
                    self.wfile.write(html)
                    return
                email, account_id = fixture._next_identity()
                code = "code-" + uuid.uuid4().hex
                fixture._issued_codes[code] = {
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "code_challenge": code_challenge,
                    "identity": (email, account_id),
                    "used": False,
                }
                loc = (
                    f"{redirect_uri}?code={urllib.parse.quote(code)}"
                    f"&state={urllib.parse.quote(state)}"
                )
                self.send_response(302)
                self.send_header("Location", loc)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def _handle_token(self, raw: bytes, ct: str) -> None:
                fixture.refresh_count += 1
                params, _kind = _parse_body(raw, ct)
                grant = params.get("grant_type")
                if grant == "authorization_code":
                    code = params.get("code")
                    rec = fixture._issued_codes.get(code)
                    if not rec or rec.get("used"):
                        self._json(400, {"error": "invalid_grant"})
                        return
                    if (
                        params.get("client_id") != rec["client_id"]
                        or params.get("redirect_uri") != rec["redirect_uri"]
                    ):
                        self._json(400, {"error": "invalid_grant"})
                        return
                    verifier = params.get("code_verifier")
                    challenge = rec.get("code_challenge")
                    if challenge:
                        # verify S256
                        digest = hashlib.sha256((verifier or "").encode()).digest()
                        if _b64url(digest) != challenge:
                            self._json(400, {"error": "invalid_grant"})
                            return
                    rec["used"] = True
                    email, account_id = rec["identity"]
                    rt = "rt-" + uuid.uuid4().hex[:12]
                    fixture.register_refresh_token(rt, email, account_id, None)
                    fixture._issued_refresh.add(rt)
                    access = jwt_for(email, account_id)
                    self._json(
                        200,
                        {
                            "access_token": access,
                            "id_token": jwt_for(email, account_id),
                            "refresh_token": rt,
                            "token_type": "Bearer",
                        },
                    )
                    return
                if grant == "refresh_token":
                    token = params.get("refresh_token")
                    if token is not None:
                        fixture.refresh_tokens_presented.append(token)
                    gate = fixture.token_gate
                    if gate is not None:
                        try:
                            gate.wait(timeout=4.0)
                        except Exception:
                            pass
                    # scripted overrides (do not mutate table)
                    for ov in list(fixture.refresh_overrides):
                        match = True
                        if "refresh_token" in ov and ov["refresh_token"] != token:
                            match = False
                        if "account_id" in ov and ov["account_id"] not in (
                            fixture._refresh_tokens.get(token, {}).get("account_id"),
                        ):
                            match = False
                        if "email" in ov and ov["email"] not in (
                            fixture._refresh_tokens.get(token, {}).get("email"),
                        ):
                            match = False
                        if match:
                            # apply
                            fixture.refresh_events.append(
                                {
                                    "event": "override",
                                    "token": token,
                                    "status": ov.get("status", 200),
                                }
                            )
                            if ov.get("stall_s"):
                                fixture.refresh_events.append(
                                    {"event": "stall", "token": token, "stall_s": ov["stall_s"]}
                                )
                                if "next_n" in ov:
                                    ov["next_n"] -= 1
                                    if ov["next_n"] <= 0 and ov in fixture.refresh_overrides:
                                        fixture.refresh_overrides.remove(ov)
                                elif ov in fixture.refresh_overrides:
                                    fixture.refresh_overrides.remove(ov)
                                # Accept connection and stall without responding or closing
                                # past the client's token POST timeout.
                                import time as _time

                                _time.sleep(float(ov["stall_s"]))
                                self.close_connection = True
                                try:
                                    self.connection.close()
                                except Exception:
                                    pass
                                return
                            if ov.get("drop"):
                                fixture.refresh_overrides.remove(
                                    ov
                                ) if ov in fixture.refresh_overrides and ov.get(
                                    "next_n"
                                ) is None else None
                                self.close_connection = True
                                try:
                                    self.connection.close()
                                except Exception:
                                    pass
                                return
                            if ov.get("delay"):
                                import time

                                time.sleep(ov["delay"])
                            status = ov.get("status", 200)
                            body = ov.get("body")
                            headers = dict(ov.get("headers") or {})
                            if isinstance(body, str) and not body.lstrip().startswith("{"):
                                raw_bytes = body.encode("utf-8")
                                self.send_response(status)
                                headers.setdefault("Content-Type", "text/html")
                                headers["Content-Length"] = str(len(raw_bytes))
                                for k, v in headers.items():
                                    self.send_header(k, v)
                                self.end_headers()
                                self.wfile.write(raw_bytes)
                            else:
                                payload_obj = (
                                    json.loads(body) if isinstance(body, str) else (body or {})
                                )
                                self._json(status, payload_obj)
                            # remove single-use overrides by default; honour next_n if set
                            if "next_n" in ov:
                                ov["next_n"] -= 1
                                if ov["next_n"] <= 0 and ov in fixture.refresh_overrides:
                                    fixture.refresh_overrides.remove(ov)
                            elif ov in fixture.refresh_overrides:
                                fixture.refresh_overrides.remove(ov)
                            return
                    if fixture.token_status != 200 or fixture.token_payload is not None:
                        st = fixture.token_status
                        payload = (
                            fixture.token_payload
                            if fixture.token_payload is not None
                            else {
                                "access_token": "refreshed-access-default",
                                "refresh_token": "refreshed-refresh-default",
                            }
                        )
                        self._json(st, payload)
                        return
                    with fixture._token_lock:
                        strict = (
                            fixture.stateful_tokens
                            or token in fixture._issued_refresh
                            or token in fixture._refresh_tokens
                        )
                        rec = fixture._refresh_tokens.get(token)
                        outcome = None
                        if strict:
                            if rec is None:
                                outcome = (400, {"error": "invalid_grant"})
                            elif rec.get("revoked"):
                                outcome = (400, {"error": "invalid_grant"})
                            elif rec.get("used"):
                                outcome = (
                                    401,
                                    {
                                        "error": "refresh_token_reused",
                                        "error_description": "Refresh token has already been used",
                                    },
                                )
                            else:
                                # Atomic single-use rotation under lock.
                                new_rt = "rt-" + uuid.uuid4().hex[:12]
                                rec["used"] = True
                                rec["superseded_by"] = new_rt
                                fixture.register_refresh_token(
                                    new_rt, rec["email"], rec["account_id"], None
                                )
                                fixture._issued_refresh.add(new_rt)
                                fixture.token_lineage.append(
                                    {
                                        "old": token,
                                        "new": new_rt,
                                        "email": rec["email"],
                                        "account_id": rec["account_id"],
                                    }
                                )
                                fixture.refresh_events.append(
                                    {
                                        "event": "refresh",
                                        "old": token,
                                        "new": new_rt,
                                        "account_id": rec["account_id"],
                                    }
                                )
                                access = jwt_for(rec["email"], rec["account_id"])
                                payload = {
                                    "access_token": access,
                                    "id_token": jwt_for(rec["email"], rec["account_id"]),
                                    "refresh_token": new_rt,
                                    "token_type": "Bearer",
                                }
                                outcome = (200, payload)
                    if outcome is not None:
                        self._json(outcome[0], outcome[1])
                        return
                    # default legacy
                    self._json(
                        200,
                        {
                            "access_token": "refreshed-access-default",
                            "refresh_token": "refreshed-refresh-default",
                            "token_type": "Bearer",
                        },
                    )
                    return
                self._json(400, {"error": "unsupported_grant_type"})

        # proxy CONNECT
        class Proxy(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_CONNECT(self) -> None:
                host_port = self.path
                host = host_port.split(":")[0].lower()
                if host not in ALLOWED_HOSTS:
                    fixture.refused_connects.append(host_port)
                    self.send_error(403, "refused")
                    return
                target = socket.create_connection(
                    ("127.0.0.1", fixture.tls.server_address[1]), timeout=60
                )
                self.send_response(200, "Connection Established")
                self.end_headers()
                self.connection.settimeout(10)
                target.settimeout(10)

                def pump(src: socket.socket, dst: socket.socket) -> None:
                    try:
                        while True:
                            try:
                                data = src.recv(65536)
                            except TimeoutError:
                                continue
                            if not data:
                                break
                            dst.sendall(data)
                    except OSError:
                        pass
                    finally:
                        for sock in (src, dst):
                            try:
                                sock.shutdown(socket.SHUT_RDWR)
                            except OSError:
                                pass
                            sock.close()

                threading.Thread(target=pump, args=(self.connection, target), daemon=True).start()
                pump(target, self.connection)

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.server_cert), str(self.server_key))
        self.tls = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.tls.socket = context.wrap_socket(self.tls.socket, server_side=True)
        self.tls.daemon_threads = True
        self.proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        self.proxy.daemon_threads = True
        self._threads = [
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            for srv in (self.tls, self.proxy)
        ]
        for t in self._threads:
            t.start()

    @property
    def env(self) -> dict[str, str]:
        proxy_port = self.proxy.server_address[1]
        return {
            "https_proxy": f"http://127.0.0.1:{proxy_port}",
            "http_proxy": f"http://127.0.0.1:{proxy_port}",
            "HTTPS_PROXY": f"http://127.0.0.1:{proxy_port}",
            "HTTP_PROXY": f"http://127.0.0.1:{proxy_port}",
            "no_proxy": "127.0.0.1,localhost",
            "NO_PROXY": "127.0.0.1,localhost",
            "SSL_CERT_FILE": str(self.ca_bundle),
            "HAX_PROVIDER": "codex",
            "HAX_MODEL": "gpt-5",
        }

    def close(self) -> None:
        self.proxy.shutdown()
        self.tls.shutdown()
        self.proxy.server_close()
        self.tls.server_close()

    def __enter__(self) -> FakeCodex:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # token_status setter tracking
    @property
    def token_status(self) -> int:
        return self._token_status

    @token_status.setter
    def token_status(self, v: int) -> None:
        self._token_status = v
        self.token_status_explicit = True

    @property
    def token_payload(self) -> dict[str, Any] | None:
        return self._token_payload

    @token_payload.setter
    def token_payload(self, v: dict[str, Any] | None) -> None:
        self._token_payload = v
        self.token_payload_explicit = True


# __init__ sets self.token_status = 200 after the property is defined, and the setter
# initializes _token_status before any property access.


def seed_codex_pool(home: Path, accounts: list[dict[str, str]], active: str) -> None:
    state = home / "state" / "hax"
    state.mkdir(parents=True, exist_ok=True)
    if (
        active in {a.get("account_id") for a in accounts}
        and "|" not in active
        and ":" not in active
    ):
        for a in accounts:
            if a.get("account_id") == active:
                try:
                    import base64
                    import json as _j

                    tok = a.get("id_token", "")
                    parts = tok.split(".")
                    claims = _j.loads(
                        base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
                    )
                    em = claims.get("email")
                    if em:
                        active = f"{len(em.encode())}:{em}|{active}"
                except Exception:
                    pass
                break
    entry = {"accounts": accounts, "active_account_id": active}
    p = state / "auth.json"
    p.write_text(json.dumps({"codex": entry}) + "\n", encoding="utf-8")
    try:
        p.chmod(0o600)
    except Exception:
        pass


def install_fake_browser(
    fake: FakeCodex, bin_dir: Path, identity_selector: Any = None
) -> dict[str, str]:
    bin_dir.mkdir(parents=True, exist_ok=True)
    log_path = fake.opened_urls_file
    # env proxy from fake
    env = fake.env
    proxy_url = env.get("https_proxy")
    ca = env.get("SSL_CERT_FILE")
    content = f"""#!/usr/bin/env python3
import os, ssl, sys, urllib.request, urllib.error, urllib.parse
url = sys.argv[1]
with open({str(log_path)!r}, "a") as f:
    f.write(url + "\\n")
proxy = {proxy_url!r}
ca = {ca!r}
ctx = ssl.create_default_context(cafile=ca)
proxy_handler = urllib.request.ProxyHandler({{"http": proxy, "https": proxy}})
direct_handler = urllib.request.ProxyHandler({{}})
current = url
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
opener_proxy = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=ctx), proxy_handler, NoRedirect
)
opener_direct = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=ctx), direct_handler, NoRedirect
)
try:
    for _ in range(10):
        opener = (
            opener_direct
            if current.startswith(("http://localhost", "http://127.0.0.1"))
            else opener_proxy
        )
        try:
            resp = opener.open(current, timeout=15)
            resp.read()
            sys.exit(0)
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308):
                loc = e.headers.get("Location")
                if not loc:
                    sys.exit(1)
                current = urllib.parse.urljoin(current, loc)
                continue
            sys.exit(1)
except Exception as e:
    sys.stderr.write(str(e) + "\\n")
    sys.exit(1)
sys.exit(1)
"""
    # browser_open_url runs "open" on macOS and "xdg-open" elsewhere; both resolve via PATH.
    for name in ("xdg-open", "open"):
        cmd = bin_dir / name
        cmd.write_text(content, encoding="utf-8")
        cmd.chmod(0o755)
    env_out = dict(env)
    env_out["PATH"] = str(bin_dir) + ":" + os.environ.get("PATH", "")
    return env_out
