#!/usr/bin/env python3
"""Test-only fake for the pinned ChatGPT/Codex endpoints.

The production codex provider pins https://chatgpt.com/backend-api/... and the usage endpoint is
hardcoded, so e2e scenarios cannot point it at a plain loopback URL. This fixture instead runs a
local TLS server with a scratch CA for chatgpt.com and a tiny HTTP CONNECT proxy: the child hax
process keeps the real pinned URL, libcurl tunnels through the proxy, and verifies the fake origin
against SSL_CERT_FILE. No production endpoint hook is involved."""

from __future__ import annotations

import base64
import http.server
import json
import socket
import ssl
import subprocess
import threading
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]


def _openssl(*args: str) -> None:
    subprocess.run(
        ["openssl", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )


class FakeCodex:
    """Serve /backend-api/codex/{models,responses} and /backend-api/wham/usage on loopback.

    `mode` selects scripted behavior for POST /responses:
    - "ok": every request gets a one-token streamed response.
    - "failover": the first request for account "a" gets HTTP 429; the retry (account "b" after
      failover) gets the streamed response.
    Every request is recorded with its Authorization and chatgpt-account-id headers so scenarios
    can assert per-attempt account routing without re-asserting internal unit logic."""

    def __init__(self, home: Path, mode: str) -> None:
        self.home = home
        self.mode = mode
        # Optional marker header and target account for failover modes:
        #   "failover"                      -> account "a", no marker
        #   "failover:<marker>"             -> account "a", marker
        #   "failover:<account>:<marker>"   -> specific account, marker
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
        self.refresh_count = 0
        self.token_status = 200
        self.token_payload: dict[str, Any] | None = None
        self.requests: list[dict[str, Any]] = []
        self.dir = home / "fake-codex"
        self.dir.mkdir(parents=True, exist_ok=True)
        self._cert_files()
        self._servers()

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
        ext.write_text("subjectAltName=DNS:chatgpt.com,DNS:auth.openai.com\n")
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
            def log_message(self, format: str, *args: object) -> None:
                pass

            def _record(self) -> dict[str, Any]:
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
                }
                fixture.requests.append(entry)
                return entry

            def _json(self, status: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._record()
                if self.path.startswith("/backend-api/wham/usage"):
                    self._json(
                        200,
                        {
                            "plan_type": "plus",
                            "rate_limit": {
                                "primary_window": {
                                    "used_percent": 12,
                                    "reset_at": 1893456000,
                                    "limit_window_seconds": 604800,
                                },
                            },
                        },
                    )
                    return
                if self.path.startswith("/backend-api/codex/models"):
                    self._json(
                        200,
                        {
                            "models": [
                                {
                                    "slug": "gpt-5",
                                    "context_window": 100000,
                                    "max_context_window": 100000,
                                    "description": "fake codex model",
                                }
                            ]
                        },
                    )
                    return
                self.send_error(404)

            def do_POST(self) -> None:
                entry = self._record()
                if self.path.startswith("/oauth/token"):
                    fixture.refresh_count += 1
                    payload = (
                        fixture.token_payload
                        if fixture.token_payload is not None
                        else {
                            "access_token": "refreshed-access-default",
                            "refresh_token": "refreshed-refresh-default",
                        }
                    )
                    self._json(fixture.token_status, payload)
                    return
                if not self.path.startswith("/backend-api/codex/responses"):
                    self.send_error(404)
                    return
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

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.server_cert), str(self.server_key))
        self.tls = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.tls.socket = context.wrap_socket(self.tls.socket, server_side=True)
        self.tls.daemon_threads = True

        proxy = self

        class Proxy(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                pass

            def do_CONNECT(self) -> None:
                target = socket.create_connection(
                    ("127.0.0.1", proxy.tls.server_address[1]), timeout=10
                )
                self.send_response(200, "Connection Established")
                self.end_headers()
                self.connection.settimeout(10)

                def pump(src: socket.socket, dst: socket.socket) -> None:
                    try:
                        while True:
                            data = src.recv(65536)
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

        self.proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        self.proxy.daemon_threads = True
        self._threads = [
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            for srv in (self.tls, self.proxy)
        ]
        for thread in self._threads:
            thread.start()

    @property
    def env(self) -> dict[str, str]:
        proxy_port = self.proxy.server_address[1]
        return {
            "https_proxy": f"http://127.0.0.1:{proxy_port}",
            "http_proxy": f"http://127.0.0.1:{proxy_port}",
            "HTTPS_PROXY": f"http://127.0.0.1:{proxy_port}",
            "HTTP_PROXY": f"http://127.0.0.1:{proxy_port}",
            "no_proxy": "",
            "NO_PROXY": "",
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

    def __exit__(self, *exc: object) -> None:
        self.close()


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def jwt_for(email: str, account_id: str, exp: int = 9999999999) -> str:
    """Unsigned JWT-shaped token carrying the claims codex_jwt_email/account_id/exp read."""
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


def seed_codex_pool(home: Path, accounts: list[dict[str, str]], active: str) -> None:
    """Write a two-account codex pool into the isolated credential store."""
    state = home / "state" / "hax"
    state.mkdir(parents=True, exist_ok=True)
    # Normalize a bare account_id into the composite pool key used by the store.
    if (
        active in {a.get("account_id") for a in accounts}
        and "|" not in active
        and ":" not in active
    ):
        for a in accounts:
            if a.get("account_id") == active:
                # derive email from jwt if possible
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
    (state / "auth.json").write_text(json.dumps({"codex": entry}) + "\n", encoding="utf-8")
