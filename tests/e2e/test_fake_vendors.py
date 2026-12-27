#!/usr/bin/env python3
"""Harness self-test: multi-vendor fake model catalogs, streamed SSE replies, and pool wiring.

Proves three route kinds against tests/e2e/fake_vendors.py on loopback only:
  (a) built-in openai (api_key_pool_env with >=2 keys) via FakeCodex CONNECT/vendor proxy,
  (b) built-in anthropic (api_key_pool_env with >=2 keys) via FakeCodex CONNECT/vendor proxy,
  (c) custom data-only providers.fakevendor route (direct loopback base_url override).

Built-in openai/anthropic are pinned routes (src/providers/registry.c) that reject base_url
config overrides, so their pinned https://api.openai.com and https://api.anthropic.com hosts
are tunneled through FakeCodex's local CONNECT proxy (SSL_CERT_FILE trusts its scratch CA) and
forwarded over plain loopback HTTP to FakeVendors (FakeCodex(vendor_proxy_port=fv.port)).
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import fake_codex
import fake_vendors
import harness
import pool_store


def _write_route_config(home: Path, route_id: str, block: dict[str, Any]) -> None:
    pool_store.write_hax_config(
        home,
        {"providers": {route_id: block}},
        env={"XDG_CONFIG_HOME": str(home / ".config")},
    )


def _check_smoke(kind: str) -> None:
    home, workdir = harness.make_home()

    if kind == "openai":
        routes = {
            "openai": {
                "dialect": "openai-responses",
                "models": ["fake-openai-m1", "fake-openai-m2"],
            }
        }
        env_names = ("OA_SMOKE_K1", "OA_SMOKE_K2")
        model = "fake-openai-m2"
        want_label = "oa-key-one"
        want_path_suffix = "/responses"
    elif kind == "anthropic":
        routes = {
            "anthropic": {
                "dialect": "anthropic-messages",
                "models": ["fake-claude-m1", "fake-claude-m2"],
            }
        }
        env_names = ("AN_SMOKE_K1", "AN_SMOKE_K2")
        model = "fake-claude-m2"
        want_label = "an-key-one"
        want_path_suffix = "/messages"
    else:
        routes = {
            "fakevendor": {
                "dialect": "openai-completions",
                "models": ["fake-vendor-m1", "fake-vendor-m2"],
            }
        }
        env_names = ("FV_SMOKE_K1", "FV_SMOKE_K2")
        model = "fake-vendor-m2"
        want_label = "fv-key-one"
        want_path_suffix = "/chat/completions"

    keys = [f"sk-test-{kind}-alpha-0001", f"sk-test-{kind}-beta-0002"]
    labels = {keys[0]: want_label, keys[1]: f"{kind}-key-two"}

    with fake_vendors.FakeVendors(routes=routes, key_labels=labels) as fv:
        fv.register_key(keys[0], want_label)
        fv.register_key(keys[1], f"{kind}-key-two")

        if kind in ("openai", "anthropic"):
            block = {"api_key_pool_env": f"{env_names[0]},{env_names[1]}"}
            _write_route_config(home, kind, block)
            with fake_codex.FakeCodex(home, mode="ok", vendor_proxy_port=fv.port) as proxy:
                env = dict(proxy.env)
                env.pop("HAX_PROVIDER", None)
                env.pop("HAX_MODEL", None)
                env["XDG_STATE_HOME"] = str(home / "state")
                env["XDG_CONFIG_HOME"] = str(home / ".config")
                env[env_names[0]] = keys[0]
                env[env_names[1]] = keys[1]
                proc = subprocess.run(
                    [
                        str(harness.hax_binary()),
                        f"--provider={kind}",
                        f"--model={model}",
                        "-p",
                        "ping",
                    ],
                    cwd=workdir,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
        else:
            base_url = f"{fv.base_url}/v1"
            block = {
                "api": "openai-completions",
                "base_url": base_url,
                "api_key_pool_env": f"{env_names[0]},{env_names[1]}",
            }
            _write_route_config(home, "fakevendor", block)
            env = harness.hermetic_env(home)
            env["XDG_CONFIG_HOME"] = str(home / ".config")
            env["XDG_STATE_HOME"] = str(home / "state")
            env[env_names[0]] = keys[0]
            env[env_names[1]] = keys[1]
            # Custom route base_url is loopback; bypass proxies entirely for this case.
            for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
                env.pop(k, None)
            proc = subprocess.run(
                [
                    str(harness.hax_binary()),
                    "--provider=fakevendor",
                    f"--model={model}",
                    "-p",
                    "ping",
                ],
                cwd=workdir,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )

        want_reply = f"served by {want_label} on {model}"
        harness.expect(
            proc.returncode == 0 and want_reply in proc.stdout,
            f"{kind}: expected streamed reply {want_reply!r} from fake server, "
            f"rc={proc.returncode} stdout={proc.stdout!r} stderr={proc.stderr!r}",
        )

        gets = [r for r in fv.requests if r["method"] == "GET"]
        posts = [r for r in fv.requests if r["method"] == "POST"]
        harness.expect(
            len(gets) >= 1
            and all(
                r["route_id"] == (kind if kind != "fakevendor" else "fakevendor")
                for r in fv.requests
            ),
            f"{kind}: model catalog GET and ALL traffic must hit only this route "
            f"on fake server, got {fv.requests!r}",
        )
        harness.expect(
            any(r["path"].endswith("/models") for r in gets),
            f"{kind}: fake model catalog path not requested: {[r['path'] for r in gets]}",
        )
        harness.expect(
            len(posts) >= 1
            and all(
                p["model"] == model
                and p["route_id"] == ("fakevendor" if kind == "fakevendor" else kind)
                for p in posts
            ),
            f"{kind}: POST model must stay fixed on {model} on target route: {posts!r}",
        )
        last_post = posts[-1]
        if kind == "anthropic":
            harness.expect(
                last_post["x_api_key_present"]
                and last_post["x_api_key_label"] == want_label
                and bool(last_post["anthropic_version"])
                and not last_post["bearer_present"],
                f"anthropic wire headers wrong (want x-api-key + anthropic-version, "
                f"no Bearer): {last_post!r}",
            )
        else:
            harness.expect(
                last_post["bearer_present"]
                and last_post["bearer_label"] == want_label
                and not last_post["x_api_key_present"],
                f"{kind} wire headers wrong (want Bearer {want_label}, no x-api-key): "
                f"{last_post!r}",
            )
        if kind == "fakevendor":
            harness.expect(
                all(p["path"].endswith(want_path_suffix) for p in posts)
                and all(p["path"].startswith("/fakevendor/v1/") for p in posts),
                f"custom route base_url path prefix not honored: {[p['path'] for p in posts]}",
            )
        else:
            harness.expect(
                all(p["path"].endswith(want_path_suffix) for p in posts),
                f"{kind} endpoint path mismatch: {[p['path'] for p in posts]}",
            )


def test_openai_pool_smoke() -> None:
    _check_smoke("openai")


def test_anthropic_pool_smoke() -> None:
    _check_smoke("anthropic")


def test_custom_fakevendor_pool_smoke() -> None:
    _check_smoke("fakevendor")


harness.main(globals())
