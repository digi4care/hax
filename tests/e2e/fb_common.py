"""Shared helpers for provider-fallback e2e scenarios (local FakeVendors only)."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import harness
import pool_store
from fake_vendors import FakeVendors


def build_routes(defs: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, str]]:
    """Build FakeVendors route table with distinct URL prefixes and distinct credentials."""
    fv_routes: dict[str, Any] = {}
    key_labels: dict[str, str] = {}
    for d in defs:
        rid = d["id"]
        fv_routes[rid] = {
            "prefix": f"/fb-{rid}/v1",
            "api": "openai-completions",
            "models": list(d.get("models") or [d.get("model", "m-a")]),
        }
        if d.get("api_key"):
            secret = d["api_key"]
            label = f"{rid}-key-label"
            key_labels[secret] = label
        for idx, (_env_name, secret) in enumerate(d.get("pool") or []):
            key_labels[secret] = f"{rid}-pool-{idx}-label"
    return fv_routes, key_labels


def provider_blocks(fv: FakeVendors, defs: list[dict[str, Any]]) -> dict[str, Any]:
    providers: dict[str, Any] = {}
    for d in defs:
        rid = d["id"]
        block: dict[str, Any] = {
            "api": "openai-completions",
            "base_url": fv.base_url_for(rid, ""),
        }
        if d.get("api_key"):
            block["api_key"] = d["api_key"]
        if d.get("api_key_env"):
            block["api_key_env"] = d["api_key_env"]
        if d.get("pool"):
            env_names = [env_name for env_name, _secret in d["pool"]]
            block["api_key_pool_env"] = ",".join(env_names)
        if d.get("strategy"):
            block["accounts"] = {"strategy": d["strategy"]}
        if d.get("metadata_api"):
            block["metadata_api"] = d["metadata_api"]
        providers[rid] = block
    return providers


def base_config(
    fv: FakeVendors,
    defs: list[dict[str, Any]],
    primary: str,
    model: str,
    fallbacks: dict[str, list[str]] | dict[str, list[str | int]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "provider": primary,
        "model": model,
        "providers": provider_blocks(fv, defs),
        "catalog": {"url": ""},
    }
    if fallbacks is not None:
        cfg["provider_fallbacks"] = fallbacks
    cfg.update(extra)
    return cfg


def chat_posts(fv: FakeVendors, route_id: str | None = None) -> list[dict[str, Any]]:
    out = [
        p
        for p in fv.requests
        if str(p.get("path", "")).endswith("/chat/completions")
        and p.get("method", "POST") == "POST"
    ]
    if route_id is not None:
        out = [p for p in out if p.get("route_id") == route_id]
    return out


def make_env(home: Path, extra_env: dict[str, str] | None = None) -> dict[str, str]:
    env = harness.hermetic_env(home)
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    env["XDG_STATE_HOME"] = str(home / "state")
    env["HOME"] = str(home)
    env["HAX_NO_SESSION"] = "1"
    env["HAX_HTTP_MAX_RETRIES"] = "0"
    if extra_env:
        env.update(extra_env)
    return env


def run_hax(
    home: Path,
    workdir: Path,
    cfg: dict[str, Any] | str,
    prompt: str = "say hello",
    *,
    model: str | None = None,
    provider: str | None = None,
    effort: str | None = None,
    session: bool = False,
    resume: str | None = None,
    extra_env: dict[str, str] | None = None,
    timeout: float = 25.0,
) -> Any:
    pool_store.write_hax_config(home, cfg)
    env = make_env(home, extra_env)
    env["HAX_NO_SESSION"] = "1" if not session else "0"
    args = [str(harness.hax_binary())]
    if provider:
        args.append(f"--provider={provider}")
    if model:
        args.append(f"--model={model}")
    if effort:
        args.append(f"--effort={effort}")
    if resume:
        args.append(f"--resume={resume}")
    args += ["-p", prompt]
    workdir.mkdir(parents=True, exist_ok=True)
    return subprocess.run(
        args, env=env, cwd=workdir, capture_output=True, text=True, timeout=timeout, check=False
    )


def open_repl(
    home: Path,
    workdir: Path,
    cfg: dict[str, Any],
    *,
    session: bool = False,
    effort: str | None = None,
    extra_env: dict[str, str] | None = None,
    size: tuple[int, int] = (180, 50),
) -> Any:
    pool_store.write_hax_config(home, cfg)
    env: dict[str, str] = {
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_STATE_HOME": str(home / "state"),
        "HOME": str(home),
        "HAX_NO_SESSION": "1" if not session else "0",
        "HAX_HTTP_MAX_RETRIES": "0",
    }
    if cfg.get("provider"):
        env["HAX_PROVIDER"] = str(cfg["provider"])
    if cfg.get("model"):
        env["HAX_MODEL"] = str(cfg["model"])
    if extra_env:
        env.update(extra_env)
    term = harness.Terminal(
        "",
        args=[f"--effort={effort}"] if effort else None,
        home=home,
        workdir=workdir,
        extra_env=env,
        size=size,
    )
    term.wait_for("❯", timeout=20)
    return term


def shim_preload_env(lib: Path) -> dict[str, str]:
    """Preload env for the test getenv shim (Terminal delivers DYLD_* on hax's exec).

    On Linux with shared libasan, libasan must precede any other LD_PRELOAD entry or ASan aborts
    before main with 'ASan runtime does not come first in initial library list'."""
    if sys.platform == "darwin":
        return {"DYLD_INSERT_LIBRARIES": str(lib)}
    preload = [str(lib)]
    if sys.platform.startswith("linux"):
        ldd = subprocess.run(
            ["ldd", str(harness.hax_binary())],
            capture_output=True,
            text=True,
            check=False,
        )
        for line in ldd.stdout.splitlines():
            if "libasan.so" in line and "=>" in line:
                libasan = line.split("=>", 1)[1].strip().split()[0]
                preload.insert(0, libasan)
                break
    return {"LD_PRELOAD": ":".join(preload)}


def send_turn(term: Any, text: str, reply_marker: str, timeout: float = 20.0) -> None:
    term.record_output()
    term.type(text)
    term.send("Enter")
    term.wait_output(reply_marker.encode(), timeout=timeout)


def session_paths(home: Path) -> list[Path]:
    paths = []
    for p in home.rglob("*.jsonl"):
        try:
            with p.open("r", encoding="utf-8") as f:
                first = f.readline()
            obj = json.loads(first)
            if isinstance(obj, dict) and obj.get("type") == "session":
                paths.append(p)
        except Exception:
            continue
    paths.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return paths


def read_session(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    lines = [
        json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    return lines[0], lines[1:]


def wait_until(pred: Any, timeout: float = 5.0, desc: str = "condition") -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return
        time.sleep(0.05)
    harness.expect(False, f"timed out waiting for {desc}")


def compile_getenv_shim(tmpdir: Path, env_var_name: str, marker_path: Path, secret: str) -> Path:
    """Test-only interposing shim: getenv(env_var_name) returns secret iff marker_path exists.

    Linux/other ELF uses LD_PRELOAD + dlsym(RTLD_NEXT); Darwin uses a .dylib __interpose record
    loaded via DYLD_INSERT_LIBRARIES. Lets an external test action make a pool credential usable
    mid-process without touching production code or process env of hax.
    """
    src = tmpdir / "getenv_shim.c"
    defs = (
        f'#define TARGET_ENV "{env_var_name}"\n'
        f'#define MARKER_PATH "{marker_path}"\n'
        f'#define SECRET_VAL "{secret}"\n'
    )
    body = (
        "    if (name && strcmp(name, TARGET_ENV) == 0) {\n"
        "        if (access(MARKER_PATH, F_OK) == 0) return SECRET_VAL;\n"
        "        return NULL;\n"
        "    }\n"
    )
    if sys.platform == "darwin":
        lib = tmpdir / "getenv_shim.dylib"
        # Plain-pointer __DATA,__interpose tuple for arm64 builds; dyld matches section name
        # __interpose in __DATA without flags and resolves the interposer's own getenv normally.
        # No ptrauth signing: CI macOS builds pass no -arch arm64e flags (target arm64 only).
        code = (
            "#include <stdlib.h>\n"
            "#include <string.h>\n"
            "#include <unistd.h>\n"
            + defs
            + "typedef char *(*shim_env_getter)(const char *);\n"
            + "struct shim_env_hook {\n"
            + "    shim_env_getter replacement;\n"
            + "    shim_env_getter target;\n"
            + "};\n"
            + "static char *shim_getenv(const char *name) {\n"
            + body
            + "    return getenv(name);\n"
            + "}\n"
            + "static __attribute__((used)) struct shim_env_hook shim_getenv_hook\n"
            + '    __attribute__((section("__DATA,__interpose"))) = {\n'
            + "    shim_getenv,\n"
            + "    getenv,\n"
            + "};\n"
        )
        src.write_text(code, encoding="utf-8")
        subprocess.run(["cc", "-dynamiclib", "-o", str(lib), str(src)], check=True, timeout=20)
        return lib
    lib = tmpdir / "getenv_shim.so"
    code = (
        "#define _GNU_SOURCE\n"
        "#include <dlfcn.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <unistd.h>\n"
        + defs
        + "char *getenv(const char *name) {\n"
        + "    static char *(*real_getenv)(const char *) = NULL;\n"
        + '    if (!real_getenv) real_getenv = dlsym(RTLD_NEXT, "getenv");\n'
        + body
        + "    return real_getenv(name);\n"
        + "}\n"
    )
    src.write_text(code, encoding="utf-8")
    cmd = ["cc", "-shared", "-fPIC", "-o", str(lib), str(src)]
    # libdl is merged into libc on OpenBSD/macOS (and glibc >= 2.34); -ldl is absent there.
    if not sys.platform.startswith("openbsd"):
        cmd.append("-ldl")
    subprocess.run(cmd, check=True, timeout=20)
    return lib
