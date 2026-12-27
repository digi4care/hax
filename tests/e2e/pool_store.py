#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any


def _state_home(home: Path, state_home: Path | None = None) -> Path:
    return state_home if state_home is not None else home / "state"


def auth_path(home: Path, state_home: Path | None = None) -> Path:
    return _state_home(home, state_home) / "hax" / "auth.json"


def read_auth(home: Path, state_home: Path | None = None) -> dict[str, Any]:
    p = auth_path(home, state_home)
    if not p.exists():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}


def get_pool(home: Path, route: str = "codex", state_home: Path | None = None) -> dict[str, Any]:
    data = read_auth(home, state_home)
    return data.get(route, {})


def accounts(
    home: Path, route: str = "codex", state_home: Path | None = None
) -> list[dict[str, Any]]:
    return list(get_pool(home, route, state_home).get("accounts", []))


def active_account_id(home: Path, route: str = "codex", state_home: Path | None = None) -> Any:
    return get_pool(home, route, state_home).get("active_account_id")


def _email_of(a: dict[str, Any], route: str = "codex") -> str:
    """Email for pool-key derivation matching C pool_account_email_json on non-Codex STORE pools."""
    if route != "codex":
        # C pool_account_email_json reads ONLY non-empty "email" field (never decodes id_token).
        em = a.get("email")
        return em if isinstance(em, str) and em else ""
    try:
        import base64
        import json as _j

        tok = a.get("id_token", "")
        parts = tok.split(".")
        claims = _j.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        return claims.get("email", "") or a.get("email", "")
    except Exception:
        return a.get("email", "")


def encode_pool_key(email: str | None, account_id: str | None) -> str:
    """Mirror C pool_key_encode: '<utf8_byte_len>:<email>|<account_id>' or bare id."""
    em = email or ""
    acct = account_id or ""
    return f"{len(em.encode('utf-8'))}:{em}|{acct}" if em else acct


def row_pool_key(a: dict[str, Any], route: str = "codex") -> str:
    email = _email_of(a, route)
    account_id = (
        (a.get("account_id") or a.get("id") or "") if route != "codex" else a.get("account_id", "")
    )
    return encode_pool_key(email, account_id)


def write_auth(
    home: Path, data: dict[str, Any], state_home: Path | None = None, mode: int = 0o600
) -> Path:
    """Write scratch auth.json atomically (tmp + replace) with 0600 mode; returns path."""
    p = auth_path(home, state_home)
    p.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(p.parent, 0o700)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, p)
    os.chmod(p, mode)
    return p


def write_route_pool(
    home: Path,
    route: str,
    rows: list[dict[str, Any]],
    active_key: str | None = None,
    extra_entries: dict[str, Any] | None = None,
    state_home: Path | None = None,
) -> Path:
    """Seed `route` pool entry (plus optional sentinel entries) into scratch auth.json."""
    data: dict[str, Any] = dict(extra_entries or {})
    entry: dict[str, Any] = {"accounts": rows}
    if active_key is not None:
        entry["active_account_id"] = active_key
    data[route] = entry
    return write_auth(home, data, state_home=state_home)


def pool_keys(home: Path, route: str = "codex", state_home: Path | None = None) -> list[str]:
    return [row_pool_key(a, route) for a in accounts(home, route, state_home)]


def snapshot_accounts(
    home: Path, route: str = "codex", state_home: Path | None = None
) -> list[dict[str, Any]]:
    import copy

    return copy.deepcopy(accounts(home, route, state_home))


def _count_list_output(list_output: Any) -> int | None:
    if list_output is None:
        return None
    if isinstance(list_output, int):
        return list_output
    if isinstance(list_output, (list, tuple)):
        return len(list_output)
    if isinstance(list_output, str):
        # count non-header lines that look like account rows
        lines = [ln for ln in list_output.splitlines() if ln.strip()]
        # heuristic: lines containing '@' or account id-ish
        cnt = 0
        for ln in lines:
            if re.search(r"\S+@\S+|\b[a-f0-9-]{6,}\b", ln):
                cnt += 1
        if cnt == 0:
            cnt = len(lines)
        return cnt
    return None


def assert_pool_invariants(
    home: Path,
    expected_count: int,
    route: str = "codex",
    list_output: Any = None,
    expected_keys: Any = None,
    snapshots: Any = None,
    check_bindings: bool = True,
    state_home: Path | None = None,
    target_index: int | None = None,
    allowed_changed_keys: set[str] | None = None,
) -> None:
    data = read_auth(home, state_home)
    pool = data.get(route, {})
    accs = pool.get("accounts", [])
    assert len(accs) == expected_count, f"store count {len(accs)} != {expected_count}"
    lc = _count_list_output(list_output)
    if lc is not None:
        assert lc == expected_count, f"list row count {lc} != {expected_count}"
    keys = pool_keys(home, route, state_home)
    assert all(k for k in keys), "empty pool key"
    assert len(set(keys)) == len(keys), "duplicate pool keys"
    if expected_keys is not None:
        assert len(keys) == len(expected_keys) and set(keys) == set(expected_keys), (
            f"keys {keys} != {expected_keys}"
        )
    p = auth_path(home, state_home)
    mode = stat.S_IMODE(os.stat(p).st_mode)
    assert mode == 0o600, f"auth.json mode {oct(mode)} != 0o600"
    if check_bindings:
        active = pool.get("active_account_id")
        if active is not None:
            if isinstance(active, str) and "|" in active:
                assert active in keys, f"active binding {active} not in pool keys"
    # text list_output email presence
    if isinstance(list_output, str) and expected_keys:
        for a in accs:
            em = _email_of(a, route)
            if em:
                assert em in list_output, f"email {em} missing from list_output: {list_output!r}"
    if snapshots is not None:
        if isinstance(snapshots, (list, tuple)):
            snapshots = dict(enumerate(snapshots))
        # snapshots: dict mapping index or pool_key -> prior account dict
        for key, snap in snapshots.items():
            # resolve index
            idx = None
            if isinstance(key, int):
                idx = key
            else:
                # find index by key or account_id
                for i, a in enumerate(accs):
                    if pool_keys(home, route, state_home)[i] == key:
                        idx = i
                        break
                    if a.get("account_id") == key:
                        idx = i
                        break
            if idx is None:
                continue
            if target_index is not None and idx == target_index:
                continue
            # check sibling unchanged, allowing changed keys
            cur = accs[idx]
            allowed = allowed_changed_keys or set()
            for k, v in snap.items():
                if k in allowed:
                    continue
                assert json.dumps(cur.get(k), sort_keys=True) == json.dumps(v, sort_keys=True), (
                    f"account {idx} field {k} changed"
                )
            else:
                assert cur == snap, f"sibling account {idx} changed"


def write_hax_config(
    home: Path, config: dict[str, Any] | str, env: dict[str, str] | None = None
) -> Path:
    home = Path(home)
    # Never fall back to ambient XDG_CONFIG_HOME: callers passing scratch `home` must stay isolated.
    xdg = (env or {}).get("XDG_CONFIG_HOME") or str(home / ".config")
    cfg_dir = Path(xdg) / "hax"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    p = cfg_dir / "config.json"
    if isinstance(config, dict):
        merged = dict(config)
        merged.setdefault("catalog", {"url": ""})
        p.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
    else:
        p.write_text(str(config), encoding="utf-8")
    return p


def count_account_list_rows(text: str) -> int:
    """Count account rows in /accounts list pane text (lines containing an email or pool label)."""
    return sum(1 for ln in text.splitlines() if "@" in ln and "|" not in ln)
