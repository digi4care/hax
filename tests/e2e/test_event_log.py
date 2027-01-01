#!/usr/bin/env python3
"""Behavioral and privacy oracles for the opt-in workflow event log."""

from __future__ import annotations

import json
import os
import re
import resource
import signal
import stat
import subprocess
from pathlib import Path
from typing import Any

import fake_vendors
import fb_common as fb
import harness
import pool_store

EVENT_NAMES = {
    "app.start",
    "app.exit",
    "session.init",
    "turn.begin",
    "compact.start",
    "compact.end",
    "request.start",
    "request.retry",
    "request.error",
    "request.end",
    "turn.fallback_gate",
    "fallback.turn_reset",
    "fallback.preflight",
    "fallback.advance",
    "pool.rotate",
    "pool.failover",
    "pool.auth_recover",
    "pool.pin",
}

# Frozen closed-data contract: every event has exactly this key set, including when a value is null.
EVENT_DATA_KEYS = {
    "app.start": {"trace_on", "transcript_on", "no_session", "pid"},
    "app.exit": {"exit_code"},
    "session.init": {"provider", "model", "pool_kind", "session_recording", "resumed"},
    "turn.begin": {"continued", "provider", "model", "serving", "chain_index"},
    "compact.start": {"reason"},
    "compact.end": {"reason", "outcome", "attempts", "auto_suspended"},
    "request.start": {"req", "provider", "model"},
    "request.retry": {
        "req",
        "provider",
        "attempt",
        "max_attempts",
        "http_status",
        "delay_ms",
        "has_usage",
    },
    "request.error": {"req", "provider", "http_status", "kind", "retry_after_ms", "has_usage"},
    "request.end": {
        "req",
        "provider",
        "outcome",
        "kind",
        "rc",
        "retry_after_ms",
        "in_tokens",
        "out_tokens",
    },
    "turn.fallback_gate": {"outcome"},
    "fallback.turn_reset": {
        "action",
        "chain_index_before",
        "chain_index_after",
        "unpinned",
        "provider",
        "model",
    },
    "fallback.preflight": {
        "reason",
        "chain_count",
        "to_chain_index",
        "to_provider",
        "to_model",
        "skipped_unavailable",
    },
    "fallback.advance": {
        "reason",
        "chain_count",
        "start_index",
        "from_chain_index",
        "to_chain_index",
        "to_provider",
        "to_model",
        "cooldown_set",
        "cooldown_ms",
        "skipped_unavailable",
    },
    "pool.rotate": {
        "pool_kind",
        "strategy",
        "outcome",
        "reason",
        "from_slot",
        "to_slot",
        "pool_size",
        "pinned",
    },
    "pool.failover": {
        "pool_kind",
        "outcome",
        "reason",
        "from_slot",
        "to_slot",
        "pool_size",
        "pool_exhausted",
        "req",
    },
    "pool.auth_recover": {
        "stage",
        "outcome",
        "from_slot",
        "to_slot",
        "pool_size",
        "pinned",
        "req",
    },
    "pool.pin": {"pool_kind", "op", "result", "slot", "pool_size", "pinned"},
}

TYPE_RULES: dict[str, dict[str, str]] = {
    "app.start": {
        "trace_on": "bool",
        "transcript_on": "bool",
        "no_session": "str",
        "pid": "int",
    },
    "app.exit": {"exit_code": "int"},
    "session.init": {
        "provider": "pid",
        "model": "mid",
        "pool_kind": "str",
        "session_recording": "bool",
        "resumed": "bool",
    },
    "turn.begin": {
        "continued": "bool",
        "provider": "pid",
        "model": "mid",
        "serving": "bool",
        "chain_index": "int",
    },
    "compact.start": {"reason": "str"},
    "compact.end": {
        "reason": "str",
        "outcome": "str",
        "attempts": "int",
        "auto_suspended": "bool",
    },
    "request.start": {"req": "int", "provider": "pid", "model": "mid"},
    "request.retry": {
        "req": "int",
        "provider": "pid",
        "attempt": "int",
        "max_attempts": "int",
        "http_status": "int",
        "delay_ms": "int",
        "has_usage": "bool",
    },
    "request.error": {
        "req": "int",
        "provider": "pid",
        "http_status": "int",
        "kind": "str",
        "retry_after_ms": "int",
        "has_usage": "bool",
    },
    "request.end": {
        "req": "int",
        "provider": "pid",
        "outcome": "str",
        "kind": "str",
        "rc": "int",
        "retry_after_ms": "int",
        "in_tokens": "int",
        "out_tokens": "int",
    },
    "turn.fallback_gate": {"outcome": "str"},
    "fallback.turn_reset": {
        "action": "str",
        "chain_index_before": "int",
        "chain_index_after": "int",
        "unpinned": "bool",
        "provider": "pid",
        "model": "mid",
    },
    "fallback.preflight": {
        "reason": "str",
        "chain_count": "int",
        "to_chain_index": "int",
        "to_provider": "pid",
        "to_model": "mid",
        "skipped_unavailable": "int",
    },
    "fallback.advance": {
        "reason": "str",
        "chain_count": "int",
        "start_index": "int",
        "from_chain_index": "int",
        "to_chain_index": "int",
        "to_provider": "pid",
        "to_model": "mid",
        "cooldown_set": "bool",
        "cooldown_ms": "int",
        "skipped_unavailable": "int",
    },
    "pool.rotate": {
        "pool_kind": "str",
        "strategy": "str",
        "outcome": "str",
        "reason": "str",
        "from_slot": "int",
        "to_slot": "int",
        "pool_size": "int",
        "pinned": "bool",
    },
    "pool.failover": {
        "pool_kind": "str",
        "outcome": "str",
        "reason": "str",
        "from_slot": "int",
        "to_slot": "int",
        "pool_size": "int",
        "pool_exhausted": "bool",
        "req": "int",
    },
    "pool.auth_recover": {
        "stage": "str",
        "outcome": "str",
        "from_slot": "int",
        "to_slot": "int",
        "pool_size": "int",
        "pinned": "bool",
        "req": "int",
    },
    "pool.pin": {
        "pool_kind": "str",
        "op": "str",
        "result": "str",
        "slot": "int",
        "pool_size": "int",
        "pinned": "bool",
    },
}

ENUM_VALUES = {
    ("app.start", "no_session"): {"off", "on", "auto"},
    ("session.init", "pool_kind"): {"none", "codex", "env", "store"},
    ("compact.start", "reason"): {"manual", "threshold", "overflow"},
    ("compact.end", "reason"): {"manual", "threshold", "overflow"},
    ("compact.end", "outcome"): {
        "complete",
        "no_provider",
        "no_model",
        "empty",
        "cancelled",
        "provider_error",
        "no_summary",
    },
    ("request.error", "kind"): {
        "other",
        "context_overflow",
        "payload_too_large",
        "length_limit",
        "output_cap",
    },
    ("request.end", "outcome"): {"done", "failed", "incomplete"},
    ("request.end", "kind"): {
        "other",
        "context_overflow",
        "payload_too_large",
        "length_limit",
        "output_cap",
    },
    ("turn.fallback_gate", "outcome"): {
        "advance_tried",
        "size_terminal",
        "size_compact",
        "cancelled",
        "no_replay_visible",
        "terminal_error",
    },
    ("fallback.turn_reset", "action"): {"stayed_on_fallback", "returned_to_primary"},
    ("fallback.preflight", "reason"): {
        "primary_available",
        "active_serving",
        "no_model",
        "empty_or_invalid_chain",
        "selected_target",
        "no_available_target",
    },
    ("fallback.advance", "reason"): {
        "selected",
        "empty_chain",
        "invalid_chain",
        "exhausted_targets",
    },
    ("pool.rotate", "pool_kind"): {"codex", "env", "store"},
    ("pool.rotate", "strategy"): {"failover", "round_robin"},
    ("pool.rotate", "outcome"): {"rotated", "held", "skipped"},
    ("pool.rotate", "reason"): {
        "advanced",
        "initial_hold",
        "hold_once",
        "no_usable_next",
        "hard_pin",
        "not_round_robin",
        "empty_pool",
        "external_auth_source",
    },
    ("pool.failover", "pool_kind"): {"codex", "env", "store"},
    ("pool.failover", "outcome"): {"switched", "exhausted", "not_eligible"},
    ("pool.failover", "reason"): {
        "advanced",
        "not_quota_marker",
        "hard_pin",
        "quota_failover_disabled",
        "external_auth_source",
        "empty_pool",
        "exhausted_pass",
    },
    ("pool.auth_recover", "stage"): {"stream_recover", "prepare_refresh"},
    ("pool.auth_recover", "outcome"): {
        "refreshed_same_account",
        "switched_sibling",
        "transient_failed",
        "already_retried",
        "external_auth_source",
        "relogin_required",
        "dead_auth_reloaded",
    },
    ("pool.pin", "pool_kind"): {"codex", "env", "store"},
    ("pool.pin", "op"): {"pin", "unpin", "preferred"},
    ("pool.pin", "result"): {"ok", "missing", "unavailable", "rejected", "cleared"},
}

FALLBACK_PREFLIGHT_REASONS = {
    "primary_available",
    "active_serving",
    "no_model",
    "empty_or_invalid_chain",
    "selected_target",
    "no_available_target",
}

POOL_ROTATE_PAIRS = {
    ("skipped", "hard_pin"),
    ("skipped", "external_auth_source"),
    ("skipped", "empty_pool"),
    ("skipped", "not_round_robin"),
    ("held", "initial_hold"),
    ("rotated", "initial_hold"),
    ("held", "hold_once"),
    ("rotated", "advanced"),
    ("held", "no_usable_next"),
}
POOL_FAILOVER_PAIRS = {
    ("switched", "advanced"),
    ("exhausted", "exhausted_pass"),
    ("not_eligible", "not_quota_marker"),
    ("not_eligible", "hard_pin"),
    ("not_eligible", "quota_failover_disabled"),
    ("not_eligible", "external_auth_source"),
    ("not_eligible", "empty_pool"),
}
POOL_PIN_PAIRS = {
    ("unpin", "ok"),
    ("pin", "ok"),
    ("pin", "rejected"),
    ("preferred", "ok"),
    ("preferred", "cleared"),
    ("preferred", "missing"),
    ("preferred", "unavailable"),
    ("preferred", "rejected"),
}
NUMERIC_RANGES: dict[str, dict[str, tuple[int, int | None]]] = {
    "app.start": {"pid": (1, None)},
    "app.exit": {"exit_code": (-255, 255)},
    "turn.begin": {"chain_index": (-1, 1_000_000)},
    "compact.end": {"attempts": (0, None)},
    "request.start": {"req": (1, None)},
    "request.retry": {
        "req": (1, None),
        "attempt": (1, None),
        "max_attempts": (1, None),
        "http_status": (0, 999),
        "delay_ms": (0, None),
    },
    "request.error": {
        "req": (1, None),
        "http_status": (0, 999),
        "retry_after_ms": (0, None),
    },
    "request.end": {
        "req": (1, None),
        "rc": (-(2**31), 2**31 - 1),
        "retry_after_ms": (0, None),
        "in_tokens": (-1, 2**62),
        "out_tokens": (-1, 2**62),
    },
    "fallback.turn_reset": {
        "chain_index_before": (0, 999_999),
        "chain_index_after": (-1, 1_000_000),
    },
    "fallback.preflight": {
        "chain_count": (-1, 1_000_000),
        "to_chain_index": (-1, 1_000_000),
        "skipped_unavailable": (0, 1_000_000),
    },
    "fallback.advance": {
        "chain_count": (-1, 1_000_000),
        "start_index": (0, 1_000_001),
        "from_chain_index": (-1, 1_000_000),
        "to_chain_index": (-1, 1_000_000),
        "cooldown_ms": (0, None),
        "skipped_unavailable": (0, 1_000_000),
    },
    "pool.rotate": {"pool_size": (0, 1_000_000)},
    "pool.failover": {"pool_size": (0, 1_000_000), "req": (0, None)},
    "pool.auth_recover": {"pool_size": (0, 1_000_000), "req": (0, None)},
    "pool.pin": {"pool_size": (0, 1_000_000)},
}
ENVELOPE_KEYS = {"v", "run", "seq", "ts_ms", "mono_ms", "level", "event", "turn", "data"}
PID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
MID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}\Z")
RUN_RE = re.compile(r"[0-9a-f]{32}\Z")
LEVELS = {"info", "warn", "error"}


def _expect(condition: object, description: str, details: str = "") -> None:
    if not condition:
        raise harness.ScenarioFailure(description, details)


def _run_mock(
    home: Path,
    workdir: Path,
    prompt: str,
    *,
    event_path: Path | None = None,
    timeout: float = 10.0,
    file_size_limit: int | None = None,
    child_umask: int | None = None,
) -> harness.Result:
    extra_env = {"HAX_NO_SESSION": "1"}
    if event_path is not None:
        extra_env["HAX_EVENT_LOG"] = str(event_path)
    env = harness.mock_env(home, "text SAFE_RUN_ANSWER\nend-turn\n", extra_env)

    def prepare_child() -> None:
        if file_size_limit is not None:
            resource.setrlimit(
                resource.RLIMIT_FSIZE,
                (file_size_limit, file_size_limit),
            )
        if child_umask is not None:
            os.umask(child_umask)

    old_sigxfsz = None
    if file_size_limit is not None:
        old_sigxfsz = signal.getsignal(signal.SIGXFSZ)
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    try:
        proc = subprocess.run(
            [str(harness.hax_binary()), "-p", prompt],
            cwd=workdir,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            timeout=timeout,
            check=False,
            restore_signals=file_size_limit is None,
            preexec_fn=(
                prepare_child if file_size_limit is not None or child_umask is not None else None
            ),
        )
    finally:
        if old_sigxfsz is not None:
            signal.signal(signal.SIGXFSZ, old_sigxfsz)
    return harness.Result(proc, workdir)


def _valid_id(value: object, *, model: bool) -> bool:
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    if model:
        return (
            len(value.encode("ascii", "ignore")) == len(value)
            and bool(MID_RE.fullmatch(value))
            and "//" not in value
            and "://" not in value
        )
    return (
        len(value.encode("ascii", "ignore")) == len(value)
        and bool(PID_RE.fullmatch(value))
        and "//" not in value
    )


def _check_numeric_bounds(event: str, data: dict[str, Any]) -> None:
    for key, (lower, upper) in NUMERIC_RANGES.get(event, {}).items():
        value = data[key]
        _expect(value >= lower, f"{event}.{key} is at least {lower}", str(value))
        if upper is not None:
            _expect(value <= upper, f"{event}.{key} is at most {upper}", str(value))


def _check_record(record: Any) -> None:
    _expect(type(record) is dict, "each complete JSONL line is an object", repr(record))
    _expect(set(record) == ENVELOPE_KEYS, "envelope has the exact nine keys", repr(record))
    _expect(type(record["v"]) is int and record["v"] == 1, "schema version is integer 1")
    _expect(
        isinstance(record["run"], str) and RUN_RE.fullmatch(record["run"]) is not None,
        "run is 32 lowercase hex chars",
    )
    _expect(
        type(record["seq"]) is int and 1 <= record["seq"] <= 9007199254740991,
        "seq is a bounded positive JSON integer",
    )
    _expect(
        type(record["ts_ms"]) is int and record["ts_ms"] > 0, "ts_ms is a positive JSON integer"
    )
    _expect(
        type(record["mono_ms"]) is int and record["mono_ms"] >= 0,
        "mono_ms is a nonnegative JSON integer",
    )
    _expect(record["level"] in LEVELS, "level is an allowed enum")
    event = record["event"]
    _expect(
        isinstance(event, str) and event in EVENT_NAMES,
        "event is one of the exact 18 names",
        str(event),
    )
    _expect(
        type(record["turn"]) is int and record["turn"] >= 0, "turn is a nonnegative JSON integer"
    )
    data = record["data"]
    _expect(type(data) is dict, "data is a JSON object", repr(data))
    _expect(
        set(data) == EVENT_DATA_KEYS[event],
        f"{event} data has the exact closed key set",
        repr(data),
    )
    _expect(
        set(TYPE_RULES[event]) == EVENT_DATA_KEYS[event],
        f"test type oracle covers all {event} data keys",
    )

    for key, rule in TYPE_RULES[event].items():
        value = data[key]
        if rule == "bool":
            good = type(value) is bool
        elif rule == "int":
            good = type(value) is int
        elif rule == "str":
            good = isinstance(value, str)
        elif rule == "pid":
            good = _valid_id(value, model=False)
        else:
            good = rule == "mid" and _valid_id(value, model=True)
        _expect(good, f"{event}.{key} has approved {rule} type", repr(value))

    for (enum_event, key), allowed in ENUM_VALUES.items():
        if enum_event == event:
            _expect(data[key] in allowed, f"{event}.{key} is in its exact enum", repr(data[key]))
    _check_numeric_bounds(event, data)

    if event == "compact.end" and data["outcome"] in {
        "no_provider",
        "no_model",
        "empty",
    }:
        _expect(data["attempts"] == 0, "pre-stream compact.end outcomes have zero attempts")
    elif event == "pool.rotate":
        pool_size = data["pool_size"]
        for key in ("from_slot", "to_slot"):
            slot = data[key]
            _expect(
                slot == -1 or 0 <= slot < pool_size,
                f"pool.rotate.{key} is absent or inside pool_size",
                str(slot),
            )
        if pool_size == 0:
            _expect(
                data["from_slot"] == data["to_slot"] == -1,
                "empty pool rotation has no slot",
            )
        if data["outcome"] != "skipped":
            _expect(data["strategy"] == "round_robin", "non-skipped pool rotation is round_robin")
    elif event == "pool.failover":
        pool_size = data["pool_size"]
        from_slot = data["from_slot"]
        to_slot = data["to_slot"]
        _expect(
            from_slot == -1 or 0 <= from_slot < pool_size,
            "pool.failover.from_slot is absent or inside pool_size",
        )
        if data["outcome"] == "switched":
            _expect(0 <= to_slot < pool_size, "switched pool failover lands inside pool_size")
        elif data["outcome"] == "exhausted":
            _expect(to_slot == -1, "exhausted pool failover has no destination slot")
        else:
            _expect(
                to_slot == -1 or 0 <= to_slot < pool_size, "ineligible failover keeps valid slot"
            )
    elif event == "pool.auth_recover":
        pool_size = data["pool_size"]
        for key in ("from_slot", "to_slot"):
            slot = data[key]
            _expect(
                slot == -1 or 0 <= slot < pool_size,
                f"pool.auth_recover.{key} is absent or inside pool_size",
                str(slot),
            )
    elif event == "pool.pin":
        pair = (data["op"], data["result"])
        _expect(pair in POOL_PIN_PAIRS, "pool.pin op/result pair is approved", repr(pair))
        if data["op"] == "unpin":
            _expect(data["result"] == "ok", "unpin always records result ok")
        slot = data["slot"]
        _expect(
            slot == -1 or 0 <= slot < data["pool_size"],
            "pool.pin.slot is absent or inside pool_size",
            str(slot),
        )

    if event in {
        "app.start",
        "app.exit",
        "session.init",
        "turn.begin",
        "compact.start",
        "request.start",
        "fallback.turn_reset",
        "pool.rotate",
    }:
        expected_level = "info"
    elif event == "request.retry" or event == "turn.fallback_gate":
        expected_level = "warn"
    elif event == "request.error":
        expected_level = "error"
    elif event == "compact.end":
        expected_level = "info" if data["outcome"] == "complete" else "warn"
    elif event == "request.end":
        expected_level = {"done": "info", "incomplete": "warn", "failed": "error"}[data["outcome"]]
    elif event == "fallback.preflight":
        expected_level = "info" if data["reason"] == "primary_available" else "warn"
    elif event == "fallback.advance":
        expected_level = "info" if data["reason"] == "selected" else "warn"
    elif event == "pool.failover":
        expected_level = {"switched": "info", "exhausted": "warn", "not_eligible": "info"}[
            data["outcome"]
        ]
    elif event == "pool.auth_recover":
        expected_level = (
            "warn" if data["outcome"] in {"transient_failed", "relogin_required"} else "info"
        )
    else:
        expected_level = "info" if data["result"] in {"ok", "cleared"} else "warn"
    _expect(record["level"] == expected_level, f"{event} has its contract-defined level")

    if event == "pool.rotate":
        pair = (data["outcome"], data["reason"])
        _expect(
            pair in POOL_ROTATE_PAIRS, "pool.rotate outcome/reason pair is approved", repr(pair)
        )
        if data["outcome"] == "skipped":
            _expect(data["from_slot"] == data["to_slot"], "skipped rotation preserves slot")
        _expect(data["pool_size"] >= 0, "pool.rotate pool_size is nonnegative")
        _expect(
            data["to_slot"] == -1 or 0 <= data["to_slot"] < data["pool_size"],
            "pool.rotate to_slot is absent or inside the pool",
        )
    elif event == "pool.failover":
        pair = (data["outcome"], data["reason"])
        _expect(
            pair in POOL_FAILOVER_PAIRS, "pool.failover outcome/reason pair is approved", repr(pair)
        )
    elif event == "fallback.preflight":
        _expect(
            data["reason"] in FALLBACK_PREFLIGHT_REASONS,
            "preflight reason is in the exact six-value policy",
        )


def _parse_complete_records(raw: bytes) -> list[dict[str, Any]]:
    _expect(raw.endswith(b"\n"), "normal event log ends on a complete JSONL record")
    lines = raw.splitlines()
    for line in lines:
        _expect(len(line) + 1 <= 2048, "encoded JSONL record stays within 2048 bytes")
    records = [json.loads(line) for line in lines if line]
    for record in records:
        _check_record(record)
    return records


def _check_sequences(records: list[dict[str, Any]]) -> None:
    by_run: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        by_run.setdefault(record["run"], []).append(record)
    for run_records in by_run.values():
        seqs = [record["seq"] for record in run_records]
        _expect(
            seqs[0] == 1 and all(a < b for a, b in zip(seqs, seqs[1:])),
            "per-run seq starts at one and strictly increases",
        )
        monos = [record["mono_ms"] for record in run_records]
        _expect(
            all(a <= b for a, b in zip(monos, monos[1:])),
            "per-run monotonic timestamps never decrease",
        )


def test_event_log_opt_in_creates_jsonl() -> None:
    home, workdir = harness.make_home()
    event_path = workdir / "events.jsonl"
    result = _run_mock(home, workdir, "ordinary prompt", event_path=event_path)
    harness.expect(result.returncode == 0, "opt-in mock-provider run succeeds", result)
    harness.expect(
        event_path.is_file(),
        "opt-in event logger creates its configured JSONL file",
        result,
    )


def test_event_log_is_off_by_default_and_for_empty_setting() -> None:
    with fake_vendors.FakeVendors(
        routes={"plain": {"dialect": "openai-completions", "models": ["test-model"]}},
        default_scenario={"type": "ok", "text": "default-off reply"},
    ) as fv:
        defs = [{"id": "plain", "models": ["test-model"], "api_key": "plain-test-key"}]
        cfg = fb.base_config(fv, defs, "plain", "test-model")
        for extra_env in (None, {"HAX_EVENT_LOG": ""}):
            home, workdir = harness.make_home()
            result = fb.run_hax(home, workdir, cfg, extra_env=extra_env)
            harness.expect(
                result.returncode == 0,
                "normal provider run succeeds with event logging off",
                result,
            )
            harness.expect(
                not list(home.rglob("*.jsonl")),
                "unset or empty HAX_EVENT_LOG creates no event/session JSONL file",
                result,
            )
            harness.expect(
                "cannot open event log" not in result.stderr
                and "event log write failed" not in result.stderr,
                "disabled logging emits no warning",
                result,
            )


def test_event_log_config_and_environment_precedence() -> None:
    with fake_vendors.FakeVendors(
        routes={"plain": {"dialect": "openai-completions", "models": ["test-model"]}},
        default_scenario={"type": "ok", "text": "configured event logger reply"},
    ) as fv:
        defs = [{"id": "plain", "models": ["test-model"], "api_key": "plain-test-key"}]

        config_home, config_workdir = harness.make_home()
        config_path = config_workdir / "from-config.jsonl"
        cfg = fb.base_config(fv, defs, "plain", "test-model", event_log=str(config_path))
        configured = fb.run_hax(config_home, config_workdir, cfg)
        harness.expect(configured.returncode == 0, "event_log config run succeeds", configured)
        harness.expect(
            config_path.is_file(), "event_log config value enables JSONL output", configured
        )
        if config_path.is_file():
            records = _parse_complete_records(config_path.read_bytes())
            harness.expect(
                any(record["event"] == "app.start" for record in records),
                "config-selected log contains the lifecycle start event",
            )

        override_home, override_workdir = harness.make_home()
        config_target = override_workdir / "config-should-lose.jsonl"
        env_target = override_workdir / "environment-wins.jsonl"
        override_cfg = fb.base_config(fv, defs, "plain", "test-model", event_log=str(config_target))
        overridden = fb.run_hax(
            override_home,
            override_workdir,
            override_cfg,
            extra_env={"HAX_EVENT_LOG": str(env_target)},
        )
        harness.expect(
            overridden.returncode == 0, "HAX_EVENT_LOG override run succeeds", overridden
        )
        harness.expect(
            env_target.is_file(), "HAX_EVENT_LOG overrides the config event_log path", overridden
        )
        harness.expect(
            not config_target.exists(),
            "config event_log path is unused when env overrides it",
            overridden,
        )

        empty_home, empty_workdir = harness.make_home()
        disabled_path = empty_workdir / "empty-env-disables-config.jsonl"
        empty_cfg = fb.base_config(fv, defs, "plain", "test-model", event_log=str(disabled_path))
        empty_override = fb.run_hax(
            empty_home,
            empty_workdir,
            empty_cfg,
            extra_env={"HAX_EVENT_LOG": ""},
        )
        harness.expect(
            empty_override.returncode == 0,
            "empty HAX_EVENT_LOG override run succeeds",
            empty_override,
        )
        harness.expect(
            not disabled_path.exists(),
            "empty HAX_EVENT_LOG explicitly disables a configured event_log path",
            empty_override,
        )


def _run_account_round_robin_fixture(
    event_log: Path | None,
) -> tuple[list[list[str]], list[str], list[list[tuple[str, str]]], list[str]]:
    """Run the deterministic pool scenario with isolated account and server state."""
    pool_home, pool_workdir = harness.make_home()
    pool_route = "rr"
    key_names = [
        "EVLOG_ACCOUNT_NAME_SENTINEL_1",
        "EVLOG_ACCOUNT_NAME_SENTINEL_2",
        "EVLOG_ACCOUNT_NAME_SENTINEL_3",
    ]
    key_values = [
        "EVLOG_ACCOUNT_SECRET_SENTINEL_1",
        "EVLOG_ACCOUNT_SECRET_SENTINEL_2",
        "EVLOG_ACCOUNT_SECRET_SENTINEL_3",
    ]
    labels_by_key = {key: f"pool-{i}" for i, key in enumerate(key_values, 1)}
    route = {
        pool_route: {"dialect": "openai-completions", "models": ["test-model"], "prefix": "/v1"}
    }
    pool_turn_labels: list[list[str]] = []
    pinned_turn_labels: list[str] = []
    request_sequence: list[list[tuple[str, str]]] = []
    visible_screens: list[str] = []

    with fake_vendors.FakeVendors(routes=route, key_labels=labels_by_key) as fv:
        for key, label in labels_by_key.items():
            fv.register_key(key, label)
        fv.set_default_scenario({"type": "ok", "text": "POOL_HEALTHY_REPLY"})
        fv.set_scenario(
            labels_by_key[key_values[0]],
            {
                "type": "header-quota-429",
                "header": "x-quota-limit",
                "marker": "user-limit",
                "message": "quota error with private marker EVLOG_PROVIDER_ERROR_SENTINEL",
            },
        )
        cfg = {
            "model": "test-model",
            "http": {"max_retries": 0},
            "providers": {
                pool_route: {
                    "base_url": f"{fv.base_url}/v1",
                    "api": "openai-completions",
                    "api_key_pool_env": ",".join(key_names),
                    "accounts": {
                        "strategy": "round-robin",
                        "quota_failover": True,
                        "quota_header": "x-quota-limit",
                        "quota_markers": "user-limit",
                    },
                }
            },
        }
        pool_store.write_hax_config(pool_home, cfg)
        env = {
            "HAX_MOCK_SCRIPT": "",
            "HAX_NO_SESSION": "1",
            "HAX_HTTP_MAX_RETRIES": "0",
            "XDG_STATE_HOME": str(pool_home / "state"),
            "XDG_CONFIG_HOME": str(pool_home / ".config"),
            "HAX_PROVIDER": pool_route,
            "HAX_MODEL": "test-model",
        }
        if event_log is not None:
            env["HAX_EVENT_LOG"] = str(event_log)
        env.update(dict(zip(key_names, key_values)))
        term = harness.Terminal(
            "", home=pool_home, workdir=pool_workdir, extra_env=env, size=(160, 50)
        )
        try:
            term.wait_for("❯", timeout=15)
            for i in range(3):
                post_count = sum(request.get("method") == "POST" for request in fv.requests)
                term.record_output()
                term.type(f"pool turn {i + 1}")
                term.send("Enter")
                term.wait_output(b"POOL_HEALTHY_REPLY", timeout=20)
                term.wait_for_input(timeout=20)
                turn_posts = [
                    request for request in fv.requests if request.get("method") == "POST"
                ][post_count:]
                pool_turn_labels.append([post["bearer_label"] for post in turn_posts])
                request_sequence.append(
                    [(post["route_id"], post["bearer_label"]) for post in turn_posts]
                )
                screen = term.screen()
                visible_screens.append(
                    screen.replace(str(pool_workdir), "<workdir>").replace(str(pool_home), "<home>")
                )

            # Existing test_cross_vendor_pools.py pins a key pool with its RR_K2 env-name key;
            # source/docs define api_key_pool_env account identifiers as env-var names, not secrets.
            term.record_output()
            term.type(f"/accounts pin {key_names[1]}")
            term.send("Enter")
            term.wait_output(b"pinned to account", timeout=10)
            term.wait_for_input(timeout=20)
            screen = term.screen()
            visible_screens.append(
                screen.replace(str(pool_workdir), "<workdir>").replace(str(pool_home), "<home>")
            )

            post_count = sum(request.get("method") == "POST" for request in fv.requests)
            term.record_output()
            term.type("turn after explicit pin")
            term.send("Enter")
            term.wait_output(b"POOL_HEALTHY_REPLY", timeout=20)
            term.wait_for_input(timeout=20)
            pinned_posts = [request for request in fv.requests if request.get("method") == "POST"][
                post_count:
            ]
            pinned_turn_labels = [post["bearer_label"] for post in pinned_posts]
            request_sequence.append(
                [(post["route_id"], post["bearer_label"]) for post in pinned_posts]
            )
            screen = term.screen()
            visible_screens.append(
                screen.replace(str(pool_workdir), "<workdir>").replace(str(pool_home), "<home>")
            )
        finally:
            term.send("C-c")
            term.close()

    return pool_turn_labels, pinned_turn_labels, request_sequence, visible_screens


def test_event_log_fallback_pool_schema_privacy_and_append() -> None:
    _expect(
        set(EVENT_DATA_KEYS) == EVENT_NAMES and len(EVENT_NAMES) == 18,
        "the test oracle covers exactly the approved 18 event names",
    )
    _expect(
        ENUM_VALUES[("fallback.preflight", "reason")] == FALLBACK_PREFLIGHT_REASONS,
        "preflight enum oracle contains all six approved policy values",
    )
    _expect(
        POOL_FAILOVER_PAIRS
        == {
            ("switched", "advanced"),
            ("exhausted", "exhausted_pass"),
            ("not_eligible", "not_quota_marker"),
            ("not_eligible", "hard_pin"),
            ("not_eligible", "quota_failover_disabled"),
            ("not_eligible", "external_auth_source"),
            ("not_eligible", "empty_pool"),
        }
        and len(POOL_FAILOVER_PAIRS) == 7,
        "pool.failover oracle contains exactly the seven approved pairs",
    )
    _expect(
        POOL_PIN_PAIRS
        == {
            ("unpin", "ok"),
            ("pin", "ok"),
            ("pin", "rejected"),
            ("preferred", "ok"),
            ("preferred", "cleared"),
            ("preferred", "missing"),
            ("preferred", "unavailable"),
            ("preferred", "rejected"),
        }
        and len(POOL_PIN_PAIRS) == 8,
        "pool.pin oracle contains exactly the eight approved pairs",
    )

    _expect(
        POOL_ROTATE_PAIRS
        == {
            ("rotated", "advanced"),
            ("held", "initial_hold"),
            ("rotated", "initial_hold"),
            ("held", "hold_once"),
            ("held", "no_usable_next"),
            ("skipped", "hard_pin"),
            ("skipped", "not_round_robin"),
            ("skipped", "empty_pool"),
            ("skipped", "external_auth_source"),
        }
        and len(POOL_ROTATE_PAIRS) == 9,
        "pool.rotate oracle contains exactly the nine approved pairs",
    )
    log_path = harness.scratch_dir() / "workflow-events.jsonl"
    sentinels = {
        "EVLOG_PROMPT_SENTINEL",
        "EVLOG_PROMPT_QUERY_SENTINEL",
        "EVLOG_URL_QUERY_SENTINEL",
        "EVLOG_COMPLETION_SENTINEL",
        "EVLOG_REASONING_SENTINEL",
        "EVLOG_TOOL_RESULT_SENTINEL",
        "EVLOG_TOOL_PATH_SENTINEL",
        "EVLOG_PROVIDER_ERROR_SENTINEL",
        "EVLOG_ERROR_CODE_SENTINEL",
        "EVLOG_AUTH_SECRET_SENTINEL",
        "EVLOG_BACKUP_AUTH_SECRET_SENTINEL",
        "EVLOG_EXTRA_HEADER_SENTINEL",
        "EVLOG_ACCOUNT_NAME_SENTINEL",
        "EVLOG_ACCOUNT_SECRET_SENTINEL",
    }
    fallback_home, fallback_workdir = harness.make_home()
    tool_path = fallback_workdir / "private-EVLOG_TOOL_PATH_SENTINEL.txt"
    tool_path.write_text("EVLOG_TOOL_RESULT_SENTINEL\n", encoding="utf-8")
    fallback_defs = [
        {"id": "primary", "models": ["m-primary"], "api_key": "EVLOG_AUTH_SECRET_SENTINEL"},
        {"id": "backup", "models": ["m-backup"], "api_key": "EVLOG_BACKUP_AUTH_SECRET_SENTINEL"},
    ]
    routes, labels = fb.build_routes(fallback_defs)
    with fake_vendors.FakeVendors(
        routes,
        default_scenario={"type": "ok", "text": "fallback default"},
        key_labels=labels,
    ) as fv:
        fv.set_scenario(
            "primary-key-label",
            {
                "type": "500",
                "message": "EVLOG_PROVIDER_ERROR_SENTINEL",
                "code": "EVLOG_ERROR_CODE_SENTINEL",
            },
        )
        fv.set_scenario(
            "backup-key-label",
            [
                {
                    "type": "tool",
                    "tool": {"name": "read", "arguments": {"path": str(tool_path)}},
                },
                {
                    "type": "ok",
                    "text": "EVLOG_COMPLETION_SENTINEL",
                    "reasoning": "EVLOG_REASONING_SENTINEL",
                },
            ],
        )
        cfg = fb.base_config(
            fv,
            fallback_defs,
            "primary",
            "m-primary",
            {"primary/m-primary": ["backup/m-backup"]},
        )
        cfg["providers"]["primary"]["extra_headers"] = {
            "X-Event-Sentinel": "EVLOG_EXTRA_HEADER_SENTINEL"
        }
        # The provider appends its wire path after base_url; FakeVendors routes on the
        # query-stripped /fb-primary/v1 prefix, so this URL query preserves the POST.
        cfg["providers"]["primary"]["base_url"] += "?probe=EVLOG_URL_QUERY_SENTINEL"
        prompt = (
            "EVLOG_PROMPT_SENTINEL; inspect "
            "https://privacy.invalid/path?query=EVLOG_PROMPT_QUERY_SENTINEL"
        )
        fallback_result = fb.run_hax(
            fallback_home,
            fallback_workdir,
            cfg,
            prompt=prompt,
            extra_env={"HAX_EVENT_LOG": str(log_path)},
        )
        fallback_succeeded = (
            fallback_result.returncode == 0
            and "EVLOG_COMPLETION_SENTINEL" in fallback_result.stdout
        )
        primary_posts = [
            post
            for post in fv.requests
            if post.get("route_id") == "primary" and post.get("method") == "POST"
        ]
        backup_posts = fb.chat_posts(fv, "backup")
        request_bodies = json.dumps([post.get("body") for post in primary_posts + backup_posts])
        header_seen = bool(
            primary_posts
            and primary_posts[0]["headers"].get("x-event-sentinel") == "EVLOG_EXTRA_HEADER_SENTINEL"
        )
        logged_post_routes = [
            post["route_id"] for post in fv.requests if post.get("method") == "POST"
        ]
        fv.set_scenario(
            "primary-key-label",
            {
                "type": "500",
                "message": "EVLOG_PROVIDER_ERROR_SENTINEL",
                "code": "EVLOG_ERROR_CODE_SENTINEL",
            },
        )
        fv.set_scenario(
            "backup-key-label",
            [
                {
                    "type": "tool",
                    "tool": {"name": "read", "arguments": {"path": str(tool_path)}},
                },
                {
                    "type": "ok",
                    "text": "EVLOG_COMPLETION_SENTINEL",
                    "reasoning": "EVLOG_REASONING_SENTINEL",
                },
            ],
        )
        fv.clear_requests()
        unlogged_home, unlogged_workdir = harness.make_home()
        unlogged_result = fb.run_hax(
            unlogged_home,
            unlogged_workdir,
            cfg,
            prompt=prompt,
        )
        unlogged_post_routes = [
            post["route_id"] for post in fv.requests if post.get("method") == "POST"
        ]

    first_log = log_path.read_bytes() if log_path.exists() else b""
    if first_log:
        harness.expect(
            stat.S_IMODE(log_path.stat().st_mode) == 0o600, "new event log file has mode 0600"
        )

    (
        pool_turn_labels,
        pinned_turn_labels,
        pool_request_sequence,
        pool_visible_screens,
    ) = _run_account_round_robin_fixture(log_path)
    (
        unlogged_turn_labels,
        unlogged_pinned_turn_labels,
        unlogged_request_sequence,
        unlogged_visible_screens,
    ) = _run_account_round_robin_fixture(None)

    final_bytes = log_path.read_bytes() if log_path.exists() else b""
    harness.expect(
        log_path.exists(), "opt-in event logger creates the configured file", fallback_result
    )
    harness.expect(
        fallback_succeeded,
        "controlled provider failure falls back and completes the user turn",
        fallback_result,
    )
    _expect(
        fallback_result.returncode == unlogged_result.returncode
        and fallback_result.stdout == unlogged_result.stdout
        and fallback_result.stderr == unlogged_result.stderr,
        "enabling logging preserves the same fallback run's exit status and user-visible output",
        repr(
            (
                fallback_result.returncode,
                unlogged_result.returncode,
                fallback_result.stdout,
                unlogged_result.stdout,
                fallback_result.stderr,
                unlogged_result.stderr,
            )
        ),
    )
    _expect(
        logged_post_routes == unlogged_post_routes == ["primary", "backup", "backup"],
        "logging preserves the selected primary-to-backup route and request count",
        repr((logged_post_routes, unlogged_post_routes)),
    )
    harness.expect(
        len(primary_posts) == 1 and len(backup_posts) == 2,
        "fallback and tool continuation reached loopback",
    )
    harness.expect(header_seen, "privacy sentinel was carried in a real provider header")
    harness.expect(
        "EVLOG_PROMPT_SENTINEL" in request_bodies, "prompt sentinel reached provider request"
    )
    harness.expect(
        "EVLOG_PROMPT_QUERY_SENTINEL" in request_bodies,
        "prompt URL-query sentinel reached provider request",
    )
    harness.expect(
        "EVLOG_TOOL_PATH_SENTINEL" in request_bodies,
        "tool argument path sentinel reached provider request",
    )
    harness.expect(
        "EVLOG_TOOL_RESULT_SENTINEL" in request_bodies,
        "tool result sentinel reached provider continuation",
    )
    harness.expect(bool(first_log), "fallback run writes positive event records")
    harness.expect(
        final_bytes.startswith(first_log),
        "second Hax process appends without truncating prior records",
    )
    harness.expect(
        stat.S_IMODE(log_path.stat().st_mode) == 0o600, "event log remains mode 0600 after append"
    )
    harness.expect(final_bytes.endswith(b"\n"), "all normal event records end with newline")

    records = _parse_complete_records(final_bytes)
    _check_sequences(records)
    harness.expect(
        len({record["run"] for record in records}) == 2, "each Hax process has a distinct run id"
    )
    emitted = {record["event"] for record in records}
    pool_rotates = [
        record
        for record in records
        if record["event"] == "pool.rotate" and record["data"]["pool_kind"] == "env"
    ]
    expected_rotations = [
        (0, 0, 0, 3, "held", "initial_hold", "round_robin", False),
        (1, 1, 2, 3, "rotated", "advanced", "round_robin", False),
        (2, 2, 1, 3, "rotated", "advanced", "round_robin", False),
        (3, 1, 1, 3, "skipped", "hard_pin", "round_robin", True),
    ]
    actual_rotations = [
        (
            record["turn"],
            record["data"]["from_slot"],
            record["data"]["to_slot"],
            record["data"]["pool_size"],
            record["data"]["outcome"],
            record["data"]["reason"],
            record["data"]["strategy"],
            record["data"]["pinned"],
        )
        for record in pool_rotates
    ]
    _expect(
        actual_rotations == expected_rotations,
        "round-robin strategy, slot movement, outcomes, and per-turn sequence match the fixture",
        repr(actual_rotations),
    )
    _expect(
        pool_turn_labels == [["pool-1", "pool-2"], ["pool-3"], ["pool-2"]],
        "requests follow RR slot selection and quota failover across three turns",
        repr(pool_turn_labels),
    )
    _expect(
        pool_request_sequence
        == unlogged_request_sequence
        == [
            [("rr", "pool-1"), ("rr", "pool-2")],
            [("rr", "pool-3")],
            [("rr", "pool-2")],
            [("rr", "pool-2")],
        ],
        "logging preserves the exact selected route and account sequence across pool turns",
        repr((pool_request_sequence, unlogged_request_sequence)),
    )
    _expect(
        pool_visible_screens == unlogged_visible_screens,
        "logging preserves the same user-visible pool-turn and pin results",
        repr((pool_visible_screens, unlogged_visible_screens)),
    )
    _expect(
        unlogged_turn_labels == pool_turn_labels
        and unlogged_pinned_turn_labels == pinned_turn_labels,
        "enabled and disabled logging runs use the same deterministic account fixture",
        repr(
            (
                pool_turn_labels,
                unlogged_turn_labels,
                pinned_turn_labels,
                unlogged_pinned_turn_labels,
            )
        ),
    )
    _expect(
        pinned_turn_labels == ["pool-2"],
        "explicit hard pin keeps the following user turn on the selected slot",
        repr(pinned_turn_labels),
    )
    pool_turn_begins = [
        record
        for record in records
        if record["event"] == "turn.begin" and record["data"]["provider"] == "rr"
    ]
    pool_turn_ends = [
        record
        for record in records
        if record["event"] == "request.end" and record["data"]["provider"] == "rr"
    ]
    _expect(
        len(pool_turn_begins) == 4
        and [record["turn"] for record in pool_turn_begins] == [1, 2, 3, 4]
        and len(pool_turn_ends) == 4
        and [record["turn"] for record in pool_turn_ends] == [1, 2, 3, 4]
        and len(pool_rotates) == 4
        and all(
            rotate["seq"] < begin["seq"] < end["seq"]
            for rotate, begin, end in zip(pool_rotates, pool_turn_begins, pool_turn_ends)
        )
        and all(
            pool_turn_ends[index]["seq"] < pool_rotates[index + 1]["seq"] for index in range(3)
        ),
        "each pool.rotate precedes exactly its matching turn.begin",
        f"rotates={[(r['turn'], r['seq']) for r in pool_rotates]} "
        f"turns={[(r['turn'], r['seq']) for r in pool_turn_begins]}",
    )
    for record in records:
        data = record["data"]
        if "provider" in data:
            _expect(
                data["provider"] in {"primary", "backup", "rr"},
                "positive-path provider IDs are concrete allowlisted slugs",
                repr(data),
            )
        if "model" in data:
            _expect(
                data["model"] in {"m-primary", "m-backup", "test-model"},
                "positive-path model IDs are concrete allowlisted slugs",
                repr(data),
            )
        if data.get("to_provider") is not None:
            harness.expect(
                data["to_provider"] in {"primary", "backup", "rr"},
                "non-null fallback destination ID is a concrete allowlisted slug",
            )
        if data.get("to_model") is not None:
            harness.expect(
                data["to_model"] in {"m-primary", "m-backup", "test-model"},
                "non-null fallback destination model is a concrete allowlisted slug",
            )
    for required in (
        "app.start",
        "app.exit",
        "session.init",
        "turn.begin",
        "request.start",
        "request.error",
        "request.end",
        "turn.fallback_gate",
        "fallback.preflight",
        "fallback.advance",
        "pool.rotate",
        "pool.failover",
        "pool.pin",
    ):
        harness.expect(required in emitted, f"positive event evidence exists for {required}")
    preflight_reasons = {
        record["data"]["reason"] for record in records if record["event"] == "fallback.preflight"
    }
    session_inits = [record for record in records if record["event"] == "session.init"]
    harness.expect(
        bool(session_inits)
        and all(not record["data"]["session_recording"] for record in session_inits),
        "HAX_NO_SESSION=1 keeps session recording disabled in emitted session.init records",
    )
    harness.expect(
        "primary_available" in preflight_reasons,
        "preflight logs routine primary_available decision",
    )
    harness.expect("active_serving" in preflight_reasons, "preflight logs active_serving decision")
    advance = next(
        record
        for record in records
        if record["event"] == "fallback.advance" and record["data"]["reason"] == "selected"
    )
    gate = next(
        record
        for record in records
        if record["event"] == "turn.fallback_gate" and record["data"]["outcome"] == "advance_tried"
    )
    harness.expect(
        advance["seq"] < gate["seq"],
        "selected fallback advance precedes the successful fallback gate",
    )
    switched = [
        record
        for record in records
        if record["event"] == "pool.failover" and record["data"]["outcome"] == "switched"
    ]
    harness.expect(bool(switched), "quota event proves positive account-pool failover")
    _expect(
        len(switched) == 1
        and switched[0]["data"]["from_slot"] == 0
        and switched[0]["data"]["to_slot"] == 1
        and switched[0]["data"]["pool_size"] == 3
        and switched[0]["data"]["pool_kind"] == "env"
        and switched[0]["data"]["reason"] == "advanced"
        and not switched[0]["data"]["pool_exhausted"]
        and switched[0]["data"]["req"] >= 1
        and pool_turn_begins[0]["seq"] < switched[0]["seq"] < pool_turn_ends[0]["seq"],
        "quota failover advances slot 0 to 1 inside the first request before turn two",
        repr(switched),
    )
    pinned = [
        record
        for record in records
        if record["event"] == "pool.pin" and record["data"]["op"] == "pin"
    ]
    harness.expect(bool(pinned), "explicit account selection emits a pool.pin record")
    _expect(
        len(pinned) == 1
        and pinned[0]["data"]
        == {
            "pool_kind": "env",
            "op": "pin",
            "result": "ok",
            "slot": 1,
            "pool_size": 3,
            "pinned": True,
        }
        and pool_turn_ends[2]["seq"] < pinned[0]["seq"] < pool_rotates[-1]["seq"],
        "pool.pin identifies only the selected numeric slot before the next hard-pin rotation",
        repr(pinned),
    )
    for sentinel in sentinels:
        harness.expect(sentinel.encode() not in final_bytes, f"raw event bytes exclude {sentinel}")


def _assert_unsafe_event_target(target_kind: str) -> None:
    home, workdir = harness.make_home()
    event_path = workdir / "events.jsonl"
    protected: Path | None = None
    if target_kind == "symlink":
        protected = workdir / "protected-event-target"
        protected.write_bytes(b"never overwrite the target\\n")
        event_path.symlink_to(protected)
    else:
        os.mkfifo(event_path)
    result = _run_mock(home, workdir, "safe prompt", event_path=event_path, timeout=5)
    harness.expect(
        result.returncode == 0 and "SAFE_RUN_ANSWER" in result.stdout,
        f"{target_kind} target does not stop Hax",
        result,
    )
    warning = "hax: cannot open event log; logging disabled"
    harness.expect(
        str(event_path) not in result.stderr,
        f"{target_kind} warning does not disclose its path",
        result,
    )
    if target_kind == "symlink":
        assert protected is not None
        harness.expect(
            protected.read_bytes() == b"never overwrite the target\\n",
            "symlink target remains unchanged",
            result,
        )
        harness.expect(event_path.is_symlink(), "logger does not replace the symlink", result)
    else:
        harness.expect(event_path.is_fifo(), "FIFO remains a non-regular target", result)
    harness.expect(
        result.stderr.splitlines().count(warning) == 1,
        f"{target_kind} is refused with one fixed warning",
        result,
    )


def test_event_log_new_file_is_0600_under_restrictive_umask() -> None:
    home, workdir = harness.make_home()
    event_path = workdir / "events.jsonl"
    result = _run_mock(
        home,
        workdir,
        "safe prompt",
        event_path=event_path,
        child_umask=0o777,
    )
    harness.expect(
        result.returncode == 0 and "SAFE_RUN_ANSWER" in result.stdout,
        "restrictive file creation umask does not stop Hax",
        result,
    )
    if event_path.is_file():
        harness.expect(
            stat.S_IMODE(event_path.stat().st_mode) == 0o600,
            "new event log is fchmod'ed to exact 0600 despite restrictive umask",
            result,
        )
    else:
        harness.expect(
            False, "opt-in event logger creates its file under restrictive umask", result
        )


def test_event_log_existing_0644_is_refused_unchanged() -> None:
    home, workdir = harness.make_home()
    event_path = workdir / "events.jsonl"
    contents = b"existing log must remain unchanged\\n"
    event_path.write_bytes(contents)
    event_path.chmod(0o644)
    result = _run_mock(home, workdir, "safe prompt", event_path=event_path)
    harness.expect(
        result.returncode == 0 and "SAFE_RUN_ANSWER" in result.stdout,
        "unsafe existing mode does not stop Hax",
        result,
    )
    harness.expect(
        event_path.read_bytes() == contents, "0644 event target bytes remain unchanged", result
    )
    harness.expect(
        stat.S_IMODE(event_path.stat().st_mode) == 0o644,
        "logger refuses rather than chmods a pre-existing 0644 target",
        result,
    )
    warning = "hax: cannot open event log; logging disabled"
    harness.expect(
        result.stderr.splitlines().count(warning) == 1,
        "pre-existing 0644 target emits exactly one fixed warning",
        result,
    )
    harness.expect(
        str(event_path) not in result.stderr, "0644 warning does not disclose its path", result
    )


def test_event_log_hard_link_target_is_refused_unchanged() -> None:
    home, workdir = harness.make_home()
    event_path = workdir / "events.jsonl"
    alias_path = workdir / "second-link"
    contents = b"hard-linked event target must remain unchanged\\n"
    event_path.write_bytes(contents)
    event_path.chmod(0o600)
    os.link(event_path, alias_path)
    result = _run_mock(home, workdir, "safe prompt", event_path=event_path)
    harness.expect(
        result.returncode == 0 and "SAFE_RUN_ANSWER" in result.stdout,
        "hard-linked target does not stop Hax",
        result,
    )
    harness.expect(
        event_path.read_bytes() == contents and alias_path.read_bytes() == contents,
        "hard-linked target bytes remain unchanged",
        result,
    )
    harness.expect(
        stat.S_IMODE(event_path.stat().st_mode) == 0o600
        and stat.S_IMODE(alias_path.stat().st_mode) == 0o600
        and event_path.stat().st_nlink == 2,
        "hard-linked target mode and link count remain unchanged",
        result,
    )
    warning = "hax: cannot open event log; logging disabled"
    harness.expect(
        result.stderr.splitlines().count(warning) == 1,
        "hard-linked target emits exactly one fixed warning",
        result,
    )
    harness.expect(
        str(event_path) not in result.stderr, "hard-link warning does not disclose its path", result
    )


def test_event_log_does_not_create_missing_parent() -> None:
    home, workdir = harness.make_home()
    parent = workdir / "missing-state-directory"
    event_path = parent / "events.jsonl"
    result = _run_mock(home, workdir, "safe prompt", event_path=event_path)
    harness.expect(
        result.returncode == 0 and "SAFE_RUN_ANSWER" in result.stdout,
        "missing event-log parent does not stop Hax",
        result,
    )
    harness.expect(
        not parent.exists() and not event_path.exists(),
        "logger does not create missing parent directories",
        result,
    )
    warning = "hax: cannot open event log; logging disabled"
    harness.expect(
        result.stderr.splitlines().count(warning) == 1,
        "missing parent emits exactly one fixed warning",
        result,
    )
    harness.expect(
        str(event_path) not in result.stderr,
        "missing-parent warning does not disclose its path",
        result,
    )


def test_event_log_symlink_target_is_refused() -> None:
    _assert_unsafe_event_target("symlink")


def test_event_log_fifo_target_is_refused() -> None:
    harness.expect(hasattr(os, "mkfifo"), "FIFO target test requires POSIX mkfifo")
    _assert_unsafe_event_target("fifo")


def test_event_log_write_failure_warns_once_and_fails_open() -> None:
    home, workdir = harness.make_home()
    event_path = workdir / "events.jsonl"
    result = _run_mock(
        home,
        workdir,
        "safe prompt",
        event_path=event_path,
        file_size_limit=512,
    )
    warning = "hax: event log write failed; logging disabled"
    harness.expect(
        result.returncode == 0 and "SAFE_RUN_ANSWER" in result.stdout,
        "write failure does not alter Hax behavior",
        result,
    )
    harness.expect(
        result.stderr.splitlines().count(warning) == 1,
        "first log write failure warns once and latches logging off",
        result,
    )
    harness.expect(
        str(event_path) not in result.stderr,
        "write failure warning does not disclose the path",
        result,
    )
    if event_path.is_file():
        raw = event_path.read_bytes()
        complete = [line for line in raw.splitlines(keepends=True) if line.endswith(bytes([10]))]
        records = [json.loads(line) for line in complete]
        for record in records:
            _check_record(record)
        seqs = [record["seq"] for record in records]
        harness.expect(
            bool(records), "write failure occurs after at least one complete event line", result
        )
        harness.expect(
            seqs == list(range(1, len(seqs) + 1)),
            "complete records before a mid-run write failure have contiguous seq",
            result,
        )


if __name__ == "__main__":
    harness.main(globals())
