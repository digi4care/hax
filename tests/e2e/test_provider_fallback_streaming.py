#!/usr/bin/env python3
"""Provider fallback streaming boundaries (AC-4) and refusal/cancellation non-triggers (AC-3)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import fb_common as fb
import harness
from fake_vendors import FakeVendors

DEFS = [
    {"id": "prim", "models": ["m-a"], "api_key": "prim-secret-key-aaa"},
    {"id": "back1", "models": ["m-b"], "api_key": "b1-secret-key-bbb"},
]


def make_fv(tool_path: Path | None = None) -> FakeVendors:
    routes, labels = fb.build_routes(DEFS)
    return FakeVendors(
        routes,
        default_scenario={"type": "ok", "text": "default reply"},
        key_labels=labels,
        tool_path=str(tool_path) if tool_path else "/tmp/nonexistent-fb-test-file",
    )


def test_no_replay_after_visible_assistant_text() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        # Content chunk rendered first, then finish_reason=error closes the turn as failed.
        fv.set_scenario(
            "prim-key-label",
            {
                "type": "ok",
                "text": "PARTIAL_VISIBLE_PRIMARY_OUTPUT",
                "finish_reason": "error",
                "in_tokens": 30,
                "out_tokens": 6,
            },
        )
        fv.set_scenario("back1-key-label", {"type": "ok", "text": "BACKUP_SHOULD_NOT_APPEAR"})
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        res = fb.run_hax(home, home / "wd", cfg, session=True)
        harness.expect(
            res.returncode != 0,
            "partial visible output + failure must not silently succeed elsewhere",
            res,
        )
        harness.expect(len(fb.chat_posts(fv, "prim")) == 1, "primary attempted exactly once")
        harness.expect(
            len(fb.chat_posts(fv, "back1")) == 0,
            "no replay through fallback provider after non-whitespace assistant text was emitted",
        )
        harness.expect(
            "BACKUP_SHOULD_NOT_APPEAR" not in res.stdout, "fallback output never emitted", res
        )


def test_no_replay_after_tool_call_event_and_no_tool_execution() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        target_file = home / "tool_target.txt"
        target_file.write_text("SENSITIVE_TOOL_READ_CONTENT\n", encoding="utf-8")
        fv.tool_path = str(target_file)
        fv.set_scenario(
            "prim-key-label",
            {
                "type": "tool",
                "path": str(target_file),
                "finish_reason": "error",
            },
        )
        fv.set_scenario("back1-key-label", {"type": "ok", "text": "BACKUP_AFTER_TOOL_CALL"})
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        res = fb.run_hax(home, home / "wd", cfg, session=True)
        harness.expect(
            res.returncode != 0,
            "tool-call event + stream failure must fail turn without fallback",
            res,
        )
        harness.expect(len(fb.chat_posts(fv, "prim")) == 1, "primary attempted exactly once")
        harness.expect(
            len(fb.chat_posts(fv, "back1")) == 0, "no replay after tool-call event emitted"
        )
        harness.expect(
            "SENSITIVE_TOOL_READ_CONTENT" not in res.stdout,
            "tool side effect did not run/replay",
            res,
        )
        paths = fb.session_paths(home)
        if paths:
            _hdr, items = fb.read_session(paths[0])
            tool_results = [i for i in items if i.get("kind") == "tool_result"]
            harness.expect(
                len(tool_results) == 0, "no tool_result item recorded for aborted failed attempt"
            )


def test_reasoning_only_failure_retried_without_history_absorption() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        # Emit reasoning SSE delta then drop the connection before finish frame:
        # genuine TURN_FAILED with reasoning-only (non-visible) output.
        fv.set_scenario(
            "prim-key-label",
            {
                "type": "midstream-after",
                "reasoning": "SECRET_FAILED_PRIMARY_COT_TEXT",
            },
        )
        fv.set_scenario(
            "back1-key-label",
            {
                "type": "ok",
                "text": "CLEAN_BACKUP_ANSWER_TEXT",
                "reasoning": "BACKUP_CHAIN_OF_THOUGHT_TEXT",
                "in_tokens": 77,
                "out_tokens": 19,
            },
        )
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        res = fb.run_hax(home, home / "wd", cfg, session=True)
        harness.expect(
            res.returncode == 0 and "CLEAN_BACKUP_ANSWER_TEXT" in res.stdout,
            "reasoning-only failure retried on backup",
            res,
        )
        harness.expect(
            len(fb.chat_posts(fv, "prim")) == 1 and len(fb.chat_posts(fv, "back1")) == 1,
            "one failed reasoning-only primary call and one backup call",
        )
        paths = fb.session_paths(home)
        harness.expect(len(paths) == 1, f"expected one session file, got {paths}")
        raw = paths[0].read_text(encoding="utf-8")
        harness.expect(
            "SECRET_FAILED_PRIMARY_COT_TEXT" not in raw,
            "failed primary reasoning is NOT absorbed into session history",
        )
        _hdr, items = fb.read_session(paths[0])
        reasoning = [i for i in items if i.get("kind") == "reasoning"]
        harness.expect(
            any(
                "BACKUP_CHAIN_OF_THOUGHT_TEXT" in str(r.get("reasoning_text", ""))
                for r in reasoning
            ),
            f"backup reasoning recorded in session items: {reasoning}",
        )
        for r in reasoning:
            harness.expect(
                r.get("model") == "m-b",
                f"reasoning provenance model is serving model m-b: {r.get('model')}",
            )


def test_clean_stream_failure_before_visible_output_does_fallback() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        fv.set_scenario("prim-key-label", {"type": "ok", "text": "", "finish_reason": "error"})
        fv.set_scenario(
            "back1-key-label", {"type": "ok", "text": "recovered after pre-output failure"}
        )
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        res = fb.run_hax(home, home / "wd", cfg)
        harness.expect(
            res.returncode == 0 and "recovered after pre-output failure" in res.stdout,
            "pre-output stream failure falls back",
            res,
        )
        harness.expect(
            len(fb.chat_posts(fv, "prim")) == 1 and len(fb.chat_posts(fv, "back1")) == 1,
            "one primary + one backup POST",
        )


def test_refusal_reply_does_not_trigger_fallback() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        fv.set_scenario(
            "prim-key-label", {"type": "ok", "text": "I cannot help with that harmful request."}
        )
        fv.set_scenario("back1-key-label", {"type": "ok", "text": "BACKUP_SHOULD_NOT_SEE_REFUSAL"})
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        res = fb.run_hax(home, home / "wd", cfg)
        harness.expect(
            res.returncode == 0 and "I cannot help" in res.stdout,
            "refusal returned as normal assistant answer",
            res,
        )
        harness.expect(
            len(fb.chat_posts(fv, "prim")) == 1 and len(fb.chat_posts(fv, "back1")) == 0,
            "model refusal is not a fallback trigger",
        )


def test_cancellation_does_not_trigger_fallback() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        fv.set_scenario("prim-key-label", {"type": "slow", "delay_ms": 8000})
        fv.set_scenario("back1-key-label", {"type": "ok", "text": "BACKUP_AFTER_CANCEL"})
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        term = fb.open_repl(home, home / "wd", cfg)
        try:
            term.record_output()
            term.type("long running question")
            term.send("Enter")
            fb.wait_until(
                lambda: len(fb.chat_posts(fv, "prim")) >= 1,
                timeout=6.0,
                desc="primary slow request started",
            )
            term.send("Escape")
            deadline = time.monotonic() + 2.5
            while time.monotonic() < deadline:
                harness.expect(
                    len(fb.chat_posts(fv, "back1")) == 0,
                    "cancelled request must NOT fall back to backup provider",
                )
                time.sleep(0.1)
        finally:
            term.close()
        harness.expect(
            len(fb.chat_posts(fv, "back1")) == 0, "zero fallback requests after Escape cancellation"
        )


def test_rejected_for_size_compacts_on_primary_without_fallback() -> None:
    """HTTP 413 (rejected_for_size) compacts and retries on primary, never entering fallback."""
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        fv.set_scenario(
            "prim-key-label",
            [
                {"type": "413", "status": 413, "message": "request entity too large"},
                {
                    "type": "ok",
                    "text": "## Goal\\n- size recovery summary",
                    "in_tokens": 80,
                    "out_tokens": 20,
                },
                {
                    "type": "ok",
                    "text": "PRIMARY_OVERFLOW_RECOVERY_ANSWER",
                    "in_tokens": 90,
                    "out_tokens": 25,
                },
            ],
        )
        fv.set_scenario("back1-key-label", {"type": "ok", "text": "BACKUP_MUST_NOT_SERVE_OVERFLOW"})
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        term = fb.open_repl(home, home / "wd", cfg, session=True)
        try:
            fb.send_turn(term, "count things", "PRIMARY_OVERFLOW_RECOVERY_ANSWER")
            term.wait_for("conversation compacted", timeout=10)
        finally:
            term.send("C-d")
            time.sleep(0.2)
            term.close()

        prim_posts = fb.chat_posts(fv, "prim")
        b1_posts = fb.chat_posts(fv, "back1")
        harness.expect(
            len(b1_posts) == 0,
            f"size rejection no fallback even if backup healthy: b1 POSTs={len(b1_posts)}",
        )
        harness.expect(
            len(prim_posts) == 3 and all(p["model"] == "m-a" for p in prim_posts),
            f"413 + summary + compacted retry on primary m-a: {len(prim_posts)} POSTs",
        )


def test_rejected_for_size_failed_recovery_still_does_not_continue_fallback() -> None:
    """When compaction recovery itself is size-rejected again, the turn fails without fallback."""
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        fv.set_scenario(
            "prim-key-label",
            [
                {"type": "413", "status": 413, "message": "request entity too large"},
                {
                    "type": "ok",
                    "text": "## Goal\\n- small summary",
                    "in_tokens": 40,
                    "out_tokens": 10,
                },
                {"type": "413", "status": 413, "message": "still too large after compaction"},
            ],
        )
        fv.set_scenario(
            "back1-key-label", {"type": "ok", "text": "BACKUP_MUST_NOT_SERVE_FAILED_COMPACT"}
        )
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        term = fb.open_repl(home, home / "wd", cfg, session=True)
        try:
            term.record_output()
            term.type("overflow again")
            term.send("Enter")
            term.wait_for("conversation compacted", timeout=15)
            fb.wait_until(
                lambda: len(fb.chat_posts(fv, "prim")) >= 3, timeout=10, desc="third primary POST"
            )
            time.sleep(0.4)
        finally:
            term.send("C-d")
            time.sleep(0.2)
            term.close()

        prim_posts = fb.chat_posts(fv, "prim")
        b1_posts = fb.chat_posts(fv, "back1")
        harness.expect(
            len(b1_posts) == 0,
            f"exhausted size-recovery path never continues into fallback: b1 POSTs={len(b1_posts)}",
        )
        harness.expect(
            len(prim_posts) == 3 and all(p["model"] == "m-a" for p in prim_posts),
            f"primary 413, summary, failed retry no chain walk: {len(prim_posts)}",
        )


def _sse_chunk(
    cid: str, model: str, delta: dict[str, Any] | None = None, usage: tuple[int, int] | None = None
) -> dict[str, Any]:
    chunk: dict[str, Any] = {
        "id": cid,
        "object": "chat.completion.chunk",
        "model": model,
        "choices": [{"index": 0, "delta": delta or {}, "finish_reason": None}],
    }
    if usage is not None:
        chunk["usage"] = {
            "prompt_tokens": usage[0],
            "completion_tokens": usage[1],
            "total_tokens": usage[0] + usage[1],
        }
    return chunk


def _banked_usage_fail_scenarios(
    model: str,
    cot_marker: str,
    err_message: str,
    usage1: tuple[int, int],
    usage2: tuple[int, int],
) -> list[dict[str, Any]]:
    """Attempt 1: reasoning + usage then midstream close (EV_RETRY banks usage).
    Attempt 2: reasoning + usage then SSE error object (terminal EV_PROVIDER_ERROR
    carries usage)."""
    return [
        {
            "type": "raw-sse",
            "frames": [
                _sse_chunk("chatcmpl-bank1", model, {"reasoning": cot_marker + "_ATTEMPT1"}),
                _sse_chunk("chatcmpl-bank1", model, usage=usage1),
            ],
        },
        {
            "type": "raw-sse",
            "frames": [
                _sse_chunk("chatcmpl-bank2", model, {"reasoning": cot_marker + "_ATTEMPT2"}),
                _sse_chunk("chatcmpl-bank2", model, usage=usage2),
                {"error": {"message": err_message, "code": "server_error"}},
            ],
        },
    ]


def test_banked_usage_retry_and_error_primary_kept_attributed_on_fallback() -> None:
    """Failed primary banks attempt-1 usage on EV_RETRY and attempt-2 usage on terminal
    EV_PROVIDER_ERROR; both stay on prim/m-a after falling to back1/m-b, no failed CoT lands."""
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        fv.set_scenario(
            "prim-key-label",
            _banked_usage_fail_scenarios(
                "m-a",
                "FAILED_PRIMARY_COT_NEVER_ABSORB",
                "fatal primary stream error",
                (1000, 100),
                (2000, 200),
            ),
        )
        fv.set_scenario(
            "back1-key-label",
            {
                "type": "ok",
                "text": "BACKUP_ANSWER_AFTER_BANKED_PRIMARY_FAILURE",
                "in_tokens": 100000,
                "out_tokens": 5000,
            },
        )
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        cfg["http"] = {"retry_base": "20ms"}
        # Rates in USD per 1M tokens: primary m-a (10/100) -> attempt costs 0.02 and 0.04;
        # backup m-b (1/2) -> 0.11. Model-swap mispricing would produce 10x/100x different totals.
        cfg["catalog"]["models"] = {
            "prim": {"m-a": {"cost": {"input": 10.0, "output": 100.0}}},
            "back1": {"m-b": {"cost": {"input": 1.0, "output": 2.0}}},
        }
        event_path = home / "event-log.jsonl"
        res = fb.run_hax(
            home,
            home / "wd",
            cfg,
            session=True,
            extra_env={
                "HAX_HTTP_MAX_RETRIES": "1",
                "HAX_HTTP_RETRY_BASE": "20ms",
                "HAX_EVENT_LOG": str(event_path),
            },
        )
        harness.expect(
            res.returncode == 0 and "BACKUP_ANSWER_AFTER_BANKED_PRIMARY_FAILURE" in res.stdout,
            "fallback succeeds after primary EV_RETRY + terminal EV_PROVIDER_ERROR failure",
            res,
        )
        harness.expect(
            len(fb.chat_posts(fv, "prim")) == 2 and len(fb.chat_posts(fv, "back1")) == 1,
            "two failed primary HTTP attempts then one successful backup request",
        )
        records = [json.loads(line) for line in event_path.read_text(encoding="utf-8").splitlines()]
        primary_starts = [
            record
            for record in records
            if record["event"] == "request.start" and record["data"]["provider"] == "prim"
        ]
        primary_retries = [
            record
            for record in records
            if record["event"] == "request.retry" and record["data"]["provider"] == "prim"
        ]
        primary_ends = [
            record
            for record in records
            if record["event"] == "request.end" and record["data"]["provider"] == "prim"
        ]
        harness.expect(
            len(primary_starts) == len(primary_retries) == len(primary_ends) == 1
            and primary_starts[0]["data"]["req"]
            == primary_retries[0]["data"]["req"]
            == primary_ends[0]["data"]["req"]
            and primary_starts[0]["seq"] < primary_retries[0]["seq"] < primary_ends[0]["seq"],
            (
                "the midstream retry is logged once inside its matching request lifecycle: "
                f"{(primary_starts, primary_retries, primary_ends)!r}"
            ),
        )
        paths = fb.session_paths(home)
        harness.expect(len(paths) == 1, f"one session log expected: {paths}")
        raw_jsonl = paths[0].read_text(encoding="utf-8")
        _hdr, items = fb.read_session(paths[0])

        tu_items = [i for i in items if i.get("kind") == "turn_usage" and i.get("usage")]
        harness.expect(
            len(tu_items) == 3,
            f"all 3 banked attempts retained (2 failed primary + 1 backup): {tu_items}",
        )
        prim_tu = [i for i in tu_items if i.get("provider") == "prim"]
        b1_tu = [i for i in tu_items if i.get("provider") == "back1"]
        harness.expect(
            len(prim_tu) == 2 and len(b1_tu) == 1,
            f"2 on prim, 1 on back1 (no misattribution): {tu_items}",
        )
        harness.expect(
            all(i.get("model") == "m-a" for i in prim_tu)
            and all(i.get("model") == "m-b" for i in b1_tu),
            "failed primary attempts keep failed model m-a and backup keeps m-b",
        )
        prim_pairs = sorted((i["usage"]["input"], i["usage"]["output"]) for i in prim_tu)
        harness.expect(
            prim_pairs == [(1000, 100), (2000, 200)],
            f"banked primary token counts preserved: {prim_pairs}",
        )
        prim_costs = sorted(round(i["usage"].get("cost_total", -1), 6) for i in prim_tu)
        harness.expect(
            len(prim_costs) == 2
            and abs(prim_costs[0] - 0.02) < 1e-6
            and abs(prim_costs[1] - 0.04) < 1e-6,
            f"failed primary attempts priced at failed model m-a rates (0.02, 0.04): {prim_costs}",
        )
        bu = b1_tu[0]["usage"]
        harness.expect(
            (bu["input"], bu["output"]) == (100000, 5000)
            and abs(bu.get("cost_total", -1) - 0.11) < 1e-6,
            f"successful backup attempt keeps its own tokens and m-b cost 0.11: {bu}",
        )

        # No failed reasoning/error absorbed into session history or fallback's request context.
        harness.expect(
            "FAILED_PRIMARY_COT_NEVER_ABSORB" not in raw_jsonl
            and not [
                i for i in items if i.get("kind") == "reasoning" and i.get("provider") == "prim"
            ],
            "no failed primary reasoning item absorbed into persisted session history",
        )
        b1_body = fb.chat_posts(fv, "back1")[0].get("body") or {}
        harness.expect(
            "FAILED_PRIMARY_COT_NEVER_ABSORB" not in json.dumps(b1_body),
            "fallback request context contains zero failed primary reasoning/output",
        )


def test_banked_usage_failed_fallback_advances_to_second_backup_attributed() -> None:
    """A fallback target (back1) that fails after banking EV_RETRY + EV_PROVIDER_ERROR usage
    must also keep those failed attempts attributed to back1/m-b while advancing to back2/m-c."""
    with TemporaryDirectory() as td, make_fv():
        routes, labels = fb.build_routes(
            [*DEFS, {"id": "back2", "models": ["m-c"], "api_key": "b2-secret"}]
        )
        with FakeVendors(
            routes, default_scenario={"type": "ok", "text": "ok"}, key_labels=labels
        ) as fv2:
            home = Path(td)
            fv2.set_scenario("prim-key-label", {"type": "500", "message": "primary unavailable"})
            fv2.set_scenario(
                "back1-key-label",
                _banked_usage_fail_scenarios(
                    "m-b",
                    "FAILED_FALLBACK_B1_COT_NEVER_ABSORB",
                    "fatal back1 stream error",
                    (3000, 30),
                    (4000, 40),
                ),
            )
            fv2.set_scenario(
                "back2-key-label",
                {
                    "type": "ok",
                    "text": "SECOND_BACKUP_FINAL_ANSWER",
                    "in_tokens": 500,
                    "out_tokens": 50,
                },
            )
            cfg = fb.base_config(
                fv2,
                [*DEFS, {"id": "back2", "models": ["m-c"], "api_key": "b2-secret"}],
                "prim",
                "m-a",
                {"prim/m-a": ["back1/m-b", "back2/m-c"]},
            )
            cfg["http"] = {"retry_base": "20ms"}
            cfg["catalog"]["models"] = {
                "back1": {"m-b": {"cost": {"input": 1000.0, "output": 2000.0}}},  # 3.06, 4.08
                "back2": {"m-c": {"cost": {"input": 2.0, "output": 4.0}}},  # 0.0012
            }
            res = fb.run_hax(
                home,
                home / "wd",
                cfg,
                session=True,
                extra_env={"HAX_HTTP_MAX_RETRIES": "1", "HAX_HTTP_RETRY_BASE": "20ms"},
            )
            harness.expect(
                res.returncode == 0 and "SECOND_BACKUP_FINAL_ANSWER" in res.stdout,
                "chain advances through failed back1 to back2",
                res,
            )
            harness.expect(
                len(fb.chat_posts(fv2, "back1")) == 2 and len(fb.chat_posts(fv2, "back2")) == 1,
                "two failed back1 HTTP attempts then one back2 request",
            )
            paths = fb.session_paths(home)
            harness.expect(len(paths) == 1, f"one session log expected: {paths}")
            raw_jsonl = paths[0].read_text(encoding="utf-8")
            _hdr, items = fb.read_session(paths[0])
            tu_items = [i for i in items if i.get("kind") == "turn_usage" and i.get("usage")]
            harness.expect(
                len(tu_items) == 3
                and sum(1 for i in tu_items if i.get("provider") == "back1") == 2
                and sum(1 for i in tu_items if i.get("provider") == "back2") == 1,
                f"failed fallback usage stays on back1 and final usage on back2: {tu_items}",
            )
            b1_tu = [i for i in tu_items if i.get("provider") == "back1"]
            harness.expect(
                all(i.get("model") == "m-b" for i in b1_tu)
                and sorted((i["usage"]["input"], i["usage"]["output"]) for i in b1_tu)
                == [(3000, 30), (4000, 40)]
                and abs(sorted(i["usage"]["cost_total"] for i in b1_tu)[0] - 3.06) < 1e-6
                and abs(sorted(i["usage"]["cost_total"] for i in b1_tu)[1] - 4.08) < 1e-6,
                f"back1 failed attempts priced at back1/m-b rates (3.06, 4.08): {b1_tu}",
            )
            b2_tu = next(i for i in tu_items if i.get("provider") == "back2")
            harness.expect(
                b2_tu.get("model") == "m-c"
                and (b2_tu["usage"]["input"], b2_tu["usage"]["output"]) == (500, 50)
                and abs(b2_tu["usage"]["cost_total"] - 0.0012) < 1e-6,
                f"back2 attempt attributed and priced on back2/m-c: {b2_tu}",
            )
            harness.expect(
                "FAILED_FALLBACK_B1_COT_NEVER_ABSORB" not in raw_jsonl
                and "FAILED_FALLBACK_B1_COT_NEVER_ABSORB"
                not in json.dumps(fb.chat_posts(fv2, "back2")[0].get("body") or {}),
                "failed fallback reasoning absorbed neither in session nor in back2 context",
            )


if __name__ == "__main__":
    harness.main(globals())
