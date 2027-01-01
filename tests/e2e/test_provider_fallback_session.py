#!/usr/bin/env python3
"""Provider fallback cooldown/recovery/resume/compaction (AC-5) and identity/usage (AC-6)."""

from __future__ import annotations

import json
import math
import re
import time
from pathlib import Path
from tempfile import TemporaryDirectory

import fb_common as fb
import harness
from fake_vendors import FakeVendors

DEFS = [
    {"id": "prim", "models": ["m-a"], "api_key": "prim-secret-key-aaa"},
    {"id": "back1", "models": ["m-b"], "api_key": "b1-secret-key-bbb"},
]


def make_fv() -> FakeVendors:
    routes, labels = fb.build_routes(DEFS)
    return FakeVendors(
        routes, default_scenario={"type": "ok", "text": "default"}, key_labels=labels
    )


def test_retry_after_cooldown_tool_loop_and_next_turn_return() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        wd = home / "wd"
        wd.mkdir(parents=True, exist_ok=True)
        tool_file = wd / "note.txt"
        tool_file.write_text("TOOL_FILE_PAYLOAD_FOR_FALLBACK\n", encoding="utf-8")
        fv.tool_path = str(tool_file)
        fv.set_scenario(
            "prim-key-label",
            [
                {"type": "500", "retry_after_s": 4, "message": "cool down please"},
                {"type": "ok", "text": "PRIMARY_RECOVERED_AFTER_COOLDOWN"},
            ],
        )
        fv.set_scenario(
            "back1-key-label",
            [
                {"type": "tool", "path": str(tool_file)},
                {"type": "ok", "text": "BACKUP_TOOL_TURN_COMPLETE"},
                {"type": "ok", "text": "BACKUP_SECOND_TURN_REPLY"},
            ],
        )
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        term = fb.open_repl(home, wd, cfg)
        t0 = time.monotonic()
        try:
            fb.send_turn(term, "first turn with tool", "BACKUP_TOOL_TURN_COMPLETE")
            harness.expect(
                len(fb.chat_posts(fv, "prim")) == 1 and len(fb.chat_posts(fv, "back1")) == 2,
                f"tool loop ran on backup route (b1 POSTs={len(fb.chat_posts(fv, 'back1'))})",
            )
            # Second user turn immediately (well inside 4s Retry-After cooldown): stays on backup.
            fb.send_turn(term, "second turn inside cooldown", "BACKUP_SECOND_TURN_REPLY")
            harness.expect(
                len(fb.chat_posts(fv, "prim")) == 1,
                f"primary not retried before expiry (prim POSTs={len(fb.chat_posts(fv, 'prim'))})",
            )
            harness.expect(
                len(fb.chat_posts(fv, "back1")) == 3,
                "second turn within cooldown served by fallback",
            )
            # Third turn after Retry-After expiry: returns to configured primary.
            wait_s = max(0.0, t0 + 4.6 - time.monotonic())
            if wait_s > 0:
                time.sleep(wait_s)
            fb.send_turn(term, "third turn after cooldown", "PRIMARY_RECOVERED_AFTER_COOLDOWN")
            prim_posts = fb.chat_posts(fv, "prim")
            harness.expect(
                len(prim_posts) == 2 and prim_posts[-1]["model"] == "m-a",
                "primary resumed serving at next user turn",
            )
        finally:
            term.close()


def test_default_cooldown_and_local_retries_exhausted() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        # Local retry budget = 1 (so 2 primary POSTs before route-local retries are exhausted).
        fv.set_scenario("prim-key-label", {"type": "500"})
        fv.set_scenario(
            "back1-key-label",
            [
                {"type": "ok", "text": "default cooldown b1 first"},
                {"type": "ok", "text": "default cooldown b1 second"},
            ],
        )
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        term = fb.open_repl(home, home / "wd", cfg, extra_env={"HAX_HTTP_MAX_RETRIES": "1"})
        try:
            fb.send_turn(term, "turn one", "default cooldown b1 first", timeout=25)
            prim_after_t1 = len(fb.chat_posts(fv, "prim"))
            harness.expect(
                prim_after_t1 == 2,
                f"local route retries exhausted before fallback: prim POSTs={prim_after_t1}",
            )
            fb.send_turn(term, "turn two", "default cooldown b1 second", timeout=25)
            harness.expect(
                len(fb.chat_posts(fv, "prim")) == prim_after_t1
                and len(fb.chat_posts(fv, "back1")) == 2,
                "default cooldown without Retry-After keeps fallback across next user turn",
            )
        finally:
            term.close()


def test_unpinned_preflight_recovers_to_primary_when_credential_usable() -> None:
    with TemporaryDirectory() as td:
        tmp = Path(td)
        marker = tmp / "pool_key_available.marker"
        event_log = tmp / "events.jsonl"
        secret = "dynamic-unpinned-pool-secret-999"
        so = fb.compile_getenv_shim(tmp, "FB_DYNAMIC_POOL_KEY", marker, secret)

        defs = [
            {
                "id": "prim",
                "models": ["m-a"],
                "pool": [("FB_DYNAMIC_POOL_KEY", "ignored")],
                "strategy": "round-robin",
            },
            {"id": "back1", "models": ["m-b"], "api_key": "b1-secret-key-bbb"},
        ]
        routes, labels = fb.build_routes(defs)
        # Remove dummy pool label mapping for the real secret and register it explicitly.
        labels.pop("prim-pool-0-label", None)
        labels[secret] = "dyn-primary-key-label"
        # build_routes put "ignored" secret into labels; drop it from key registry on fv.
        with FakeVendors(
            routes, default_scenario={"type": "ok", "text": "ok"}, key_labels=labels
        ) as fv:
            fv.register_key(secret, "dyn-primary-key-label")
            home = tmp / "home"
            fv.set_scenario(
                "dyn-primary-key-label", {"type": "ok", "text": "UNPINNED_PRIMARY_RECOVERED_REPLY"}
            )
            fv.set_scenario(
                "back1-key-label",
                [
                    {"type": "ok", "text": "UNPINNED_BACKUP_TURN_ONE"},
                    {"type": "ok", "text": "UNPINNED_BACKUP_TURN_TWO"},
                ],
            )
            cfg = fb.base_config(fv, defs, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
            extra_env = fb.shim_preload_env(so)
            extra_env["HAX_EVENT_LOG"] = str(event_log)
            term = fb.open_repl(home, home / "wd", cfg, extra_env=extra_env)
            try:
                fb.send_turn(term, "first preflight", "UNPINNED_BACKUP_TURN_ONE")
                harness.expect(
                    len(fb.chat_posts(fv, "prim")) == 0 and len(fb.chat_posts(fv, "back1")) == 1,
                    "missing credential preflight selected backup without touching primary",
                )
                fb.send_turn(term, "second preflight still missing", "UNPINNED_BACKUP_TURN_TWO")
                harness.expect(
                    len(fb.chat_posts(fv, "back1")) == 2 and len(fb.chat_posts(fv, "prim")) == 0,
                    "unpinned fallback stays on backup while credential still absent",
                )
                marker.write_text("available\n", encoding="utf-8")
                fb.send_turn(
                    term,
                    "third preflight credential now present",
                    "UNPINNED_PRIMARY_RECOVERED_REPLY",
                )
                prim_posts = fb.chat_posts(fv, "prim")
                harness.expect(
                    len(prim_posts) == 1,
                    "primary retried once at next user turn after credential became usable",
                )
                harness.expect(
                    prim_posts[0]["bearer_label"] == "dyn-primary-key-label",
                    f"recovered primary with new pool cred: {prim_posts[0]['bearer_label']}",
                )
            finally:
                term.close()

            records = [
                json.loads(line) for line in event_log.read_text(encoding="utf-8").splitlines()
            ]
            returned = [
                record["data"]
                for record in records
                if record["event"] == "fallback.turn_reset"
                and record["data"]["action"] == "returned_to_primary"
            ]
            harness.expect(
                len(returned) == 1,
                f"one return-to-primary reset expected, got {len(returned)}",
            )
            if returned:
                reset = returned[0]
                harness.expect(
                    reset["action"] == "returned_to_primary",
                    f"returned reset action: {reset['action']}",
                )
                harness.expect(
                    reset["unpinned"] is True,
                    f"returned reset unpinned: {reset['unpinned']}",
                )
                harness.expect(
                    reset["chain_index_before"] == 0,
                    f"returned reset prior chain index: {reset['chain_index_before']}",
                )
                harness.expect(
                    reset["chain_index_after"] == -1,
                    f"returned reset resulting chain index: {reset['chain_index_after']}",
                )


def test_resume_starts_at_configured_primary() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        fv.set_scenario("prim-key-label", {"type": "500", "retry_after_s": 300})
        fv.set_scenario(
            "back1-key-label", {"type": "ok", "text": "fallback seed reply before resume"}
        )
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        res1 = fb.run_hax(home, home / "wd", cfg, prompt="seed turn before resume", session=True)
        harness.expect(
            res1.returncode == 0 and "fallback seed reply before resume" in res1.stdout,
            "seed fallback turn succeeded",
            res1,
        )
        paths = fb.session_paths(home)
        harness.expect(len(paths) == 1, f"one persisted session file expected, got {paths}")
        hdr, _items = fb.read_session(paths[0])
        sess_id = hdr.get("id")
        harness.expect(
            hdr.get("provider") == "prim" and hdr.get("model") == "m-a",
            f"session header retains configured primary identity while backup served: {hdr}",
        )

        fv.clear_requests()
        fv.set_scenario("prim-key-label", {"type": "ok", "text": "RESUMED_PRIMARY_SERVED_OK"})
        res2 = fb.run_hax(
            home,
            home / "wd",
            cfg,
            prompt="after resume user turn",
            session=True,
            resume=str(sess_id),
        )
        harness.expect(
            res2.returncode == 0 and "RESUMED_PRIMARY_SERVED_OK" in res2.stdout,
            "resumed turn served by primary",
            res2,
        )
        prim_posts = fb.chat_posts(fv, "prim")
        harness.expect(
            len(prim_posts) == 1 and prim_posts[0]["model"] == "m-a",
            "resumed turn started on configured primary model",
        )
        body = prim_posts[0].get("body") or {}
        harness.expect(
            "seed turn before resume" in str(body) and "after resume user turn" in str(body),
            "resumed conversation context preserved across primary switch",
        )


def test_compaction_runs_on_serving_backup_not_cooled_down_primary() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        fv.set_scenario("prim-key-label", {"type": "500", "retry_after_s": 300})
        fv.set_scenario(
            "back1-key-label",
            [
                {"type": "ok", "text": "First backup answer.", "in_tokens": 900, "out_tokens": 50},
                {"type": "ok", "text": "## Goal\\n- compacted summary body"},
                {
                    "type": "ok",
                    "text": "Second answer served on backup.",
                    "in_tokens": 110,
                    "out_tokens": 10,
                },
            ],
        )
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        term = fb.open_repl(home, home / "wd", cfg, extra_env={"HAX_CONTEXT_LIMIT": "1000"})
        try:
            fb.send_turn(term, "first", "First backup answer.")
            harness.expect(
                len(fb.chat_posts(fv, "prim")) == 1 and len(fb.chat_posts(fv, "back1")) == 1,
                "turn 1 served by backup after primary 500",
            )
            term.record_output()
            term.type("second")
            term.send("Enter")
            term.wait_output(b"Second answer served on backup.", timeout=20)
            term.wait_for("conversation compacted", timeout=10)
            prim_posts = fb.chat_posts(fv, "prim")
            b1_posts = fb.chat_posts(fv, "back1")
            harness.expect(
                len(prim_posts) == 1,
                f"compaction did NOT use cooled-down primary (prim POSTs={len(prim_posts)})",
            )
            harness.expect(
                len(b1_posts) == 3 and all(p["model"] == "m-b" for p in b1_posts),
                f"compaction+follow-up to serving backup (b1 POSTs={len(b1_posts)})",
            )
        finally:
            term.close()


def test_ac6_identity_provenance_usage_effort_and_no_secrets() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        fv.set_scenario("prim-key-label", {"type": "500", "retry_after_s": 60})
        fv.set_scenario(
            "back1-key-label",
            {
                "type": "ok",
                "text": "FALLBACK_IDENTITY_VISIBLE_ANSWER",
                "reasoning": "FALLBACK_REASONING_PROVENANCE_TRACE",
                "in_tokens": 321,
                "out_tokens": 45,
            },
        )
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        term = fb.open_repl(home, home / "wd", cfg, session=True, effort="high")
        try:
            fb.send_turn(term, "identity check prompt", "FALLBACK_IDENTITY_VISIBLE_ANSWER")
            # Session banner stays on configured primary identity + effort while backup serves.
            after_turn_screen = term.screen()
            harness.expect(
                "prim" in after_turn_screen
                and "m-a" in after_turn_screen
                and "high" in after_turn_screen,
                f"REPL banner keeps primary session identity and effort high:\n{after_turn_screen}",
            )
            harness.expect(
                "prim-secret-key-aaa" not in after_turn_screen
                and "b1-secret-key-bbb" not in after_turn_screen,
                "REPL screen exposes no API key secrets after fallback turn",
            )
            term.send("C-d")
            time.sleep(0.3)
        finally:
            term.close()

        paths = fb.session_paths(home)
        harness.expect(len(paths) == 1, f"one session log expected, got {paths}")
        raw = paths[0].read_text(encoding="utf-8")
        hdr, items = fb.read_session(paths[0])
        harness.expect(
            hdr.get("provider") == "prim" and hdr.get("model") == "m-a",
            f"session header keeps configured primary identity: {hdr}",
        )
        reasoning = [i for i in items if i.get("kind") == "reasoning"]
        harness.expect(
            any(
                r.get("model") == "m-b"
                and "FALLBACK_REASONING_PROVENANCE_TRACE" in str(r.get("reasoning_text", ""))
                for r in reasoning
            ),
            f"reasoning item records serving model provenance: {reasoning}",
        )
        assistant = [
            i
            for i in items
            if i.get("kind") == "assistant"
            and "FALLBACK_IDENTITY_VISIBLE_ANSWER" in str(i.get("text", ""))
        ]
        harness.expect(len(assistant) == 1, "assistant answer recorded in session")
        # Usage item carries serving route usage numbers and session effort.
        turn_usage_items = [i for i in items if i.get("kind") == "turn_usage" and i.get("usage")]
        usage_objs = [i["usage"] for i in turn_usage_items] or [
            i["usage"] for i in items if i.get("usage")
        ]
        harness.expect(
            any(u.get("input") == 321 and u.get("output") == 45 for u in usage_objs),
            f"serving token usage (321 in / 45 out) recorded: {usage_objs}",
        )
        harness.expect(
            any(i.get("provider") == "back1" and i.get("model") == "m-b" for i in turn_usage_items),
            f"turn_usage records serving route provenance back1/m-b: {turn_usage_items}",
        )
        u_efforts = [u.get("effort") for u in usage_objs if u.get("effort") is not None]
        harness.expect(
            bool(u_efforts) and all(e == "high" for e in u_efforts),
            f"session effort high recorded exactly on turn usage: {u_efforts}",
        )
        harness.expect(
            "prim-secret-key-aaa" not in raw and "b1-secret-key-bbb" not in raw,
            "session JSONL exposes no API key secrets",
        )


def strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def test_ac6_numeric_cost_priced_serving_model() -> None:
    """Cost is computed at the serving route's configured rates and shown in the transcript."""
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        transcript_path = home / "transcript.txt"
        fv.set_scenario("prim-key-label", {"type": "500", "retry_after_s": 300})
        fv.set_scenario(
            "back1-key-label",
            {
                "type": "ok",
                "text": "PRICED_BACKUP_REPLY",
                "in_tokens": 1_000_000,
                "out_tokens": 200_000,
            },
        )
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        cfg["providers"]["back1"]["display_name"] = "Backup Display Label"
        # Per-1M-token rates; primary rates are deliberately 200x different so a cost computed
        # against the configured primary model cannot match 5.0 + 4.0 = 9.0.
        cfg["catalog"]["models"] = {
            "back1": {"m-b": {"cost": {"input": 5.0, "output": 20.0}}},
            "prim": {"m-a": {"cost": {"input": 1000.0, "output": 2000.0}}},
        }
        term = fb.open_repl(
            home,
            home / "wd",
            cfg,
            session=True,
            effort="high",
            extra_env={"HAX_TRANSCRIPT": str(transcript_path)},
        )
        try:
            fb.send_turn(term, "priced turn", "PRICED_BACKUP_REPLY")
        finally:
            term.send("C-d")
            time.sleep(0.3)
            term.close()

        paths = fb.session_paths(home)
        harness.expect(len(paths) == 1, f"one session log expected, got {paths}")
        _hdr, items = fb.read_session(paths[0])
        tu_items = [i for i in items if i.get("kind") == "turn_usage" and i.get("usage")]
        harness.expect(
            len(tu_items) == 1, f"exactly one turn_usage record for one served request: {tu_items}"
        )
        tu = tu_items[0]
        u = tu["usage"]
        harness.expect(
            tu.get("provider") == "back1" and tu.get("model") == "m-b",
            f"priced usage item tagged with serving route back1/m-b: {tu}",
        )
        harness.expect(
            u.get("input") == 1_000_000
            and u.get("output") == 200_000
            and math.isclose(u.get("cost_in", -1), 5.0, rel_tol=1e-6)
            and math.isclose(u.get("cost_out", -1), 4.0, rel_tol=1e-6)
            and math.isclose(u.get("cost_total", -1), 9.0, rel_tol=1e-6)
            and u.get("cost_estimated") is True,
            f"numeric cost computed from serving model rates (5.0 in + 4.0 out = 9.0): {u}",
        )

        harness.expect(transcript_path.exists(), "HAX_TRANSCRIPT file written by session")
        transcript = strip_ansi(transcript_path.read_text(encoding="utf-8"))
        harness.expect(
            "~$9.00" in transcript,
            f"transcript cost line shows serving spend ~$9.00:\n{transcript[-1500:]}",
        )
        label_lines = [
            line.strip() for line in transcript.splitlines() if "Backup Display Label" in line
        ]
        harness.expect(
            len(label_lines) == 1
            and "m-b" in label_lines[0]
            and "high" in label_lines[0]
            and "m-a" not in label_lines[0],
            f"transcript labels serving route 'Backup Display Label · m-b · high': {label_lines}",
        )
        harness.expect(
            "$1200.00" not in transcript and "$1000" not in transcript,
            "transcript does not price fallback tokens at configured primary rates",
        )


def test_ac6_attempt_accounting_tool_loop_and_multi_turn() -> None:
    """Every served request (tool-loop steps and later turns) is attributed to the serving route."""
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        wd = home / "wd"
        wd.mkdir(parents=True, exist_ok=True)
        tool_file = wd / "payload.txt"
        tool_file.write_text("ATTEMPT_ACCOUNTING_PAYLOAD\n", encoding="utf-8")
        fv.set_scenario("prim-key-label", {"type": "500", "retry_after_s": 300})
        fv.set_scenario(
            "back1-key-label",
            [
                {"type": "tool", "path": str(tool_file), "in_tokens": 200, "out_tokens": 10},
                {
                    "type": "ok",
                    "text": "TOOL_LOOP_BACKUP_ANSWER_ONE",
                    "in_tokens": 350,
                    "out_tokens": 25,
                },
                {
                    "type": "ok",
                    "text": "SECOND_BACKUP_ANSWER_TWO",
                    "in_tokens": 120,
                    "out_tokens": 15,
                },
            ],
        )
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        term = fb.open_repl(home, wd, cfg, session=True, effort="high")
        try:
            fb.send_turn(term, "first with tool", "TOOL_LOOP_BACKUP_ANSWER_ONE")
            fb.send_turn(term, "second turn", "SECOND_BACKUP_ANSWER_TWO")
        finally:
            term.send("C-d")
            time.sleep(0.3)
            term.close()

        prim_posts = fb.chat_posts(fv, "prim")
        b1_posts = fb.chat_posts(fv, "back1")
        harness.expect(
            len(prim_posts) == 1, f"cooled-down primary contacted only on turn 1: {len(prim_posts)}"
        )
        harness.expect(
            len(b1_posts) == 3 and all(p["model"] == "m-b" for p in b1_posts),
            f"three served backup requests (2 tool-loop steps + 1 second turn): {len(b1_posts)}",
        )

        hdr, items = fb.read_session(fb.session_paths(home)[0])
        harness.expect(
            hdr.get("provider") == "prim" and hdr.get("model") == "m-a",
            f"session header still holds primary selection: {hdr}",
        )
        tu_items = [i for i in items if i.get("kind") == "turn_usage" and i.get("usage")]
        harness.expect(
            len(tu_items) == 3,
            f"one turn_usage per served request (3 total): {tu_items}",
        )
        harness.expect(
            all(i.get("provider") == "back1" and i.get("model") == "m-b" for i in tu_items),
            f"all attempt usage records attributed to serving route back1/m-b: {tu_items}",
        )
        got_tokens = {(i["usage"].get("input"), i["usage"].get("output")) for i in tu_items}
        harness.expect(
            got_tokens == {(200, 10), (350, 25), (120, 15)},
            f"per-attempt usage values match each serving request: {got_tokens}",
        )
        harness.expect(
            all(i["usage"].get("effort") == "high" for i in tu_items),
            f"every serving attempt records unchanged session effort high: {tu_items}",
        )


COMPACT_PROMPT_MARK = "Summarize the conversation so far into a structured context checkpoint"


def count_models_get(fv: FakeVendors, route_id: str) -> int:
    return sum(
        1
        for r in fv.requests
        if r.get("route_id") == route_id
        and r.get("method") == "GET"
        and str(r.get("path", "")).split("?")[0].endswith("/models")
    )


def test_p2_same_provider_model_switch_warms_m_b_compacts_on_m_b_limit_then_rewarms_m_a() -> None:
    """Same-provider target prim/m-b must refresh shared provider metadata from m-a to m-b
    (so compaction uses m-b's 4k context limit, not m-a's 100k or unknown), and returning to
    primary m-a after cooldown must re-warm m-a metadata with a fresh /models probe."""
    defs = [
        {
            "id": "prim",
            "models": ["m-a", "m-b"],
            "api_key": "prim-secret-key-aaa",
            "metadata_api": "anthropic",
        }
    ]
    routes = {
        "prim": {
            "prefix": "/fb-prim/v1",
            "api": "openai-completions",
            "models": ["m-a", "m-b"],
            "model_meta": {
                "m-a": {"max_input_tokens": 100000, "max_tokens": 8192},
                "m-b": {"max_input_tokens": 4000, "max_tokens": 1024},
            },
        }
    }
    with (
        TemporaryDirectory() as td,
        FakeVendors(
            routes,
            default_scenario={"type": "ok", "text": "ok"},
            key_labels={"prim-secret-key-aaa": "prim-key-label"},
        ) as fv,
    ):
        home = Path(td)
        # Primary fails once with 4s cooldown; turn 2 runs during cooldown on m-b, turn 3 after.
        fv.set_model_scenario(
            "m-a",
            [
                {"type": "500", "retry_after_s": 4, "message": "cooldown m-a"},
                {
                    "type": "ok",
                    "text": "MA_RECOVERED_AFTER_COOLDOWN_REPLY",
                    "in_tokens": 120,
                    "out_tokens": 12,
                },
            ],
        )
        fv.set_model_scenario(
            "m-b",
            [
                # 3610 ctx tokens exceed m-b threshold (min(85%*4000=3400, 4000-1000)=3000)
                # but are far below m-a's threshold (85% of 100000 = 85000).
                {
                    "type": "ok",
                    "text": "MB_SAME_PROVIDER_ANSWER_ONE",
                    "in_tokens": 3600,
                    "out_tokens": 10,
                },
                {
                    "type": "ok",
                    "text": "MB_COMPACT_SUMMARY_BODY",
                    "in_tokens": 900,
                    "out_tokens": 30,
                },
                {
                    "type": "ok",
                    "text": "MB_TURN_TWO_AFTER_COMPACT_REPLY",
                    "in_tokens": 200,
                    "out_tokens": 15,
                },
            ],
        )
        cfg = fb.base_config(fv, defs, "prim", "m-a", {"prim/m-a": ["prim/m-b"]})
        term = fb.open_repl(home, home / "wd", cfg, session=True)
        try:
            # Let any startup m-a probe settle so it cannot race with the m-b switch probe.
            time.sleep(0.5)
            probes_before_t1 = count_models_get(fv, "prim")

            t0 = time.monotonic()
            fb.send_turn(term, "first turn needs m-b fallback", "MB_SAME_PROVIDER_ANSWER_ONE")
            harness.expect(
                len(fb.chat_posts(fv, "prim")) == 2
                and fb.chat_posts(fv, "prim")[0].get("model") == "m-a"
                and fb.chat_posts(fv, "prim")[1].get("model") == "m-b",
                "turn 1 hits m-a (500) then m-b (served)",
            )

            # set_serving_route -> model_meta_refresh(primary, "m-b") must issue a fresh probe GET.
            fb.wait_until(
                lambda: count_models_get(fv, "prim") > probes_before_t1,
                5.0,
                "fresh /models probe for m-b after same-provider switch",
            )
            time.sleep(0.5)  # allow background probe_worker to store m-b's reported context (4000)

            harness.expect(
                time.monotonic() - t0 < 3.5,
                f"turn 2 within m-a cooldown (elapsed {time.monotonic() - t0:.2f}s)",
            )
            fb.send_turn(
                term, "second turn on m-b", "MB_TURN_TWO_AFTER_COMPACT_REPLY", timeout=25.0
            )

            mb_posts = [p for p in fb.chat_posts(fv, "prim") if p.get("model") == "m-b"]
            harness.expect(
                len(mb_posts) == 3,
                f"turn 2 compacted on m-b: 3 POSTs expected, got {len(mb_posts)}",
            )
            harness.expect(
                COMPACT_PROMPT_MARK in json.dumps(mb_posts[1].get("body") or {}),
                "second m-b request is the compaction summary request on serving model m-b",
            )
            t2_body = json.dumps(mb_posts[2].get("body") or {})
            harness.expect(
                "MB_COMPACT_SUMMARY_BODY" in t2_body and "second turn on m-b" in t2_body,
                "third m-b request carries compacted summary plus turn-2 user prompt",
            )
            paths = fb.session_paths(home)
            harness.expect(
                len(paths) == 1
                and "MB_COMPACT_SUMMARY_BODY" in paths[0].read_text(encoding="utf-8"),
                "compacted summary persisted in session log",
            )

            # Primary recovery after cooldown must clear fallback serving and re-warm m-a metadata.
            wait_s = 4.8 - (time.monotonic() - t0)
            if wait_s > 0:
                time.sleep(wait_s)
            probes_before_recovery = count_models_get(fv, "prim")
            fb.send_turn(
                term,
                "third turn returns to primary",
                "MA_RECOVERED_AFTER_COOLDOWN_REPLY",
                timeout=25.0,
            )
            ma_posts = [p for p in fb.chat_posts(fv, "prim") if p.get("model") == "m-a"]
            harness.expect(
                len(ma_posts) == 2,
                f"primary m-a served recovered turn 3 (2 POSTs expected, got {len(ma_posts)})",
            )
            fb.wait_until(
                lambda: count_models_get(fv, "prim") > probes_before_recovery,
                5.0,
                "fresh /models probe re-warming primary model m-a after fallback return",
            )
        finally:
            term.send("C-d")
            time.sleep(0.3)
            term.close()


def test_p2_cached_cross_provider_second_model_warms_and_compacts_on_second_model_limit() -> None:
    """Cached cross-provider instance back1 selected first with m-x (failed) and then with a
    second model m-y in the same chain walk must refresh metadata on the CACHED instance so
    m-y's reported context (4k) is used for compaction (m-x's limit was 100k)."""
    defs = [
        {"id": "prim", "models": ["m-a"], "api_key": "prim-secret-key-aaa"},
        {
            "id": "back1",
            "models": ["m-x", "m-y"],
            "api_key": "b1-secret-key-bbb",
            "metadata_api": "anthropic",
        },
    ]
    routes, labels = fb.build_routes(defs)
    routes["back1"]["model_meta"] = {
        "m-x": {"max_input_tokens": 100000, "max_tokens": 8000},
        "m-y": {"max_input_tokens": 4000, "max_tokens": 1024},
    }
    with (
        TemporaryDirectory() as td,
        FakeVendors(
            routes,
            default_scenario={"type": "ok", "text": "ok"},
            key_labels=labels,
        ) as fv,
    ):
        home = Path(td)
        fv.set_model_scenario(
            "m-a", {"type": "500", "retry_after_s": 300, "message": "primary cooldown"}
        )
        fv.set_model_scenario(
            "m-x", {"type": "500", "message": "m-x overload"}
        )  # 500 has no context output
        fv.set_model_scenario(
            "m-y",
            [
                {"type": "ok", "text": "MY_TURN_ONE_ANSWER", "in_tokens": 3600, "out_tokens": 10},
                {
                    "type": "ok",
                    "text": "MY_COMPACT_SUMMARY_BODY",
                    "in_tokens": 900,
                    "out_tokens": 30,
                },
                {
                    "type": "ok",
                    "text": "MY_TURN_TWO_POST_COMPACT_REPLY",
                    "in_tokens": 200,
                    "out_tokens": 15,
                },
            ],
        )
        cfg = fb.base_config(fv, defs, "prim", "m-a", {"prim/m-a": ["back1/m-x", "back1/m-y"]})
        term = fb.open_repl(home, home / "wd", cfg, session=True)
        try:
            time.sleep(0.4)  # settle any startup primary probe
            fb.send_turn(term, "turn one walks cached back1 to m-y", "MY_TURN_ONE_ANSWER")

            mx_posts = [p for p in fb.chat_posts(fv, "back1") if p.get("model") == "m-x"]
            my_posts = [p for p in fb.chat_posts(fv, "back1") if p.get("model") == "m-y"]
            harness.expect(
                len(mx_posts) == 1 and len(my_posts) == 1,
                f"chain tried m-x then cached m-y: mx={len(mx_posts)}, my={len(my_posts)}",
            )
            # Probe for m-y is uncancelled and must hit FakeVendors on cached back1;
            # give background worker time to store m-y's reported context (4000).
            fb.wait_until(
                lambda: count_models_get(fv, "back1") >= 1,
                5.0,
                "metadata probe GET on back1 for selected model m-y",
            )
            time.sleep(0.6)

            fb.send_turn(
                term, "turn two uses m-y limit", "MY_TURN_TWO_POST_COMPACT_REPLY", timeout=25.0
            )
            my_posts = [p for p in fb.chat_posts(fv, "back1") if p.get("model") == "m-y"]
            mx_posts = [p for p in fb.chat_posts(fv, "back1") if p.get("model") == "m-x"]
            harness.expect(
                len(mx_posts) == 1,
                "failed m-x was not re-entered during turn 2 compaction (serving stays m-y)",
            )
            harness.expect(
                len(my_posts) == 3,
                f"compaction on cached back1 m-y (4k limit): my POSTs={len(my_posts)}",
            )
            harness.expect(
                COMPACT_PROMPT_MARK in json.dumps(my_posts[1].get("body") or {}),
                "second m-y request is the compaction summary request on model m-y",
            )
            t2_body = json.dumps(my_posts[2].get("body") or {})
            harness.expect(
                "MY_COMPACT_SUMMARY_BODY" in t2_body and "turn two uses m-y limit" in t2_body,
                "turn-2 post-compaction request carries m-y summary and user prompt",
            )
        finally:
            term.send("C-d")
            time.sleep(0.3)
            term.close()


if __name__ == "__main__":
    harness.main(globals())
