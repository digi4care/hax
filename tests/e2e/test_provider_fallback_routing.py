#!/usr/bin/env python3
"""Provider fallback account/pool routing (AC-2) and route-local account invariants (AC-7)."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory

import fb_common as fb
import harness
from fake_vendors import FakeVendors


def test_same_provider_fallback_reuses_route_pool() -> None:
    defs = [
        {
            "id": "prim",
            "models": ["m-a", "m-b"],
            "pool": [("FB_SAME_PK1", "same-pool-key-1"), ("FB_SAME_PK2", "same-pool-key-2")],
            "strategy": "round-robin",
        }
    ]
    routes, labels = fb.build_routes(defs)
    with TemporaryDirectory() as td, FakeVendors(routes, key_labels=labels) as fv:
        home = Path(td)
        # Primary m-a fails on all pool keys; target SAME provider prim, model m-b.
        fv.set_model_scenario("m-a", {"type": "500"})
        fv.set_model_scenario("m-b", {"type": "ok", "text": "same provider pool model b served"})
        cfg = fb.base_config(fv, defs, "prim", "m-a", {"prim/m-a": ["prim/m-b"]})
        extra_env = {"FB_SAME_PK1": "same-pool-key-1", "FB_SAME_PK2": "same-pool-key-2"}
        res = fb.run_hax(home, home / "wd", cfg, extra_env=extra_env)
        harness.expect(
            res.returncode == 0 and "same provider pool model b served" in res.stdout,
            "same-provider fallback candidate served",
            res,
        )
        posts = fb.chat_posts(fv, "prim")
        harness.expect(len(posts) >= 2, f"primary m-a plus fallback m-b requests: {len(posts)}")
        harness.expect(
            posts[0]["model"] == "m-a" and posts[-1]["model"] == "m-b", "model moved m-a -> m-b"
        )
        pool_labels = {f"prim-pool-{i}-label" for i in range(2)}
        harness.expect(
            all(p["bearer_label"] in pool_labels for p in posts),
            f"same-provider pool credentials: {[p['bearer_label'] for p in posts]}",
        )
        harness.expect(
            all(str(p["path"]).startswith("/fb-prim/v1/") for p in posts),
            "same-provider fallback reuses same provider instance base_url path",
        )


def test_cross_provider_uses_own_instance_credentials_and_pool() -> None:
    defs = [
        {
            "id": "prim",
            "models": ["m-a"],
            "pool": [("FB_X_PK1", "cross-prim-key-1"), ("FB_X_PK2", "cross-prim-key-2")],
        },
        {
            "id": "back1",
            "models": ["m-b"],
            "pool": [("FB_X_BK1", "cross-back-key-1"), ("FB_X_BK2", "cross-back-key-2")],
            "strategy": "round-robin",
        },
    ]
    routes, labels = fb.build_routes(defs)
    with TemporaryDirectory() as td, FakeVendors(routes, key_labels=labels) as fv:
        home = Path(td)
        fv.set_scenario("prim-pool-0-label", {"type": "500"})
        fv.set_scenario("prim-pool-1-label", {"type": "500"})
        fv.set_scenario("back1-pool-0-label", {"type": "ok", "text": "cross pool fallback served"})
        cfg = fb.base_config(fv, defs, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        extra_env = {
            "FB_X_PK1": "cross-prim-key-1",
            "FB_X_PK2": "cross-prim-key-2",
            "FB_X_BK1": "cross-back-key-1",
            "FB_X_BK2": "cross-back-key-2",
        }
        res = fb.run_hax(home, home / "wd", cfg, extra_env=extra_env)
        harness.expect(
            res.returncode == 0 and "cross pool fallback served" in res.stdout,
            "cross provider served",
            res,
        )
        b1 = fb.chat_posts(fv, "back1")
        harness.expect(len(b1) == 1, "one POST on cross-provider target")
        harness.expect(
            b1[0]["bearer_label"] in ("back1-pool-0-label", "back1-pool-1-label"),
            f"fallback target uses ONLY its own pool credentials: {b1[0]['bearer_label']}",
        )
        prim_labels = {p["bearer_label"] for p in fb.chat_posts(fv, "prim")}
        harness.expect(
            bool(prim_labels) and prim_labels.issubset({"prim-pool-0-label", "prim-pool-1-label"}),
            f"primary pool isolation: {prim_labels}",
        )


def test_no_provider_level_round_robin_across_fallback_turns() -> None:
    defs = [
        {"id": "prim", "models": ["m-a"], "api_key": "prim-secret-key-aaa"},
        {"id": "back1", "models": ["m-b"], "api_key": "b1-secret-key-bbb"},
        {"id": "back2", "models": ["m-c"], "api_key": "b2-secret-key-ccc"},
    ]
    routes, labels = fb.build_routes(defs)
    with TemporaryDirectory() as td, FakeVendors(routes, key_labels=labels) as fv:
        home = Path(td)
        fv.set_scenario(
            "prim-key-label",
            [{"type": "500", "retry_after_s": 120}, {"type": "ok", "text": "should not run"}],
        )
        fv.set_scenario(
            "back1-key-label",
            [
                {"type": "ok", "text": "fallback b1 turn one"},
                {"type": "ok", "text": "fallback b1 turn two"},
            ],
        )
        fv.set_scenario(
            "back2-key-label", {"type": "ok", "text": "fallback b2 should not alternate in"}
        )
        cfg = fb.base_config(fv, defs, "prim", "m-a", {"prim/m-a": ["back1/m-b", "back2/m-c"]})
        term = fb.open_repl(home, home / "wd", cfg)
        try:
            fb.send_turn(term, "first question", "fallback b1 turn one")
            harness.expect(
                len(fb.chat_posts(fv, "prim")) == 1
                and len(fb.chat_posts(fv, "back1")) == 1
                and len(fb.chat_posts(fv, "back2")) == 0,
                "turn 1 fell back to first chain candidate back1",
            )
            fb.send_turn(term, "second question", "fallback b1 turn two")
            harness.expect(
                len(fb.chat_posts(fv, "back1")) == 2 and len(fb.chat_posts(fv, "back2")) == 0,
                "turn 2 stays on same fallback route instead of round-robining across providers",
            )
        finally:
            term.close()


def test_route_local_pool_rotation_unchanged_with_and_without_fallback() -> None:
    defs = [
        {
            "id": "prim",
            "models": ["m-a"],
            "pool": [("FB_RR_PK1", "rr-local-key-1"), ("FB_RR_PK2", "rr-local-key-2")],
            "strategy": "round-robin",
        },
        {"id": "back1", "models": ["m-b"], "api_key": "b1-secret-key-bbb"},
    ]
    for label, fallbacks in (("no_chain", None), ("with_chain", {"prim/m-a": ["back1/m-b"]})):
        routes, key_labels = fb.build_routes(defs)
        with TemporaryDirectory() as td, FakeVendors(routes, key_labels=key_labels) as fv:
            home = Path(td)
            fv.set_scenario(
                "prim-pool-0-label", {"type": "ok", "text": f"healthy reply {label} one"}
            )
            fv.set_scenario(
                "prim-pool-1-label", {"type": "ok", "text": f"healthy reply {label} two"}
            )
            cfg = fb.base_config(fv, defs, "prim", "m-a", fallbacks)
            extra_env = {"FB_RR_PK1": "rr-local-key-1", "FB_RR_PK2": "rr-local-key-2"}
            term = fb.open_repl(home, home / "wd", cfg, extra_env=extra_env)
            try:
                fb.send_turn(term, "turn one", f"healthy reply {label} one")
                fb.send_turn(term, "turn two", f"healthy reply {label} two")
            finally:
                term.close()
            posts = fb.chat_posts(fv, "prim")
            harness.expect(
                [p["bearer_label"] for p in posts[:2]]
                == ["prim-pool-0-label", "prim-pool-1-label"],
                f"{label}: round-robin preserved ({[p['bearer_label'] for p in posts]})",
            )
            harness.expect(
                len(fb.chat_posts(fv, "back1")) == 0, f"{label}: healthy primary never falls back"
            )


if __name__ == "__main__":
    harness.main(globals())
