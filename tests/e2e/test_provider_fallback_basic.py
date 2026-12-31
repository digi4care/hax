#!/usr/bin/env python3
"""Provider fallback basics: precedence, chain resolution, preflight, skip rules, direct route.

Uses local FakeVendors routes with distinct URL prefixes and distinct API keys so each route
has an unambiguous scenario and route ID on the wire.
"""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory

import fb_common as fb
import harness
from fake_vendors import FakeVendors

DEFS = [
    {"id": "prim", "models": ["m-a", "org/model-x"], "api_key": "prim-secret-key-aaa"},
    {"id": "back1", "models": ["m-a", "m-b", "org/model-x"], "api_key": "b1-secret-key-bbb"},
    {"id": "back2", "models": ["m-a", "m-b", "org/model-x"], "api_key": "b2-secret-key-ccc"},
    {"id": "unrel", "models": ["m-u"], "api_key": "unrel-secret-key-ddd"},
]


def make_fv() -> FakeVendors:
    routes, labels = fb.build_routes(DEFS)
    return FakeVendors(
        routes, default_scenario={"type": "ok", "text": "default reply"}, key_labels=labels
    )


def test_primary_500_falls_back_to_configured_target() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        fv.set_scenario("prim-key-label", {"type": "500", "message": "primary down"})
        fv.set_scenario("back1-key-label", {"type": "ok", "text": "backup one served"})
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", {"prim/m-a": ["back1/m-b"]})
        res = fb.run_hax(home, home / "wd", cfg)
        harness.expect(
            res.returncode == 0, f"expected exit 0 after fallback, got {res.returncode}", res
        )
        harness.expect(
            "backup one served" in res.stdout, "stdout carries fallback model reply", res
        )
        p = fb.chat_posts(fv, "prim")
        b1 = fb.chat_posts(fv, "back1")
        harness.expect(len(p) == 1 and p[0]["model"] == "m-a", f"primary called once: {len(p)}")
        harness.expect(
            len(b1) == 1 and b1[0]["model"] == "m-b" and b1[0]["bearer_label"] == "back1-key-label",
            f"fallback called once with target model and fallback API key: {b1}",
        )
        harness.expect(
            len(fb.chat_posts(fv, "back2")) == 0 and len(fb.chat_posts(fv, "unrel")) == 0,
            "later/unconfigured routes receive no traffic",
        )


def test_exact_key_precedence_no_concat_and_empty_exact_override() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        fv.set_scenario("prim-key-label", {"type": "500"})
        fv.set_scenario("back1-key-label", {"type": "ok", "text": "wild reply"})
        fv.set_scenario("back2-key-label", {"type": "ok", "text": "exact reply"})

        # 1. Non-empty exact key wins over wildcard and suppresses it on fallback.
        cfg = fb.base_config(
            fv, DEFS, "prim", "m-a", {"prim/m-a": ["back2/m-b"], "prim/*": ["back1/m-b"]}
        )
        res = fb.run_hax(home / "case1", home / "case1" / "wd", cfg)
        harness.expect(
            res.returncode == 0 and "exact reply" in res.stdout, "exact chain served", res
        )
        harness.expect(
            len(fb.chat_posts(fv, "back2")) == 1 and len(fb.chat_posts(fv, "back1")) == 0,
            "exact chain used without concatenating wildcard chain",
        )

        # 2. Exact chain exhausted: do NOT continue into wildcard chain.
        fv.clear_requests()
        fv.set_scenario("back2-key-label", {"type": "500"})
        res = fb.run_hax(home / "case2", home / "case2" / "wd", cfg)
        harness.expect(
            res.returncode != 0,
            "exhausted exact chain fails turn instead of falling into wildcard",
            res,
        )
        harness.expect(
            len(fb.chat_posts(fv, "back2")) == 1 and len(fb.chat_posts(fv, "back1")) == 0,
            f"wildcard untouched after exact exhausted: b1={len(fb.chat_posts(fv, 'back1'))}",
        )

        # 3. Empty exact array explicitly disables matching wildcard (fallback never initiates).
        fv.clear_requests()
        cfg_empty = fb.base_config(
            fv, DEFS, "prim", "m-a", {"prim/m-a": [], "prim/*": ["back1/m-b"]}
        )
        res = fb.run_hax(home / "case3", home / "case3" / "wd", cfg_empty)
        harness.expect(
            res.returncode != 0, "empty exact override leaves primary failure surfaced", res
        )
        harness.expect(
            len(fb.chat_posts(fv, "prim")) == 1
            and len(fb.chat_posts(fv, "back1")) == 0
            and len(fb.chat_posts(fv, "back2")) == 0,
            "empty exact override prevents wildcard fallback from initiating",
        )

        # 4. Model-specific key absent: wildcard applies.
        fv.clear_requests()
        cfg_wild_only = fb.base_config(
            fv, DEFS, "prim", "m-a", {"prim/other": ["back2/m-b"], "prim/*": ["back1/m-b"]}
        )
        res = fb.run_hax(home / "case4", home / "case4" / "wd", cfg_wild_only)
        harness.expect(
            res.returncode == 0 and "wild reply" in res.stdout,
            "wildcard chain serves when exact absent",
            res,
        )
        harness.expect(
            len(fb.chat_posts(fv, "back1")) == 1 and len(fb.chat_posts(fv, "back2")) == 0,
            "wildcard target selected",
        )


def test_wildcard_target_preserves_model_and_slash_ids() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        fv.set_scenario("prim-key-label", {"type": "500"})
        fv.set_scenario("back1-key-label", {"type": "500"})
        fv.set_scenario("back2-key-label", {"type": "ok", "text": "wildcard slash model served"})
        cfg = fb.base_config(fv, DEFS, "prim", "org/model-x", {"prim/*": ["back1/*", "back2/*"]})
        res = fb.run_hax(home, home / "wd", cfg)
        harness.expect(
            res.returncode == 0 and "wildcard slash model served" in res.stdout,
            "wildcard chain served slash model",
            res,
        )
        b1 = fb.chat_posts(fv, "back1")
        b2 = fb.chat_posts(fv, "back2")
        harness.expect(
            len(b1) == 1 and b1[0]["model"] == "org/model-x",
            f"first fallback target got primary model org/model-x: {b1}",
        )
        harness.expect(
            len(b2) == 1 and b2[0]["model"] == "org/model-x",
            f"second fallback target got primary model org/model-x after first failed: {b2}",
        )


def test_dedup_and_primary_omission_in_chain() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        fv.set_scenario("prim-key-label", {"type": "500"})
        fv.set_scenario("back1-key-label", {"type": "500"})
        # Chain: primary itself (omitted) + duplicate back1/m-b (explicit and via back1/* -> once).
        cfg = fb.base_config(
            fv,
            DEFS,
            "prim",
            "m-b",
            {"prim/m-b": ["prim/m-b", "back1/m-b", "back1/*"]},
        )
        # back1/* expands to session model m-b, so chain collapses to [back1/m-b].
        # Use primary m-a so back1/m-b and back1/* (m-a) distinct; add prim/m-a self target.
        cfg = fb.base_config(
            fv,
            DEFS,
            "prim",
            "m-a",
            {"prim/m-a": ["prim/m-a", "back1/m-a", "back1/*"]},
        )
        res = fb.run_hax(home, home / "wd", cfg)
        harness.expect(
            res.returncode != 0, "chain with single surviving target fails once target fails", res
        )
        b1 = fb.chat_posts(fv, "back1")
        harness.expect(
            len(b1) == 1 and b1[0]["model"] == "m-a",
            f"dup once, self omitted (back1 calls={len(b1)}, models={[x['model'] for x in b1]})",
        )
        harness.expect(
            len(fb.chat_posts(fv, "prim")) == 1, "primary never re-entered from its own chain"
        )


def test_unknown_and_malformed_selectors_rejected_without_fallback_traffic() -> None:
    bad_cases = [
        ("unknown_target", {"prim/m-a": ["unknownprov/m-a"]}),
        ("malformed_key_no_slash", {"prim": ["back1/m-b"]}),
        ("malformed_target_prefix_wildcard", {"prim/m-a": ["back1/m*"]}),
        ("malformed_target_colon_effort", {"prim/m-a": ["back1/m-b:high"]}),
        ("non_string_target_entry", {"prim/m-a": ["back1/m-b", 42]}),
    ]
    for name, fb_map in bad_cases:
        with TemporaryDirectory() as td, make_fv() as fv:
            home = Path(td)
            fv.set_scenario("prim-key-label", {"type": "500"})
            fv.set_scenario("back1-key-label", {"type": "ok", "text": "should never be called"})
            cfg = fb.base_config(fv, DEFS, "prim", "m-a", fb_map)
            mock_script = home / "mock.txt"
            home.mkdir(parents=True, exist_ok=True)
            mock_script.write_text("text hermetic mock answer\nend-turn\n", encoding="utf-8")
            res = fb.run_hax(
                home,
                home / "wd",
                cfg,
                provider="mock",
                extra_env={"HAX_MOCK_SCRIPT": str(mock_script)},
            )
            harness.expect(
                "provider_fallbacks" in res.stderr and "invalid" in res.stderr,
                f"{name}: invalid provider_fallbacks rejected, stderr={res.stderr!r}",
                res,
            )
            harness.expect(
                len(fb.chat_posts(fv, "prim")) == 0
                and len(fb.chat_posts(fv, "back1")) == 0
                and len(fb.chat_posts(fv, "back2")) == 0,
                f"{name}: rejected tier initiates zero traffic to any FakeVendors route",
            )


def test_preflight_skips_unavailable_candidates_and_tries_next() -> None:
    defs = [
        {"id": "prim", "models": ["m-a"], "api_key_env": "FB_DEF_MISSING_PRIM_KEY"},
        {"id": "back1", "models": ["m-b"], "api_key_env": "FB_DEF_MISSING_B1_KEY"},
        {"id": "back2", "models": ["m-b"], "api_key": "b2-secret-key-ccc"},
    ]
    with TemporaryDirectory() as td:
        routes, labels = fb.build_routes(defs)
        with FakeVendors(
            routes, default_scenario={"type": "ok", "text": "ok"}, key_labels=labels
        ) as fv:
            home = Path(td)
            fv.set_scenario(
                "back2-key-label", {"type": "ok", "text": "preflight reached second candidate"}
            )
            cfg = fb.base_config(fv, defs, "prim", "m-a", {"prim/m-a": ["back1/m-b", "back2/m-b"]})
            res = fb.run_hax(home, home / "wd", cfg)
            harness.expect(
                res.returncode == 0 and "preflight reached second candidate" in res.stdout,
                "preflight selected back2",
                res,
            )
            harness.expect(
                len(fb.chat_posts(fv, "prim")) == 0 and len(fb.chat_posts(fv, "back1")) == 0,
                "credentialless primary and credentialless first candidate made zero POSTs",
            )
            b2 = fb.chat_posts(fv, "back2")
            harness.expect(
                len(b2) == 1
                and b2[0]["bearer_label"] == "back2-key-label"
                and b2[0]["model"] == "m-b",
                "second candidate with credential served",
            )


def test_error_walk_skips_credentialless_and_unavailable_model_candidates() -> None:
    defs = [
        {"id": "prim", "models": ["m-a"], "api_key": "prim-secret-key-aaa"},
        {"id": "back1", "models": ["m-b"], "api_key_env": "FB_DEF_MISSING_B1_KEY2"},
        {"id": "back2", "models": ["m-b", "gone-model"], "api_key": "b2-secret-key-ccc"},
        {"id": "unrel", "models": ["m-u"], "api_key": "unrel-secret-key-ddd"},
    ]
    with TemporaryDirectory() as td:
        routes, labels = fb.build_routes(defs)
        with FakeVendors(
            routes, default_scenario={"type": "ok", "text": "ok"}, key_labels=labels
        ) as fv:
            home = Path(td)
            fv.set_scenario("prim-key-label", {"type": "500"})
            fv.set_model_scenario(
                "gone-model", {"type": "404", "message": "model not found on this route"}
            )
            fv.set_model_scenario("m-b", {"type": "ok", "text": "survived to model m-b"})
            cfg = fb.base_config(
                fv,
                defs,
                "prim",
                "m-a",
                {"prim/m-a": ["back1/m-b", "back2/gone-model", "back2/m-b"]},
            )
            res = fb.run_hax(home, home / "wd", cfg)
            harness.expect(
                res.returncode == 0 and "survived to model m-b" in res.stdout,
                "walk reached back2/m-b",
                res,
            )
            harness.expect(len(fb.chat_posts(fv, "prim")) == 1, "primary tried once")
            harness.expect(
                len(fb.chat_posts(fv, "back1")) == 0,
                "credentialless candidate skipped without POST",
            )
            b2 = fb.chat_posts(fv, "back2")
            harness.expect(
                [p["model"] for p in b2] == ["gone-model", "m-b"],
                f"back2 candidates in chain order: {[p['model'] for p in b2]}",
            )
            harness.expect(
                len(fb.chat_posts(fv, "unrel")) == 0, "unconfigured destination got zero traffic"
            )


def test_direct_route_without_fallback_unchanged() -> None:
    with TemporaryDirectory() as td, make_fv() as fv:
        home = Path(td)
        fv.set_scenario("prim-key-label", {"type": "ok", "text": "direct primary reply"})
        cfg = fb.base_config(fv, DEFS, "prim", "m-a", None)
        res = fb.run_hax(home / "ok", home / "ok" / "wd", cfg)
        harness.expect(
            res.returncode == 0 and "direct primary reply" in res.stdout, "direct route ok", res
        )

        fv.clear_requests()
        fv.set_scenario("prim-key-label", {"type": "500"})
        res = fb.run_hax(home / "err", home / "err" / "wd", cfg)
        harness.expect(res.returncode != 0, "direct route 500 surfaces failure without chain", res)
        harness.expect(
            len(fb.chat_posts(fv, "prim")) == 1
            and len(fb.chat_posts(fv, "back1")) == 0
            and len(fb.chat_posts(fv, "back2")) == 0,
            "without provider_fallbacks primary failure never touches other routes",
        )


if __name__ == "__main__":
    harness.main(globals())
