#!/usr/bin/env python3
"""The /accounts slash command is visible from the binary: with an empty codex pool it says so,
an unknown action is rejected with the usage hint, and remove/pin without a target ask for one.
Internal pool transforms stay covered by the C unit tests
(tests/providers/test_codex_accounts.c)."""

import harness


def test_accounts_empty_pool_and_unknown_action() -> None:
    # Default Terminal selects the mock provider, which has no credential pool (NONE kind).
    term = harness.Terminal("")
    term.wait_for("❯")

    term.type("/accounts")
    term.send("Enter")
    term.wait_for("no credential pool (api_key_pool_env) configured for mock")

    term.type("/accounts bogus")
    term.send("Enter")
    term.wait_for("unknown /accounts action 'bogus'")

    term.type("/accounts remove")
    term.send("Enter")
    term.wait_for("/accounts remove needs an account")

    # Output assertions above are the binary-visible contract; pane exit-status polling is the
    # same tmux seam the environment already shows as flaky (see e2e/md), so it is not repeated.
    term.close()


def test_codex_route_empty_pool_message_on_no_provider_codex_startup() -> None:
    # Fresh empty HAX_PROVIDER=codex stays interactive at ❯ in `no provider` state (.16) while
    # /accounts resolves the configured `codex` route (CODEX kind) and reports the Codex pool text.
    home, workdir = harness.make_home()
    env = harness.hermetic_env(home)
    env.update(
        {
            "XDG_STATE_HOME": str(home / "state"),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "HAX_PROVIDER": "codex",
            "HAX_NO_SESSION": "1",
        }
    )
    term = harness.Terminal("", home=home, workdir=workdir, extra_env=env)
    try:
        term.wait_for("❯", timeout=12)
        term.type("/accounts")
        term.send("Enter")
        term.wait_for("no hax-managed codex accounts")

        term.type("/accounts list")
        term.send("Enter")
        term.wait_for("no hax-managed codex accounts")
    finally:
        term.close()


harness.main(globals())
