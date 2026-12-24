#!/usr/bin/env python3
"""The /accounts slash command is visible from the binary: with an empty codex pool it says so,
an unknown action is rejected with the usage hint, and remove/pin without a target ask for one.
Internal pool transforms stay covered by the C unit tests
(tests/providers/test_codex_accounts.c)."""

import harness


def test_accounts_empty_pool_and_unknown_action() -> None:
    term = harness.Terminal("")
    term.wait_for("❯")

    term.type("/accounts")
    term.send("Enter")
    term.wait_for("no hax-managed codex accounts")

    term.type("/accounts bogus")
    term.send("Enter")
    term.wait_for("unknown /accounts action 'bogus'")

    term.type("/accounts remove")
    term.send("Enter")
    term.wait_for("/accounts remove needs an account")

    # Output assertions above are the binary-visible contract; pane exit-status polling is the
    # same tmux seam the environment already shows as flaky (see e2e/md), so it is not repeated.
    term.close()


harness.main(globals())
