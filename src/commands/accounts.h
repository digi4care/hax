/* SPDX-License-Identifier: MIT */
#ifndef HAX_COMMANDS_ACCOUNTS_H
#define HAX_COMMANDS_ACCOUNTS_H

struct agent_state;
struct completion;

/* /accounts [list|add|remove <account>|pin <account>|unpin]: manage the codex provider's stored
 * account pool. With no action, lists the pool. */
void accounts_command(struct agent_state *state, const char *argument);

/* Tab-completion hook: the action words after `/accounts`, then the stored account ids after
 * `remove` or `pin`. The account list completes canonical pool keys. */
void accounts_argument_choices(struct agent_state *state, const char *preceding,
                               struct completion *choices);

#endif /* HAX_COMMANDS_ACCOUNTS_H */
