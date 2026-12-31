/* SPDX-License-Identifier: MIT */
#ifndef HAX_PROVIDER_FALLBACK_H
#define HAX_PROVIDER_FALLBACK_H

#include <jansson.h>

#include "agent_core.h"
#include "agent_stream.h"
#include "provider.h"

/* Validate a config tier's top-level "provider_fallbacks" node (selectors, array values, and
 * known provider names) without caching runtime provider definitions. Returns 0 when the node
 * is absent or valid, and -1 after warning on malformed or unknown-provider config. */
int provider_fallback_validate_tier(const json_t *root);

/* Top-level user-turn hook: an unpinned credential-preflight excursion returns to the primary
 * as soon as the primary has usable credentials again; a pinned error excursion returns to
 * the primary once its cooldown has expired. Never called mid-tool-loop. */
void provider_fallback_begin_user_turn(struct agent_session *session, struct provider *primary);

/* Pre-send credential check. When no fallback is serving yet and the primary lacks a usable
 * credential, select the first configured target with a usable credential and serving instance
 * without recording a cooldown on the primary. */
void provider_fallback_preflight(struct agent_session *session, struct provider *primary);

/* At TURN_FAILED after local retries/account-pool handling exhausted: record error-derived
 * cooldown on the primary when failing on the primary, then walk configured chain targets
 * strictly after the failed one (no wrap-around, no recursive chain-of-chains). Returns
 * nonzero and sets `session->serving` when a next candidate was selected. */
int provider_fallback_advance_on_error(struct agent_session *session, struct provider *primary,
                                       const struct agent_stream *stream);

/* Destroy all cached and overflow fallback provider instances (joining background probes)
 * and reset cooldown state. Must run after session/agent teardown and before global libcurl
 * cleanup; never destroys the primary provider, which the caller still owns. */
void provider_fallback_shutdown(void);

#endif /* HAX_PROVIDER_FALLBACK_H */
