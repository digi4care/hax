/* SPDX-License-Identifier: MIT */
#include "provider_fallback.h"

#include <ctype.h>
#include <jansson.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "agent_core.h"
#include "agent_stream.h"
#include "config.h"
#include "diag.h"
#include "event_log.h"
#include "model_meta.h"
#include "provider.h"
#include "select.h"
#include "xalloc.h"
#include "providers/registry.h"
#include "system/clock.h"

#define FALLBACK_DEFAULT_COOLDOWN_MS (5 * 60 * 1000)
#define PROVIDER_CACHE_MAX           64
#define COOLDOWN_TABLE_MAX           64

struct chain_target {
    char *provider_id; /* owned canonical provider id */
    char *model;       /* owned resolved target model id */
};

struct primary_cooldown {
    char *key; /* owned "<provider_id>/<primary_model>" */
    long until_ms;
};

static struct {
    struct {
        char *provider_id;
        struct provider *provider;
    } instances[PROVIDER_CACHE_MAX];
    size_t n_instances;
    struct provider **overflow; /* owned instances constructed past PROVIDER_CACHE_MAX */
    size_t n_overflow;

    struct primary_cooldown cooldowns[COOLDOWN_TABLE_MAX];
    size_t n_cooldowns;
    size_t next_replace;
} fallback_state;

/* Parse "<provider>/<model>" (first slash splits) where model is an exact id or "*". */
static int parse_selector(const char *text, char **out_provider_id, char **out_model)
{
    if (!text || !*text)
        return -1;
    const char *slash = strchr(text, '/');
    if (!slash || slash == text || !slash[1] || slash[1] == '/')
        return -1;
    for (const char *p = text; *p; p++) {
        if (isspace((unsigned char)*p) || *p == ':')
            return -1;
        if (*p == '*' && p != slash + 1)
            return -1;
    }
    const char *model = slash + 1;
    if (strchr(model, '*') && strcmp(model, "*") != 0)
        return -1;

    char *raw_id = xasprintf("%.*s", (int)(slash - text), text);
    const char *canonical = provider_canonical_id(raw_id);
    *out_provider_id = xstrdup(canonical);
    free(raw_id);
    *out_model = xstrdup(model);
    return 0;
}

/* Check known provider membership against loaded tiers and `root` without touching
 * registry.c's config_defs cache (which is built once and must only run after load). */
static int provider_known_in_tier(const json_t *root, const char *provider_id)
{
    if (provider_find_shipped(provider_id))
        return 1;
    if (!provider_id || !*provider_id || strchr(provider_id, '.'))
        return 0;

    const json_t *providers = root ? json_object_get(root, "providers") : NULL;
    if (providers && json_is_object(json_object_get(providers, provider_id)))
        return 1;

    char **names = NULL;
    size_t count = config_object_keys("providers", &names);
    int found = 0;
    for (size_t i = 0; i < count; i++) {
        if (!found && strcmp(names[i], provider_id) == 0)
            found = 1;
        free(names[i]);
    }
    free(names);
    return found;
}

static int selector_known_in_tier(const char *text, const json_t *root)
{
    char *provider_id = NULL;
    char *model = NULL;
    int rc = parse_selector(text, &provider_id, &model);
    if (rc == 0)
        rc = provider_known_in_tier(root, provider_id) ? 0 : -1;
    free(provider_id);
    free(model);
    return rc;
}

int provider_fallback_validate_tier(const json_t *root)
{
    if (!root || !json_is_object(root))
        return 0;
    const json_t *node = json_object_get(root, "provider_fallbacks");
    if (!node || json_is_null(node))
        return 0;
    if (!json_is_object(node)) {
        hax_warn("provider_fallbacks must be a JSON object mapping provider/model or provider/* "
                 "selectors to fallback chain arrays");
        return -1;
    }

    const char *key = NULL;
    json_t *value = NULL;
    json_object_foreach((json_t *)node, key, value)
    {
        if (selector_known_in_tier(key, root) != 0 || !json_is_array(value)) {
            hax_warn("invalid provider_fallbacks entry '%s': expected a known provider/model or "
                     "provider/* key and an array of target selectors",
                     key);
            return -1;
        }
        size_t i = 0;
        json_t *element = NULL;
        json_array_foreach(value, i, element)
        {
            if (!json_is_string(element) ||
                selector_known_in_tier(json_string_value(element), root) != 0) {
                const char *target = json_is_string(element) ? json_string_value(element) : "?";
                hax_warn("invalid provider_fallbacks target '%s' for '%s': expected a known "
                         "provider/model or provider/* selector",
                         target, key);
                return -1;
            }
        }
    }
    return 0;
}

static const char *primary_provider_key(const struct agent_session *session,
                                        const struct provider *primary)
{
    const char *id = primary ? provider_stable_id(primary) : session->provider_id;
    return provider_canonical_id(id);
}

static char *cooldown_key(const char *provider_id, const char *model)
{
    return xasprintf("%s/%s", provider_id, model);
}

static long find_primary_cooldown(const char *provider_id, const char *model)
{
    char *key = cooldown_key(provider_id, model);
    long now = monotonic_ms();
    long remaining_until = 0;
    for (size_t i = 0; i < fallback_state.n_cooldowns; i++) {
        if (strcmp(fallback_state.cooldowns[i].key, key) == 0 &&
            fallback_state.cooldowns[i].until_ms > now) {
            remaining_until = fallback_state.cooldowns[i].until_ms;
            break;
        }
    }
    free(key);
    return remaining_until;
}

static void record_primary_cooldown(const char *provider_id, const char *model, long duration_ms)
{
    long now = monotonic_ms();
    long until = duration_ms > 0 && duration_ms < (long)LONG_MAX / 2
                     ? now + duration_ms
                     : now + FALLBACK_DEFAULT_COOLDOWN_MS;
    char *key = cooldown_key(provider_id, model);

    for (size_t i = 0; i < fallback_state.n_cooldowns; i++) {
        if (strcmp(fallback_state.cooldowns[i].key, key) == 0) {
            free(fallback_state.cooldowns[i].key);
            fallback_state.cooldowns[i].key = key;
            fallback_state.cooldowns[i].until_ms = until;
            return;
        }
    }

    size_t slot;
    if (fallback_state.n_cooldowns < COOLDOWN_TABLE_MAX)
        slot = fallback_state.n_cooldowns++;
    else
        slot = fallback_state.next_replace++ % COOLDOWN_TABLE_MAX;
    free(fallback_state.cooldowns[slot].key);
    fallback_state.cooldowns[slot].key = key;
    fallback_state.cooldowns[slot].until_ms = until;
}

static void free_chain(struct chain_target *targets, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        free(targets[i].provider_id);
        free(targets[i].model);
    }
    free(targets);
}

/* Resolve the configured chain for this exact primary once: an exact provider/model key wins
 * over a provider wildcard (even when empty), duplicates collapse keeping first, and targets
 * resolving to the primary itself are omitted. No chain concatenation or recursive following. */
static int resolve_chain(const struct agent_session *session, const char *primary_pid,
                         struct chain_target **out_targets)
{
    *out_targets = NULL;
    const json_t *node = config_json_node("provider_fallbacks");
    if (!node || json_is_null(node))
        return 0;
    if (!json_is_object(node) || !session->model || !*session->model)
        return -1;

    char *exact_key = xasprintf("%s/%s", primary_pid, session->model);
    char *wild_key = xasprintf("%s/*", primary_pid);
    const json_t *chain = json_object_get(node, exact_key);
    if (!chain)
        chain = json_object_get(node, wild_key);
    free(exact_key);
    free(wild_key);
    if (!chain || json_is_null(chain))
        return 0;
    if (!json_is_array(chain))
        return -1;

    struct chain_target *targets = NULL;
    size_t count = 0;
    size_t i = 0;
    json_t *element = NULL;
    json_array_foreach(chain, i, element)
    {
        char *tid = NULL;
        char *tmodel = NULL;
        if (!json_is_string(element) ||
            parse_selector(json_string_value(element), &tid, &tmodel) != 0) {
            free(tid);
            free(tmodel);
            free_chain(targets, count);
            return -1;
        }
        if (strcmp(tmodel, "*") == 0) {
            free(tmodel);
            tmodel = xstrdup(session->model);
        }
        if (!provider_find(tid)) {
            free(tid);
            free(tmodel);
            free_chain(targets, count);
            return -1;
        }
        if (strcmp(tid, primary_pid) == 0 && strcmp(tmodel, session->model) == 0) {
            free(tid);
            free(tmodel);
            continue;
        }
        int duplicate = 0;
        for (size_t k = 0; k < count; k++) {
            if (strcmp(targets[k].provider_id, tid) == 0 && strcmp(targets[k].model, tmodel) == 0) {
                duplicate = 1;
                break;
            }
        }
        if (duplicate) {
            free(tid);
            free(tmodel);
            continue;
        }
        targets = xrealloc(targets, (count + 1) * sizeof(*targets));
        targets[count++] = (struct chain_target){.provider_id = tid, .model = tmodel};
    }
    *out_targets = targets;
    return (int)count;
}

/* Return a shared instance for `def` on `target_pid`, reusing `primary` for same-provider
 * targets so its credential pool and account state carry over. Other targets are constructed
 * once unwarmed and cached by canonical provider id (never touching /accounts selection);
 * instances past PROVIDER_CACHE_MAX are kept in `overflow` so shutdown still destroys them. */
static struct provider *candidate_instance(const char *target_pid, const struct provider_def *def,
                                           const char *primary_pid, struct provider *primary)
{
    if (primary && strcmp(target_pid, primary_pid) == 0)
        return primary;

    for (size_t i = 0; i < fallback_state.n_instances; i++) {
        if (strcmp(fallback_state.instances[i].provider_id, target_pid) == 0)
            return fallback_state.instances[i].provider;
    }

    struct provider *created = provider_construct_unwarmed(def);
    if (!created)
        return NULL;
    if (fallback_state.n_instances >= PROVIDER_CACHE_MAX) {
        size_t overflow_slot = fallback_state.n_overflow++;
        fallback_state.overflow = xrealloc(fallback_state.overflow,
                                           (overflow_slot + 1) * sizeof(*fallback_state.overflow));
        fallback_state.overflow[overflow_slot] = created;
        return created;
    }
    size_t slot = fallback_state.n_instances++;
    fallback_state.instances[slot].provider_id = xstrdup(target_pid);
    fallback_state.instances[slot].provider = created;
    return created;
}

static void set_serving_route(struct agent_session *session, struct provider *instance,
                              const char *model, int unpinned, int chain_index)
{
    agent_session_clear_serving(session);
    session->serving.provider = instance;
    session->serving.provider_id = provider_stable_id(instance);
    session->serving.model = xstrdup(model);
    session->serving.model_label = agent_model_label(instance, model);
    session->serving.active = 1;
    session->serving.unpinned = unpinned;
    session->serving.chain_index = chain_index;
    /* Warm per-model metadata for every newly selected serving model: same-provider targets on
     * primary, cached instances switching models, new instances, and cache-overflow instances
     * alike. model_meta_refresh itself skips models already reported or already probing. */
    model_meta_refresh(instance, model);
}

void provider_fallback_begin_user_turn(struct agent_session *session, struct provider *primary)
{
    if (!session || !primary)
        return;
    const char *pid = primary_provider_key(session, primary);

    if (session->serving.active) {
        int primary_back = 0;
        if (session->serving.unpinned) {
            const struct provider_def *def = provider_find(pid);
            primary_back = def && provider_available(def, NULL);
        } else if (session->model) {
            primary_back = !find_primary_cooldown(pid, session->model);
        }
        if (!primary_back) {
            event_log_fallback_turn_reset(EL_RESET_STAYED, session->serving.chain_index,
                                          session->serving.unpinned, session->serving.provider_id,
                                          session->serving.model);
            return; /* stay on the active fallback through this user turn and its tool loops */
        }
        int from_index = session->serving.chain_index;
        int from_unpinned = session->serving.unpinned;
        agent_session_clear_serving(session);
        /* Re-warm the configured primary model on return: a same-provider fallback target may
         * have replaced the model report on the shared provider instance. */
        model_meta_refresh(primary, session->model);
        event_log_fallback_turn_reset(EL_RESET_RETURNED, from_index, from_unpinned,
                                      provider_stable_id(primary), session->model);
    }

    provider_fallback_preflight(session, primary);
}

void provider_fallback_preflight(struct agent_session *session, struct provider *primary)
{
    if (!session || !primary)
        return;
    if (session->serving.active) {
        event_log_fallback_preflight(EL_PF_ACTIVE_SERVING, -1, session->serving.chain_index,
                                     session->serving.provider_id, session->serving.model, 0);
        return;
    }
    if (!session->model || !*session->model) {
        event_log_fallback_preflight(EL_PF_NO_MODEL, -1, -1, NULL, NULL, 0);
        return;
    }

    const char *pid = primary_provider_key(session, primary);
    const struct provider_def *primary_def = provider_find(pid);
    if (!primary_def)
        return;
    if (provider_available(primary_def, NULL)) {
        event_log_fallback_preflight(EL_PF_PRIMARY_AVAILABLE, -1, -1, NULL, NULL, 0);
        return; /* valid primary has a usable credential: send to primary */
    }

    struct chain_target *targets = NULL;
    int count = resolve_chain(session, pid, &targets);
    if (count <= 0) {
        free_chain(targets, 0);
        event_log_fallback_preflight(EL_PF_EMPTY_OR_INVALID_CHAIN, count, -1, NULL, NULL, 0);
        return;
    }
    int selected_idx = -1;
    for (int i = 0; i < count; i++) {
        const struct provider_def *def = provider_find(targets[i].provider_id);
        if (!def || !provider_available(def, NULL))
            continue;
        struct provider *instance = candidate_instance(targets[i].provider_id, def, pid, primary);
        if (!instance)
            continue;
        set_serving_route(session, instance, targets[i].model, 1, (int)i);
        selected_idx = i;
        break;
    }
    free_chain(targets, count);
    int to_index = session->serving.active ? session->serving.chain_index : -1;
    const char *to_provider = session->serving.active ? session->serving.provider_id : NULL;
    const char *to_model = session->serving.active ? session->serving.model : NULL;
    if (selected_idx >= 0)
        event_log_fallback_preflight(EL_PF_SELECTED_TARGET, count, to_index, to_provider, to_model,
                                     selected_idx);
    else
        event_log_fallback_preflight(EL_PF_NO_AVAILABLE_TARGET, count, to_index, to_provider,
                                     to_model, count);
}

int provider_fallback_advance_on_error(struct agent_session *session, struct provider *primary,
                                       const struct agent_stream *stream)
{
    if (!session || !primary || !session->model || !*session->model)
        return 0;

    const char *pid = primary_provider_key(session, primary);
    int was_active = session->serving.active != 0;
    int from_index = was_active ? session->serving.chain_index : -1;

    struct chain_target *targets = NULL;
    int count = resolve_chain(session, pid, &targets);
    if (count <= 0) {
        /* Malformed chain config (count < 0) never initiates or continues fallback. */
        free_chain(targets, 0);
        if (count < 0)
            agent_session_clear_serving(session);
        event_log_fallback_advance(
            count < 0 ? EL_ADV_INVALID_CHAIN : EL_ADV_EMPTY_CHAIN, count, 0, from_index,
            session->serving.active ? session->serving.chain_index : -1,
            session->serving.active ? session->serving.provider_id : NULL,
            session->serving.active ? session->serving.model : NULL, 0, 0, 0);
        return 0;
    }

    int start_index = 0;
    int unpinned = 0;
    long cooldown_val = 0;
    if (session->serving.active) {
        start_index = session->serving.chain_index + 1;
        unpinned = session->serving.unpinned;
    } else {
        long backoff = stream && stream->retry_after_ms > 0
                           ? stream->retry_after_ms
                           : (stream && stream->backoff_ms > 0 ? stream->backoff_ms : 0);
        cooldown_val = backoff > 0 ? backoff : FALLBACK_DEFAULT_COOLDOWN_MS;
        record_primary_cooldown(pid, session->model, cooldown_val);
    }
    int selected = 0;
    for (int i = start_index; i < count; i++) {
        const struct provider_def *def = provider_find(targets[i].provider_id);
        if (!def || !provider_available(def, NULL))
            continue;
        struct provider *instance = candidate_instance(targets[i].provider_id, def, pid, primary);
        if (!instance)
            continue;
        set_serving_route(session, instance, targets[i].model, unpinned, i);
        selected = 1;
        break;
    }
    free_chain(targets, count);
    int to_index = session->serving.active ? session->serving.chain_index : -1;
    int skipped = 0;
    if (selected && to_index >= start_index)
        skipped = to_index - start_index;
    else if (!selected && count > start_index)
        skipped = count - start_index;
    event_log_fallback_advance(selected ? EL_ADV_SELECTED : EL_ADV_EXHAUSTED_TARGETS, count,
                               start_index, from_index, to_index,
                               session->serving.active ? session->serving.provider_id : NULL,
                               session->serving.active ? session->serving.model : NULL, !was_active,
                               !was_active ? cooldown_val : 0, skipped);
    return selected;
}

void provider_fallback_shutdown(void)
{
    /* Each fallback instance is owned solely by this cache (never `primary`, which main
     * destroys itself), so every entry here is destroyed exactly once. */
    for (size_t i = 0; i < fallback_state.n_instances; i++) {
        fallback_state.instances[i].provider->destroy(fallback_state.instances[i].provider);
        fallback_state.instances[i].provider = NULL;
        free(fallback_state.instances[i].provider_id);
        fallback_state.instances[i].provider_id = NULL;
    }
    fallback_state.n_instances = 0;

    for (size_t i = 0; i < fallback_state.n_overflow; i++)
        fallback_state.overflow[i]->destroy(fallback_state.overflow[i]);
    free(fallback_state.overflow);
    fallback_state.overflow = NULL;
    fallback_state.n_overflow = 0;

    for (size_t i = 0; i < fallback_state.n_cooldowns; i++) {
        free(fallback_state.cooldowns[i].key);
        fallback_state.cooldowns[i].key = NULL;
        fallback_state.cooldowns[i].until_ms = 0;
    }
    fallback_state.n_cooldowns = 0;
    fallback_state.next_replace = 0;
}
