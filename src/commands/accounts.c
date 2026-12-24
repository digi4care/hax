/* SPDX-License-Identifier: MIT */
#include "commands/accounts.h"

#include <jansson.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "agent.h"
#include "agent_core.h"
#include "config.h"
#include "cred_store.h"
#include "provider.h"
#include "session.h"
#include "xalloc.h"
#include "providers/codex.h"
#include "providers/codex_accounts.h"
#include "providers/codex_login.h"
#include "providers/registry.h"
#include "render/disp.h"
#include "render/render_ctx.h"
#include "terminal/ui.h"
#include "text/completion.h"

/* /accounts manages the codex credential-store pool and static-key api_key_pool_env pools.
 * The rotation strategy itself (failover/round-robin) stays a config setting. */

#define CODEX_PROVIDER_ID "codex"

static int current_provider_is_codex(struct agent_state *state)
{
    return state->provider && strcmp(provider_stable_id(state->provider), CODEX_PROVIDER_ID) == 0;
}

static void record_account_binding(struct agent_state *state)
{
    struct agent_session *session = state->session;
    session_log_set_meta(state->session_log, agent_provider_log_name(state->provider),
                         session->model, session->model_label, session->effort,
                         config_str("preset"), provider_account_id(state->provider));
}

static size_t parse_env_names(const char *raw, char ***names_out)
{
    *names_out = NULL;
    if (!raw || !*raw)
        return 0;
    char **names = NULL;
    size_t count = 0;
    const char *p = raw;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',')
            p++;
        const char *start = p;
        while (*p && *p != ',')
            p++;
        const char *end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t'))
            end--;
        if (end > start) {
            size_t len = (size_t)(end - start);
            names = xrealloc(names, (count + 2) * sizeof(*names));
            names[count] = xmalloc(len + 1);
            memcpy(names[count], start, len);
            names[count][len] = '\0';
            count++;
            names[count] = NULL;
        }
    }
    *names_out = names;
    return count;
}

static void free_env_names(char **names, size_t count)
{
    for (size_t i = 0; i < count; i++)
        free(names[i]);
    free(names);
}

/* When the selected route has a static-key api_key_pool_env pool (never codex or a route with
 * its own auth_source), returns its configured env var names via *names_out and a nonzero
 * count; otherwise returns 0 with *names_out NULL. */
static size_t static_key_pool_names(struct agent_state *state, char ***names_out)
{
    *names_out = NULL;
    if (!state->provider || current_provider_is_codex(state))
        return 0;
    const char *route_id = provider_stable_id(state->provider);
    if (!route_id || !*route_id)
        return 0;
    const struct provider_def *def = provider_find(route_id);
    if (!def || def->auth_source)
        return 0;
    char *prefix = xasprintf("providers.%s", route_id);
    size_t count = parse_env_names(config_scoped_str(prefix, "api_key_pool_env"), names_out);
    free(prefix);
    return count;
}

/* Owned display label for a stored account: the email when known, else the account id. */
static char *account_label(const struct codex_account_pool *pool, const char *pool_key)
{
    size_t index = codex_account_pool_index(pool, pool_key);
    if (index != SIZE_MAX && pool->accounts[index].email)
        return xstrdup(pool->accounts[index].email);
    if (index != SIZE_MAX)
        return xstrdup(pool->accounts[index].account_id);
    return xstrdup(pool_key);
}

/* Owned label for a pool key resolved against the store entry. */
static char *entry_label_for_key(json_t *entry, const char *pool_key, const char *fallback)
{
    struct codex_account_pool pool = {0};
    char *label = NULL;
    if (entry && codex_account_pool_from_entry(entry, &pool) == 0)
        label = account_label(&pool, pool_key);
    codex_account_pool_free(&pool);
    return label ? label : xstrdup(fallback);
}

static void key_pool_list(struct agent_state *state, char **names, size_t count)
{
    const char *route_id = provider_stable_id(state->provider);
    const char *current = provider_account_id(state->provider);
    int hard_pinned = provider_is_hard_pinned(state->provider);

    for (size_t i = 0; i < count; i++) {
        int is_current = current && strcmp(names[i], current) == 0;
        char *line = xasprintf("%s%s%s", names[i], is_current ? " — current" : "",
                               is_current && hard_pinned ? " — pinned" : "");
        ui_note("%s", line);
        free(line);
    }
    char *prefix = xasprintf("providers.%s", route_id);
    ui_note("strategy: %s (config: accounts.strategy)",
            codex_rotation_strategy_for(prefix) == CODEX_ROTATION_ROUND_ROBIN ? "round-robin"
                                                                              : "failover");
    free(prefix);
}

/* One line per stored account: <email> (<account_id>) plus active, current, and pinned markers. */
static void accounts_list(struct agent_state *state)
{
    char **env_names = NULL;
    size_t env_count = static_key_pool_names(state, &env_names);
    if (env_count > 0) {
        key_pool_list(state, env_names, env_count);
        free_env_names(env_names, env_count);
        return;
    }

    json_t *entry = cred_store_get(CODEX_PROVIDER_ID);
    struct codex_account_pool pool = {0};
    if (!entry || codex_account_pool_from_entry(entry, &pool) != 0 || pool.count == 0) {
        ui_note("no hax-managed codex accounts — run /accounts add");
        codex_account_pool_free(&pool);
        json_decref(entry);
        return;
    }

    const char *active_key = json_string_value(json_object_get(entry, "active_account_id"));
    char *active_owned = NULL;
    if (!active_key || !*active_key) {
        active_owned = codex_account_cred_pool_key(&pool.accounts[pool.active]);
        active_key = active_owned;
    }
    const char *current_key =
        current_provider_is_codex(state) ? provider_account_id(state->provider) : NULL;
    int hard_pinned = current_provider_is_codex(state) && provider_is_hard_pinned(state->provider);

    for (size_t i = 0; i < pool.count; i++) {
        const struct codex_account_cred *account = &pool.accounts[i];
        char *key = codex_account_cred_pool_key(account);
        char *desc = account->email && strcmp(account->email, account->account_id) != 0
                         ? xasprintf("%s (%s)", account->email, account->account_id)
                         : xstrdup(account->account_id);
        int is_active = active_key && strcmp(key, active_key) == 0;
        int is_current = current_key && strcmp(key, current_key) == 0;
        char *line =
            xasprintf("%s%s%s%s", desc, is_active ? " — active" : "",
                      is_current ? " — current" : "", is_current && hard_pinned ? " — pinned" : "");
        ui_note("%s", line);
        free(line);
        free(desc);
        free(key);
    }
    ui_note("strategy: %s (config: accounts.strategy)",
            codex_rotation_strategy_current() == CODEX_ROTATION_ROUND_ROBIN ? "round-robin"
                                                                            : "failover");
    free(active_owned);
    codex_account_pool_free(&pool);
    json_decref(entry);
}

/* /accounts add runs the managed login flow; the flow upserts the new account into the pool
 * and makes it the store's active account, then the live provider (when it is codex) adopts
 * the stored state. */
static void accounts_add(struct agent_state *state)
{
    int result = codex_login_run();
    if (result == 0 && current_provider_is_codex(state))
        codex_provider_reload_auth(state->provider);
}

struct accounts_remove_ctx {
    const char *pool_key;
    int removed;
    char *refresh_token;
};

/* Fetch-modify-write in one transaction so the revocation targets exactly the removed token;
 * a separate read could revoke a token that a concurrent refresh had already rotated away. */
static enum cred_store_verdict accounts_remove_transaction(json_t *entry, json_t **replacement,
                                                           void *user)
{
    struct accounts_remove_ctx *ctx = user;
    if (!entry)
        return CRED_STORE_KEEP;
    json_t *account = codex_accounts_entry_find(entry, ctx->pool_key);
    if (!account)
        return CRED_STORE_KEEP;
    const char *token = json_string_value(json_object_get(account, "refresh_token"));
    if (token && *token)
        ctx->refresh_token = xstrdup(token);
    json_t *next = codex_accounts_entry_remove(entry, ctx->pool_key);
    ctx->removed = 1;
    if (!next)
        return CRED_STORE_REMOVE;
    *replacement = next;
    return CRED_STORE_WRITE;
}

/* /accounts remove <target> resolves a canonical pool key, unique email, or unique raw account
 * id, then drops that one account from the pool; a sibling takes over as the store's active
 * account, and the live codex session reloads so it reports the switch instead of reusing the
 * removed credential. */
static void accounts_remove(struct agent_state *state, const char *target)
{
    char **env_names = NULL;
    size_t env_count = static_key_pool_names(state, &env_names);
    if (env_count > 0) {
        ui_error("static-key pool credentials come from api_key_pool_env config and cannot be "
                 "removed via /accounts remove");
        free_env_names(env_names, env_count);
        return;
    }

    json_t *pre = cred_store_get(CODEX_PROVIDER_ID);
    char *resolved_key = NULL;
    char *label = NULL;
    char *resolve_error = NULL;
    if (!pre || codex_accounts_resolve_target(pre, target, &resolved_key, &resolve_error) != 0) {
        ui_error("%s", resolve_error ? resolve_error
                                     : "no hax-managed codex accounts — run /accounts add");
        free(resolve_error);
        json_decref(pre);
        return;
    }
    label = entry_label_for_key(pre, resolved_key, target);
    json_decref(pre);

    struct accounts_remove_ctx ctx = {.pool_key = resolved_key};
    int updated = cred_store_update(CODEX_PROVIDER_ID, accounts_remove_transaction, &ctx);
    free(resolved_key);
    if (updated < 0) {
        char *path = cred_store_file_path();
        ui_error("cannot update %s", path ? path : "the hax state directory");
        free(path);
        free(label);
        free(ctx.refresh_token);
        return;
    }
    if (!ctx.removed) {
        ui_error("no codex account '%s' — see /accounts list", target);
        free(label);
        free(ctx.refresh_token);
        return;
    }

    ui_note("removed codex account %s", label);
    free(label);

    /* Local removal already succeeded — it must work offline — so a failed revocation is
     * reported rather than blocking it. */
    if (ctx.refresh_token &&
        codex_login_revoke_refresh_token(ctx.refresh_token, "revoking token...") != 0)
        ui_note("could not revoke the token server-side — it expires on its own");
    free(ctx.refresh_token);

    if (current_provider_is_codex(state))
        codex_provider_reload_auth(state->provider);
}

/* /accounts pin <account> binds the live codex session to one stored account until unpin or
 * /logout clears it. Unknown or disabled accounts are rejected — pinning never falls back to
 * another account implicitly. */
static void accounts_pin(struct agent_state *state, const char *target)
{
    char **env_names = NULL;
    size_t env_count = static_key_pool_names(state, &env_names);
    if (env_count > 0) {
        const char *route_id = provider_stable_id(state->provider);
        size_t idx = SIZE_MAX;
        for (size_t i = 0; i < env_count; i++) {
            if (strcmp(env_names[i], target) == 0) {
                idx = i;
                break;
            }
        }
        if (idx == SIZE_MAX) {
            ui_error("%s has no account pool env var '%s' — see /accounts list", route_id, target);
            free_env_names(env_names, env_count);
            return;
        }
        if (provider_pin_account(state->provider, env_names[idx]) < 0) {
            ui_error("cannot pin %s env account %s", route_id, env_names[idx]);
            free_env_names(env_names, env_count);
            return;
        }
        record_account_binding(state);
        ui_note("%s pinned to account %s", route_id, env_names[idx]);
        free_env_names(env_names, env_count);
        return;
    }

    if (!current_provider_is_codex(state) || !state->provider->pin_account) {
        ui_error("/accounts pin needs the codex provider selected — run /provider codex");
        return;
    }
    json_t *entry = cred_store_get(CODEX_PROVIDER_ID);
    char *resolved_key = NULL;
    char *resolve_error = NULL;
    if (!entry ||
        codex_accounts_resolve_target(entry, target, &resolved_key, &resolve_error) != 0) {
        ui_error("%s", resolve_error ? resolve_error
                                     : "no hax-managed codex accounts — run /accounts add");
        free(resolve_error);
        json_decref(entry);
        return;
    }
    char *label = entry_label_for_key(entry, resolved_key, target);
    json_decref(entry);

    if (provider_pin_account(state->provider, resolved_key) < 0) {
        ui_error("no enabled codex account '%s' — see /accounts list", target);
        free(label);
        free(resolved_key);
        return;
    }
    record_account_binding(state);
    ui_note("codex pinned to account %s", label);
    free(label);
    free(resolved_key);
}

static void accounts_unpin(struct agent_state *state)
{
    char **env_names = NULL;
    size_t env_count = static_key_pool_names(state, &env_names);
    if (env_count > 0) {
        const char *route_id = provider_stable_id(state->provider);
        free_env_names(env_names, env_count);
        if (!state->provider->pin_account) {
            ui_error("/accounts unpin is not supported by %s", route_id);
            return;
        }
        provider_pin_account(state->provider, NULL);
        record_account_binding(state);
        ui_note("%s unpinned", route_id);
        return;
    }

    if (!current_provider_is_codex(state) || !state->provider->pin_account) {
        ui_error("/accounts unpin needs the codex provider selected — run /provider codex");
        return;
    }
    provider_pin_account(state->provider, NULL);
    record_account_binding(state);
    ui_note("codex unpinned");
}

void accounts_command(struct agent_state *state, const char *argument)
{
    enum codex_accounts_action action;
    char *target = NULL;
    char *error = NULL;
    action = codex_accounts_parse_command(argument, &target, &error);
    switch (action) {
    case CODEX_ACCOUNTS_LIST:
        accounts_list(state);
        break;
    case CODEX_ACCOUNTS_ADD:
        accounts_add(state);
        break;
    case CODEX_ACCOUNTS_REMOVE:
        accounts_remove(state, target);
        break;
    case CODEX_ACCOUNTS_PIN:
        accounts_pin(state, target);
        break;
    case CODEX_ACCOUNTS_UNPIN:
        accounts_unpin(state);
        break;
    default:
        ui_error("%s", error ? error : "invalid /accounts action");
        break;
    }
    free(target);
    free(error);
    disp_sync_external_line(&state->render->disp);
}

/* Tab completion: the action words first, then canonical pool keys for remove/pin. */
void accounts_argument_choices(struct agent_state *state, const char *preceding,
                               struct completion *choices)
{
    if (!*preceding) {
        completion_add(choices, "list");
        completion_add(choices, "add");
        completion_add(choices, "remove");
        completion_add(choices, "pin");
        completion_add(choices, "unpin");
        return;
    }
    if (strcmp(preceding, "remove") != 0 && strcmp(preceding, "pin") != 0)
        return;
    char **env_names = NULL;
    size_t env_count = static_key_pool_names(state, &env_names);
    if (env_count > 0) {
        for (size_t i = 0; i < env_count; i++)
            completion_add(choices, env_names[i]);
        free_env_names(env_names, env_count);
        return;
    }
    json_t *entry = cred_store_get(CODEX_PROVIDER_ID);
    struct codex_account_pool pool = {0};
    if (entry && codex_account_pool_from_entry(entry, &pool) == 0) {
        for (size_t i = 0; i < pool.count; i++) {
            char *key = codex_account_cred_pool_key(&pool.accounts[i]);
            completion_add(choices, key);
            free(key);
        }
    }
    codex_account_pool_free(&pool);
    json_decref(entry);
}
