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
#include "select.h"
#include "session.h"
#include "xalloc.h"
#include "providers/account_pool.h"
#include "providers/codex.h"
#include "providers/codex_accounts.h"
#include "providers/codex_login.h"
#include "providers/http_provider.h"
#include "render/disp.h"
#include "render/render_ctx.h"
#include "terminal/ui.h"
#include "text/completion.h"

/* Route pool-kind rule for /accounts (never falls back to Codex on another route): the live
 * provider's attached pool kind decides when present; with no pool (including `no provider`
 * startup), resolution falls back to route config. Only the Codex route runs OAuth login or
 * revokes tokens server-side. */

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

enum accounts_pool_kind {
    ACCOUNTS_POOL_CODEX,
    ACCOUNTS_POOL_ENV,
    ACCOUNTS_POOL_STORE,
    ACCOUNTS_POOL_NONE,
};

struct accounts_route {
    char *route_id;   /* owned resolved route id */
    char **env_names; /* owned env var names (ACCOUNTS_POOL_ENV only) */
    size_t env_count;
    enum accounts_pool_kind kind;
    const struct pool_vendor_ops *vendor_ops;
};

static char *store_row_pool_key(const json_t *row);

/* OAuth login lives only in a vendor's login_add slot; generic /accounts code reaches
 * codex_login_run() solely through CODEX_VENDOR_OPS, never by route name. */
static int codex_vendor_login_add(const char *route_id, const char *config_prefix, char **error_out)
{
    (void)route_id;
    (void)config_prefix;
    if (error_out)
        *error_out = NULL;
    return codex_login_run() == 0 ? 0 : -1;
}

static const struct pool_vendor_ops CODEX_VENDOR_OPS = {
    .name = "codex",
    .capabilities = POOL_CAP_STORE | POOL_CAP_LOGIN | POOL_CAP_REMOVE | POOL_CAP_REVOKE |
                    POOL_CAP_QUOTA_FAILOVER,
    .label_of_json = pool_account_label_json,
    .id_of_json = pool_account_id_json,
    .is_enabled = pool_account_is_enabled_json,
    .login_add = codex_vendor_login_add,
};

static const struct pool_vendor_ops STORE_VENDOR_OPS = {
    .name = NULL,
    .capabilities = POOL_CAP_STORE | POOL_CAP_REMOVE,
    .key_of_json = store_row_pool_key,
    .label_of_json = pool_account_label_json,
    .id_of_json = pool_account_id_json,
    .is_enabled = pool_account_is_enabled_json,
    .login_add = NULL,
};

static struct accounts_route resolve_accounts_route(struct agent_state *state)
{
    struct accounts_route route = {0};
    const char *raw_id =
        state->provider ? provider_stable_id(state->provider) : config_str("provider");
    route.route_id = xstrdup(raw_id ? provider_canonical_id(raw_id) : "");

    enum http_provider_pool_kind live_kind = http_provider_pool_kind(state->provider);
    char *prefix = xasprintf("providers.%s", route.route_id);
    route.env_count =
        parse_env_names(config_scoped_str(prefix, "api_key_pool_env"), &route.env_names);
    const char *storage = config_scoped_str(prefix, "accounts.storage");
    free(prefix);

    if (live_kind != HTTP_PROVIDER_POOL_NONE) {
        switch (live_kind) {
        case HTTP_PROVIDER_POOL_CODEX:
            route.kind = ACCOUNTS_POOL_CODEX;
            break;
        case HTTP_PROVIDER_POOL_ENV:
            route.kind = ACCOUNTS_POOL_ENV;
            break;
        case HTTP_PROVIDER_POOL_STORE:
            route.kind = ACCOUNTS_POOL_STORE;
            break;
        default:
            route.kind = ACCOUNTS_POOL_NONE;
            break;
        }
    } else if (strcmp(route.route_id, CODEX_PROVIDER_ID) == 0) {
        route.kind = ACCOUNTS_POOL_CODEX;
    } else if (storage && strcmp(storage, "cred_store") == 0) {
        route.kind = ACCOUNTS_POOL_STORE;
    } else {
        route.kind = route.env_count > 0 ? ACCOUNTS_POOL_ENV : ACCOUNTS_POOL_NONE;
    }

    if (route.kind == ACCOUNTS_POOL_CODEX)
        route.vendor_ops = &CODEX_VENDOR_OPS;
    else if (route.kind == ACCOUNTS_POOL_STORE)
        route.vendor_ops = &STORE_VENDOR_OPS;
    return route;
}

static void accounts_route_free(struct accounts_route *route)
{
    free_env_names(route->env_names, route->env_count);
    free(route->route_id);
    route->route_id = NULL;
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

static void key_pool_list(struct agent_state *state, const char *route_id, char **names,
                          size_t count)
{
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

static void store_accounts_list(struct agent_state *state, const struct accounts_route *route);

/* One line per stored account: <email> (<account_id>) plus active, current, and pinned markers. */
static void accounts_list(struct agent_state *state, const struct accounts_route *route)
{
    if (route->kind == ACCOUNTS_POOL_STORE) {
        store_accounts_list(state, route);
        return;
    }
    if (route->kind == ACCOUNTS_POOL_ENV) {
        key_pool_list(state, route->route_id, route->env_names, route->env_count);
        return;
    }
    if (route->kind == ACCOUNTS_POOL_NONE) {
        ui_note("no credential pool (api_key_pool_env) configured for %s — set "
                "providers.%s.api_key_pool_env to use one",
                route->route_id, route->route_id);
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
            xasprintf("%s%s%s%s%s", desc, is_active ? " — active" : "",
                      is_current ? " — current" : "", is_current && hard_pinned ? " — pinned" : "",
                      account->needs_relogin ? " — needs re-login" : "");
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

static char *store_row_pool_key(const json_t *row)
{
    char *email = pool_account_email_json(row);
    char *key = pool_key_encode(email ? email : "", pool_account_id_json(row));
    free(email);
    return key;
}

static const char *store_row_borrowed_label(const json_t *row)
{
    const char *email = json_string_value(json_object_get(row, "email"));
    if (email && *email)
        return email;
    return pool_account_id_json(row);
}

struct store_target_view {
    json_t *entry; /* borrowed store entry for route_id */
};

static json_t *store_view_array(const struct store_target_view *view)
{
    return view->entry ? json_object_get(view->entry, "accounts") : NULL;
}

static size_t store_view_count(void *ctx)
{
    json_t *accounts = store_view_array(ctx);
    return json_is_array(accounts) ? json_array_size(accounts) : 0;
}

static json_t *store_view_row(const struct store_target_view *view, size_t index)
{
    json_t *accounts = store_view_array(view);
    return json_is_array(accounts) ? json_array_get(accounts, index) : NULL;
}

static char *store_view_key_of(void *ctx, size_t index)
{
    return store_row_pool_key(store_view_row(ctx, index));
}

static const char *store_view_label_of(void *ctx, size_t index)
{
    json_t *row = store_view_row(ctx, index);
    return row ? store_row_borrowed_label(row) : NULL;
}

static const char *store_view_id_of(void *ctx, size_t index)
{
    return pool_account_id_json(store_view_row(ctx, index));
}

static char *join_matched_pool_keys(const struct store_target_view *view,
                                    const struct pool_target_result *result)
{
    size_t needed = 1;
    for (size_t i = 0; i < result->nmatches; i++) {
        char *key = store_view_key_of((void *)view, result->matches[i]);
        needed += strlen(key) + (i > 0 ? 2 : 0);
        free(key);
    }
    char *joined = xmalloc(needed);
    joined[0] = '\0';
    size_t used = 0;
    for (size_t i = 0; i < result->nmatches; i++) {
        char *key = store_view_key_of((void *)view, result->matches[i]);
        size_t len = strlen(key);
        if (i > 0) {
            joined[used++] = ',';
            joined[used++] = ' ';
        }
        memcpy(joined + used, key, len + 1);
        used += len;
        free(key);
    }
    return joined;
}

static void store_accounts_list(struct agent_state *state, const struct accounts_route *route)
{
    json_t *entry = cred_store_get(route->route_id);
    json_t *accounts = entry ? json_object_get(entry, "accounts") : NULL;
    size_t count = json_is_array(accounts) ? json_array_size(accounts) : 0;
    if (count == 0) {
        ui_note("%s: no accounts in pool — seed providers.%s credential store or configure "
                "api_key_pool_env",
                route->route_id, route->route_id);
        json_decref(entry);
        return;
    }

    const char *active_key = json_string_value(json_object_get(entry, "active_account_id"));
    int attached_store = http_provider_pool_kind(state->provider) == HTTP_PROVIDER_POOL_STORE;
    const char *current_key = attached_store ? provider_account_id(state->provider) : NULL;
    int hard_pinned = attached_store && provider_is_hard_pinned(state->provider);

    for (size_t i = 0; i < count; i++) {
        json_t *row = json_array_get(accounts, i);
        if (!json_is_object(row))
            continue;
        char *key = store_row_pool_key(row);
        char *label = pool_account_label_json(row);
        int is_active = key && active_key && strcmp(key, active_key) == 0;
        int is_current = key && current_key && strcmp(key, current_key) == 0;
        char *line = xasprintf(
            "%s%s%s%s%s%s", label ? label : (key ? key : ""), is_active ? " — active" : "",
            is_current ? " — current" : "", is_current && hard_pinned ? " — pinned" : "",
            json_is_true(json_object_get(row, "needs_relogin")) ? " — needs-relogin" : "",
            json_is_true(json_object_get(row, "disabled")) ? " — disabled" : "");
        ui_note("%s", line);
        free(line);
        free(label);
        free(key);
    }
    json_decref(entry);
}

struct store_remove_ctx {
    const char *pool_key;
    int removed;
};

static enum cred_store_verdict store_remove_transaction(json_t *entry, json_t **replacement,
                                                        void *user)
{
    struct store_remove_ctx *ctx = user;
    json_t *accounts = entry ? json_object_get(entry, "accounts") : NULL;
    if (!json_is_array(accounts))
        return CRED_STORE_KEEP;

    size_t count = json_array_size(accounts);
    size_t remove_idx = SIZE_MAX;
    for (size_t i = 0; i < count; i++) {
        char *key = store_row_pool_key(json_array_get(accounts, i));
        int match = key && strcmp(key, ctx->pool_key) == 0;
        free(key);
        if (match) {
            remove_idx = i;
            break;
        }
    }
    if (remove_idx == SIZE_MAX)
        return CRED_STORE_KEEP;

    if (count == 1) {
        ctx->removed = 1;
        return CRED_STORE_REMOVE;
    }

    json_t *next = json_deep_copy(entry);
    json_t *kept = json_array();
    for (size_t i = 0; i < count; i++)
        if (i != remove_idx)
            json_array_append_new(kept, json_deep_copy(json_array_get(accounts, i)));
    json_object_set_new(next, "accounts", kept);

    const char *active_key = json_string_value(json_object_get(entry, "active_account_id"));
    if (active_key && strcmp(active_key, ctx->pool_key) == 0) {
        char *new_active = NULL;
        for (size_t i = 0; i < json_array_size(kept); i++) {
            json_t *row = json_array_get(kept, i);
            const char *token = json_string_value(json_object_get(row, "access_token"));
            if (!pool_account_is_enabled_json(row) || !token || !*token)
                continue;
            new_active = store_row_pool_key(row);
            break;
        }
        if (!new_active)
            new_active = store_row_pool_key(json_array_get(kept, 0));
        if (new_active) {
            json_object_set_new(next, "active_account_id", json_string(new_active));
            free(new_active);
        }
    }

    ctx->removed = 1;
    *replacement = next;
    return CRED_STORE_WRITE;
}

static void store_accounts_remove(struct agent_state *state, const struct accounts_route *route,
                                  const char *target)
{
    json_t *pre = cred_store_get(route->route_id);
    struct store_target_view view = {.entry = pre};
    struct pool_target_source source = {
        .count = store_view_count(&view),
        .ctx = &view,
        .key_of = store_view_key_of,
        .label_of = store_view_label_of,
        .id_of = store_view_id_of,
        .is_enabled = NULL, /* explicit remove may target disabled / needs_relogin rows */
    };
    struct pool_target_result result = {0};
    enum pool_target_status status = pool_target_resolve(&source, target, &result);
    if (status != POOL_TARGET_OK) {
        if (status == POOL_TARGET_AMBIGUOUS) {
            char *keys = join_matched_pool_keys(&view, &result);
            ui_error("ambiguous %s account '%s' — use one of: %s", route->route_id, target, keys);
            free(keys);
        } else {
            ui_error("no %s account '%s' — see /accounts list", route->route_id, target);
        }
        pool_target_result_free(&result);
        json_decref(pre);
        return;
    }

    char *resolved_key = store_view_key_of(&view, result.index);
    char *label = pool_account_label_json(store_view_row(&view, result.index));
    if (!label)
        label = xstrdup(target);
    pool_target_result_free(&result);
    json_decref(pre);

    struct store_remove_ctx ctx = {.pool_key = resolved_key};
    int updated = cred_store_update(route->route_id, store_remove_transaction, &ctx);
    if (updated < 0) {
        char *path = cred_store_file_path();
        ui_error("cannot update %s", path ? path : "the hax state directory");
        free(path);
        free(label);
        free(resolved_key);
        return;
    }
    if (!ctx.removed) {
        ui_error("no %s account '%s' — see /accounts list", route->route_id, target);
        free(label);
        free(resolved_key);
        return;
    }

    int attached_store = http_provider_pool_kind(state->provider) == HTTP_PROVIDER_POOL_STORE;
    if (attached_store) {
        const char *current_key = provider_account_id(state->provider);
        int removed_pin = provider_is_hard_pinned(state->provider) && current_key &&
                          strcmp(current_key, resolved_key) == 0;
        if (removed_pin)
            provider_pin_account(state->provider, NULL);
        http_provider_reload_auth(state->provider);
        record_account_binding(state);
    }

    ui_note("removed %s account %s", route->route_id, label);
    free(label);
    free(resolved_key);
}

static void store_accounts_pin(struct agent_state *state, const struct accounts_route *route,
                               const char *target)
{
    json_t *entry = cred_store_get(route->route_id);
    struct store_target_view view = {.entry = entry};
    struct pool_target_source source = {
        .count = store_view_count(&view),
        .ctx = &view,
        .key_of = store_view_key_of,
        .label_of = store_view_label_of,
        .id_of = store_view_id_of,
        .is_enabled = NULL,
    };
    struct pool_target_result result = {0};
    enum pool_target_status status = pool_target_resolve(&source, target, &result);
    int enabled = status == POOL_TARGET_OK && result.index != SIZE_MAX &&
                  pool_account_is_enabled_json(store_view_row(&view, result.index));

    if (status == POOL_TARGET_AMBIGUOUS) {
        char *keys = join_matched_pool_keys(&view, &result);
        ui_error("ambiguous %s account '%s' — use one of: %s", route->route_id, target, keys);
        free(keys);
        pool_target_result_free(&result);
        json_decref(entry);
        return;
    }
    if (!enabled || http_provider_pool_kind(state->provider) != HTTP_PROVIDER_POOL_STORE) {
        ui_error("no enabled %s account '%s' — see /accounts list", route->route_id, target);
        pool_target_result_free(&result);
        json_decref(entry);
        return;
    }

    char *key = store_view_key_of(&view, result.index);
    char *label = pool_account_label_json(store_view_row(&view, result.index));
    if (!label)
        label = xstrdup(key ? key : target);
    pool_target_result_free(&result);
    json_decref(entry);

    if (!key || provider_pin_account(state->provider, key) < 0) {
        ui_error("no enabled %s account '%s' — see /accounts list", route->route_id, target);
        free(key);
        free(label);
        return;
    }
    record_account_binding(state);
    ui_note("%s pinned to account %s", route->route_id, label);
    free(key);
    free(label);
}

static void store_accounts_unpin(struct agent_state *state, const struct accounts_route *route)
{
    if (!state->provider || !state->provider->pin_account) {
        ui_error("/accounts unpin is not supported by %s", route->route_id);
        return;
    }
    provider_pin_account(state->provider, NULL);
    record_account_binding(state);
    ui_note("%s unpinned", route->route_id);
}

static void store_accounts_add(const struct accounts_route *route)
{
    ui_note("%s uses a cred_store account pool (auth.json is not modified)", route->route_id);
    ui_note("to add: add an account entry to the cred_store \"%s\" accounts array in auth.json, "
            "then restart hax",
            route->route_id);
}

/* /accounts add runs OAuth only through a vendor's login_add callback (Codex); static store and
 * env pools print config guidance and never open a browser or write auth.json. */
static void accounts_add(struct agent_state *state, const struct accounts_route *route)
{
    if (route->kind == ACCOUNTS_POOL_STORE) {
        store_accounts_add(route);
        return;
    }
    if (route->kind == ACCOUNTS_POOL_ENV) {
        ui_note("%s uses an api_key_pool_env key pool (auth.json is not modified)",
                route->route_id);
        ui_note("to add: set a new env var, add its name to providers.%s.api_key_pool_env, and "
                "restart hax",
                route->route_id);
        return;
    }
    if (route->kind == ACCOUNTS_POOL_NONE) {
        ui_note("route %s has no account login flow — /accounts add only runs OAuth on codex",
                route->route_id);
        ui_note("for a static key pool, set providers.%s.api_key_pool_env and restart hax "
                "(does not use auth.json)",
                route->route_id);
        return;
    }

    if (route->vendor_ops && (route->vendor_ops->capabilities & POOL_CAP_LOGIN) &&
        route->vendor_ops->login_add &&
        route->vendor_ops->login_add(route->route_id, NULL, NULL) == 0) {
        if (current_provider_is_codex(state))
            codex_provider_reload_auth(state->provider);
        else if (!state->provider)
            select_provider(state, CODEX_PROVIDER_ID);
    }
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
    int removed = 0, last = 0;
    json_t *next = codex_accounts_entry_remove_checked(entry, ctx->pool_key, &removed, &last);
    if (!removed) {
        json_decref(next);
        return CRED_STORE_KEEP;
    }
    ctx->removed = 1;
    if (last || !next) {
        json_decref(next);
        return CRED_STORE_REMOVE;
    }
    *replacement = next;
    return CRED_STORE_WRITE;
}

/* /accounts remove <target> resolves a canonical pool key, unique email, or unique raw account
 * id, then drops that one account from the pool; a sibling takes over as the store's active
 * account, and the live codex session reloads so it reports the switch instead of reusing the
 * removed credential. */
static void accounts_remove(struct agent_state *state, const struct accounts_route *route,
                            const char *target)
{
    if (route->kind == ACCOUNTS_POOL_STORE) {
        store_accounts_remove(state, route, target);
        return;
    }
    if (route->kind == ACCOUNTS_POOL_ENV) {
        ui_error("%s static-key pool credentials come from api_key_pool_env config and cannot "
                 "be removed via /accounts remove",
                 route->route_id);
        return;
    }
    if (route->kind == ACCOUNTS_POOL_NONE) {
        ui_error("no credential pool (api_key_pool_env) is configured for %s — cannot remove "
                 "'%s' (set providers.%s.api_key_pool_env)",
                 route->route_id, target, route->route_id);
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
    int removed_live = 0;
    if (current_provider_is_codex(state)) {
        const char *live_key = provider_account_id(state->provider);
        removed_live = live_key && strcmp(live_key, resolved_key) == 0;
    }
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

    /* Removing a different account must never clear a pin to another account or reload the
     * live session onto the store default; reload only when the removed account was serving. */
    if (current_provider_is_codex(state) && removed_live) {
        provider_pin_account(state->provider, NULL);
        codex_provider_reload_auth(state->provider);
        record_account_binding(state);
    }
}

/* /accounts pin <account> binds the live codex session to one stored account until unpin or
 * /logout clears it. Unknown or disabled accounts are rejected — pinning never falls back to
 * another account implicitly. */
static void accounts_pin(struct agent_state *state, const struct accounts_route *route,
                         const char *target)
{
    if (route->kind == ACCOUNTS_POOL_STORE) {
        store_accounts_pin(state, route, target);
        return;
    }
    if (route->kind == ACCOUNTS_POOL_ENV) {
        const char *route_id = route->route_id;
        size_t idx = SIZE_MAX;
        for (size_t i = 0; i < route->env_count; i++) {
            if (strcmp(route->env_names[i], target) == 0) {
                idx = i;
                break;
            }
        }
        if (idx == SIZE_MAX) {
            ui_error("%s has no account pool env var '%s' — see /accounts list", route_id, target);
            return;
        }
        if (provider_pin_account(state->provider, route->env_names[idx]) < 0) {
            ui_error("cannot pin %s env account %s", route_id, route->env_names[idx]);
            return;
        }
        record_account_binding(state);
        ui_note("%s pinned to account %s", route_id, route->env_names[idx]);
        return;
    }
    if (route->kind == ACCOUNTS_POOL_NONE) {
        ui_error("no credential pool (api_key_pool_env) is configured for %s — set "
                 "providers.%s.api_key_pool_env to pin an account",
                 route->route_id, route->route_id);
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
    json_t *target_obj = codex_accounts_entry_find(entry, resolved_key);
    int needs_relogin = target_obj && json_is_true(json_object_get(target_obj, "needs_relogin"));
    json_decref(entry);
    if (needs_relogin) {
        ui_error("codex account '%s' needs re-login — run /accounts add to re-login first", label);
        free(label);
        free(resolved_key);
        return;
    }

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

static void accounts_unpin(struct agent_state *state, const struct accounts_route *route)
{
    if (route->kind == ACCOUNTS_POOL_STORE) {
        store_accounts_unpin(state, route);
        return;
    }
    if (route->kind == ACCOUNTS_POOL_ENV) {
        const char *route_id = route->route_id;
        if (!state->provider || !state->provider->pin_account) {
            ui_error("/accounts unpin is not supported by %s", route_id);
            return;
        }
        provider_pin_account(state->provider, NULL);
        record_account_binding(state);
        ui_note("%s unpinned", route_id);
        return;
    }
    if (route->kind == ACCOUNTS_POOL_NONE) {
        ui_error("no credential pool (api_key_pool_env) is configured for %s — nothing to "
                 "unpin (set providers.%s.api_key_pool_env)",
                 route->route_id, route->route_id);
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
    if (action == CODEX_ACCOUNTS_LIST || action == CODEX_ACCOUNTS_ADD ||
        action == CODEX_ACCOUNTS_REMOVE || action == CODEX_ACCOUNTS_PIN ||
        action == CODEX_ACCOUNTS_UNPIN) {
        struct accounts_route route = resolve_accounts_route(state);
        switch (action) {
        case CODEX_ACCOUNTS_LIST:
            accounts_list(state, &route);
            break;
        case CODEX_ACCOUNTS_ADD:
            accounts_add(state, &route);
            break;
        case CODEX_ACCOUNTS_REMOVE:
            accounts_remove(state, &route, target);
            break;
        case CODEX_ACCOUNTS_PIN:
            accounts_pin(state, &route, target);
            break;
        case CODEX_ACCOUNTS_UNPIN:
            accounts_unpin(state, &route);
            break;
        default:
            break;
        }
        accounts_route_free(&route);
    } else {
        ui_error("%s", error ? error : "invalid /accounts action");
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
    struct accounts_route route = resolve_accounts_route(state);
    if (route.kind == ACCOUNTS_POOL_ENV) {
        for (size_t i = 0; i < route.env_count; i++)
            completion_add(choices, route.env_names[i]);
        accounts_route_free(&route);
        return;
    }
    if (route.kind == ACCOUNTS_POOL_STORE) {
        json_t *entry = cred_store_get(route.route_id);
        json_t *accounts = entry ? json_object_get(entry, "accounts") : NULL;
        size_t count = json_is_array(accounts) ? json_array_size(accounts) : 0;
        for (size_t i = 0; i < count; i++) {
            char *key = store_row_pool_key(json_array_get(accounts, i));
            if (key) {
                completion_add(choices, key);
                free(key);
            }
        }
        json_decref(entry);
        accounts_route_free(&route);
        return;
    }
    int is_codex_pool = route.kind == ACCOUNTS_POOL_CODEX;
    accounts_route_free(&route);
    if (!is_codex_pool)
        return;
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
