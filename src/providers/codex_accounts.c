/* SPDX-License-Identifier: MIT */
#include "providers/codex_accounts.h"

#include <ctype.h>
#include <jansson.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "diag.h"
#include "xalloc.h"
#include "providers/account_pool.h"
#include "providers/codex_auth.h"

static char *slice_dup(const char *s, size_t len)
{
    char *out = xmalloc(len + 1);
    memcpy(out, s, len);
    out[len] = '\0';
    return out;
}

void codex_account_cred_free(struct codex_account_cred *cred)
{
    free(cred->account_id);
    free(cred->access_token);
    free(cred->refresh_token);
    free(cred->id_token);
    free(cred->email);
    memset(cred, 0, sizeof(*cred));
}

void codex_account_pool_free(struct codex_account_pool *pool)
{
    for (size_t i = 0; i < pool->count; i++)
        codex_account_cred_free(&pool->accounts[i]);
    free(pool->accounts);
    memset(pool, 0, sizeof(*pool));
}

static int cred_from_object(const json_t *object, struct codex_account_cred *out)
{
    memset(out, 0, sizeof(*out));
    if (!object)
        return -1;

    const char *access_token = json_string_value(json_object_get(object, "access_token"));
    const char *refresh_token = json_string_value(json_object_get(object, "refresh_token"));
    const char *account_id = json_string_value(json_object_get(object, "account_id"));
    if (!access_token || !*access_token || !refresh_token || !*refresh_token || !account_id ||
        !*account_id)
        return -1;

    out->access_token = xstrdup(access_token);
    out->refresh_token = xstrdup(refresh_token);
    out->account_id = xstrdup(account_id);
    out->disabled = json_is_true(json_object_get(object, "disabled")) ? 1 : 0;
    out->quota_exhausted = json_is_true(json_object_get(object, "quota_exhausted")) ? 1 : 0;
    out->needs_relogin = json_is_true(json_object_get(object, "needs_relogin")) ? 1 : 0;
    const char *id_token = json_string_value(json_object_get(object, "id_token"));
    if (id_token && *id_token) {
        out->id_token = xstrdup(id_token);
        out->email = codex_jwt_email(id_token);
    }
    return 0;
}

int codex_account_pool_from_entry(const json_t *entry, struct codex_account_pool *out)
{
    memset(out, 0, sizeof(*out));
    if (!entry)
        return -1;

    json_t *array = json_object_get((json_t *)entry, "accounts");
    if (json_is_array(array)) {
        size_t listed = json_array_size(array);
        out->accounts = xcalloc(listed ? listed : 1, sizeof(*out->accounts));
        for (size_t i = 0; i < listed; i++) {
            if (cred_from_object(json_array_get(array, i), &out->accounts[out->count]) == 0)
                out->count++;
            else
                codex_account_cred_free(&out->accounts[out->count]);
        }
        const char *active = json_string_value(json_object_get(entry, "active_account_id"));
        if (active) {
            size_t index = codex_account_pool_index(out, active);
            if (index == SIZE_MAX) {
                for (size_t i = 0; i < out->count; i++) {
                    if (strcmp(out->accounts[i].account_id, active) == 0) {
                        index = i;
                        break;
                    }
                }
            }
            if (index != SIZE_MAX)
                out->active = index;
        }
    } else {
        out->accounts = xcalloc(1, sizeof(*out->accounts));
        if (cred_from_object(entry, &out->accounts[0]) == 0)
            out->count = 1;
        else
            codex_account_cred_free(&out->accounts[0]);
    }

    if (out->count == 0) {
        free(out->accounts);
        memset(out, 0, sizeof(*out));
        return -1;
    }
    return 0;
}

char *codex_account_pool_key(const char *email, const char *account_id)
{
    return pool_key_encode(email, account_id);
}

char *codex_account_cred_pool_key(const struct codex_account_cred *cred)
{
    return cred ? codex_account_pool_key(cred->email, cred->account_id) : NULL;
}

char *codex_accounts_object_pool_key(const json_t *account)
{
    if (!account)
        return NULL;
    const char *account_id = json_string_value(json_object_get(account, "account_id"));
    const char *id_token = json_string_value(json_object_get(account, "id_token"));
    char *email = id_token ? codex_jwt_email(id_token) : NULL;
    char *key = codex_account_pool_key(email, account_id);
    free(email);
    return key;
}

int codex_account_pool_key_parse(const char *key, char **email_out, char **account_id_out)
{
    return pool_key_decode(key, email_out, account_id_out);
}

size_t codex_account_pool_index(const struct codex_account_pool *pool, const char *pool_key)
{
    if (!pool_key || !*pool_key)
        return SIZE_MAX;
    for (size_t i = 0; i < pool->count; i++) {
        char *key = codex_account_cred_pool_key(&pool->accounts[i]);
        int match = key && strcmp(key, pool_key) == 0;
        free(key);
        if (match)
            return i;
    }
    for (size_t i = 0; i < pool->count; i++)
        if (strcmp(pool->accounts[i].account_id, pool_key) == 0)
            return i;
    return SIZE_MAX;
}

static size_t cred_pool_count_cb(void *ctx)
{
    return ((const struct codex_account_pool *)ctx)->count;
}

static int cred_pool_usable_cb(void *ctx, size_t index)
{
    const struct codex_account_pool *pool = ctx;
    const struct codex_account_cred *cred = &pool->accounts[index];
    return !cred->disabled && !cred->quota_exhausted && !cred->needs_relogin;
}

static char *cred_pool_key_cb(void *ctx, size_t index)
{
    const struct codex_account_pool *pool = ctx;
    return codex_account_cred_pool_key(&pool->accounts[index]);
}

static const char *cred_pool_label_cb(void *ctx, size_t index)
{
    const struct codex_account_pool *pool = ctx;
    return pool->accounts[index].email;
}

static const char *cred_pool_id_cb(void *ctx, size_t index)
{
    const struct codex_account_pool *pool = ctx;
    return pool->accounts[index].account_id;
}

size_t codex_account_pool_next(const struct codex_account_pool *pool, size_t from, size_t exclude)
{
    struct pool_hooks hooks = {
        .ctx = (void *)pool,
        .count = cred_pool_count_cb,
        .is_usable = cred_pool_usable_cb,
    };
    return pool_next_usable_ex(&hooks, from, exclude);
}

static enum codex_rotation_strategy strategy_from_value(const char *key, const char *value,
                                                        int warn)
{
    if (value && strcmp(value, "round-robin") == 0)
        return CODEX_ROTATION_ROUND_ROBIN;
    if (warn && !config_accounts_strategy_valid(value))
        hax_warn("invalid value '%s' for %s (expected failover or round-robin)", value ? value : "",
                 key);
    return CODEX_ROTATION_FAILOVER;
}

static enum codex_rotation_strategy codex_rotation_strategy_for_impl(const char *config_prefix,
                                                                     int warn)
{
    if (config_prefix && *config_prefix) {
        char *key = xasprintf("%s.accounts.strategy", config_prefix);
        const json_t *node = config_json_node(key);
        if (node) {
            const char *value = json_is_string(node) ? json_string_value(node) : NULL;
            enum codex_rotation_strategy strategy = strategy_from_value(key, value, warn);
            free(key);
            return strategy;
        }
        free(key);
    }
    return strategy_from_value("accounts.strategy", config_str("accounts.strategy"), warn);
}

enum codex_rotation_strategy codex_rotation_strategy_current(void)
{
    return strategy_from_value("accounts.strategy", config_str("accounts.strategy"), 1);
}

enum codex_rotation_strategy codex_rotation_strategy_for(const char *config_prefix)
{
    return codex_rotation_strategy_for_impl(config_prefix, 1);
}

enum codex_rotation_strategy codex_rotation_strategy_for_quiet(const char *config_prefix)
{
    return codex_rotation_strategy_for_impl(config_prefix, 0);
}

enum codex_accounts_action codex_accounts_parse_command(const char *argument, char **target_out,
                                                        char **error_out)
{
    if (target_out)
        *target_out = NULL;
    if (error_out)
        *error_out = NULL;

    const char *start = argument ? argument : "";
    while (isspace((unsigned char)*start))
        start++;
    const char *end = start + strlen(start);
    while (end > start && isspace((unsigned char)end[-1]))
        end--;

    if (end == start)
        return CODEX_ACCOUNTS_LIST;

    const char *verb_end = start;
    while (verb_end < end && !isspace((unsigned char)*verb_end))
        verb_end++;
    size_t verb_len = (size_t)(verb_end - start);
    const char *rest = verb_end;
    while (rest < end && isspace((unsigned char)*rest))
        rest++;

    char *verb = slice_dup(start, verb_len);
    enum codex_accounts_action action = CODEX_ACCOUNTS_INVALID;
    if (strcmp(verb, "list") == 0) {
        action = CODEX_ACCOUNTS_LIST;
    } else if (strcmp(verb, "add") == 0) {
        action = CODEX_ACCOUNTS_ADD;
    } else if (strcmp(verb, "unpin") == 0) {
        action = CODEX_ACCOUNTS_UNPIN;
    } else if (strcmp(verb, "remove") == 0 || strcmp(verb, "pin") == 0) {
        int is_remove = verb[0] == 'r';
        if (rest == end) {
            if (error_out)
                *error_out =
                    xstrdup(is_remove ? "/accounts remove needs an account — see /accounts list"
                                      : "/accounts pin needs an account — see /accounts list");
        } else {
            if (target_out)
                *target_out = slice_dup(rest, (size_t)(end - rest));
            action = is_remove ? CODEX_ACCOUNTS_REMOVE : CODEX_ACCOUNTS_PIN;
        }
    } else if (error_out) {
        *error_out = xasprintf("unknown /accounts action '%s' — use list, add, remove "
                               "<account>, pin <account>, or unpin",
                               verb);
    }
    free(verb);
    return action;
}

int codex_accounts_resolve_target(const json_t *entry, const char *target, char **pool_key_out,
                                  char **error_out)
{
    if (pool_key_out)
        *pool_key_out = NULL;
    if (error_out)
        *error_out = NULL;
    if (!entry || !target || !*target) {
        if (error_out)
            *error_out =
                xasprintf("no codex account '%s' — see /accounts list", target ? target : "");
        return -1;
    }

    struct codex_account_pool pool = {0};
    if (codex_account_pool_from_entry(entry, &pool) != 0) {
        if (error_out)
            *error_out = xasprintf("no codex account '%s' — see /accounts list", target);
        return -1;
    }

    struct pool_target_source source = {
        .count = pool.count,
        .ctx = &pool,
        .key_of = cred_pool_key_cb,
        .label_of = cred_pool_label_cb,
        .id_of = cred_pool_id_cb,
    };
    struct pool_target_result res = {0};
    enum pool_target_status status = pool_target_resolve(&source, target, &res);

    int rc = -1;
    if (status == POOL_TARGET_OK) {
        if (pool_key_out)
            *pool_key_out = cred_pool_key_cb(&pool, res.index);
        rc = 0;
    } else if (status == POOL_TARGET_NOT_FOUND) {
        if (error_out)
            *error_out = xasprintf("no codex account '%s' — see /accounts list", target);
    } else {
        char *list = NULL;
        for (size_t i = 0; i < res.nmatches; i++) {
            char *key = cred_pool_key_cb(&pool, res.matches[i]);
            if (!list) {
                list = key;
            } else {
                char *next = xasprintf("%s, %s", list, key ? key : "");
                free(key);
                free(list);
                list = next;
            }
        }
        if (error_out)
            *error_out = xasprintf("ambiguous codex account '%s' — use one of these pool keys: %s",
                                   target, list ? list : "");
        free(list);
    }

    pool_target_result_free(&res);
    codex_account_pool_free(&pool);
    return rc;
}

json_t *codex_accounts_entry_find(json_t *entry, const char *account_id)
{
    if (!entry || !account_id || !*account_id)
        return NULL;

    json_t *array = json_object_get(entry, "accounts");
    if (json_is_array(array)) {
        for (size_t i = 0; i < json_array_size(array); i++) {
            json_t *account = json_array_get(array, i);
            char *key = codex_accounts_object_pool_key(account);
            int match = key && strcmp(key, account_id) == 0;
            free(key);
            if (match)
                return account;
        }
        for (size_t i = 0; i < json_array_size(array); i++) {
            json_t *account = json_array_get(array, i);
            const char *id = json_string_value(json_object_get(account, "account_id"));
            if (id && strcmp(id, account_id) == 0)
                return account;
        }
        return NULL;
    }

    char *key = codex_accounts_object_pool_key(entry);
    int key_match = key && strcmp(key, account_id) == 0;
    free(key);
    const char *id = json_string_value(json_object_get(entry, "account_id"));
    return key_match || (id && strcmp(id, account_id) == 0) ? entry : NULL;
}

/* json_object_set_new steals its value argument on failure as well as success. */
static int set_json_string(json_t *object, const char *key, const char *value)
{
    json_t *str = json_string(value);
    if (!str)
        return -1;
    return json_object_set_new(object, key, str);
}

void codex_accounts_entry_migrate(json_t *entry)
{
    if (!entry || json_is_array(json_object_get(entry, "accounts")))
        return;

    const char *legacy_id = json_string_value(json_object_get(entry, "account_id"));
    int has_legacy = legacy_id && *legacy_id;
    json_t *array = json_array();
    if (!array)
        return;

    char *active_key = NULL;
    if (has_legacy) {
        json_t *account = json_object();
        static const char *const FIELDS[] = {"account_id", "access_token", "refresh_token",
                                             "id_token"};
        if (!account)
            goto fail;
        for (size_t i = 0; i < sizeof(FIELDS) / sizeof(FIELDS[0]); i++) {
            json_t *value = json_object_get(entry, FIELDS[i]);
            if (value && json_object_set(account, FIELDS[i], value) != 0) {
                json_decref(account);
                goto fail;
            }
        }
        active_key = codex_accounts_object_pool_key(account);
        if (json_array_append_new(array, account) != 0) {
            free(active_key);
            goto fail;
        }
    }
    /* Install "accounts" before dropping legacy fields so OOM never loses credentials. */
    if (active_key && set_json_string(entry, "active_account_id", active_key) != 0) {
        free(active_key);
        goto fail;
    }
    free(active_key);
    if (json_object_set_new(entry, "accounts", array) != 0)
        return;
    if (!has_legacy)
        json_object_del(entry, "active_account_id");
    static const char *const FIELDS[] = {"account_id", "access_token", "refresh_token", "id_token"};
    for (size_t i = 0; i < sizeof(FIELDS) / sizeof(FIELDS[0]); i++)
        json_object_del(entry, FIELDS[i]);
    return;

fail:
    json_decref(array);
}

json_t *codex_accounts_entry_upsert(json_t *entry, const json_t *account)
{
    char *pool_key = NULL;
    json_t *result = entry ? json_deep_copy(entry) : json_object();
    if (!result)
        return NULL;
    codex_accounts_entry_migrate(result);

    json_t *array = json_object_get(result, "accounts");
    if (!json_is_array(array))
        goto fail;

    pool_key = codex_accounts_object_pool_key(account);
    if (!pool_key)
        goto fail;
    for (size_t i = json_array_size(array); i > 0; i--) {
        json_t *item = json_array_get(array, i - 1);
        const char *item_id = json_string_value(json_object_get(item, "account_id"));
        if (!item_id || !*item_id)
            json_array_remove(array, i - 1);
    }
    json_t *existing = NULL;
    int via_bare_match = 0;
    for (size_t i = 0; i < json_array_size(array); i++) {
        json_t *candidate = json_array_get(array, i);
        char *key = codex_accounts_object_pool_key(candidate);
        int match = key && strcmp(key, pool_key) == 0;
        free(key);
        if (match) {
            existing = candidate;
            break;
        }
    }
    if (!existing) {
        /* An email-less upsert (bare pool_key) onto the unique row carrying that account_id
         * updates it in place — whether that row is bare- or email-keyed — instead of
         * appending a duplicate bare-account row. Ambiguous account_ids never merge. */
        const char *in_id = json_string_value(json_object_get(account, "account_id"));
        json_t *bare_match = NULL;
        size_t bare_count = 0;
        if (in_id && *in_id && strcmp(pool_key, in_id) == 0) {
            for (size_t i = 0; i < json_array_size(array); i++) {
                json_t *candidate = json_array_get(array, i);
                const char *cid = json_string_value(json_object_get(candidate, "account_id"));
                if (cid && strcmp(cid, in_id) == 0) {
                    bare_match = candidate;
                    bare_count++;
                }
            }
        }
        if (bare_count == 1) {
            existing = bare_match;
            via_bare_match = 1;
        } else if (bare_count > 1) {
            /* Multi-user workspace: two users share account_id but lack an email key on this
             * upsert — never overwrite an arbitrary user's tokens or active_account_id. */
            goto fail;
        }
    }
    if (existing && via_bare_match) {
        /* Never merge an email-less bare upsert into an email-identified row (id_token
         * email, no top-level email label): append it as its own distinct row instead. */
        const char *cur_top_email = json_string_value(json_object_get(existing, "email"));
        const char *in_top_email = json_string_value(json_object_get(account, "email"));
        if ((!cur_top_email || !*cur_top_email) && (!in_top_email || !*in_top_email)) {
            const char *cur_id_token = json_string_value(json_object_get(existing, "id_token"));
            char *cur_email = cur_id_token ? codex_jwt_email(cur_id_token) : NULL;
            const char *in_id_token = json_string_value(json_object_get(account, "id_token"));
            char *in_email = in_id_token ? codex_jwt_email(in_id_token) : NULL;
            int cur_has_email = cur_email && *cur_email;
            int in_matches = in_email && cur_has_email && strcmp(cur_email, in_email) == 0;
            free(cur_email);
            free(in_email);
            if (cur_has_email && !in_matches)
                existing = NULL;
        }
    }
    if (!existing) {
        existing = json_object();
        if (!existing)
            goto fail;
        if (json_array_append_new(array, existing) != 0)
            goto fail;
    }

    static const char *const FIELDS[] = {"account_id", "access_token", "refresh_token", "email"};
    for (size_t i = 0; i < sizeof(FIELDS) / sizeof(FIELDS[0]); i++) {
        const char *value = json_string_value(json_object_get(account, FIELDS[i]));
        if (value && *value && set_json_string(existing, FIELDS[i], value) != 0)
            goto fail;
    }
    /* Pool identity derives from the email claim inside id_token: never replace an
     * email-bearing id_token with an email-less one (that would re-key the row to bare
     * account_id), and never swap one user's email identity onto another's row. */
    const char *in_id_token = json_string_value(json_object_get(account, "id_token"));
    if (in_id_token && *in_id_token) {
        const char *cur_id_token = json_string_value(json_object_get(existing, "id_token"));
        char *cur_email = cur_id_token ? codex_jwt_email(cur_id_token) : NULL;
        char *in_email = codex_jwt_email(in_id_token);
        int token_ok = 1;
        if (in_email && (!cur_email || strcmp(cur_email, in_email) == 0))
            token_ok = set_json_string(existing, "id_token", in_id_token) == 0;
        free(cur_email);
        free(in_email);
        if (!token_ok)
            goto fail;
    }
    /* A fresh login (or token upsert) restores a previously rejected account. */
    json_object_del(existing, "needs_relogin");
    char *final_key = codex_accounts_object_pool_key(existing);
    if (!final_key)
        final_key = xstrdup(pool_key);
    int active_ok = set_json_string(result, "active_account_id", final_key) == 0;
    free(final_key);
    if (!active_ok)
        goto fail;
    free(pool_key);
    return result;

fail:
    free(pool_key);
    json_decref(result);
    return NULL;
}

json_t *codex_accounts_entry_remove(json_t *entry, const char *account_id)
{
    return codex_accounts_entry_remove_checked(entry, account_id, NULL, NULL);
}

json_t *codex_accounts_entry_remove_checked(json_t *entry, const char *account_id, int *removed_out,
                                            int *last_out)
{
    if (removed_out)
        *removed_out = 0;
    if (last_out)
        *last_out = 0;
    if (!entry || !account_id)
        return entry ? json_incref(entry) : NULL;

    json_t *array = json_object_get(entry, "accounts");
    if (!json_is_array(array)) {
        json_t *found = codex_accounts_entry_find(entry, account_id);
        if (!found)
            return json_incref(entry);
        if (removed_out)
            *removed_out = 1;
        if (last_out)
            *last_out = 1;
        return NULL;
    }

    size_t match_index = SIZE_MAX;
    for (size_t i = 0; i < json_array_size(array); i++) {
        char *key = codex_accounts_object_pool_key(json_array_get(array, i));
        int match = key && strcmp(key, account_id) == 0;
        free(key);
        if (match) {
            match_index = i;
            break;
        }
    }
    if (match_index == SIZE_MAX) {
        for (size_t i = 0; i < json_array_size(array); i++) {
            const char *id =
                json_string_value(json_object_get(json_array_get(array, i), "account_id"));
            if (id && strcmp(id, account_id) == 0) {
                match_index = i;
                break;
            }
        }
    }
    if (match_index == SIZE_MAX)
        return json_incref(entry);

    json_t *result = json_deep_copy(entry);
    if (!result)
        return NULL;
    if (removed_out)
        *removed_out = 1;
    json_t *result_array = json_object_get(result, "accounts");
    json_array_remove(result_array, match_index);
    if (json_array_size(result_array) == 0) {
        if (last_out)
            *last_out = 1;
        json_decref(result);
        return NULL;
    }

    const char *active = json_string_value(json_object_get(result, "active_account_id"));
    size_t active_index = SIZE_MAX;
    for (size_t i = 0; i < json_array_size(result_array); i++) {
        json_t *item = json_array_get(result_array, i);
        char *key = codex_accounts_object_pool_key(item);
        const char *id = json_string_value(json_object_get(item, "account_id"));
        int match = (key && active && strcmp(key, active) == 0) ||
                    (id && active && strcmp(id, active) == 0);
        free(key);
        if (match) {
            active_index = i;
            break;
        }
    }
    size_t chosen = active_index != SIZE_MAX ? active_index : 0;
    char *chosen_key = codex_accounts_object_pool_key(json_array_get(result_array, chosen));
    int chosen_ok = !chosen_key || set_json_string(result, "active_account_id", chosen_key) == 0;
    free(chosen_key);
    if (!chosen_ok) {
        /* OOM while setting the successor's key: report no removal (removed_out = 0). */
        if (removed_out)
            *removed_out = 0;
        json_decref(result);
        return NULL;
    }
    return result;
}

int codex_accounts_entry_set_active(json_t *entry, const char *account_id)
{
    json_t *found = codex_accounts_entry_find(entry, account_id);
    if (!found)
        return -1;
    char *key = codex_accounts_object_pool_key(found);
    if (!key)
        return -1;
    codex_accounts_entry_migrate(entry);
    int ok = json_is_array(json_object_get(entry, "accounts")) &&
             set_json_string(entry, "active_account_id", key) == 0;
    free(key);
    return ok ? 0 : -1;
}
