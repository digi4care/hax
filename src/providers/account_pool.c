/* SPDX-License-Identifier: MIT */
#include "providers/account_pool.h"

#include <ctype.h>
#include <jansson.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "xalloc.h"
#include "transport/http.h"

static char *slice_dup(const char *s, size_t len)
{
    char *out = xmalloc(len + 1);
    memcpy(out, s, len);
    out[len] = '\0';
    return out;
}

char *pool_key_encode(const char *email, const char *account_id)
{
    if (!account_id || !*account_id)
        return NULL;
    if (email && *email)
        return xasprintf("%zu:%s|%s", strlen(email), email, account_id);
    return xstrdup(account_id);
}

int pool_key_decode(const char *key, char **email_out, char **account_id_out)
{
    if (email_out)
        *email_out = NULL;
    if (account_id_out)
        *account_id_out = NULL;
    if (!key || !*key)
        return -1;

    if (!isdigit((unsigned char)key[0])) {
        if (account_id_out)
            *account_id_out = xstrdup(key);
        return 1;
    }

    const char *colon = key;
    while (isdigit((unsigned char)*colon))
        colon++;
    if (*colon != ':') {
        if (account_id_out)
            *account_id_out = xstrdup(key);
        return 1;
    }

    size_t ndigits = (size_t)(colon - key);
    if (ndigits == 0 || (ndigits > 1 && key[0] == '0'))
        return -1;
    size_t len = 0;
    for (size_t i = 0; i < ndigits; i++) {
        unsigned digit = (unsigned)(key[i] - '0');
        if (len > (SIZE_MAX - digit) / 10)
            return -1;
        len = len * 10 + digit;
    }
    if (len == 0)
        return -1;

    const char *email = colon + 1;
    if (strlen(email) < len + 1 || email[len] != '|' || !email[len + 1])
        return -1;

    if (email_out)
        *email_out = slice_dup(email, len);
    if (account_id_out)
        *account_id_out = xstrdup(email + len + 1);
    return 0;
}

enum pool_target_status pool_target_resolve(const struct pool_target_source *source,
                                            const char *target, struct pool_target_result *out)
{
    size_t *found = NULL;
    size_t nfound = 0;

    if (source && target && *target) {
        size_t count = source->count;
        found = xcalloc(count ? count : 1, sizeof(*found));

        if (source->key_of) {
            for (size_t i = 0; i < count; i++) {
                char *key = source->key_of(source->ctx, i);
                int match = key && strcmp(key, target) == 0;
                free(key);
                if (match) {
                    found[0] = i;
                    nfound = 1;
                    break;
                }
            }
        }
        if (nfound == 0 && source->label_of) {
            for (size_t i = 0; i < count; i++) {
                const char *label = source->label_of(source->ctx, i);
                if (label && strcmp(label, target) == 0)
                    found[nfound++] = i;
            }
        }
        if (nfound == 0 && source->id_of) {
            for (size_t i = 0; i < count; i++) {
                const char *id = source->id_of(source->ctx, i);
                if (id && strcmp(id, target) == 0)
                    found[nfound++] = i;
            }
        }
    }

    struct pool_target_result res = {
        .status = nfound == 0 ? POOL_TARGET_NOT_FOUND
                              : (nfound == 1 ? POOL_TARGET_OK : POOL_TARGET_AMBIGUOUS),
        .index = nfound > 0 ? found[0] : SIZE_MAX,
        .nmatches = nfound,
        .target_enabled = 0,
    };
    if (nfound > 0) {
        res.matches = found;
        res.target_enabled =
            source->is_enabled ? source->is_enabled(source->ctx, found[0]) != 0 : 1;
    } else {
        free(found);
        res.matches = NULL;
    }
    if (out)
        *out = res;
    else {
        free(res.matches);
        return POOL_TARGET_NOT_FOUND;
    }
    return out->status;
}

void pool_target_result_free(struct pool_target_result *result)
{
    if (!result)
        return;
    free(result->matches);
    memset(result, 0, sizeof(*result));
    result->status = POOL_TARGET_NOT_FOUND;
    result->index = SIZE_MAX;
}

const char *pool_account_id_json(const json_t *account)
{
    if (!account || !json_is_object((json_t *)account))
        return NULL;
    const char *id = json_string_value(json_object_get(account, "account_id"));
    if (id && *id)
        return id;
    id = json_string_value(json_object_get(account, "id"));
    return id && *id ? id : NULL;
}

char *pool_account_email_json(const json_t *account)
{
    if (!account || !json_is_object((json_t *)account))
        return NULL;
    const char *email = json_string_value(json_object_get(account, "email"));
    return email && *email ? xstrdup(email) : NULL;
}

char *pool_account_label_json(const json_t *account)
{
    char *email = pool_account_email_json(account);
    if (email)
        return email;
    const char *id = pool_account_id_json(account);
    return id ? xstrdup(id) : NULL;
}

int pool_account_is_enabled_json(const json_t *account)
{
    if (!account || !json_is_object((json_t *)account))
        return 0;
    return !json_is_true(json_object_get(account, "disabled")) &&
           !json_is_true(json_object_get(account, "needs_relogin"));
}

char **pool_headers_for_token(const char *token, const char *account_id,
                              enum pool_auth_scheme scheme)
{
    if (!token || !*token)
        return NULL;

    int with_account = scheme == POOL_AUTH_BEARER && account_id && *account_id;
    char **headers = xcalloc(with_account ? 3 : 2, sizeof(*headers));
    if (scheme == POOL_AUTH_X_API_KEY)
        headers[0] = xasprintf("x-api-key: %s", token);
    else
        headers[0] = xasprintf("Authorization: Bearer %s", token);
    if (with_account)
        headers[1] = xasprintf("chatgpt-account-id: %s", account_id);
    return headers;
}

static const struct pool_header_marker CODEX_MARKERS[] = {
    {"x-codex-rate-limit-reached-type", "workspace_owner_usage_limit_reached"},
    {"x-codex-rate-limit-reached-type", "workspace_member_usage_limit_reached"},
};

static const struct pool_classifier_profile PROFILES[] = {
    {
        .name = "codex-workspace-usage",
        .http_status = 429,
        .require_not_midstream = 1,
        .headers = CODEX_MARKERS,
        .nheaders = sizeof(CODEX_MARKERS) / sizeof(CODEX_MARKERS[0]),
        .error_codes = NULL,
        .require_header_match = 1,
    },
};

const struct pool_classifier_profile *pool_classifier_find(const char *name)
{
    if (!name || !*name)
        return NULL;
    for (size_t i = 0; i < sizeof(PROFILES) / sizeof(PROFILES[0]); i++)
        if (strcmp(PROFILES[i].name, name) == 0)
            return &PROFILES[i];
    return NULL;
}

static int error_code_allowed(const char *const *allow, const char *body)
{
    if (!allow || !body || !*body)
        return 0;
    json_t *root = json_loads(body, 0, NULL);
    if (!root)
        return 0;
    json_t *error = json_object_get(root, "error");
    const char *code =
        json_is_object(error) ? json_string_value(json_object_get(error, "code")) : NULL;
    int found = 0;
    for (size_t i = 0; code && allow[i]; i++)
        if (strcmp(allow[i], code) == 0) {
            found = 1;
            break;
        }
    json_decref(root);
    return found;
}

int pool_classifier_match(const struct pool_classifier_profile *profile,
                          const char *header_name,
                          const struct http_quota_evidence *evidence)
{
    if (!profile || !evidence)
        return 0;
    if (profile->http_status > 0 && evidence->status != profile->http_status)
        return 0;
    if (profile->require_not_midstream && evidence->died_midstream)
        return 0;

    int header_match = 0;
    if (header_name && evidence->rate_limit_marker) {
        for (size_t i = 0; i < profile->nheaders; i++) {
            if (profile->headers[i].header && profile->headers[i].value &&
                strcmp(profile->headers[i].header, header_name) == 0 &&
                strcmp(profile->headers[i].value, evidence->rate_limit_marker) == 0) {
                header_match = 1;
                break;
            }
        }
    }
    if (profile->require_header_match || !profile->error_codes)
        return header_match ? 1 : 0;
    if (header_match)
        return 1;
    return error_code_allowed(profile->error_codes, evidence->error_body);
}

int pool_allowlist_quota_match(const char *marker_header,
                               const struct pool_header_marker *markers, size_t nmarkers,
                               const char *const *error_codes,
                               const struct http_quota_evidence *evidence)
{
    if (!evidence || evidence->status != 429 || evidence->died_midstream)
        return 0;
    if (marker_header && *marker_header && evidence->rate_limit_marker && markers) {
        for (size_t i = 0; i < nmarkers; i++) {
            if (markers[i].header && markers[i].value &&
                strcasecmp(markers[i].header, marker_header) == 0 &&
                strcmp(markers[i].value, evidence->rate_limit_marker) == 0)
                return 1;
        }
    }
    if (error_codes)
        return error_code_allowed(error_codes, evidence->error_body);
    return 0;
}

struct pool_notice {
    char *text;
    struct pool_notice *next;
};

void pool_state_init(struct pool_state *st, const char *route_label)
{
    memset(st, 0, sizeof(*st));
    st->route_label = xstrdup(route_label ? route_label : "");
    st->current = SIZE_MAX;
    st->rr_hold_once = 1;
}

static void notice_drain(struct pool_state *st)
{
    struct pool_notice *node = st->notices_head;
    while (node) {
        struct pool_notice *next = node->next;
        free(node->text);
        free(node);
        node = next;
    }
    st->notices_head = NULL;
    st->notices_tail = NULL;
}

void pool_state_free(struct pool_state *st)
{
    if (!st)
        return;
    free(st->pin_key);
    free(st->route_label);
    notice_drain(st);
    memset(st, 0, sizeof(*st));
}

void pool_state_bind(struct pool_state *st, const char *key, size_t index, int hard_pin)
{
    char *copy = key ? xstrdup(key) : NULL;
    free(st->pin_key);
    st->pin_key = copy;
    st->current = index;
    st->pin_explicit = hard_pin;
    st->pool_exhausted = 0;
}

void pool_state_unpin(struct pool_state *st, const struct pool_hooks *hooks,
                      const char *auth_key_fallback, int hold_once)
{
    st->pin_explicit = 0;
    st->rr_hold_once = hold_once;

    char *key = NULL;
    if (hooks && hooks->count && hooks->key_at && st->current < hooks->count(hooks->ctx))
        key = hooks->key_at(hooks->ctx, st->current);
    if (!key && auth_key_fallback)
        key = xstrdup(auth_key_fallback);
    free(st->pin_key);
    st->pin_key = key;
}

size_t pool_next_usable_ex(const struct pool_hooks *hooks, size_t from, size_t exclude)
{
    if (!hooks || !hooks->count || !hooks->is_usable)
        return SIZE_MAX;
    size_t count = hooks->count(hooks->ctx);
    if (count < 2 || from >= count)
        return SIZE_MAX;
    for (size_t step = 1; step < count; step++) {
        size_t index = (from + step) % count;
        if (index != exclude && hooks->is_usable(hooks->ctx, index))
            return index;
    }
    return SIZE_MAX;
}

size_t pool_next_usable(const struct pool_hooks *hooks, size_t from)
{
    return pool_next_usable_ex(hooks, from, SIZE_MAX);
}

size_t pool_first_usable_from(const struct pool_hooks *hooks, size_t start)
{
    if (!hooks || !hooks->count || !hooks->is_usable)
        return SIZE_MAX;
    size_t count = hooks->count(hooks->ctx);
    if (count == 0)
        return SIZE_MAX;
    if (start >= count)
        start = 0;
    for (size_t step = 0; step < count; step++) {
        size_t index = (start + step) % count;
        if (hooks->is_usable(hooks->ctx, index))
            return index;
    }
    return SIZE_MAX;
}

void pool_state_push_notice(struct pool_state *st, char *owned_text)
{
    if (!st || !owned_text) {
        free(owned_text);
        return;
    }
    struct pool_notice *node = xcalloc(1, sizeof(*node));
    node->text = owned_text;
    if (st->notices_tail)
        st->notices_tail->next = node;
    else
        st->notices_head = node;
    st->notices_tail = node;
}

char *pool_state_take_notice(struct pool_state *st)
{
    if (!st || !st->notices_head)
        return NULL;
    struct pool_notice *node = st->notices_head;
    st->notices_head = node->next;
    if (!st->notices_head)
        st->notices_tail = NULL;
    char *text = node->text;
    free(node);
    return text;
}

void pool_state_queue_switch_notice(struct pool_state *st, const char *label)
{
    const char *prefix = st && st->route_label ? st->route_label : "pool";
    pool_state_push_notice(st, xasprintf("%s: switched to account %s", prefix, label ? label : ""));
}

size_t pool_quota_failover_step(struct pool_state *st, const struct pool_hooks *hooks, size_t from)
{
    size_t count = hooks && hooks->count ? hooks->count(hooks->ctx) : 0;
    if (from < count && hooks->mark_quota_exhausted)
        hooks->mark_quota_exhausted(hooks->ctx, from);

    size_t next = pool_next_usable(hooks, from);
    if (next != SIZE_MAX) {
        st->pool_exhausted = 0;
        pool_state_queue_switch_notice(st,
                                       hooks->label_at ? hooks->label_at(hooks->ctx, next) : NULL);
        return next;
    }
    st->pool_exhausted = 1;
    return SIZE_MAX;
}

size_t pool_rr_turn_step(struct pool_state *st, const struct pool_hooks *hooks)
{
    size_t count = hooks && hooks->count ? hooks->count(hooks->ctx) : 0;
    if (count == 0)
        return SIZE_MAX;

    size_t cur = st->current;
    if (cur >= count) {
        cur = hooks->default_index ? hooks->default_index(hooks->ctx) : SIZE_MAX;
        if (cur >= count)
            cur = 0;
    }
    if (st->rr_hold_once) {
        st->rr_hold_once = 0;
        if (hooks->is_usable && hooks->is_usable(hooks->ctx, cur))
            return cur;
    }
    return pool_next_usable(hooks, cur);
}
