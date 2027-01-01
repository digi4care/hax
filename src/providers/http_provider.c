/* SPDX-License-Identifier: MIT */
#include "providers/http_provider.h"

#include <errno.h>
#include <fnmatch.h>
#include <jansson.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "catalog.h"
#include "config.h"
#include "cred_store.h"
#include "diag.h"
#include "effort.h"
#include "event_log.h"
#include "item.h"
#include "model_meta.h"
#include "provider.h"
#include "trace.h"
#include "xalloc.h"
#include "providers/account_pool.h"
#include "providers/anthropic_body.h"
#include "providers/anthropic_models.h"
#include "providers/chat_body.h"
#include "providers/codex.h"
#include "providers/codex_accounts.h"
#include "providers/codex_auth.h"
#include "providers/openai_models.h"
#include "providers/provider_config.h"
#include "providers/registry.h"
#include "providers/responses_body.h"
#include "providers/stream_retry.h"
#include "providers/wire.h"
#include "system/fs.h"
#include "text/placeholder.h"
#include "text/url.h"
#include "transport/api_error.h"
#include "transport/http.h"

#define MESSAGES_DEFAULT_VERSION    "2023-06-01"
#define MESSAGES_DEFAULT_MAX_TOKENS 32000

/* The dialect of the provider's model-metadata side — the /models listing and probe, and the
 * auth scheme those requests use. A property of the endpoint, not of the per-model request
 * wire: a mixed-protocol gateway serves one catalog shape however each model is spoken to. */
enum http_metadata_api {
    HTTP_METADATA_OPENAI,    /* flat {"data": [...]} list, Bearer auth */
    HTTP_METADATA_ANTHROPIC, /* cursor-paginated list, x-api-key + version auth */
};

/* One <prefix>.model_apis member: models matching the glob speak `wire`. */
struct wire_rule {
    char *pattern;
    const struct wire *wire;
};

/* A thinking_mode value: a pinned Messages mode, or metadata-following with `mode` as the
 * fallback for models the catalog lacks. */
struct thinking_setting {
    int follow_catalog;
    enum anthropic_thinking_mode mode;
};

/* Whether every assistant message carries the replay member, empty when there is no reasoning. */
enum reasoning_requirement {
    REASONING_OPTIONAL,
    REASONING_PER_MODEL, /* required where the catalog names the model's member */
    REASONING_REQUIRED,
};

struct http_provider {
    struct provider base;
    char *base_url;
    char *api_key;
    char *name;
    char *catalog_id;
    char *endpoint; /* for the default wire; other wires derive theirs per request */
    char *config_prefix;
    const struct wire *wire;          /* default; wire_rules and catalog hints override per model */
    const struct wire *metadata_wire; /* auth scheme for /models and probe requests */
    struct wire_rule *wire_rules;
    size_t n_wire_rules;
    int catalog_wires;
    char *version; /* anthropic-version; sent on Messages requests */
    int send_cache_key;
    enum responses_system_message system_message;
    int request_cost;
    enum chat_cache_mode cache_mode; /* chat only */
    char *cache_ttl;
    /* The replay before per-model catalog hints, which yield only to a pinned (configured) one. */
    struct chat_reasoning_replay reasoning_replay;
    int reasoning_replay_pinned;
    enum reasoning_requirement reasoning_required;
    char *reasoning_field; /* owns reasoning_replay.field */
    enum chat_reasoning_format reasoning_format;
    struct thinking_setting thinking; /* the def's; providers.<id>.thinking_mode overrides */
    int strict_signatures;
    char **extra_headers; /* "Name: value" templates; {session_id} expands per request */
    json_t *extra_body;
    char **overflow_phrases;      /* NULL-terminated, or NULL */
    struct http_auth_source auth; /* zeroed ops: the api_key authenticates requests */
    enum http_provider_pool_kind pool_kind;
    char *quota_marker_header; /* owned route accounts.quota_header; NULL when unset */
    /* A probe skipped on stale credentials, relaunched after the next authenticated stream. */
    int probe_deferred;
    char *default_model;
    char *default_effort;

    const char *length_hint;    /* borrowed for the provider lifetime */
    const char *const *efforts; /* borrowed, or aliases owned_efforts */
    const char **owned_efforts; /* owned array of borrowed strings; NULL when not narrowed */
    size_t n_efforts;
    http_parse_model_cb parse_model;
};

/* `out` is always set: an unset value is auto, and an unrecognized one is auto with -1. */
static int thinking_setting_parse(const char *value, struct thinking_setting *out)
{
    *out = (struct thinking_setting){.follow_catalog = 1, .mode = ANTHROPIC_THINKING_BUDGET};
    if (!value || !*value || strcasecmp(value, "auto") == 0)
        return 0;
    if (strcasecmp(value, "prefer-adaptive") == 0) {
        out->mode = ANTHROPIC_THINKING_ADAPTIVE;
        return 0;
    }
    int mode = anthropic_thinking_mode_parse(value);
    if (mode < 0)
        return -1;
    *out = (struct thinking_setting){.mode = (enum anthropic_thinking_mode)mode};
    return 0;
}

/* The configured thinking_mode when set and recognized, else the def's. */
static struct thinking_setting effective_thinking(const struct http_provider *provider)
{
    const char *configured = config_scoped_str(provider->config_prefix, "thinking_mode");
    struct thinking_setting setting;
    if (configured && *configured && thinking_setting_parse(configured, &setting) == 0)
        return setting;
    return provider->thinking;
}

static enum anthropic_thinking_mode resolve_thinking_mode(const struct http_provider *provider,
                                                          const char *model, const char *effort)
{
    /* Messages has no "none" effort value: it means no reasoning, which is thinking off. */
    if (effort && strcmp(effort, "none") == 0)
        return ANTHROPIC_THINKING_OFF;
    const char *configured = config_scoped_str(provider->config_prefix, "thinking_mode");
    struct thinking_setting setting;
    if (configured && *configured && thinking_setting_parse(configured, &setting) != 0)
        hax_warn("unknown thinking_mode '%s' (auto/prefer-adaptive/adaptive/budget/off) — "
                 "using default",
                 configured);
    setting = effective_thinking(provider);
    if (!setting.follow_catalog)
        return setting.mode;
    /* Listed effort levels mean the model steers thinking by effort, which Messages spells as
     * adaptive; a settled ladder without them is a budget-only model, which rejects adaptive
     * even when an effort accepted before the metadata landed is still selected. */
    struct effort_set levels;
    if (model_meta_efforts(&provider->base, model, &levels))
        return levels.count > 0 ? ANTHROPIC_THINKING_ADAPTIVE : ANTHROPIC_THINKING_BUDGET;
    /* Unsettled: a selected effort still needs adaptive thinking to be expressed. */
    if (effort && *effort)
        return ANTHROPIC_THINKING_ADAPTIVE;
    return setting.mode;
}

int http_provider_max_tokens(struct provider *base, const char *model)
{
    struct http_provider *provider = (struct http_provider *)base;
    int configured = 0;
    int user_set = 0;
    if (provider->config_prefix) {
        char *key = xasprintf("%s.max_tokens", provider->config_prefix);
        configured = config_int(key);
        user_set = strcmp(config_source(key), "default") != 0;
        free(key);
    }

    long model_limit = model_meta_max_output(base, model);
    if (user_set && configured > 0)
        return model_limit > 0 && configured > model_limit ? (int)model_limit : configured;
    if (model_limit > 0)
        return (int)model_limit;
    return configured > 0 ? configured : MESSAGES_DEFAULT_MAX_TOKENS;
}

/* Owned NULL-terminated headers; free with string_array_free. Credentials come from the auth
 * source when the provider has one, otherwise the auth scheme follows the wire: Bearer for the
 * OpenAI family, x-api-key plus the version header for Messages. Streaming requests add the
 * SSE Accept and the JSON Content-Type. `session_id` fills the extra headers' placeholders and
 * reaches the auth source. */
static char **build_headers(const struct http_provider *provider, const struct wire *wire,
                            int streaming, const char *session_id)
{
    char **extra = provider_headers_expand(provider->extra_headers, session_id);
    if (provider->auth.ops) {
        char **credentials =
            provider->auth.ops->headers(provider->auth.state, session_id, streaming);
        const char *fixed[3];
        size_t n_fixed = 0;
        if (streaming) {
            fixed[n_fixed++] = "Accept: text/event-stream";
            fixed[n_fixed++] = "Content-Type: application/json";
        }
        fixed[n_fixed] = NULL;
        char **fixed_and_extra = string_array_concat(fixed, (const char *const *)extra);
        char **headers = string_array_concat((const char *const *)credentials,
                                             (const char *const *)fixed_and_extra);
        string_array_free(fixed_and_extra);
        string_array_free(credentials);
        string_array_free(extra);
        return headers;
    }

    char *auth = NULL;
    char *version = NULL;
    if (wire == &WIRE_ANTHROPIC_MESSAGES) {
        if (provider->api_key)
            auth = xasprintf("x-api-key: %s", provider->api_key);
        version = xasprintf("anthropic-version: %s", provider->version);
    } else if (provider->api_key) {
        auth = xasprintf("Authorization: Bearer %s", provider->api_key);
    }

    const char *fixed[5];
    size_t n_fixed = 0;
    if (auth)
        fixed[n_fixed++] = auth;
    if (version)
        fixed[n_fixed++] = version;
    if (streaming) {
        fixed[n_fixed++] = "Accept: text/event-stream";
        fixed[n_fixed++] = "Content-Type: application/json";
    }
    fixed[n_fixed] = NULL;

    char **headers = string_array_concat(fixed, (const char *const *)extra);
    string_array_free(extra);
    free(auth);
    free(version);
    return headers;
}

struct http_stream {
    struct http_provider *provider;
    const struct wire *wire; /* resolved for this request's model */
    const char *session_id;  /* the request's affinity id, never NULL */
    struct chat_cache_plan cache;
    union wire_events events;
    long output_cap;    /* the output cap the request carries, or 0 */
    int auth_retried;   /* per-stream guard for the auth source's unauthorized recovery */
    stream_cb callback; /* the caller's; receives errors classified */
    void *callback_user;
};

static char **stream_build_headers(void *ctx)
{
    struct http_stream *stream = ctx;
    return build_headers(stream->provider, stream->wire, 1, stream->session_id);
}

static void stream_parser_init(void *ctx, stream_cb callback, void *callback_user)
{
    struct http_stream *stream = ctx;
    struct wire_events_opts opts = {
        .length_hint = stream->provider->length_hint,
        .cache_write_1h = stream->cache.writes_bill_1h,
    };
    stream->wire->events_init(&stream->events, callback, callback_user, &opts);
}

static int handle_sse_data(const char *event_name, const char *data, void *user)
{
    struct http_stream *stream = user;
    stream->wire->events_feed(&stream->events, event_name, data);
    return 0;
}

static void stream_parser_finalize(void *ctx)
{
    struct http_stream *stream = ctx;
    stream->wire->events_finalize(&stream->events);
}

static void stream_parser_free(void *ctx)
{
    struct http_stream *stream = ctx;
    stream->wire->events_free(&stream->events);
}

static int stream_parser_complete(void *ctx)
{
    struct http_stream *stream = ctx;
    return stream->wire->events_complete(&stream->events);
}

static const struct stream_usage *stream_parser_usage(void *ctx)
{
    struct http_stream *stream = ctx;
    if (!stream->wire->events_usage)
        return NULL;
    return stream->wire->events_usage(&stream->events);
}

/* Rejections from the transport and failures inside the stream both pass here. What the wording
 * means is provider policy, which the wires and the transport do not carry. */
static int classify_stream_error(const struct stream_event *event, void *user)
{
    struct http_stream *stream = user;
    if (event->kind != EV_PROVIDER_ERROR)
        return stream->callback(event, stream->callback_user);

    struct stream_event classified = *event;
    classified.u.error.kind =
        api_error_classify(event->u.error.http_status, event->u.error.code, event->u.error.detail,
                           (const char *const *)stream->provider->overflow_phrases);
    /* Servers report a full window and an output cap with the same stop reason, so only a reply
     * that ended exactly at the cap sent surely stopped at it; one past it shows another cap was
     * enforced. If the window ran out on that same token, the reply would still stop at the cap
     * after shortening. */
    const struct stream_usage *usage = event->u.error.usage;
    if (classified.u.error.kind == API_ERROR_LENGTH_LIMIT && stream->output_cap > 0 && usage &&
        usage->output_tokens == stream->output_cap)
        classified.u.error.kind = API_ERROR_OUTPUT_CAP;
    return stream->callback(&classified, stream->callback_user);
}

/* extra_body overrides the cap hax built; a value of 0 or less sets no cap. */
static long request_output_cap(const struct wire *wire, const json_t *extra_body, long built)
{
    for (const char *const *member = wire->output_cap_members; *member; member++) {
        json_t *value = json_object_get(extra_body, *member);
        if (json_is_integer(value))
            return json_integer_value(value) > 0 ? (long)json_integer_value(value) : 0;
    }
    return built;
}

static int stream_auth_recover(void *ctx, long http_status, http_tick_cb tick, void *tick_user)
{
    struct http_stream *stream = ctx;
    /* 401/403 are authentication failures: the source renews the current credential once
     * (bounded by the per-operation retried guard) and never rotates across an account
     * boundary. Only codex implements recover today. */
    return (http_status == 401 || http_status == 403) && stream->provider->auth.ops->recover &&
           stream->provider->auth.ops->recover(stream->provider->auth.state, &stream->auth_retried,
                                               tick, tick_user);
}

static char *stream_auth_error_message(void *ctx, long http_status, const char *error_body)
{
    struct http_stream *stream = ctx;
    const struct http_auth_ops *ops = stream->provider->auth.ops;
    if (ops->error_message) {
        char *message = ops->error_message(stream->provider->auth.state, http_status, error_body);
        if (message)
            return message;
    }
    if (http_status != 401 || !ops->unauthorized_message)
        return NULL;
    return ops->unauthorized_message(stream->provider->auth.state);
}

/* Eligible credential-quota evidence hands the credential source one chance to rotate before
 * the retry policy spends another attempt on the same credential. A switch (non-zero) resends
 * immediately with rebuilt headers and does not consume an attempt. */
static int stream_auth_failover(void *ctx, const struct http_quota_evidence *evidence,
                                http_tick_cb tick, void *tick_user)
{
    struct http_stream *stream = ctx;
    return stream->provider->auth.ops->failover(stream->provider->auth.state, evidence, tick,
                                                tick_user);
}

/* Credential-pool providers (a source with account hooks) expose the pinned account, an
 * explicit switch to a stored account, and their transient notices through the provider
 * vtable; keyed providers leave every hook NULL. */
static const char *http_provider_account_id(const struct provider *provider)
{
    const struct http_auth_source *auth = http_provider_auth(provider);
    return auth->ops && auth->ops->account_id ? auth->ops->account_id(auth->state) : NULL;
}

static int http_provider_pin_account(struct provider *provider, const char *account_id)
{
    const struct http_auth_source *auth = http_provider_auth(provider);
    return auth->ops && auth->ops->pin_account ? auth->ops->pin_account(auth->state, account_id)
                                               : -1;
}

static char *http_provider_take_notice(struct provider *provider)
{
    const struct http_auth_source *auth = http_provider_auth(provider);
    return auth->ops && auth->ops->take_notice ? auth->ops->take_notice(auth->state) : NULL;
}

static int http_provider_is_hard_pinned(const struct provider *provider)
{
    const struct http_auth_source *auth = http_provider_auth(provider);
    return auth->ops && auth->ops->is_hard_pinned ? auth->ops->is_hard_pinned(auth->state) : 0;
}

static enum provider_preferred_result http_provider_set_preferred_account(struct provider *provider,
                                                                          const char *account_id)
{
    const struct http_auth_source *auth = http_provider_auth(provider);
    return auth->ops && auth->ops->set_preferred ? auth->ops->set_preferred(auth->state, account_id)
                                                 : PROVIDER_PREFERRED_OK;
}

static void http_provider_begin_user_turn(struct provider *provider)
{
    const struct http_auth_source *auth = http_provider_auth(provider);
    if (auth->ops && auth->ops->begin_user_turn)
        auth->ops->begin_user_turn(auth->state);
}

enum route_storage_mode {
    ROUTE_STORAGE_UNSET = 0,
    ROUTE_STORAGE_ENV,
    ROUTE_STORAGE_CRED_STORE,
    ROUTE_STORAGE_INVALID,
};

/* Route accounts.<leaf> overrides global accounts.<leaf> when present; nested JSON leaves and
 * flat dotted keys resolve identically through config_json_node/config_str. Returned pointer is
 * borrowed from the config cache and must not outlive config mutations. */
static const char *route_accounts_raw(const char *prefix, const char *leaf)
{
    char *route_key = xasprintf("%s.accounts.%s", prefix, leaf);
    const char *value = NULL;
    if (config_json_node(route_key) || (config_str(route_key) && *config_str(route_key)))
        value = config_str(route_key);
    free(route_key);
    if (!value) {
        char *global_key = xasprintf("accounts.%s", leaf);
        value = config_str(global_key);
        free(global_key);
    }
    return value;
}

/* Strict provider boolean parse: 1/0 on valid (including JSON bools rendered "1"/"0"),
 * -1 on invalid non-empty text. */
static int parse_strict_bool_local(const char *raw)
{
    if (!raw || !*raw)
        return 0;
    if (strcmp(raw, "1") == 0 || strcasecmp(raw, "true") == 0 || strcasecmp(raw, "yes") == 0 ||
        strcasecmp(raw, "on") == 0)
        return 1;
    if (strcmp(raw, "0") == 0 || strcasecmp(raw, "false") == 0 || strcasecmp(raw, "no") == 0 ||
        strcasecmp(raw, "off") == 0)
        return 0;
    return -1;
}

static int quota_header_name_valid(const char *name)
{
    if (!name || !*name)
        return 0;
    for (const char *p = name; *p; p++) {
        unsigned char ch = (unsigned char)*p;
        if (ch <= 32 || ch == 127 || ch == ':')
            return 0;
    }
    return 1;
}

static enum route_storage_mode resolve_route_storage(const char *prefix)
{
    const char *raw = route_accounts_raw(prefix, "storage");
    if (!raw || !*raw)
        return ROUTE_STORAGE_UNSET;
    if (strcmp(raw, "cred_store") == 0)
        return ROUTE_STORAGE_CRED_STORE;
    if (strcmp(raw, "env") == 0)
        return ROUTE_STORAGE_ENV;
    return ROUTE_STORAGE_INVALID;
}

struct pool_quota_policy {
    int enabled;
    const struct pool_classifier_profile *profile;
    char *quota_header;     /* owned accounts.quota_header, or NULL */
    char *effective_header; /* owned header name for classifier match */
    struct pool_header_marker
        *markers; /* .header borrows quota_header, .value borrows marker_tokens */
    size_t nmarkers;
    char **marker_tokens;
    char **error_codes;
};

static void quota_policy_free(struct pool_quota_policy *policy);
static void resolve_quota_policy(const char *prefix, const char *route_id,
                                 struct pool_quota_policy *policy);
static int quota_policy_match(const struct pool_quota_policy *policy,
                              const struct http_quota_evidence *evidence);

/* Static API-key pool (providers.<id>.api_key_pool_env): pool keys are environment variable
 * NAMES, never secret values. Selection moves via pin/preferred, per-user-turn round-robin, or
 * opt-in credential-quota failover; env values are never modified or deleted. */
struct key_pool {
    char **env_names;
    size_t count;
    size_t current;      /* selected index into env_names, or SIZE_MAX */
    size_t rr_cursor;    /* next index begin_user_turn rotates to */
    int rr_started;      /* first turn serves the initial selection without advancing */
    char *pin_env;       /* owned hard-pinned env var name, or NULL */
    char *preferred_env; /* owned preferred env var name, or NULL */
    enum codex_rotation_strategy strategy;
    int messages_scheme;
    const char *version;      /* borrowed provider->version, for anthropic-version */
    unsigned char *exhausted; /* per-index in-memory quota_exhausted flags (count bytes) */
    struct pool_state st;     /* route_label drives notice and summary prefixes */
    struct pool_quota_policy quota;
};

static const char *key_pool_env_value(const struct key_pool *pool, size_t i)
{
    const char *value = getenv(pool->env_names[i]);
    return value && *value ? value : NULL;
}

static size_t key_pool_index_of(const struct key_pool *pool, const char *env_name)
{
    if (!env_name)
        return SIZE_MAX;
    for (size_t i = 0; i < pool->count; i++)
        if (strcmp(pool->env_names[i], env_name) == 0)
            return i;
    return SIZE_MAX;
}

static size_t key_pool_initial_index(const struct key_pool *pool)
{
    size_t idx = key_pool_index_of(pool, pool->pin_env ? pool->pin_env : pool->preferred_env);
    if (idx != SIZE_MAX && (pool->pin_env || key_pool_env_value(pool, idx)))
        return idx;
    for (size_t i = 0; i < pool->count; i++)
        if (key_pool_env_value(pool, i))
            return i;
    return SIZE_MAX;
}

static char *key_pool_missing_reason(const struct key_pool *pool)
{
    char *list = xstrdup("");
    for (size_t i = 0; i < pool->count; i++) {
        char *next =
            list[0] ? xasprintf("%s, %s", list, pool->env_names[i]) : xstrdup(pool->env_names[i]);
        free(list);
        list = next;
    }
    char *reason = xasprintf("%s not set", list);
    free(list);
    return reason;
}

static int key_pool_prepare(void *auth, int allow_refresh, http_tick_cb tick, void *tick_user)
{
    (void)allow_refresh;
    (void)tick;
    (void)tick_user;
    struct key_pool *pool = auth;
    if (pool->pin_env)
        pool->current = key_pool_index_of(pool, pool->pin_env);
    else if (pool->current == SIZE_MAX || !key_pool_env_value(pool, pool->current))
        pool->current = key_pool_initial_index(pool);
    return pool->current != SIZE_MAX && key_pool_env_value(pool, pool->current) ? 0 : -1;
}

static char **key_pool_headers(const void *auth, const char *session_id, int streaming)
{
    (void)session_id;
    (void)streaming;
    struct key_pool *pool = (struct key_pool *)auth;
    size_t idx = pool->pin_env ? key_pool_index_of(pool, pool->pin_env) : pool->current;
    if (idx == SIZE_MAX || (!pool->pin_env && !key_pool_env_value(pool, idx)))
        idx = key_pool_initial_index(pool);
    const char *key = idx != SIZE_MAX ? key_pool_env_value(pool, idx) : NULL;
    char *auth_header = NULL;
    char *version_header = NULL;
    if (key) {
        trace_register_secret(key);
        auth_header = pool->messages_scheme ? xasprintf("x-api-key: %s", key)
                                            : xasprintf("Authorization: Bearer %s", key);
        if (pool->messages_scheme && pool->version)
            version_header = xasprintf("anthropic-version: %s", pool->version);
    }
    const char *items[3] = {auth_header, version_header, NULL};
    char **headers = string_array_concat(items, NULL);
    free(auth_header);
    free(version_header);
    return headers;
}

static int key_pool_recover(void *auth, int *retried, http_tick_cb tick, void *tick_user)
{
    (void)auth;
    (void)retried;
    (void)tick;
    (void)tick_user;
    return 0;
}

static size_t key_pool_hooks_count(void *ctx)
{
    return ((struct key_pool *)ctx)->count;
}

static int key_pool_hooks_usable(void *ctx, size_t index)
{
    struct key_pool *pool = ctx;
    return index < pool->count && !pool->exhausted[index] &&
           key_pool_env_value(pool, index) != NULL;
}

static void key_pool_hooks_mark_exhausted(void *ctx, size_t index)
{
    struct key_pool *pool = ctx;
    if (index < pool->count)
        pool->exhausted[index] = 1;
}

static const char *key_pool_hooks_label(void *ctx, size_t index)
{
    struct key_pool *pool = ctx;
    return index < pool->count ? pool->env_names[index] : NULL;
}

static char *key_pool_hooks_key(void *ctx, size_t index)
{
    const char *label = key_pool_hooks_label(ctx, index);
    return label ? xstrdup(label) : NULL;
}

static const struct pool_hooks KEY_POOL_POOL_HOOKS = {
    .count = key_pool_hooks_count,
    .is_usable = key_pool_hooks_usable,
    .key_at = key_pool_hooks_key,
    .label_at = key_pool_hooks_label,
    .mark_quota_exhausted = key_pool_hooks_mark_exhausted,
};

static int key_pool_failover(void *auth, const struct http_quota_evidence *evidence,
                             http_tick_cb tick, void *tick_user)
{
    (void)tick;
    (void)tick_user;
    struct key_pool *pool = auth;
    int from_slot = pool->current < pool->count ? (int)pool->current : -1;
    int pool_size = (int)pool->count;
    if (pool->pin_env) {
        event_log_pool_failover(EL_POOL_ENV, EL_FO_HARD_PIN, from_slot, from_slot, pool_size,
                                pool->st.pool_exhausted);
        return 0;
    }
    if (!pool->quota.enabled) {
        event_log_pool_failover(EL_POOL_ENV, EL_FO_QUOTA_DISABLED, from_slot, from_slot, pool_size,
                                pool->st.pool_exhausted);
        return 0;
    }
    if (!quota_policy_match(&pool->quota, evidence)) {
        event_log_pool_failover(EL_POOL_ENV, EL_FO_NOT_MARKER, from_slot, from_slot, pool_size,
                                pool->st.pool_exhausted);
        return 0;
    }

    struct pool_hooks hooks = KEY_POOL_POOL_HOOKS;
    hooks.ctx = pool;
    size_t from = pool->current < pool->count ? pool->current : 0;
    size_t next = pool_quota_failover_step(&pool->st, &hooks, from);
    if (next == SIZE_MAX) {
        event_log_pool_failover(EL_POOL_ENV, EL_FO_EXHAUSTED, from_slot, -1, pool_size,
                                pool->st.pool_exhausted);
        return 0;
    }
    pool->current = next;
    pool->rr_cursor = pool->count ? (next + 1) % pool->count : 0;
    event_log_pool_failover(EL_POOL_ENV, EL_FO_SWITCHED, from_slot, (int)next, pool_size,
                            pool->st.pool_exhausted);
    return 1;
}

static size_t key_pool_pool_size(const void *auth)
{
    return auth ? ((const struct key_pool *)auth)->count : 0;
}

static char *key_pool_take_notice(void *auth)
{
    return pool_state_take_notice(&((struct key_pool *)auth)->st);
}

static char *key_pool_error_message(void *auth, long http_status, const char *error_body)
{
    (void)error_body;
    struct key_pool *pool = auth;
    if (http_status == 429 && pool->st.pool_exhausted)
        return xasprintf("%s: all pool accounts are quota-exhausted or unavailable — retry later "
                         "or run /accounts",
                         pool->st.route_label);
    return NULL;
}

static char *key_pool_unavailable_message(void *auth)
{
    struct key_pool *pool = auth;
    char *reason = key_pool_missing_reason(pool);
    char *message = xasprintf("no API key available for account pool (%s)", reason);
    free(reason);
    return message;
}

static const char *key_pool_account_id(const void *auth)
{
    const struct key_pool *pool = auth;
    return pool->current < pool->count ? pool->env_names[pool->current] : NULL;
}

static int key_pool_pin_account(void *auth, const char *account_id)
{
    struct key_pool *pool = auth;
    pool->st.pool_exhausted = 0;
    if (!account_id) {
        if (pool->pin_env) {
            free(pool->pin_env);
            pool->pin_env = NULL;
            pool->rr_cursor =
                (pool->count && pool->current != SIZE_MAX) ? (pool->current + 1) % pool->count : 0;
            pool->rr_started = 0;
        }
        event_log_pool_pin(EL_POOL_ENV, EL_PIN_OP_UNPIN, EL_PIN_OK,
                           pool->current < pool->count ? (int)pool->current : -1, (int)pool->count,
                           pool->pin_env != NULL);
        return 0;
    }
    size_t idx = key_pool_index_of(pool, account_id);
    if (idx == SIZE_MAX) {
        event_log_pool_pin(EL_POOL_ENV, EL_PIN_OP_PIN, EL_PIN_REJECTED,
                           pool->current < pool->count ? (int)pool->current : -1, (int)pool->count,
                           pool->pin_env != NULL);
        return -1;
    }
    free(pool->pin_env);
    pool->pin_env = xstrdup(account_id);
    pool->current = idx;
    event_log_pool_pin(EL_POOL_ENV, EL_PIN_OP_PIN, EL_PIN_OK, (int)idx, (int)pool->count, 1);
    return 0;
}

static int key_pool_is_hard_pinned(const void *auth)
{
    return ((const struct key_pool *)auth)->pin_env != NULL;
}

static enum provider_preferred_result key_pool_set_preferred(void *auth, const char *account_id)
{
    struct key_pool *pool = auth;
    enum provider_preferred_result rc;
    pool->st.pool_exhausted = 0;
    if (!account_id) {
        free(pool->preferred_env);
        pool->preferred_env = NULL;
        rc = PROVIDER_PREFERRED_OK;
    } else {
        size_t idx = key_pool_index_of(pool, account_id);
        if (idx == SIZE_MAX) {
            rc = PROVIDER_PREFERRED_MISSING;
        } else {
            free(pool->preferred_env);
            pool->preferred_env = xstrdup(account_id);
            if (!pool->pin_env && key_pool_env_value(pool, idx)) {
                pool->current = idx;
                pool->rr_cursor = pool->count ? (idx + 1) % pool->count : 0;
                pool->rr_started = 0;
            }
            rc = PROVIDER_PREFERRED_OK;
        }
    }
    enum event_log_pin_result result =
        rc == PROVIDER_PREFERRED_OK
            ? (account_id == NULL || account_id[0] == '\0' ? EL_PIN_CLEARED : EL_PIN_OK)
        : rc == PROVIDER_PREFERRED_MISSING     ? EL_PIN_MISSING
        : rc == PROVIDER_PREFERRED_UNAVAILABLE ? EL_PIN_UNAVAILABLE
                                               : EL_PIN_REJECTED;
    event_log_pool_pin(EL_POOL_ENV, EL_PIN_OP_PREFERRED, result,
                       pool->current < pool->count ? (int)pool->current : -1, (int)pool->count,
                       pool->pin_env != NULL);
    return rc;
}

static void key_pool_begin_user_turn(void *auth)
{
    struct key_pool *pool = auth;
    int from_slot = pool->current < pool->count ? (int)pool->current : -1;
    pool->st.pool_exhausted = 0;
    if (pool->pin_env) {
        event_log_pool_rotate(EL_POOL_ENV, pool->strategy == CODEX_ROTATION_ROUND_ROBIN,
                              EL_ROT_HARD_PIN, from_slot, from_slot, (int)pool->count,
                              pool->pin_env != NULL);
        return;
    }
    if (pool->count == 0) {
        event_log_pool_rotate(EL_POOL_ENV, pool->strategy == CODEX_ROTATION_ROUND_ROBIN,
                              EL_ROT_EMPTY_POOL, from_slot, from_slot, (int)pool->count,
                              pool->pin_env != NULL);
        return;
    }
    if (pool->strategy != CODEX_ROTATION_ROUND_ROBIN) {
        event_log_pool_rotate(EL_POOL_ENV, pool->strategy == CODEX_ROTATION_ROUND_ROBIN,
                              EL_ROT_NOT_ROUND_ROBIN, from_slot, from_slot, (int)pool->count,
                              pool->pin_env != NULL);
        return;
    }
    if (!pool->rr_started) {
        pool->rr_started = 1;
        if (pool->current == SIZE_MAX || !key_pool_env_value(pool, pool->current))
            pool->current = key_pool_initial_index(pool);
        if (pool->current != SIZE_MAX)
            pool->rr_cursor = (pool->current + 1) % pool->count;
        int to_slot = pool->current < pool->count ? (int)pool->current : -1;
        event_log_pool_rotate(EL_POOL_ENV, pool->strategy == CODEX_ROTATION_ROUND_ROBIN,
                              to_slot != from_slot ? EL_ROT_INITIAL_ROTATED : EL_ROT_INITIAL_HELD,
                              from_slot, to_slot, (int)pool->count, 0);
        return;
    }
    for (size_t step = 0; step < pool->count; step++) {
        size_t idx = (pool->rr_cursor + step) % pool->count;
        if (!pool->exhausted[idx] && key_pool_env_value(pool, idx)) {
            pool->current = idx;
            pool->rr_cursor = (idx + 1) % pool->count;
            break;
        }
    }
    int to_slot = pool->current < pool->count ? (int)pool->current : -1;
    event_log_pool_rotate(EL_POOL_ENV, pool->strategy == CODEX_ROTATION_ROUND_ROBIN,
                          to_slot != from_slot ? EL_ROT_ADVANCED : EL_ROT_NO_USABLE_NEXT, from_slot,
                          to_slot, (int)pool->count, 0);
}

static void key_pool_destroy(void *auth)
{
    struct key_pool *pool = auth;
    if (!pool)
        return;
    for (size_t i = 0; i < pool->count; i++)
        free(pool->env_names[i]);
    free(pool->env_names);
    free(pool->pin_env);
    free(pool->preferred_env);
    free(pool->exhausted);
    pool_state_free(&pool->st);
    quota_policy_free(&pool->quota);
    free(pool);
}

static const struct http_auth_ops KEY_POOL_OPS = {
    .prepare = key_pool_prepare,
    .headers = key_pool_headers,
    .recover = key_pool_recover,
    .failover = key_pool_failover,
    /* A 401 from the endpoint means the selected key was rejected, not unset: leave
     * unauthorized_message NULL so 401s use standard format_api_error formatting. */
    .account_id = key_pool_account_id,
    .pin_account = key_pool_pin_account,
    .take_notice = key_pool_take_notice,
    .pool_size = key_pool_pool_size,
    .is_hard_pinned = key_pool_is_hard_pinned,
    .set_preferred = key_pool_set_preferred,
    .begin_user_turn = key_pool_begin_user_turn,
    .error_message = key_pool_error_message,
    .destroy = key_pool_destroy,
};

/* Split a trimmed comma-separated list of environment variable NAMES (values never read).
 * Returns NULL-terminated owned names via *names_out and count via *count_out. */
static size_t parse_env_name_list(const char *raw, char ***names_out)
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
            names = xrealloc(names, (count + 2) * sizeof(*names));
            char *name = xmalloc((size_t)(end - start) + 1);
            memcpy(name, start, (size_t)(end - start));
            name[end - start] = '\0';
            names[count++] = name;
            names[count] = NULL;
        }
    }
    *names_out = names;
    return count;
}

static int pool_policy_error_codes_present(char *const *codes)
{
    return codes && codes[0] != NULL;
}

static void quota_policy_free(struct pool_quota_policy *policy)
{
    if (!policy)
        return;
    free(policy->quota_header);
    free(policy->effective_header);
    free(policy->markers);
    for (char **p = policy->marker_tokens; p && *p; p++)
        free(*p);
    free(policy->marker_tokens);
    for (char **p = policy->error_codes; p && *p; p++)
        free(*p);
    free(policy->error_codes);
    memset(policy, 0, sizeof(*policy));
}

/* Precedence: a valid named profile governs over custom allow-lists when both are configured.
 * Fail-closed: quota_failover must resolve true and at least one valid source must exist. */
static void resolve_quota_policy(const char *prefix, const char *route_id,
                                 struct pool_quota_policy *policy)
{
    memset(policy, 0, sizeof(*policy));
    const char *failover_raw = route_accounts_raw(prefix, "quota_failover");
    int failover = parse_strict_bool_local(failover_raw);
    if (failover < 0) {
        hax_warn("provider '%s': invalid accounts.quota_failover value '%s' — expected boolean",
                 route_id, failover_raw);
        failover = 0;
    }

    const char *classifier_name = route_accounts_raw(prefix, "classifier");
    int unknown_profile = 0;
    if (classifier_name && *classifier_name) {
        policy->profile = pool_classifier_find(classifier_name);
        if (!policy->profile) {
            hax_warn("provider '%s': unknown accounts.classifier '%s' — quota failover disabled",
                     route_id, classifier_name);
            unknown_profile = 1;
        }
    }

    const char *header_raw = route_accounts_raw(prefix, "quota_header");
    if (header_raw && *header_raw) {
        if (quota_header_name_valid(header_raw)) {
            policy->quota_header = xstrdup(header_raw);
        } else {
            hax_warn("provider '%s': invalid accounts.quota_header name '%s' — ignored", route_id,
                     header_raw);
        }
    }

    policy->nmarkers =
        parse_env_name_list(route_accounts_raw(prefix, "quota_markers"), &policy->marker_tokens);
    policy->markers = xcalloc(policy->nmarkers ? policy->nmarkers : 1, sizeof(*policy->markers));
    for (size_t i = 0; i < policy->nmarkers; i++) {
        policy->markers[i].header = policy->quota_header;
        policy->markers[i].value = policy->marker_tokens[i];
    }

    size_t nerrors =
        parse_env_name_list(route_accounts_raw(prefix, "quota_error_codes"), &policy->error_codes);
    if (nerrors == 0)
        policy->error_codes = NULL;

    int has_source = policy->profile != NULL ||
                     (policy->nmarkers > 0 && policy->quota_header != NULL) ||
                     pool_policy_error_codes_present(policy->error_codes);
    policy->enabled = failover == 1 && !unknown_profile && has_source;
    if (failover == 1 && !unknown_profile && !has_source)
        hax_warn("provider '%s': accounts.quota_failover is true without a valid classifier or "
                 "quota markers/error codes — quota failover disabled",
                 route_id);

    policy->effective_header =
        xstrdup(policy->quota_header &&
                        strcasecmp(policy->quota_header, "x-codex-rate-limit-reached-type") != 0
                    ? policy->quota_header
                    : "x-codex-rate-limit-reached-type");
}

static int quota_policy_match(const struct pool_quota_policy *policy,
                              const struct http_quota_evidence *evidence)
{
    if (!policy->enabled)
        return 0;
    if (policy->profile)
        return pool_classifier_match(policy->profile, policy->effective_header, evidence);
    return pool_allowlist_quota_match(policy->quota_header, policy->markers, policy->nmarkers,
                                      (const char *const *)policy->error_codes, evidence);
}

static struct http_auth_source key_pool_auth_source(const char *prefix, const char *route_id,
                                                    int messages_scheme)
{
    struct http_auth_source source = {0};
    const char *raw = config_scoped_str(prefix, "api_key_pool_env");
    if (!raw || !*raw)
        return source;

    char **names = NULL;
    size_t count = parse_env_name_list(raw, &names);
    if (count == 0)
        return source;

    struct key_pool *pool = xcalloc(1, sizeof(*pool));
    pool->env_names = names;
    pool->count = count;
    pool->current = SIZE_MAX;
    pool->strategy = codex_rotation_strategy_for(prefix);
    pool->messages_scheme = messages_scheme;
    pool->exhausted = xcalloc(count, sizeof(*pool->exhausted));
    pool_state_init(&pool->st, route_id);
    resolve_quota_policy(prefix, route_id, &pool->quota);
    pool->current = key_pool_initial_index(pool);
    pool->rr_cursor = pool->current != SIZE_MAX ? (pool->current + 1) % pool->count : 0;
    source.ops = &KEY_POOL_OPS;
    source.state = pool;
    return source;
}

struct store_pool_row {
    json_t *json;            /* owned reference; never mutated by selection or failover */
    char *key;               /* owned canonical pool key */
    char *label;             /* owned notice label (email else raw id) */
    char *id;                /* owned raw account_id */
    unsigned char exhausted; /* in-memory quota_exhausted mark, never written to cred_store */
};

struct store_pool {
    char *store_key; /* canonical route id used as the cred_store key */
    char *active_id; /* owned active_account_id from last load */
    struct store_pool_row *rows;
    size_t count;
    size_t current; /* serving row index, or SIZE_MAX when none selected */
    int messages_scheme;
    const char *version; /* borrowed provider->version */
    enum codex_rotation_strategy strategy;
    struct pool_state st;
    struct pool_quota_policy quota;
};

static const char *store_row_token(const struct store_pool_row *row)
{
    const char *token = json_string_value(json_object_get(row->json, "access_token"));
    return token && *token ? token : NULL;
}

static int store_row_enabled(const struct store_pool_row *row)
{
    return pool_account_is_enabled_json(row->json);
}

static char *store_row_pool_key(const json_t *item)
{
    const char *id = pool_account_id_json(item);
    if (!id || !*id)
        return NULL;
    char *email = pool_account_email_json(item);
    char *key = pool_key_encode(email ? email : "", id);
    free(email);
    return key;
}

static void store_pool_rows_free(struct store_pool_row *rows, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        json_decref(rows[i].json);
        free(rows[i].key);
        free(rows[i].label);
        free(rows[i].id);
    }
    free(rows);
}

static size_t store_pool_parse_rows(json_t *entry, struct store_pool_row **rows_out,
                                    size_t *count_out, char **active_out)
{
    *rows_out = NULL;
    *count_out = 0;
    *active_out = NULL;
    if (!entry || !json_is_object(entry))
        return 0;

    const char *active = json_string_value(json_object_get(entry, "active_account_id"));
    if (active && *active)
        *active_out = xstrdup(active);

    json_t *accounts = json_object_get(entry, "accounts");
    if (!json_is_array(accounts))
        return 0;

    struct store_pool_row *rows = NULL;
    size_t count = 0;
    size_t index;
    json_t *item;
    json_array_foreach(accounts, index, item)
    {
        if (!json_is_object(item))
            continue;
        char *key = store_row_pool_key(item);
        if (!key)
            continue;
        rows = xrealloc(rows, (count + 1) * sizeof(*rows));
        struct store_pool_row *row = &rows[count++];
        row->json = item;
        json_incref(item);
        row->key = key;
        row->label = pool_account_label_json(item);
        if (!row->label)
            row->label = xstrdup(key);
        row->id = xstrdup(pool_account_id_json(item));
        row->exhausted = 0;
    }
    *rows_out = rows;
    *count_out = count;
    return count;
}

static size_t store_pool_index_in_rows(const struct store_pool_row *rows, size_t count,
                                       const char *key)
{
    if (!key)
        return SIZE_MAX;
    for (size_t i = 0; i < count; i++)
        if (strcmp(rows[i].key, key) == 0)
            return i;
    return SIZE_MAX;
}

static size_t store_pool_index_of_key(const struct store_pool *pool, const char *key)
{
    return store_pool_index_in_rows(pool->rows, pool->count, key);
}

static size_t store_pool_initial_index_rows(const struct store_pool_row *rows, size_t count,
                                            const char *active_id)
{
    if (active_id && *active_id)
        for (size_t i = 0; i < count; i++)
            if (strcmp(rows[i].key, active_id) == 0 && store_row_enabled(&rows[i]) &&
                store_row_token(&rows[i]))
                return i;
    for (size_t i = 0; i < count; i++)
        if (store_row_enabled(&rows[i]) && store_row_token(&rows[i]))
            return i;
    return SIZE_MAX;
}

static size_t store_pool_initial_index(const struct store_pool *pool)
{
    return store_pool_initial_index_rows(pool->rows, pool->count, pool->active_id);
}

static size_t store_hooks_count(void *ctx)
{
    return ((struct store_pool *)ctx)->count;
}

static int store_hooks_usable(void *ctx, size_t index)
{
    struct store_pool *pool = ctx;
    return index < pool->count && !pool->rows[index].exhausted &&
           store_row_enabled(&pool->rows[index]) && store_row_token(&pool->rows[index]) != NULL;
}

static void store_hooks_mark_exhausted(void *ctx, size_t index)
{
    struct store_pool *pool = ctx;
    if (index < pool->count)
        pool->rows[index].exhausted = 1;
}

static size_t store_hooks_default_index(void *ctx)
{
    return store_pool_initial_index(ctx);
}

static char *store_hooks_key_at(void *ctx, size_t index)
{
    struct store_pool *pool = ctx;
    return index < pool->count ? xstrdup(pool->rows[index].key) : NULL;
}

static const char *store_hooks_label_at(void *ctx, size_t index)
{
    struct store_pool *pool = ctx;
    return index < pool->count ? pool->rows[index].label : NULL;
}

static const struct pool_hooks STORE_POOL_HOOKS = {
    .count = store_hooks_count,
    .is_usable = store_hooks_usable,
    .mark_quota_exhausted = store_hooks_mark_exhausted,
    .default_index = store_hooks_default_index,
    .key_at = store_hooks_key_at,
    .label_at = store_hooks_label_at,
};

static char *store_target_key(void *ctx, size_t index)
{
    return store_hooks_key_at(ctx, index);
}

static const char *store_target_label(void *ctx, size_t index)
{
    return store_hooks_label_at(ctx, index);
}

static const char *store_target_id(void *ctx, size_t index)
{
    struct store_pool *pool = ctx;
    return index < pool->count ? pool->rows[index].id : NULL;
}

static int store_target_enabled(void *ctx, size_t index)
{
    struct store_pool *pool = ctx;
    return index < pool->count && store_row_enabled(&pool->rows[index]);
}

static size_t store_target_resolve_enabled(struct store_pool *pool, const char *target)
{
    struct pool_target_source source = {
        .count = pool->count,
        .ctx = pool,
        .key_of = store_target_key,
        .label_of = store_target_label,
        .id_of = store_target_id,
        .is_enabled = store_target_enabled,
    };
    struct pool_target_result result = {0};
    enum pool_target_status status = pool_target_resolve(&source, target, &result);
    size_t idx = (status == POOL_TARGET_OK && result.target_enabled) ? result.index : SIZE_MAX;
    pool_target_result_free(&result);
    return idx;
}

static int store_pool_prepare(void *auth, int allow_refresh, http_tick_cb tick, void *tick_user)
{
    (void)allow_refresh;
    (void)tick;
    (void)tick_user;
    struct store_pool *pool = auth;
    if (pool->st.pin_explicit && pool->st.pin_key) {
        size_t pinned = store_pool_index_of_key(pool, pool->st.pin_key);
        if (pinned != SIZE_MAX && store_row_enabled(&pool->rows[pinned]) &&
            store_row_token(&pool->rows[pinned])) {
            pool->current = pinned;
            pool->st.current = pinned;
            return 0;
        }
        return -1;
    }
    if (pool->current < pool->count && store_row_enabled(&pool->rows[pool->current]) &&
        store_row_token(&pool->rows[pool->current])) {
        pool->st.current = pool->current;
        return 0;
    }
    size_t next = store_pool_initial_index(pool);
    if (next == SIZE_MAX)
        return -1;
    pool->current = next;
    pool->st.current = next;
    return 0;
}

static char **store_pool_headers(const void *auth, const char *session_id, int streaming)
{
    (void)session_id;
    (void)streaming;
    const struct store_pool *pool = auth;
    size_t idx = SIZE_MAX;
    if (pool->st.pin_explicit && pool->st.pin_key) {
        size_t pinned = store_pool_index_of_key(pool, pool->st.pin_key);
        if (pinned != SIZE_MAX && store_row_enabled(&pool->rows[pinned]) &&
            store_row_token(&pool->rows[pinned]))
            idx = pinned;
    }
    if (idx == SIZE_MAX && pool->current < pool->count &&
        store_row_enabled(&pool->rows[pool->current]) &&
        store_row_token(&pool->rows[pool->current]))
        idx = pool->current;
    if (idx == SIZE_MAX)
        idx = store_pool_initial_index(pool);

    const char *token = idx != SIZE_MAX ? store_row_token(&pool->rows[idx]) : NULL;
    if (token)
        trace_register_secret(token);
    char **base_headers = pool_headers_for_token(
        token, NULL, pool->messages_scheme ? POOL_AUTH_X_API_KEY : POOL_AUTH_BEARER);
    char *version_header = (token && pool->messages_scheme && pool->version)
                               ? xasprintf("anthropic-version: %s", pool->version)
                               : NULL;
    const char *items[3] = {base_headers ? base_headers[0] : NULL, version_header, NULL};
    char **headers = string_array_concat(items, NULL);
    free(version_header);
    string_array_free(base_headers);
    return headers;
}

static int store_pool_recover(void *auth, int *retried, http_tick_cb tick, void *tick_user)
{
    (void)auth;
    (void)retried;
    (void)tick;
    (void)tick_user;
    return 0;
}

static int store_pool_failover(void *auth, const struct http_quota_evidence *evidence,
                               http_tick_cb tick, void *tick_user)
{
    (void)tick;
    (void)tick_user;
    struct store_pool *pool = auth;
    int from_slot = pool->current < pool->count ? (int)pool->current : -1;
    int pool_size = (int)pool->count;
    if (pool->st.pin_explicit) {
        event_log_pool_failover(EL_POOL_STORE, EL_FO_HARD_PIN, from_slot, from_slot, pool_size,
                                pool->st.pool_exhausted);
        return 0;
    }
    if (!pool->quota.enabled) {
        event_log_pool_failover(EL_POOL_STORE, EL_FO_QUOTA_DISABLED, from_slot, from_slot,
                                pool_size, pool->st.pool_exhausted);
        return 0;
    }
    if (!quota_policy_match(&pool->quota, evidence)) {
        event_log_pool_failover(EL_POOL_STORE, EL_FO_NOT_MARKER, from_slot, from_slot, pool_size,
                                pool->st.pool_exhausted);
        return 0;
    }

    struct pool_hooks hooks = STORE_POOL_HOOKS;
    hooks.ctx = pool;
    pool->st.current = pool->current;
    size_t from = pool->current < pool->count ? pool->current : 0;
    size_t next = pool_quota_failover_step(&pool->st, &hooks, from);
    if (next == SIZE_MAX) {
        event_log_pool_failover(EL_POOL_STORE, EL_FO_EXHAUSTED, from_slot, -1, pool_size,
                                pool->st.pool_exhausted);
        return 0;
    }
    pool->current = next;
    pool->st.current = next;
    event_log_pool_failover(EL_POOL_STORE, EL_FO_SWITCHED, from_slot, (int)next, pool_size,
                            pool->st.pool_exhausted);
    return 1;
}

static const char *store_pool_account_id(const void *auth)
{
    const struct store_pool *pool = auth;
    return pool->current < pool->count ? pool->rows[pool->current].key : NULL;
}

static int store_pool_pin_account(void *auth, const char *account_id)
{
    struct store_pool *pool = auth;
    pool->st.pool_exhausted = 0;
    if (!account_id || !*account_id) {
        pool->st.current = pool->current;
        struct pool_hooks hooks = STORE_POOL_HOOKS;
        hooks.ctx = pool;
        pool_state_unpin(&pool->st, &hooks, NULL, 1);
        event_log_pool_pin(EL_POOL_STORE, EL_PIN_OP_UNPIN, EL_PIN_OK,
                           pool->current < pool->count ? (int)pool->current : -1, (int)pool->count,
                           pool->st.pin_explicit != 0);
        return 0;
    }
    size_t idx = store_target_resolve_enabled(pool, account_id);
    if (idx == SIZE_MAX) {
        event_log_pool_pin(EL_POOL_STORE, EL_PIN_OP_PIN, EL_PIN_REJECTED,
                           pool->current < pool->count ? (int)pool->current : -1, (int)pool->count,
                           pool->st.pin_explicit != 0);
        return -1;
    }
    pool_state_bind(&pool->st, pool->rows[idx].key, idx, 1);
    pool->current = idx;
    pool->st.rr_hold_once = 1;
    event_log_pool_pin(EL_POOL_STORE, EL_PIN_OP_PIN, EL_PIN_OK,
                       pool->current < pool->count ? (int)pool->current : -1, (int)pool->count,
                       pool->st.pin_explicit != 0);
    return 0;
}

static int store_pool_is_hard_pinned(const void *auth)
{
    return ((const struct store_pool *)auth)->st.pin_explicit != 0;
}

static enum provider_preferred_result store_pool_set_preferred(void *auth, const char *account_id)
{
    struct store_pool *pool = auth;
    enum provider_preferred_result rc;
    pool->st.pool_exhausted = 0;
    pool->st.pin_explicit = 0;
    if (!account_id || !*account_id) {
        rc = PROVIDER_PREFERRED_OK;
    } else {
        size_t idx = store_target_resolve_enabled(pool, account_id);
        if (idx == SIZE_MAX || !store_row_token(&pool->rows[idx])) {
            rc = PROVIDER_PREFERRED_MISSING;
        } else {
            pool_state_bind(&pool->st, pool->rows[idx].key, idx, 0);
            pool->current = idx;
            pool->st.rr_hold_once = 1;
            rc = PROVIDER_PREFERRED_OK;
        }
    }
    enum event_log_pin_result result =
        rc == PROVIDER_PREFERRED_OK
            ? (account_id == NULL || account_id[0] == '\0' ? EL_PIN_CLEARED : EL_PIN_OK)
        : rc == PROVIDER_PREFERRED_MISSING     ? EL_PIN_MISSING
        : rc == PROVIDER_PREFERRED_UNAVAILABLE ? EL_PIN_UNAVAILABLE
                                               : EL_PIN_REJECTED;
    event_log_pool_pin(EL_POOL_STORE, EL_PIN_OP_PREFERRED, result,
                       pool->current < pool->count ? (int)pool->current : -1, (int)pool->count,
                       pool->st.pin_explicit != 0);
    return rc;
}

static void store_pool_begin_user_turn(void *auth)
{
    struct store_pool *pool = auth;
    int from_slot = pool->current < pool->count ? (int)pool->current : -1;
    pool->st.pool_exhausted = 0;
    if (pool->st.pin_explicit) {
        event_log_pool_rotate(EL_POOL_STORE, pool->strategy == CODEX_ROTATION_ROUND_ROBIN,
                              EL_ROT_HARD_PIN, from_slot, from_slot, (int)pool->count,
                              pool->st.pin_explicit != 0);
        return;
    }
    if (pool->count == 0) {
        event_log_pool_rotate(EL_POOL_STORE, pool->strategy == CODEX_ROTATION_ROUND_ROBIN,
                              EL_ROT_EMPTY_POOL, from_slot, from_slot, (int)pool->count,
                              pool->st.pin_explicit != 0);
        return;
    }
    if (pool->strategy != CODEX_ROTATION_ROUND_ROBIN) {
        event_log_pool_rotate(EL_POOL_STORE, pool->strategy == CODEX_ROTATION_ROUND_ROBIN,
                              EL_ROT_NOT_ROUND_ROBIN, from_slot, from_slot, (int)pool->count,
                              pool->st.pin_explicit != 0);
        return;
    }
    int had_hold = pool->st.rr_hold_once != 0;
    struct pool_hooks hooks = STORE_POOL_HOOKS;
    hooks.ctx = pool;
    pool->st.current = pool->current;
    size_t next = pool_rr_turn_step(&pool->st, &hooks);
    if (next != SIZE_MAX) {
        pool->current = next;
        pool->st.current = next;
    }
    int to_slot = pool->current < pool->count ? (int)pool->current : -1;
    enum event_log_rotate_pair pair = had_hold && to_slot == from_slot ? EL_ROT_HOLD_ONCE
                                      : to_slot != from_slot           ? EL_ROT_ADVANCED
                                                                       : EL_ROT_NO_USABLE_NEXT;
    event_log_pool_rotate(EL_POOL_STORE, pool->strategy == CODEX_ROTATION_ROUND_ROBIN, pair,
                          from_slot, to_slot, (int)pool->count, pool->st.pin_explicit != 0);
}

static size_t store_pool_pool_size(const void *auth)
{
    return auth ? ((const struct store_pool *)auth)->count : 0;
}

static char *store_pool_take_notice(void *auth)
{
    return pool_state_take_notice(&((struct store_pool *)auth)->st);
}

static char *store_pool_error_message(void *auth, long http_status, const char *error_body)
{
    (void)error_body;
    struct store_pool *pool = auth;
    if (http_status == 429 && pool->st.pool_exhausted)
        return xasprintf("%s: all pool accounts are quota-exhausted or unavailable — retry later "
                         "or run /accounts",
                         pool->st.route_label);
    return NULL;
}

static char *store_pool_unauthorized_message(void *auth)
{
    struct store_pool *pool = auth;
    if (pool->st.pin_explicit && pool->st.pin_key) {
        size_t pinned = store_pool_index_of_key(pool, pool->st.pin_key);
        if (pinned != SIZE_MAX && store_row_enabled(&pool->rows[pinned]) &&
            store_row_token(&pool->rows[pinned]))
            return NULL;
    } else if (pool->current < pool->count && store_row_enabled(&pool->rows[pool->current]) &&
               store_row_token(&pool->rows[pool->current])) {
        return NULL;
    }
    return xasprintf("%s: no enabled account in pool — check /accounts list", pool->st.route_label);
}

static void store_pool_destroy(void *auth)
{
    struct store_pool *pool = auth;
    if (!pool)
        return;
    store_pool_rows_free(pool->rows, pool->count);
    free(pool->active_id);
    free(pool->store_key);
    pool_state_free(&pool->st);
    quota_policy_free(&pool->quota);
    free(pool);
}

/* Read-only cred_store read distinguishing an absent store/entry (0, *entry_out NULL) from a
 * store read or JSON parse failure (-1). Never takes the writer lock or writes the store. */
static int store_pool_read_entry(const char *store_key, json_t **entry_out)
{
    *entry_out = NULL;
    char *path = cred_store_file_path();
    if (!path)
        return -1;
    char *text = fs_read_file(path, NULL);
    if (!text) {
        int missing = access(path, F_OK) != 0 && errno == ENOENT;
        free(path);
        return missing ? 0 : -1;
    }
    free(path);

    json_t *root = json_loads(text, 0, NULL);
    free(text);
    if (!json_is_object(root)) {
        json_decref(root);
        return -1;
    }
    json_t *entry = json_object_get(root, store_key);
    if (entry)
        json_incref(entry);
    json_decref(root);
    *entry_out = entry;
    return 0;
}

static int store_pool_reload(struct store_pool *pool)
{
    json_t *entry = NULL;
    if (store_pool_read_entry(pool->store_key, &entry) != 0)
        return -1;

    struct store_pool_row *new_rows = NULL;
    size_t new_count = 0;
    char *new_active = NULL;
    store_pool_parse_rows(entry, &new_rows, &new_count, &new_active);
    json_decref(entry);

    for (size_t ni = 0; ni < new_count; ni++) {
        for (size_t oi = 0; oi < pool->count; oi++) {
            if (strcmp(new_rows[ni].key, pool->rows[oi].key) == 0) {
                new_rows[ni].exhausted = pool->rows[oi].exhausted;
                break;
            }
        }
    }

    char *old_serving = pool->current < pool->count ? xstrdup(pool->rows[pool->current].key) : NULL;
    char *old_pin = pool->st.pin_key ? xstrdup(pool->st.pin_key) : NULL;
    int keep_pin = pool->st.pin_explicit;
    size_t new_current = SIZE_MAX;

    if (keep_pin) {
        size_t pin_idx = store_pool_index_in_rows(new_rows, new_count, old_pin);
        if (pin_idx != SIZE_MAX) {
            new_current = pin_idx;
        } else {
            keep_pin = 0;
            pool_state_push_notice(&pool->st,
                                   xasprintf("%s: pinned account %s removed — pin cleared",
                                             pool->st.route_label, old_pin ? old_pin : ""));
        }
    }
    if (!keep_pin) {
        size_t serving_idx = store_pool_index_in_rows(new_rows, new_count, old_serving);
        if (serving_idx != SIZE_MAX && store_row_enabled(&new_rows[serving_idx]) &&
            store_row_token(&new_rows[serving_idx]))
            new_current = serving_idx;
        else
            new_current = store_pool_initial_index_rows(new_rows, new_count, new_active);
    }

    free(old_serving);
    free(old_pin);
    store_pool_rows_free(pool->rows, pool->count);
    free(pool->active_id);

    pool->rows = new_rows;
    pool->count = new_count;
    pool->active_id = new_active;
    pool->current = new_current;
    pool_state_bind(&pool->st, new_current != SIZE_MAX ? pool->rows[new_current].key : NULL,
                    new_current, keep_pin);
    pool->st.rr_hold_once = 1;
    return 0;
}

static const struct http_auth_ops STORE_POOL_OPS = {
    .prepare = store_pool_prepare,
    .headers = store_pool_headers,
    .recover = store_pool_recover,
    .failover = store_pool_failover,
    .pool_size = store_pool_pool_size,
    .unauthorized_message = store_pool_unauthorized_message,
    .account_id = store_pool_account_id,
    .pin_account = store_pool_pin_account,
    .take_notice = store_pool_take_notice,
    .is_hard_pinned = store_pool_is_hard_pinned,
    .set_preferred = store_pool_set_preferred,
    .begin_user_turn = store_pool_begin_user_turn,
    .error_message = store_pool_error_message,
    .destroy = store_pool_destroy,
};

static struct http_auth_source store_pool_auth_source(const char *prefix, const char *store_key,
                                                      int messages_scheme)
{
    struct http_auth_source source = {0};
    struct store_pool *pool = xcalloc(1, sizeof(*pool));
    pool->store_key = xstrdup(store_key);
    pool->messages_scheme = messages_scheme;
    pool->strategy = codex_rotation_strategy_for(prefix);
    pool_state_init(&pool->st, store_key);
    resolve_quota_policy(prefix, store_key, &pool->quota);

    json_t *entry = cred_store_get(store_key);
    store_pool_parse_rows(entry, &pool->rows, &pool->count, &pool->active_id);
    json_decref(entry);
    pool->current = store_pool_initial_index(pool);
    pool_state_bind(&pool->st, pool->current != SIZE_MAX ? pool->rows[pool->current].key : NULL,
                    pool->current, 0);
    pool->st.rr_hold_once = 1;

    source.ops = &STORE_POOL_OPS;
    source.state = pool;
    return source;
}

/* Pool size for the transport failover budget: env key pools report their configured count
 * directly, other auth sources report pool_size when implemented. Saturates at UINT_MAX so
 * size_t-to-unsigned conversion cannot wrap. */
static unsigned stream_failover_budget(const struct http_auth_source *auth)
{
    size_t pool_size = 0;
    if (auth->ops == &KEY_POOL_OPS)
        pool_size = auth->state ? ((const struct key_pool *)auth->state)->count : 0;
    else if (auth->ops->pool_size)
        pool_size = auth->ops->pool_size(auth->state);
    return pool_size > (size_t)UINT_MAX ? UINT_MAX : (unsigned)pool_size;
}

/* The wire `model` speaks: the first matching model_apis rule, else the catalog hint on a
 * catalog-routed provider, else the provider default. NULL means the catalog knows the model
 * needs a protocol hax does not implement; the caller reports it instead of guessing. */
static const struct wire *resolve_model_wire(struct http_provider *provider, const char *model)
{
    for (size_t i = 0; i < provider->n_wire_rules; i++)
        if (fnmatch(provider->wire_rules[i].pattern, model, 0) == 0)
            return provider->wire_rules[i].wire;

    if (provider->catalog_wires) {
        const char *provider_id = provider_stable_id(&provider->base);
        struct catalog_entry entry;
        catalog_lookup(provider_id, provider->catalog_id, model, &entry);
        if (entry.api)
            return wire_find(entry.api);
    }
    return provider->wire;
}

/* Precedence: a pinned setting, the catalog's per-model hint, the def default, then each item's
 * recorded member. The field is borrowed from static storage or the provider.
 *
 * Unless configured otherwise, a hint naming the member also makes it required. Such a model's
 * chat template renders an empty member exactly like a missing one, so the empty member costs
 * nothing, while some of these endpoints reject a tool loop whose messages lack it. */
static struct chat_reasoning_replay
resolve_model_reasoning_replay(const struct http_provider *provider, const char *model)
{
    struct chat_reasoning_replay replay = provider->reasoning_replay;
    struct catalog_entry entry;
    catalog_lookup(provider_stable_id(&provider->base), provider->catalog_id, model, &entry);
    if (!provider->reasoning_replay_pinned) {
        /* A per-model hint against replay cannot waive what the endpoint requires. */
        if (entry.interleaved_field)
            replay = (struct chat_reasoning_replay){.mode = CHAT_REPLAY_FIELD,
                                                    .field = entry.interleaved_field};
        else if (entry.interleaved_declared && provider->reasoning_required != REASONING_REQUIRED)
            replay = (struct chat_reasoning_replay){.mode = CHAT_REPLAY_OFF};
    }
    replay.required =
        provider->reasoning_required == REASONING_REQUIRED ||
        (provider->reasoning_required == REASONING_PER_MODEL && entry.interleaved_field != NULL);
    return replay;
}

/* Whether a request consults metadata before it is sent: wire routing on a catalog-routed
 * provider, cache planning on chat, thinking mode on Messages. A pure Responses provider
 * consults none. */
static int request_reads_metadata(const struct http_provider *provider)
{
    return provider->catalog_wires || provider->n_wire_rules > 0 ||
           provider->wire != &WIRE_OPENAI_RESPONSES;
}

static int http_provider_stream(struct provider *base, const struct context *context,
                                const char *model, stream_cb callback, void *callback_user,
                                http_tick_cb tick, void *tick_user)
{
    struct http_provider *provider = (struct http_provider *)base;
    /* Bounded: a router-autoload probe can take minutes, and the request waits for that model
     * anyway. */
    if (request_reads_metadata(provider))
        model_meta_wait_ms(base, MODEL_META_WAIT_MS, NULL, NULL);
    const struct wire *wire = resolve_model_wire(provider, model);
    if (!wire) {
        char *message = xasprintf("model %s needs a protocol hax does not support", model);
        struct stream_event error = {.kind = EV_PROVIDER_ERROR, .u.error = {.message = message}};
        callback(&error, callback_user);
        free(message);
        return -1;
    }

    /* A pooled request's auth scheme follows the wire resolved for THIS model (e.g. model_apis
     * routing to Anthropic Messages), not the provider's default wire. */
    if (provider->auth.ops == &KEY_POOL_OPS)
        ((struct key_pool *)provider->auth.state)->messages_scheme =
            wire == &WIRE_ANTHROPIC_MESSAGES;
    else if (provider->auth.ops == &STORE_POOL_OPS)
        ((struct store_pool *)provider->auth.state)->messages_scheme =
            wire == &WIRE_ANTHROPIC_MESSAGES;

    if (provider->auth.ops) {
        if (provider->auth.ops->prepare(provider->auth.state, 1, tick, tick_user) != 0) {
            char *message;
            if (provider->auth.ops == &KEY_POOL_OPS)
                message = key_pool_unavailable_message(provider->auth.state);
            else
                message = provider->auth.ops->unauthorized_message
                              ? provider->auth.ops->unauthorized_message(provider->auth.state)
                              : xstrdup("credentials unavailable");
            struct stream_event error = {
                .kind = EV_PROVIDER_ERROR,
                .u.error = {.message = message, .http_status = 401},
            };
            callback(&error, callback_user);
            free(message);
            return -1;
        }
        if (provider->probe_deferred) {
            /* Non-blocking: relaunches the background metadata probe now that prepare had its
             * refresh opportunity. Still-stale credentials just defer it again. */
            provider->probe_deferred = 0;
            model_meta_refresh(base, model);
        }
    }

    struct http_stream stream = {
        .provider = provider,
        .wire = wire,
        .session_id = context->session_id ? context->session_id : provider_process_session_id(),
    };
    struct wire_body_opts opts = {
        .extra_body = provider->extra_body,
        .cache_ttl = provider->cache_ttl,
    };

    if (wire == &WIRE_ANTHROPIC_MESSAGES) {
        /* Messages endpoints cache only at explicit breakpoints, so only a configured off
         * omits them. */
        opts.cache_markers = config_scoped_bool_or(provider->config_prefix, "cache", 1);
        opts.max_tokens = http_provider_max_tokens(base, model);
        opts.thinking_mode = resolve_thinking_mode(provider, model, context->effort);
        opts.thinking_budget = config_scoped_int(provider->config_prefix, "thinking_budget");
        opts.show_reasoning = config_bool("show_reasoning");
        opts.allow_empty_signature = !provider->strict_signatures;
    } else {
        struct catalog_entry rates;
        model_meta_rates(base, model, &rates);
        stream.cache = chat_plan_cache(&rates, provider->cache_mode, provider->cache_ttl);
        opts.cache_markers = stream.cache.send_breakpoints;
        opts.session_cache_key = provider->send_cache_key ? stream.session_id : NULL;
        opts.system_message = provider->system_message;
        opts.reasoning_replay = resolve_model_reasoning_replay(provider, model);
        opts.reasoning_format = provider->reasoning_format;
        opts.request_cost = provider->request_cost;
    }

    stream.output_cap = request_output_cap(wire, provider->extra_body, opts.max_tokens);
    char *body = wire_build_body(wire, context, provider_stable_id(base), model, &opts);
    if (!body)
        return -1;

    char *endpoint =
        wire == provider->wire ? NULL : xasprintf("%s%s", provider->base_url, wire->path);
    struct stream_retry request = {
        .endpoint = endpoint ? endpoint : provider->endpoint,
        .body = body,
        .body_len = strlen(body),
        .ctx = &stream,
        .build_headers = stream_build_headers,
        .parser_init = stream_parser_init,
        .parser_feed = handle_sse_data,
        .parser_finalize = stream_parser_finalize,
        .parser_free = stream_parser_free,
        .parser_complete = stream_parser_complete,
        .parser_usage = stream_parser_usage,
    };
    if (provider->auth.ops) {
        if (provider->auth.ops->recover)
            request.recover = stream_auth_recover;
        if (provider->auth.ops->failover)
            request.failover = stream_auth_failover;
        request.max_failovers = stream_failover_budget(&provider->auth);
        request.error_message = stream_auth_error_message;
        request.quota_marker_header = provider->quota_marker_header;
    }
    stream.callback = callback;
    stream.callback_user = callback_user;
    int result = stream_retry_run(&request, classify_stream_error, &stream, tick, tick_user);
    free(endpoint);
    free(body);
    return result;
}

static void http_provider_destroy(struct provider *base)
{
    struct http_provider *provider = (struct http_provider *)base;
    model_meta_release(base);
    if (provider->auth.ops)
        provider->auth.ops->destroy(provider->auth.state);
    free(provider->default_model);
    free(provider->default_effort);
    for (size_t i = 0; i < provider->n_wire_rules; i++)
        free(provider->wire_rules[i].pattern);
    free(provider->wire_rules);
    free(provider->owned_efforts);
    free(provider->base_url);
    free(provider->api_key);
    free(provider->name);
    free(provider->catalog_id);
    free(provider->endpoint);
    free(provider->config_prefix);
    free(provider->quota_marker_header);
    free(provider->version);
    free(provider->cache_ttl);
    free(provider->reasoning_field);
    string_array_free(provider->extra_headers);
    json_decref(provider->extra_body);
    string_array_free(provider->overflow_phrases);
    free(provider);
}

/* The def's api — a pinned def's own, else config overlaid on the def — names the default
 * request protocol; "catalog" declares per-model routing with Chat Completions covering the
 * models the catalog leaves unmapped. `*api_out` receives the resolved name. NULL after
 * reporting an unsupported value. */
static const struct wire *resolve_wire(const struct provider_def *def, const char *prefix,
                                       const char **api_out)
{
    const char *configured = config_scoped_str(prefix, "api");
    if (configured && !*configured)
        configured = NULL;
    const char *api = def->api ? def->api : "openai-completions";
    if (def->pinned) {
        /* Silently accepting the value would fake a switch the pin just refused. */
        if (configured)
            hax_warn("provider '%s': api is pinned to %s — use model_apis for per-model "
                     "protocols, or a custom provider",
                     def->id, api);
    } else if (configured) {
        api = configured;
    }
    *api_out = api;
    if (strcasecmp(api, "catalog") == 0)
        return &WIRE_OPENAI_CHAT;
    const struct wire *wire = wire_find(api);
    if (!wire)
        hax_err("provider '%s': unsupported api '%s' "
                "(supported: openai-completions, openai-responses, anthropic-messages, catalog)",
                def->id, api);
    return wire;
}

static enum chat_cache_mode resolve_cache_mode(const char *prefix, const char *def_default)
{
    int configured = config_scoped_tristate(prefix, "cache");
    if (configured >= 0)
        return configured ? CHAT_CACHE_ON : CHAT_CACHE_OFF;
    if (def_default && strcasecmp(def_default, "auto") == 0)
        return CHAT_CACHE_AUTO;
    if (def_default && strcasecmp(def_default, "on") == 0)
        return CHAT_CACHE_ON;
    return CHAT_CACHE_OFF;
}

/* An explicit setting pins the replay, so even "off" survives a catalog hint. "auto" and "on"
 * (the default always replays) ask for default resolution; anything else names a member. */
static void resolve_configured_reasoning_replay(struct http_provider *provider, const char *prefix,
                                                const char *def_default)
{
    const char *configured = config_scoped_str(prefix, "reasoning_roundtrip");
    if (configured && (strcmp(configured, "auto") == 0 || strcmp(configured, "on") == 0 ||
                       strcmp(configured, "1") == 0))
        configured = NULL;

    provider->reasoning_replay_pinned = configured != NULL;
    if (configured &&
        (!*configured || strcmp(configured, "off") == 0 || strcmp(configured, "0") == 0)) {
        provider->reasoning_replay = (struct chat_reasoning_replay){.mode = CHAT_REPLAY_OFF};
        return;
    }
    const char *field = configured ? configured : def_default;
    if (!field) {
        provider->reasoning_replay = (struct chat_reasoning_replay){.mode = CHAT_REPLAY_RECORDED};
        return;
    }
    provider->reasoning_field = xstrdup(field);
    provider->reasoning_replay = (struct chat_reasoning_replay){
        .mode = CHAT_REPLAY_FIELD,
        .field = provider->reasoning_field,
    };
}

static enum reasoning_requirement resolve_reasoning_requirement(const char *prefix,
                                                                int def_required)
{
    int configured = config_scoped_tristate(prefix, "reasoning_required");
    if (configured >= 0)
        return configured ? REASONING_REQUIRED : REASONING_OPTIONAL;
    return def_required ? REASONING_REQUIRED : REASONING_PER_MODEL;
}

/* The required member can be sent only under a known name. A message without reasoning records
 * none, so a recorded replay leaves the requirement unmet unless a catalog hint names it. */
static void warn_unmet_reasoning_requirement(const struct http_provider *provider, const char *name)
{
    if (provider->reasoning_required != REASONING_REQUIRED)
        return;
    if (provider->reasoning_replay_pinned && provider->reasoning_replay.mode == CHAT_REPLAY_OFF)
        hax_warn("provider '%s': reasoning_roundtrip is off, so the reasoning the endpoint "
                 "requires is not sent",
                 name);
    else if (provider->reasoning_replay.mode == CHAT_REPLAY_RECORDED && !provider->catalog_id)
        hax_warn("provider '%s': reasoning_required needs the reasoning field's name — set "
                 "reasoning_roundtrip (e.g. reasoning_content) or catalog_id",
                 name);
}

static size_t http_provider_list_efforts(struct provider *base, const char *const **efforts)
{
    struct http_provider *provider = (struct http_provider *)base;
    if (!provider->efforts || provider->n_efforts == 0)
        return 0;
    /* A budget/off pin rules out the efforts that steer adaptive thinking; an unpinned mode
     * upgrades when one is chosen. Only a pure Messages provider hides the ladder: on a mixed
     * one, models routed to other wires still take it. */
    if (provider->wire == &WIRE_ANTHROPIC_MESSAGES && !provider->n_wire_rules &&
        !provider->catalog_wires) {
        struct thinking_setting setting = effective_thinking(provider);
        if (!setting.follow_catalog && setting.mode != ANTHROPIC_THINKING_ADAPTIVE)
            return 0;
    }
    *efforts = provider->efforts;
    return provider->n_efforts;
}

const char *http_provider_base_url(const struct provider *provider)
{
    return ((const struct http_provider *)provider)->base_url;
}

int http_provider_has_api_key(const struct provider *provider)
{
    return ((const struct http_provider *)provider)->api_key != NULL;
}

const char *http_provider_api_key(const struct provider *provider)
{
    return ((const struct http_provider *)provider)->api_key;
}

enum http_provider_pool_kind http_provider_pool_kind(const struct provider *provider)
{
    /* Base provider is embedded first, but non-http adapters are smaller than http_provider. */
    if (!provider || provider->destroy != http_provider_destroy)
        return HTTP_PROVIDER_POOL_NONE;
    return ((const struct http_provider *)provider)->pool_kind;
}

int http_provider_reload_auth(struct provider *provider)
{
    if (!provider)
        return -1;
    if (provider->destroy != http_provider_destroy)
        return 0;
    struct http_provider *hp = (struct http_provider *)provider;
    if (hp->pool_kind == HTTP_PROVIDER_POOL_CODEX) {
        codex_provider_reload_auth(provider);
        return 0;
    }
    if (hp->auth.ops == &STORE_POOL_OPS)
        return store_pool_reload(hp->auth.state);
    return 0;
}

char **http_provider_metadata_headers(const struct provider *provider)
{
    const struct http_provider *hp = (const struct http_provider *)provider;
    return build_headers(hp, hp->metadata_wire, 0, provider_process_session_id());
}

char **http_provider_extra_headers(const struct provider *provider)
{
    const struct http_provider *hp = (const struct http_provider *)provider;
    return provider_headers_expand(hp->extra_headers, provider_process_session_id());
}

http_parse_model_cb http_provider_parse_model(const struct provider *provider)
{
    return ((const struct http_provider *)provider)->parse_model;
}

const struct http_auth_source *http_provider_auth(const struct provider *provider)
{
    return &((const struct http_provider *)provider)->auth;
}

void http_provider_defer_probe(struct provider *provider)
{
    ((struct http_provider *)provider)->probe_deferred = 1;
}

void http_provider_prepare_base_url_availability(const char *base_url, const char *api_key,
                                                 char *const *extra_headers,
                                                 struct provider_availability *out)
{
    out->available = 0;
    out->reason = xstrdup("server not reachable");
    out->url = xasprintf("%s/models", base_url);
    out->timeout_s = 2;
    char *authorization =
        api_key && *api_key ? xasprintf("Authorization: Bearer %s", api_key) : NULL;
    const char *fixed[] = {authorization, NULL};
    out->headers = string_array_concat(fixed, (const char *const *)extra_headers);
    free(authorization);
}

#define PORT_PLACEHOLDER "port"

static int def_base_url_port_templated(const struct provider_def *def)
{
    return def->base_url && placeholder_present(def->base_url, PORT_PLACEHOLDER);
}

/* Expand a "{port}" placeholder in a def's default base_url: providers.<name>.port, else the
 * def's own port. Returns the owned expansion, or NULL when the URL carries no placeholder or
 * no port resolves. */
static char *expand_port_template(const struct provider_def *def)
{
    if (!def_base_url_port_templated(def))
        return NULL;
    /* The typed read parses and bounds-checks a registered setting (llamacpp), falling back to
     * its registered default; the range guard covers unregistered ports, so a malformed value
     * degrades to the def's default instead of a malformed URL. */
    char *key = xasprintf("providers.%s.port", def->id);
    int port = config_int(key);
    free(key);
    if (port < 1 || port > 65535)
        port = def->port;
    if (port < 1)
        return NULL;
    char *port_text = xasprintf("%d", port);
    char *url = placeholder_expand(def->base_url, PORT_PLACEHOLDER, port_text);
    free(port_text);
    return url;
}

/* Resolve the def's endpoint: a pinned def's own base_url; otherwise the configured
 * providers.<id>.base_url verbatim, else the def's default with any "{port}" placeholder
 * expanded. Owned; NULL when nothing resolves. The trailing slash is trimmed so
 * "<base>/models" and "<base><wire path>" never double it. */
static char *def_base_url(const struct provider_def *def)
{
    const char *base = def->base_url;
    char *expanded = NULL;
    if (!def->pinned) {
        char *key = xasprintf("providers.%s.base_url", def->id);
        const char *configured = config_str_nonempty(key);
        free(key);
        if (configured) {
            base = configured;
        } else {
            expanded = expand_port_template(def);
            if (expanded)
                base = expanded;
        }
    }
    char *trimmed = base ? url_trim_trailing_slashes(base) : NULL;
    free(expanded);
    return trimmed;
}

void http_provider_availability(const struct provider_def *def, struct provider_availability *out)
{
    char *base = def_base_url(def);
    if (!base) {
        out->available = 0;
        out->reason = xstrdup(def->unconfigured_reason ? def->unconfigured_reason : "no base_url");
        return;
    }

    char *prefix = xasprintf("providers.%s", def->id);
    if (!def->auth_source) {
        if (resolve_route_storage(prefix) == ROUTE_STORAGE_CRED_STORE) {
            out->available = 1;
            out->reason = NULL;
            free(prefix);
            free(base);
            return;
        }
        char **names = NULL;
        size_t count = parse_env_name_list(config_scoped_str(prefix, "api_key_pool_env"), &names);
        if (count > 0) {
            int any_set = 0;
            for (size_t i = 0; i < count; i++) {
                const char *value = getenv(names[i]);
                if (value && *value)
                    any_set = 1;
            }
            if (any_set) {
                out->available = 1;
            } else {
                struct key_pool tmp = {.env_names = names, .count = count};
                out->available = 0;
                out->reason = key_pool_missing_reason(&tmp);
            }
            for (size_t i = 0; i < count; i++)
                free(names[i]);
            free(names);
            free(prefix);
            free(base);
            return;
        }
    }
    const char *inline_key = config_scoped_str(prefix, "api_key");
    const char *key_env = def->pinned ? def->api_key_env : config_scoped_str(prefix, "api_key_env");
    if (!def->pinned && (!key_env || !*key_env))
        key_env = def->api_key_env;
    if ((inline_key && *inline_key) || key_env) {
        const char *api_key = provider_api_key(prefix, key_env);
        out->available = api_key != NULL;
        if (!out->available) {
            /* Name the exact variable or key to set. */
            out->reason = key_env ? xasprintf("%s not set", key_env)
                                  : xasprintf("providers.%s.api_key not set", def->id);
        }
    } else if (!def->probe) {
        /* Keyless without a probing def: configuration is the whole check, because a generic
         * endpoint may serve only its completion route and no /models. */
        out->available = 1;
    } else {
        char **extra_headers = provider_extra_headers(prefix);
        http_provider_prepare_base_url_availability(base, NULL, extra_headers, out);
        string_array_free(extra_headers);
    }
    free(prefix);
    free(base);
}

/* A declared <prefix>.model_apis block, valid members or not: routing intent makes the provider
 * a mixed-protocol gateway even when every member is invalid. */
static int wire_rules_declared(const char *prefix)
{
    char *key = xasprintf("%s.model_apis", prefix);
    const json_t *node = config_json_node(key);
    free(key);
    return json_is_object(node) && json_object_size((json_t *)node) > 0;
}

/* Parse <prefix>.model_apis — glob patterns mapped to dialect names, first match winning in
 * written order — into owned rules, dropping invalid members with a warning. */
static void resolve_wire_rules(struct http_provider *provider, const char *prefix)
{
    char *key = xasprintf("%s.model_apis", prefix);
    const json_t *node = config_json_node(key);
    if (node && !json_is_object(node))
        hax_warn("%s must be a JSON object of pattern/dialect members — ignoring it", key);
    if (json_is_object(node)) {
        provider->wire_rules =
            xcalloc(json_object_size((json_t *)node), sizeof(*provider->wire_rules));
        const char *pattern;
        json_t *value;
        json_object_foreach((json_t *)node, pattern, value)
        {
            const struct wire *wire = wire_find(json_string_value(value));
            if (!wire) {
                hax_warn("%s: '%s' needs a dialect value (openai-completions, openai-responses, "
                         "anthropic-messages) — ignoring it",
                         key, pattern);
                continue;
            }
            provider->wire_rules[provider->n_wire_rules].pattern = xstrdup(pattern);
            provider->wire_rules[provider->n_wire_rules].wire = wire;
            provider->n_wire_rules++;
        }
    }
    free(key);
}

/* "openai" or "anthropic" to the enum; -1 for anything else (unset, "auto", a typo). */
static int metadata_api_parse(const char *value)
{
    if (value && strcasecmp(value, "openai") == 0)
        return HTTP_METADATA_OPENAI;
    if (value && strcasecmp(value, "anthropic") == 0)
        return HTTP_METADATA_ANTHROPIC;
    return -1;
}

/* The dialect the def's own metadata hooks were written against: its declared metadata_api,
 * else its default wire's family. */
static enum http_metadata_api def_metadata_api(const struct provider_def *def,
                                               const struct wire *wire)
{
    int declared = metadata_api_parse(def->metadata_api);
    if (declared >= 0)
        return (enum http_metadata_api)declared;
    return wire == &WIRE_ANTHROPIC_MESSAGES ? HTTP_METADATA_ANTHROPIC : HTTP_METADATA_OPENAI;
}

/* An unrecognized value falls back like the other tri-state settings rather than failing
 * construction. */
static enum http_metadata_api resolve_metadata_api(const struct provider_def *def,
                                                   const struct wire *wire, const char *prefix)
{
    const char *configured = config_scoped_str(prefix, "metadata_api");
    int parsed = metadata_api_parse(configured);
    if (parsed >= 0)
        return (enum http_metadata_api)parsed;
    if (configured && *configured && strcasecmp(configured, "auto") != 0)
        hax_warn("unknown metadata_api '%s' (openai or anthropic) — using default", configured);
    return def_metadata_api(def, wire);
}

/* A pure Messages provider offers only the efforts its dialect can express. A mixed provider
 * keeps the full ladder for models routed to other wires; per-model metadata narrows the rest. */
static void narrow_messages_efforts(struct http_provider *provider)
{
    if (provider->wire != &WIRE_ANTHROPIC_MESSAGES || provider->n_wire_rules > 0 ||
        provider->catalog_wires || provider->n_efforts == 0)
        return;

    provider->owned_efforts = xcalloc(provider->n_efforts, sizeof(*provider->owned_efforts));
    size_t n_kept = 0;
    for (size_t i = 0; i < provider->n_efforts; i++) {
        /* "none" stays offered: requests express it as thinking off. */
        if (anthropic_effort_expressible(provider->efforts[i]) ||
            strcmp(provider->efforts[i], "none") == 0)
            provider->owned_efforts[n_kept++] = provider->efforts[i];
    }
    provider->efforts = provider->owned_efforts;
    provider->n_efforts = n_kept;
}

/* The def's extra_headers object as "Name: value" templates, or NULL. A malformed literal is a
 * programming error worth a warning, not a construction failure. */
static char **def_extra_headers(const struct provider_def *def)
{
    if (!def->extra_headers)
        return NULL;
    json_t *object = json_loads(def->extra_headers, 0, NULL);
    if (!object) {
        hax_warn("provider '%s': default extra_headers is not valid JSON — ignoring it", def->id);
        return NULL;
    }
    char *label = xasprintf("provider '%s' default extra_headers", def->id);
    char **headers = provider_headers_from_object(object, label);
    free(label);
    json_decref(object);
    return headers;
}

static const char *resolve_display_name(const struct provider_def *def, const char *prefix)
{
    const char *configured = config_scoped_str(prefix, "display_name");
    if (configured && *configured)
        return configured;
    return def->display_name ? def->display_name : def->id;
}

struct provider *http_provider_new(const struct provider_def *def)
{
    const char *name = def->id;
    char *prefix = xasprintf("providers.%s", name);
    const char *api = NULL;
    const struct wire *wire = resolve_wire(def, prefix, &api);
    if (!wire) {
        free(prefix);
        return NULL;
    }
    enum http_metadata_api metadata_api = resolve_metadata_api(def, wire, prefix);
    /* model_apis or api "catalog" declares a mixed-protocol gateway: catalog hints route models,
     * and every dialect's fields are live for the warn pass below. */
    int routes_wires = strcasecmp(api, "catalog") == 0 || wire_rules_declared(prefix);

    /* The Anthropic metadata dialect consumes `version` for its /models headers even when no
     * request wire would. */
    static const char *const METADATA_FIELDS[] = {"version", NULL};
    /* A pinned def's api is fixed (resolve_wire warns when config sets it); an unpinned def's
     * wire already reflects config. Key fields are consumed only when a static key
     * authenticates the provider; the port only when the def's base_url is port-templated. */
    unsigned classes = wire == &WIRE_ANTHROPIC_MESSAGES ? PROVIDER_FIELD_ANTHROPIC
                       : wire == &WIRE_OPENAI_RESPONSES ? PROVIDER_FIELD_OPENAI_RESPONSES
                                                        : PROVIDER_FIELD_OPENAI_CHAT;
    if (routes_wires)
        classes |= PROVIDER_FIELD_OPENAI | PROVIDER_FIELD_ANTHROPIC;
    if (!def->auth_source)
        classes |= PROVIDER_FIELD_KEYED | (def->pinned ? 0 : PROVIDER_FIELD_UNPINNED);
    if (def_base_url_port_templated(def))
        classes |= PROVIDER_FIELD_PORT_TEMPLATED;
    provider_warn_unused_fields(name, wire->id, classes,
                                metadata_api == HTTP_METADATA_ANTHROPIC ? METADATA_FIELDS : NULL);

    const char *configured_base = config_scoped_str(prefix, "base_url");
    /* Silently accepting the key would fake a redirect the pin just refused. */
    if (def->pinned && configured_base && *configured_base)
        hax_warn("provider '%s': base_url is pinned to %s — use a custom provider for "
                 "another endpoint",
                 name, def->base_url);
    char *base_url = def_base_url(def);
    if (!base_url) {
        char *key = xasprintf("%s.base_url", prefix);
        const struct config_setting *setting = config_setting_find(key);
        if (setting && setting->env_var)
            hax_err("provider '%s': no base_url (set %s, or %s in config.json)", name,
                    setting->env_var, key);
        else
            hax_err("provider '%s': no base_url (set %s in config.json)", name, key);
        free(key);
        free(prefix);
        return NULL;
    }

    int model_discovered = 0;
    if (def->discover && def->discover(base_url, &model_discovered) != 0) {
        free(base_url);
        free(prefix);
        return NULL;
    }

    /* Credentials must exist before anything else is built: a logged-out provider fails
     * construction with the hook's diagnostics, like a missing base_url. */
    struct http_auth_source auth = {0};
    if (def->auth_source && def->auth_source(def, &auth) != 0) {
        free(base_url);
        free(prefix);
        return NULL;
    }

    struct http_provider *provider = xcalloc(1, sizeof(*provider));
    provider->base_url = base_url;
    provider->config_prefix = prefix;
    provider->auth = auth;
    if (!provider->auth.ops) {
        const char *api_key_env =
            def->pinned ? def->api_key_env : config_scoped_str(prefix, "api_key_env");
        if (!def->pinned && (!api_key_env || !*api_key_env))
            api_key_env = def->api_key_env;
        const char *api_key = provider_api_key(prefix, api_key_env);
        provider->api_key = api_key ? xstrdup(api_key) : NULL;
    }
    provider->name = xstrdup(resolve_display_name(def, prefix));
    const char *catalog_id = provider_catalog_id(def);
    provider->catalog_id = catalog_id ? xstrdup(catalog_id) : NULL;
    provider->wire = wire;
    provider->endpoint = xasprintf("%s%s", provider->base_url, provider->wire->path);
    /* On the OpenAI side any OpenAI-family wire carries the same Bearer scheme; only a Messages
     * default wire paired with OpenAI-shaped metadata needs the explicit Chat stand-in. */
    if (metadata_api == HTTP_METADATA_ANTHROPIC)
        provider->metadata_wire = &WIRE_ANTHROPIC_MESSAGES;
    else if (provider->wire == &WIRE_ANTHROPIC_MESSAGES)
        provider->metadata_wire = &WIRE_OPENAI_CHAT;
    else
        provider->metadata_wire = provider->wire;
    resolve_wire_rules(provider, prefix);
    provider->catalog_wires = routes_wires;
    /* Catalog routing with no rules, no catalog identity, and no configured api hint would
     * silently send every model to the default wire. */
    if (provider->catalog_wires && !provider->catalog_id && provider->n_wire_rules == 0 &&
        !catalog_config_routes_models(name))
        hax_warn("provider '%s': models route by catalog metadata, but catalog_id is not set",
                 provider->name);
    /* Resolved regardless of the default wire: per-model rules can route to Messages. */
    const char *version = config_scoped_str(prefix, "version");
    provider->version = xstrdup(version && *version ? version : MESSAGES_DEFAULT_VERSION);
    if (def->auth_source == codex_auth_source)
        provider->pool_kind = HTTP_PROVIDER_POOL_CODEX;
    if (!provider->auth.ops && !def->auth_source) {
        enum route_storage_mode storage = resolve_route_storage(prefix);
        struct http_auth_source pool_auth = {0};
        if (storage == ROUTE_STORAGE_CRED_STORE) {
            pool_auth = store_pool_auth_source(prefix, provider_canonical_id(name),
                                               wire == &WIRE_ANTHROPIC_MESSAGES);
            if (pool_auth.ops) {
                ((struct store_pool *)pool_auth.state)->version = provider->version;
                provider->pool_kind = HTTP_PROVIDER_POOL_STORE;
            }
        } else if (storage == ROUTE_STORAGE_INVALID) {
            hax_warn(
                "provider '%s': invalid accounts.storage value '%s' — no account pool attached",
                name, route_accounts_raw(prefix, "storage"));
        } else {
            pool_auth = key_pool_auth_source(prefix, name, wire == &WIRE_ANTHROPIC_MESSAGES);
            if (pool_auth.ops)
                provider->pool_kind = HTTP_PROVIDER_POOL_ENV;
        }
        if (pool_auth.ops) {
            provider->auth = pool_auth;
            if (provider->pool_kind == HTTP_PROVIDER_POOL_ENV)
                ((struct key_pool *)pool_auth.state)->version = provider->version;
            const char *marker_header = route_accounts_raw(prefix, "quota_header");
            if (marker_header && *marker_header && quota_header_name_valid(marker_header))
                provider->quota_marker_header = xstrdup(marker_header);
        }
    }

    provider->send_cache_key = config_scoped_bool_or(prefix, "send_cache_key", def->send_cache_key);
    provider->system_message = responses_system_message_parse(
        config_scoped_str(prefix, "system_message"),
        responses_system_message_parse(def->system_message, RESPONSES_SYSTEM_INSTRUCTIONS));
    provider->request_cost = config_scoped_bool_or(prefix, "request_cost", def->request_cost);
    provider->cache_mode = resolve_cache_mode(prefix, def->cache);
    provider->cache_ttl = xstrdup(provider_cache_ttl(prefix));
    resolve_configured_reasoning_replay(provider, prefix, def->reasoning_roundtrip);
    provider->reasoning_required = resolve_reasoning_requirement(prefix, def->reasoning_required);
    warn_unmet_reasoning_requirement(provider, name);
    provider->reasoning_format = chat_reasoning_format_parse(
        config_scoped_str(prefix, "reasoning_format"),
        chat_reasoning_format_parse(def->reasoning_format, CHAT_REASONING_FLAT));
    thinking_setting_parse(def->thinking_mode, &provider->thinking);
    provider->strict_signatures = def->strict_signatures;
    /* The user's headers replace same-named def defaults, as extra_body members do. */
    char **def_headers = def_extra_headers(def);
    char **config_headers = provider_extra_header_templates(prefix);
    provider->extra_headers = provider_headers_merge(def_headers, config_headers);
    string_array_free(config_headers);
    string_array_free(def_headers);
    provider->extra_body = provider_extra_body(prefix);
    if (def->extra_body) {
        /* The user's members merge over the def's, so config can override endpoint defaults. */
        json_t *merged = json_loads(def->extra_body, 0, NULL);
        if (merged) {
            if (provider->extra_body)
                json_object_update_recursive(merged, provider->extra_body);
            json_decref(provider->extra_body);
            provider->extra_body = merged;
        }
    }
    provider->overflow_phrases = provider_overflow_phrases(prefix);

    provider->length_hint = def->length_hint;
    /* Efforts are advisory offers narrowed by per-model metadata, so they default on; defs opt
     * out backends with no categorical effort. */
    if (!def->no_efforts) {
        provider->efforts = EFFORT_LADDER;
        provider->n_efforts = EFFORT_LADDER_N;
    }
    narrow_messages_efforts(provider);
    provider->parse_model = def->parse_model;

    if (def->load_defaults)
        def->load_defaults(&provider->default_model, &provider->default_effort);
    provider->base.default_model = provider->default_model;
    provider->base.default_effort = provider->default_effort;

    provider->base.id = name;
    provider->base.model_discovered = model_discovered;
    provider->base.name = provider->name;
    provider->base.catalog_id = provider->catalog_id;
    provider->base.stream = http_provider_stream;
    if (metadata_api == HTTP_METADATA_ANTHROPIC) {
        provider->base.list_models = anthropic_list_models;
        provider->base.probe_model = anthropic_probe_model;
    } else {
        provider->base.list_models = openai_list_models;
        provider->base.probe_model = openai_probe_model;
    }
    /* Like parse_model (which only the def's own listing consults), the probe and listing hooks
     * refine the def's metadata dialect: a configured metadata_api that moves the provider to
     * another dialect must keep that dialect's requests, not a mixed pairing. */
    if (metadata_api == def_metadata_api(def, wire)) {
        if (def->probe_model)
            provider->base.probe_model = def->probe_model;
        if (def->list_models)
            provider->base.list_models = def->list_models;
    }
    if (def->query_usage)
        provider->base.query_usage = def->query_usage;
    if (def->model_label)
        provider->base.model_label = def->model_label;
    provider->base.list_efforts = http_provider_list_efforts;
    provider->base.destroy = http_provider_destroy;
    if (provider->auth.ops) {
        if (provider->auth.ops->account_id)
            provider->base.account_id = http_provider_account_id;
        if (provider->auth.ops->pin_account)
            provider->base.pin_account = http_provider_pin_account;
        if (provider->auth.ops->take_notice)
            provider->base.take_notice = http_provider_take_notice;
        if (provider->auth.ops->is_hard_pinned)
            provider->base.is_hard_pinned = http_provider_is_hard_pinned;
        if (provider->auth.ops->set_preferred)
            provider->base.set_preferred_account = http_provider_set_preferred_account;
        if (provider->auth.ops->begin_user_turn)
            provider->base.begin_user_turn = http_provider_begin_user_turn;
    }
    return &provider->base;
}
