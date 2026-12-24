/* SPDX-License-Identifier: MIT */
#include "providers/codex_auth.h"

#include <jansson.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "cred_store.h"
#include "diag.h"
#include "provider.h"
#include "xalloc.h"
#include "providers/codex_accounts.h"
#include "providers/codex_login.h"
#include "providers/http_provider.h"
#include "providers/registry.h"
#include "system/fs.h"
#include "system/path.h"
#include "text/base64.h"
#include "transport/http.h"

#define CODEX_CLI_AUTH_PATH "~/.codex/auth.json"

static enum codex_auth_status load_codex_cli(struct codex_auth *auth, char **detail);

json_t *codex_jwt_payload(const char *jwt)
{
    if (!jwt || !*jwt)
        return NULL;

    const char *payload_start = strchr(jwt, '.');
    if (!payload_start)
        return NULL;
    payload_start++;

    const char *payload_end = strchr(payload_start, '.');
    if (!payload_end)
        return NULL;

    unsigned char *payload =
        base64url_decode(payload_start, (size_t)(payload_end - payload_start), NULL);
    if (!payload)
        return NULL;

    json_t *root = json_loads((char *)payload, 0, NULL);
    free(payload);
    return root;
}

char *codex_jwt_email(const char *jwt)
{
    json_t *payload = codex_jwt_payload(jwt);
    if (!payload)
        return NULL;

    const char *email = json_string_value(json_object_get(payload, "email"));
    if (!email || !*email) {
        json_t *profile = json_object_get(payload, "https://api.openai.com/profile");
        email = json_string_value(json_object_get(profile, "email"));
    }

    char *result = email && *email ? xstrdup(email) : NULL;
    json_decref(payload);
    return result;
}

long codex_jwt_exp(const char *jwt)
{
    json_t *payload = codex_jwt_payload(jwt);
    if (!payload)
        return 0;

    json_t *exp = json_object_get(payload, "exp");
    long result = json_is_number(exp) ? (long)json_number_value(exp) : 0;
    json_decref(payload);
    return result > 0 ? result : 0;
}

char *codex_jwt_account_id(const char *jwt)
{
    json_t *payload = codex_jwt_payload(jwt);
    if (!payload)
        return NULL;

    json_t *auth_claim = json_object_get(payload, "https://api.openai.com/auth");
    const char *account_id = json_string_value(json_object_get(auth_claim, "chatgpt_account_id"));
    char *result = account_id && *account_id ? xstrdup(account_id) : NULL;
    json_decref(payload);
    return result;
}

enum codex_auth_status codex_auth_from_json(const json_t *root, struct codex_auth *auth)
{
    memset(auth, 0, sizeof(*auth));

    json_t *tokens = json_object_get(root, "tokens");
    const char *access_token = json_string_value(json_object_get(tokens, "access_token"));
    const char *account_id = json_string_value(json_object_get(tokens, "account_id"));
    if (!access_token || !*access_token || !account_id || !*account_id)
        return CODEX_AUTH_NO_TOKENS;

    auth->access_token = xstrdup(access_token);
    auth->account_id = xstrdup(account_id);
    auth->email = codex_jwt_email(json_string_value(json_object_get(tokens, "id_token")));
    auth->source = CODEX_AUTH_SOURCE_CODEX_CLI;
    return CODEX_AUTH_OK;
}

static enum codex_auth_status cred_to_auth(const struct codex_account_cred *cred,
                                           struct codex_auth *auth)
{
    memset(auth, 0, sizeof(*auth));
    auth->access_token = xstrdup(cred->access_token);
    auth->refresh_token = xstrdup(cred->refresh_token);
    auth->account_id = xstrdup(cred->account_id);
    auth->email = cred->email ? xstrdup(cred->email) : NULL;
    auth->source = CODEX_AUTH_SOURCE_HAX;
    return CODEX_AUTH_OK;
}

enum codex_auth_status codex_auth_from_store_entry(const json_t *entry, struct codex_auth *auth)
{
    memset(auth, 0, sizeof(*auth));
    if (!entry)
        return CODEX_AUTH_NO_TOKENS;

    /* A pool entry selects its active account; a legacy entry is itself the credential. */
    if (json_is_array(json_object_get(entry, "accounts"))) {
        struct codex_account_pool pool;
        if (codex_account_pool_from_entry(entry, &pool) != 0)
            return CODEX_AUTH_NO_TOKENS;
        enum codex_auth_status status = cred_to_auth(&pool.accounts[pool.active], auth);
        codex_account_pool_free(&pool);
        return status;
    }

    const char *access_token = json_string_value(json_object_get(entry, "access_token"));
    const char *refresh_token = json_string_value(json_object_get(entry, "refresh_token"));
    const char *account_id = json_string_value(json_object_get(entry, "account_id"));
    if (!access_token || !*access_token || !refresh_token || !*refresh_token || !account_id ||
        !*account_id)
        return CODEX_AUTH_NO_TOKENS;

    auth->access_token = xstrdup(access_token);
    auth->refresh_token = xstrdup(refresh_token);
    auth->account_id = xstrdup(account_id);
    auth->email = codex_jwt_email(json_string_value(json_object_get(entry, "id_token")));
    auth->source = CODEX_AUTH_SOURCE_HAX;
    return CODEX_AUTH_OK;
}

enum codex_auth_status codex_auth_load_account(struct codex_auth *auth, const char *account_id,
                                               char **detail)
{
    memset(auth, 0, sizeof(*auth));
    if (detail)
        *detail = NULL;

    json_t *entry = cred_store_get("codex");
    if (entry) {
        enum codex_auth_status status;
        if (account_id) {
            /* A named account comes only from the pool; the CLI fallback is a different
             * provider-side login and must not satisfy a pin. */
            json_t *account = codex_accounts_entry_find(entry, account_id);
            status = account ? codex_auth_from_store_entry(account, auth) : CODEX_AUTH_NO_TOKENS;
        } else {
            status = codex_auth_from_store_entry(entry, auth);
        }
        json_decref(entry);
        if (status == CODEX_AUTH_OK)
            return status;
    }

    return account_id ? CODEX_AUTH_NO_TOKENS : load_codex_cli(auth, detail);
}

static enum codex_auth_status load_codex_cli(struct codex_auth *auth, char **detail)
{
    char *path = path_expand_home(CODEX_CLI_AUTH_PATH);
    char *contents = fs_read_file(path, NULL);
    if (!contents) {
        if (detail)
            *detail = path;
        else
            free(path);
        return CODEX_AUTH_NO_FILE;
    }
    free(path);

    json_error_t error;
    json_t *root = json_loads(contents, 0, &error);
    free(contents);
    if (!root) {
        if (detail)
            *detail = xstrdup(error.text);
        return CODEX_AUTH_BAD_JSON;
    }

    enum codex_auth_status status = codex_auth_from_json(root, auth);
    json_decref(root);
    return status;
}

enum codex_auth_status codex_auth_load(struct codex_auth *auth, char **detail)
{
    return codex_auth_load_account(auth, NULL, detail);
}

static int same_string(const char *a, const char *b)
{
    return a == b || (a && b && strcmp(a, b) == 0);
}

int codex_auth_equal(const struct codex_auth *a, const struct codex_auth *b)
{
    return same_string(a->access_token, b->access_token) &&
           same_string(a->account_id, b->account_id);
}

int codex_auth_same_account(const struct codex_auth *a, const struct codex_auth *b)
{
    return same_string(a->account_id, b->account_id);
}

const char *codex_auth_status_reason(enum codex_auth_status status)
{
    switch (status) {
    case CODEX_AUTH_OK:
        return NULL;
    case CODEX_AUTH_BAD_JSON:
        return "auth.json not valid JSON";
    case CODEX_AUTH_NO_FILE:
    case CODEX_AUTH_NO_TOKENS:
        return "not logged in (use /login)";
    }
    return "not logged in (use /login)";
}

void codex_auth_release(struct codex_auth *auth)
{
    free(auth->access_token);
    free(auth->account_id);
    free(auth->email);
    free(auth->refresh_token);
    memset(auth, 0, sizeof(*auth));
}

/* Only the codex CLI can refresh a borrowed token; hax re-reads auth.json on the next request. */
#define CODEX_TOKEN_EXPIRED_CLI    "codex CLI token expired — rerun `codex`, or use /login"
#define CODEX_TOKEN_EXPIRED_HAX    "codex login expired — run /login again"
#define CODEX_TOKEN_REFRESH_FAILED "could not refresh the codex login — retry, or run /login"
/* The live auth was cleared by /logout and no fallback credentials have appeared since. */
#define CODEX_NOT_LOGGED_IN "codex is not logged in — run /login"
#define CODEX_ACCOUNT_CHANGED                                                                      \
    "the codex login belongs to a different account — run /login or /provider to switch"
#define CODEX_POOL_QUOTA_EXHAUSTED                                                                 \
    "codex: all pool accounts are quota-exhausted or unavailable — retry later or run /accounts"

enum codex_quota_verdict codex_classify_quota(const struct http_quota_evidence *evidence)
{
    if (!evidence || evidence->status != 429 || evidence->died_midstream ||
        !evidence->rate_limit_marker)
        return CODEX_QUOTA_NOT_ELIGIBLE;
    if (strcmp(evidence->rate_limit_marker, "workspace_owner_usage_limit_reached") == 0 ||
        strcmp(evidence->rate_limit_marker, "workspace_member_usage_limit_reached") == 0)
        return CODEX_QUOTA_CREDENTIAL_ELIGIBLE;
    return CODEX_QUOTA_NOT_ELIGIBLE;
}

int codex_route_quota_failover_enabled(const char *route_provider_id)
{
    return route_provider_id && strcmp(route_provider_id, "codex") == 0;
}

static void sync_pool_cred(struct codex_auth_session *session);

struct rotation_notice_node {
    char *text;
    struct rotation_notice_node *next;
};

struct codex_auth_session {
    struct codex_auth auth;
    /* In-memory view of the stored account pool, loaded on demand and kept current when the
     * session's own refresh rotates a token. Index SIZE_MAX means the live credential does not
     * come from the pool (e.g. the codex CLI fallback). */
    struct codex_account_pool pool;
    size_t current_account;
    /* FIFO of owned user-facing switch and fallback notices; popped one at a time by
     * codex_auth_session_take_rotation_notice(). */
    struct rotation_notice_node *notices_head;
    struct rotation_notice_node *notices_tail;
    /* Set when a request with borrowed credentials is rejected as unauthenticated, so the next one
     * re-reads the codex CLI's auth.json and picks up a token it refreshed meanwhile. hax-owned
     * credentials refresh through codex_login_ensure_fresh instead. */
    int auth_stale;
    /* The last forced recovery failed transiently, so its 401 advises a retry, not /login. */
    int refresh_transient;
    /* Local pool key of the session's binding (D4): `account_id` returns this while `auth` and
     * `pool.active` may move across failover. Never rewritten by failover. */
    char *account_pin;
    /* Set only by an explicit hard pin (/accounts pin): blocks quota failover and RR. A resumed
     * preferred binding sets account_pin with pin_explicit = 0. */
    int pin_explicit;
    /* Reloading found credentials for a different account, so requests report that instead of
     * "not logged in". */
    int account_blocked;
    /* Set when an eligible quota 429 finds no untried pool account left this pass. */
    int pool_exhausted;
    /* Round-robin serves the initial/preferred credential on the first user turn and advances
     * on each subsequent turn. */
    int rr_hold_once;
    char *config_prefix;      /* "providers.<id>" for route-scoped accounts.strategy */
    int route_quota_failover; /* static marker-map lookup for this exact route provider id */
};

/* Load the account pool backing a credential source. Without a stored entry there is no pool to
 * rotate through; the CLI's single login then stands in as a one-account pool. */
static int load_session_pool(struct codex_auth_session *session)
{
    codex_account_pool_free(&session->pool);
    json_t *entry = cred_store_get("codex");
    int loaded = entry && codex_account_pool_from_entry(entry, &session->pool) == 0;
    json_decref(entry);
    if (!loaded && session->auth.source == CODEX_AUTH_SOURCE_CODEX_CLI &&
        session->auth.account_id) {
        session->pool.accounts = xcalloc(1, sizeof(*session->pool.accounts));
        session->pool.accounts[0].account_id = xstrdup(session->auth.account_id);
        session->pool.accounts[0].access_token = xstrdup(session->auth.access_token);
        session->pool.accounts[0].refresh_token =
            session->auth.refresh_token ? xstrdup(session->auth.refresh_token) : NULL;
        session->pool.accounts[0].email = session->auth.email ? xstrdup(session->auth.email) : NULL;
        session->pool.count = 1;
        session->pool.active = 0;
        loaded = 1;
    }
    session->current_account = SIZE_MAX;
    return loaded;
}

static size_t pool_index_of(const struct codex_auth_session *session, const char *account_id)
{
    return codex_account_pool_index(&session->pool, account_id);
}

/* Point the session at the pool account holding the current credentials. */
static char *auth_pool_key(const struct codex_auth *auth)
{
    return codex_account_pool_key(auth->email, auth->account_id);
}

static void sync_current_account(struct codex_auth_session *session)
{
    char *key = auth_pool_key(&session->auth);
    session->current_account = codex_account_pool_index(&session->pool, key);
    free(key);
}

static size_t pool_next_usable(const struct codex_auth_session *session, size_t from)
{
    if (session->pool.count < 2)
        return SIZE_MAX;
    for (size_t step = 1; step < session->pool.count; step++) {
        size_t index = (from + step) % session->pool.count;
        if (!session->pool.accounts[index].disabled &&
            !session->pool.accounts[index].quota_exhausted)
            return index;
    }
    return SIZE_MAX;
}

static size_t pool_first_usable_from(const struct codex_auth_session *session, size_t start)
{
    if (session->pool.count == 0)
        return SIZE_MAX;
    if (start >= session->pool.count)
        start = 0;
    for (size_t step = 0; step < session->pool.count; step++) {
        size_t index = (start + step) % session->pool.count;
        if (!session->pool.accounts[index].disabled &&
            !session->pool.accounts[index].quota_exhausted)
            return index;
    }
    return SIZE_MAX;
}

static void set_pool_binding(struct codex_auth_session *session, size_t index)
{
    char *key = codex_account_cred_pool_key(&session->pool.accounts[index]);
    free(session->account_pin);
    session->account_pin = key;
    session->pin_explicit = 0;
}

/* Adopt one account's pool credential as the live auth, keeping the pool copy in step with a
 * rotated token. */
static void adopt_pool_account(struct codex_auth_session *session, size_t index)
{
    sync_pool_cred(session);
    codex_auth_release(&session->auth);
    session->auth = (struct codex_auth){
        .access_token = xstrdup(session->pool.accounts[index].access_token),
        .refresh_token = session->pool.accounts[index].refresh_token
                             ? xstrdup(session->pool.accounts[index].refresh_token)
                             : NULL,
        .account_id = xstrdup(session->pool.accounts[index].account_id),
        .email = session->pool.accounts[index].email ? xstrdup(session->pool.accounts[index].email)
                                                     : NULL,
        .source = CODEX_AUTH_SOURCE_HAX,
    };
    session->current_account = index;
    session->pool.active = index;
    session->account_blocked = 0;
    session->auth_stale = 0;
}

static void queue_notice_text(struct codex_auth_session *session, char *owned_text)
{
    if (!owned_text)
        return;
    struct rotation_notice_node *node = xcalloc(1, sizeof(*node));
    node->text = owned_text;
    if (session->notices_tail)
        session->notices_tail->next = node;
    else
        session->notices_head = node;
    session->notices_tail = node;
}

static void set_rotation_notice(struct codex_auth_session *session, size_t index)
{
    const char *label = session->pool.accounts[index].email
                            ? session->pool.accounts[index].email
                            : session->pool.accounts[index].account_id;
    queue_notice_text(session, xasprintf("codex: switched to account %s", label));
}

/* Credential-quota failover: rotate only on an allow-listed 429 usage-limit marker (never on
 * transport retries, 5xx/408, bare/shared-credit 429s, mid-stream death, 401/403, or a hard
 * pin). Marks the current pool entry `quota_exhausted` in memory only so a pass touches each
 * credential at most once; store active_account_id and session account_pin stay unchanged. */
static int codex_auth_failover(void *auth, const struct http_quota_evidence *evidence,
                               http_tick_cb tick, void *tick_user)
{
    (void)tick;
    (void)tick_user;
    struct codex_auth_session *session = auth;

    if (codex_classify_quota(evidence) != CODEX_QUOTA_CREDENTIAL_ELIGIBLE)
        return 0;
    if (session->pin_explicit || !session->route_quota_failover ||
        session->auth.source != CODEX_AUTH_SOURCE_HAX || session->pool.count == 0)
        return 0;

    if (session->current_account == SIZE_MAX || session->current_account >= session->pool.count)
        sync_current_account(session);
    size_t from = session->current_account;
    if (from == SIZE_MAX || from >= session->pool.count)
        from = session->pool.active < session->pool.count ? session->pool.active : 0;
    session->current_account = from;
    session->pool.accounts[from].quota_exhausted = 1;

    size_t next = pool_next_usable(session, from);
    if (next != SIZE_MAX) {
        adopt_pool_account(session, next);
        set_rotation_notice(session, next);
        session->pool_exhausted = 0;
        return 1;
    }

    session->pool_exhausted = 1;
    return 0;
}

/* Adopt the preferred pool entry with an in-memory live refresh when needed (D3 rule 1).
 * Returns OK on adoption, UNAVAILABLE on transient refresh failure (fail-closed: no other
 * account adopted, account_pin left on requested key), and MISSING on permanent grant death
 * (entry marked disabled in memory, caller falls back per rule 3). */
static enum provider_preferred_result adopt_preferred_account(struct codex_auth_session *session,
                                                              size_t index)
{
    struct codex_auth candidate;
    cred_to_auth(&session->pool.accounts[index], &candidate);

    if (candidate.refresh_token && candidate.refresh_token[0]) {
        enum codex_refresh_result refreshed = codex_login_ensure_fresh(&candidate, 0, NULL, NULL);
        if (refreshed == CODEX_REFRESH_TRANSIENT) {
            codex_auth_release(&candidate);
            char *requested_key = codex_account_cred_pool_key(&session->pool.accounts[index]);
            free(session->account_pin);
            session->account_pin = requested_key;
            session->pin_explicit = 0;
            return PROVIDER_PREFERRED_UNAVAILABLE;
        }
        if (refreshed == CODEX_REFRESH_DEAD) {
            codex_auth_release(&candidate);
            session->pool.accounts[index].disabled = 1;
            return PROVIDER_PREFERRED_MISSING;
        }
    }

    sync_pool_cred(session);
    codex_auth_release(&session->auth);
    session->auth = candidate;
    session->current_account = index;
    session->pool.active = index;
    sync_pool_cred(session);
    set_pool_binding(session, index);
    session->account_blocked = 0;
    session->auth_stale = 0;
    session->refresh_transient = 0;
    session->pool_exhausted = 0;
    session->rr_hold_once = 1;
    return PROVIDER_PREFERRED_OK;
}

/* Store active_account_id resolved into the in-memory pool, or SIZE_MAX. */
static size_t store_active_pool_index(struct codex_auth_session *session)
{
    size_t index = session->pool.active < session->pool.count ? session->pool.active : SIZE_MAX;
    json_t *entry = cred_store_get("codex");
    if (entry) {
        const char *active = json_string_value(json_object_get(entry, "active_account_id"));
        if (active && *active) {
            size_t found = pool_index_of(session, active);
            if (found != SIZE_MAX)
                index = found;
        }
        json_decref(entry);
    }
    return index;
}

static void queue_mismatch_notice(struct codex_auth_session *session, size_t index,
                                  const char *match_key, int multi_match)
{
    const char *label = session->pool.accounts[index].email
                            ? session->pool.accounts[index].email
                            : session->pool.accounts[index].account_id;
    if (multi_match)
        queue_notice_text(
            session,
            xasprintf("codex: session account unavailable — multiple accounts match %s; using %s",
                      match_key, label));
    else
        queue_notice_text(session,
                          xasprintf("codex: session account unavailable — using %s", label));
}

static enum provider_preferred_result fallback_missing_account(struct codex_auth_session *session)
{
    size_t def = store_active_pool_index(session);
    if (def != SIZE_MAX &&
        (session->pool.accounts[def].disabled || session->pool.accounts[def].quota_exhausted))
        def = pool_first_usable_from(session, def);
    if (def == SIZE_MAX)
        def = pool_first_usable_from(session, 0);
    if (def == SIZE_MAX)
        return PROVIDER_PREFERRED_MISSING;

    adopt_pool_account(session, def);
    set_pool_binding(session, def);
    session->rr_hold_once = 1;
    session->refresh_transient = 0;
    session->pool_exhausted = 0;
    queue_mismatch_notice(session, def, NULL, 0);
    return PROVIDER_PREFERRED_MISSING;
}

static enum provider_preferred_result codex_auth_set_preferred(void *auth, const char *key)
{
    struct codex_auth_session *session = auth;
    session->pin_explicit = 0;
    session->pool_exhausted = 0;
    session->account_blocked = 0;
    if (session->pool.count == 0)
        load_session_pool(session);
    sync_current_account(session);

    if (!key || !*key)
        return PROVIDER_PREFERRED_OK;

    char *email = NULL;
    char *account_id = NULL;
    int parsed = codex_account_pool_key_parse(key, &email, &account_id);
    if (parsed == 0) {
        size_t idx = SIZE_MAX;
        for (size_t i = 0; i < session->pool.count; i++) {
            char *candidate_key = codex_account_cred_pool_key(&session->pool.accounts[i]);
            int match = candidate_key && strcmp(candidate_key, key) == 0;
            free(candidate_key);
            if (match) {
                idx = i;
                break;
            }
        }
        free(email);
        free(account_id);
        if (idx != SIZE_MAX && !session->pool.accounts[idx].disabled) {
            enum provider_preferred_result rc = adopt_preferred_account(session, idx);
            if (rc != PROVIDER_PREFERRED_MISSING)
                return rc;
        }
        return fallback_missing_account(session);
    }

    if (parsed == 1 && account_id) {
        size_t matches[session->pool.count ? session->pool.count : 1];
        size_t nmatches = 0;
        for (size_t i = 0; i < session->pool.count; i++) {
            if (!session->pool.accounts[i].disabled &&
                strcmp(session->pool.accounts[i].account_id, account_id) == 0)
                matches[nmatches++] = i;
        }
        if (nmatches == 1) {
            size_t idx = matches[0];
            free(email);
            free(account_id);
            enum provider_preferred_result rc = adopt_preferred_account(session, idx);
            if (rc != PROVIDER_PREFERRED_MISSING)
                return rc;
            return fallback_missing_account(session);
        }
        if (nmatches > 1) {
            size_t chosen = matches[0];
            size_t def = store_active_pool_index(session);
            for (size_t i = 0; i < nmatches; i++) {
                if (matches[i] == def) {
                    chosen = def;
                    break;
                }
            }
            enum provider_preferred_result rc = adopt_preferred_account(session, chosen);
            if (rc != PROVIDER_PREFERRED_OK) {
                free(email);
                free(account_id);
                return rc == PROVIDER_PREFERRED_MISSING ? fallback_missing_account(session) : rc;
            }
            char *bare = xstrdup(account_id);
            size_t notice_idx = session->current_account;
            free(email);
            free(account_id);
            queue_mismatch_notice(session, notice_idx, bare, 1);
            free(bare);
            return PROVIDER_PREFERRED_OK;
        }
        free(email);
        free(account_id);
    } else {
        free(email);
        free(account_id);
    }
    return fallback_missing_account(session);
}

static void codex_auth_begin_user_turn(void *auth)
{
    struct codex_auth_session *session = auth;
    if (session->pin_explicit || session->auth.source != CODEX_AUTH_SOURCE_HAX ||
        session->pool.count == 0)
        return;
    if (codex_rotation_strategy_for(session->config_prefix) != CODEX_ROTATION_ROUND_ROBIN)
        return;

    size_t cur = session->current_account < session->pool.count ? session->current_account
                                                                : session->pool.active;
    if (cur >= session->pool.count)
        cur = 0;
    if (session->rr_hold_once) {
        session->rr_hold_once = 0;
        if (!session->pool.accounts[cur].disabled && !session->pool.accounts[cur].quota_exhausted)
            return;
    }
    size_t next = pool_next_usable(session, cur);
    if (next != SIZE_MAX)
        adopt_pool_account(session, next);
}

static char *codex_auth_error_message(void *auth, long http_status, const char *error_body)
{
    (void)http_status;
    (void)error_body;
    struct codex_auth_session *session = auth;
    if (session->pool_exhausted)
        return xstrdup(CODEX_POOL_QUOTA_EXHAUSTED);
    return NULL;
}

/* Clearing the mark only once a different token is adopted keeps callers that cannot re-mark from
 * consuming it: model probes discard their HTTP status, so a probe's 401 is invisible here. */
/* Reload borrowed credentials on the next request. Rotation across accounts is never implicit:
 * a pinned session keeps the pin even when the CLI login changed, and an unpinned session adopts
 * only what identity comparison accepts. */
static void reload_auth_if_stale(struct codex_auth_session *session)
{
    if (!session->auth_stale)
        return;

    struct codex_auth refreshed;
    enum codex_auth_status status =
        session->account_pin ? codex_auth_load_account(&refreshed, session->account_pin, NULL)
                             : codex_auth_load(&refreshed, NULL);
    /* The store may not hold the pinned account (or there is no store entry at all): the codex
     * CLI's single login can still carry a renewed token for it. Adoption is decided by the
     * identity comparison below, so a CLI login for a different account stays rejected. */
    if (status != CODEX_AUTH_OK && session->account_pin)
        status = codex_auth_load(&refreshed, NULL);
    if (status != CODEX_AUTH_OK)
        return;

    if (!codex_auth_same_account(&session->auth, &refreshed)) {
        codex_auth_release(&refreshed);
        session->account_blocked = 1;
        return;
    }
    if (!codex_auth_equal(&session->auth, &refreshed)) {
        codex_auth_release(&session->auth);
        session->auth = refreshed;
        session->auth_stale = 0;
        sync_current_account(session);
    } else {
        codex_auth_release(&refreshed);
    }
}

/* Write a rotated live token back into the session's pool copy so a later in-process rotation
 * starts from the current token. The store itself is kept current by the refresh transaction. */
static void sync_pool_cred(struct codex_auth_session *session)
{
    if (session->current_account == SIZE_MAX || session->current_account >= session->pool.count)
        return;
    struct codex_account_cred *cred = &session->pool.accounts[session->current_account];
    free(cred->access_token);
    cred->access_token = xstrdup(session->auth.access_token);
    free(cred->refresh_token);
    cred->refresh_token = session->auth.refresh_token ? xstrdup(session->auth.refresh_token) : NULL;
    free(cred->email);
    cred->email = session->auth.email ? xstrdup(session->auth.email) : NULL;
}

/* Load the pinned account's credential, or — unpinned — the canonical active credential. */
static enum codex_auth_status load_pinned_auth(struct codex_auth_session *session,
                                               struct codex_auth *out)
{
    return codex_auth_load_account(out, session->account_pin, NULL);
}

static int codex_auth_prepare(void *auth, int allow_refresh, http_tick_cb tick, void *tick_user)
{
    struct codex_auth_session *session = auth;
    if (!session->auth.access_token) {
        /* /logout cleared the live auth; a later /login — possibly in another hax process — or a
         * codex CLI login can restore it, but only for the pinned account: switching whose
         * account a conversation is sent under takes an explicit /login or /provider action. */
        load_pinned_auth(session, &session->auth);
        session->account_blocked = 0;
        if (session->auth.access_token && session->account_pin && session->auth.account_id) {
            char *cur_key = auth_pool_key(&session->auth);
            int same = cur_key && strcmp(cur_key, session->account_pin) == 0;
            free(cur_key);
            if (!same) {
                codex_auth_release(&session->auth);
                session->account_blocked = 1;
            }
        }
        if (session->auth.access_token)
            sync_current_account(session);
        return session->auth.access_token ? 0 : -1;
    }

    if (session->auth.source == CODEX_AUTH_SOURCE_HAX) {
        /* A failed proactive refresh is not terminal here: the request's own 401 recovery
         * reports it if the stale token really is rejected. */
        if (allow_refresh) {
            if (codex_login_ensure_fresh(&session->auth, 0, tick, tick_user) == CODEX_REFRESH_FRESH)
                sync_pool_cred(session);
        }
    } else {
        reload_auth_if_stale(session);
    }
    return 0;
}

static char **codex_auth_headers(const void *auth, const char *session_id, int streaming)
{
    const struct codex_auth_session *session = auth;
    char *authorization = xasprintf("Authorization: Bearer %s", session->auth.access_token);
    char *account = xasprintf("chatgpt-account-id: %s", session->auth.account_id);
    char *session_header = NULL;
    char *request_id = NULL;
    const char *fixed[6];
    size_t n_fixed = 0;
    fixed[n_fixed++] = authorization;
    fixed[n_fixed++] = account;
    if (streaming) {
        session_header = xasprintf("session-id: %s", session_id);
        request_id = xasprintf("x-client-request-id: %s", session_id);
        fixed[n_fixed++] = session_header;
        fixed[n_fixed++] = request_id;
        fixed[n_fixed++] = "OpenAI-Beta: responses=experimental";
    } else {
        fixed[n_fixed++] = "Accept: application/json";
    }
    fixed[n_fixed] = NULL;

    char **headers = string_array_concat(fixed, NULL);
    free(authorization);
    free(account);
    free(session_header);
    free(request_id);
    return headers;
}

/* One forced refresh per operation after a 401 on hax-owned credentials. Returns 1 when the
 * request should be retried with rebuilt headers. */
static int codex_auth_recover(void *auth, int *retried, http_tick_cb tick, void *tick_user)
{
    struct codex_auth_session *session = auth;
    if (*retried || session->auth.source != CODEX_AUTH_SOURCE_HAX)
        return 0;
    *retried = 1;
    session->refresh_transient = 0;
    switch (codex_login_ensure_fresh(&session->auth, 1, tick, tick_user)) {
    case CODEX_REFRESH_FRESH:
        /* 401/403 forces a refresh of the current account only; another account is never
         * adopted in response to an authentication failure. */
        sync_pool_cred(session);
        return 1;
    case CODEX_REFRESH_TRANSIENT:
        /* Credentials stay; the next attempt refreshes again. */
        session->refresh_transient = 1;
        return 0;
    case CODEX_REFRESH_DEAD:
        break;
    }

    /* The managed login is dead or was removed by a concurrent /logout. Retry with what the
     * canonical load finds — possibly the codex CLI fallback — but never resend the failed
     * request across an account boundary: credentials outside the pinned account are left for
     * the user to adopt explicitly. Otherwise clear the live auth so later requests report the
     * logged-out state rather than resending the dead token. */
    struct codex_auth fallback;
    if (load_pinned_auth(session, &fallback) == CODEX_AUTH_OK &&
        !codex_auth_equal(&fallback, &session->auth) &&
        codex_auth_same_account(&fallback, &session->auth)) {
        codex_auth_release(&session->auth);
        session->auth = fallback;
        sync_current_account(session);
        return 1;
    }
    codex_auth_release(&fallback);
    if (session->current_account != SIZE_MAX)
        session->pool.accounts[session->current_account].disabled = 1;
    codex_auth_release(&session->auth);
    return 0;
}

static char *codex_auth_unauthorized_message(void *auth)
{
    struct codex_auth_session *session = auth;
    if (!session->auth.access_token)
        return xstrdup(session->account_blocked ? CODEX_ACCOUNT_CHANGED : CODEX_NOT_LOGGED_IN);
    /* Record a request-level 401 so the next request re-evaluates borrowed credentials. */
    if (session->auth.source == CODEX_AUTH_SOURCE_CODEX_CLI)
        session->auth_stale = 1;
    if (session->auth.source != CODEX_AUTH_SOURCE_HAX)
        return xstrdup(CODEX_TOKEN_EXPIRED_CLI);
    return xstrdup(session->refresh_transient ? CODEX_TOKEN_REFRESH_FAILED
                                              : CODEX_TOKEN_EXPIRED_HAX);
}

static void codex_auth_destroy(void *auth)
{
    struct codex_auth_session *session = auth;
    codex_auth_release(&session->auth);
    codex_account_pool_free(&session->pool);
    struct rotation_notice_node *node = session->notices_head;
    while (node) {
        struct rotation_notice_node *next = node->next;
        free(node->text);
        free(node);
        node = next;
    }
    free(session->account_pin);
    free(session->config_prefix);
    free(session);
}

static const char *codex_auth_op_account_id(const void *auth)
{
    return codex_auth_session_account_id(auth);
}

static int codex_auth_op_pin_account(void *auth, const char *account_id)
{
    struct codex_auth_session *session = auth;
    codex_auth_session_pin(session, account_id);
    return session->account_blocked ? -1 : 0;
}

static char *codex_auth_op_take_notice(void *auth)
{
    return codex_auth_session_take_rotation_notice(auth);
}

static int codex_auth_op_is_hard_pinned(const void *auth)
{
    return ((const struct codex_auth_session *)auth)->pin_explicit;
}

static const struct http_auth_ops CODEX_AUTH_OPS = {
    .prepare = codex_auth_prepare,
    .headers = codex_auth_headers,
    .recover = codex_auth_recover,
    .failover = codex_auth_failover,
    .unauthorized_message = codex_auth_unauthorized_message,
    .account_id = codex_auth_op_account_id,
    .pin_account = codex_auth_op_pin_account,
    .take_notice = codex_auth_op_take_notice,
    .is_hard_pinned = codex_auth_op_is_hard_pinned,
    .set_preferred = codex_auth_set_preferred,
    .begin_user_turn = codex_auth_begin_user_turn,
    .error_message = codex_auth_error_message,
    .destroy = codex_auth_destroy,
};

int codex_auth_source(const struct provider_def *def, struct http_auth_source *out)
{
    (void)def;
    struct codex_auth loaded;
    char *detail = NULL;
    enum codex_auth_status status = codex_auth_load(&loaded, &detail);
    switch (status) {
    case CODEX_AUTH_OK:
        break;
    case CODEX_AUTH_NO_FILE:
        hax_err("no ChatGPT login found — run /login, or log in with the codex CLI (%s)", detail);
        free(detail);
        return -1;
    case CODEX_AUTH_BAD_JSON:
        hax_err("~/.codex/auth.json is not valid JSON: %s", detail);
        free(detail);
        return -1;
    case CODEX_AUTH_NO_TOKENS:
        hax_err("auth.json missing tokens.access_token or tokens.account_id");
        free(detail);
        return -1;
    }
    free(detail);

    struct codex_auth_session *session = xcalloc(1, sizeof(*session));
    session->auth = loaded;
    session->account_pin = xstrdup(loaded.account_id);
    session->config_prefix = def && def->id ? xasprintf("providers.%s", def->id) : NULL;
    session->route_quota_failover =
        codex_route_quota_failover_enabled(def && def->id ? def->id : "codex");
    session->rr_hold_once = 1;
    load_session_pool(session);
    sync_current_account(session);
    if (session->current_account < session->pool.count) {
        free(session->account_pin);
        session->account_pin =
            codex_account_cred_pool_key(&session->pool.accounts[session->current_account]);
    }
    out->ops = &CODEX_AUTH_OPS;
    out->state = session;
    return 0;
}

void codex_auth_session_reload(struct codex_auth_session *session)
{
    codex_auth_release(&session->auth);
    codex_auth_load(&session->auth, NULL);
    free(session->account_pin);
    session->account_pin = xstrdup(session->auth.account_id);
    session->pin_explicit = 0;
    session->account_blocked = 0;
    session->auth_stale = 0;
    session->pool_exhausted = 0;
    session->rr_hold_once = 1;
    load_session_pool(session);
    sync_current_account(session);
    if (session->current_account < session->pool.count) {
        free(session->account_pin);
        session->account_pin =
            codex_account_cred_pool_key(&session->pool.accounts[session->current_account]);
    }
}

void codex_auth_session_pin(struct codex_auth_session *session, const char *account_id)
{
    if (!account_id || !*account_id) {
        /* /accounts unpin: clear hard pin without disabling pool entries and bind account_pin
         * to the currently serving pool key. */
        session->pin_explicit = 0;
        session->rr_hold_once = 0;
        size_t cur = session->current_account;
        if (cur < session->pool.count)
            set_pool_binding(session, cur);
        else {
            char *key = auth_pool_key(&session->auth);
            free(session->account_pin);
            session->account_pin = key;
        }
        return;
    }

    if (session->pool.count == 0)
        load_session_pool(session);
    size_t index = pool_index_of(session, account_id);
    if (index != SIZE_MAX) {
        set_pool_binding(session, index);
        session->pin_explicit = 1;
        session->pool_exhausted = 0;
        if (!session->pool.accounts[index].disabled) {
            adopt_pool_account(session, index);
            return;
        }
    } else {
        free(session->account_pin);
        session->account_pin = xstrdup(account_id);
        session->pin_explicit = 1;
    }
    /* The pool does not hold this account (or it is disabled): report the change instead of
     * adopting another account. */
    codex_auth_release(&session->auth);
    session->account_blocked = 1;
}

int codex_auth_session_is_pinned(const struct codex_auth_session *session)
{
    return session->pin_explicit;
}

const char *codex_auth_session_account_id(const struct codex_auth_session *session)
{
    return session->account_pin;
}

char *codex_auth_session_take_rotation_notice(struct codex_auth_session *session)
{
    if (!session || !session->notices_head)
        return NULL;
    struct rotation_notice_node *node = session->notices_head;
    session->notices_head = node->next;
    if (!session->notices_head)
        session->notices_tail = NULL;
    char *notice = node->text;
    free(node);
    return notice;
}

size_t codex_auth_session_pool_count(const struct codex_auth_session *session)
{
    return session->pool.count;
}

const char *codex_auth_session_pool_label(const struct codex_auth_session *session, size_t index)
{
    if (index >= session->pool.count)
        return NULL;
    return session->pool.accounts[index].email ? session->pool.accounts[index].email
                                               : session->pool.accounts[index].account_id;
}

size_t codex_auth_session_pool_current(const struct codex_auth_session *session)
{
    return session->current_account;
}

int codex_auth_session_expiring(const struct codex_auth_session *session, long margin_s)
{
    return session->auth.source == CODEX_AUTH_SOURCE_HAX &&
           codex_login_token_expiring(session->auth.access_token, margin_s);
}

const char *codex_auth_session_email(const struct codex_auth_session *session)
{
    return session->auth.email;
}
