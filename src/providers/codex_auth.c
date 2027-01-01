/* SPDX-License-Identifier: MIT */
#include "providers/codex_auth.h"

#include <jansson.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "cred_store.h"
#include "diag.h"
#include "event_log.h"
#include "provider.h"
#include "xalloc.h"
#include "providers/account_pool.h"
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
    /* A pool row without a refresh grant is a borrowed CLI credential, never a
     * hax-managed store login (store rows always carry refresh_token). */
    auth->source = cred->refresh_token && *cred->refresh_token ? CODEX_AUTH_SOURCE_HAX
                                                               : CODEX_AUTH_SOURCE_CODEX_CLI;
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
    if (!same_string(a->account_id, b->account_id))
        return 0;
    /* Workspace siblings can share chatgpt-account-id: a known email identity mismatch
     * (on either side) means different users, never the same account. */
    if ((a->email && *a->email) || (b->email && *b->email))
        return a->email && b->email && *a->email && *b->email && strcmp(a->email, b->email) == 0;
    return 1;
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
    const struct pool_classifier_profile *profile = pool_classifier_find("codex-workspace-usage");
    return pool_classifier_match(profile, "x-codex-rate-limit-reached-type", evidence)
               ? CODEX_QUOTA_CREDENTIAL_ELIGIBLE
               : CODEX_QUOTA_NOT_ELIGIBLE;
}

int codex_route_quota_failover_enabled(const char *route_provider_id)
{
    return route_provider_id && strcmp(route_provider_id, "codex") == 0;
}

static void sync_pool_cred(struct codex_auth_session *session);

struct codex_auth_session {
    struct codex_auth auth;
    /* In-memory view of the stored account pool, loaded on demand and kept current when the
     * session's own refresh rotates a token. Index SIZE_MAX in sel.current means the live
     * credential does not come from the pool (e.g. the codex CLI fallback). */
    struct codex_account_pool pool;
    /* Route-agnostic selection state (pin_key binding, hard pin flag, RR cursor hold, quota
     * pass exhaustion and FIFO notices); transitions live in account_pool. */
    struct pool_state sel;
    /* Set when a request with borrowed credentials is rejected as unauthenticated, so the next one
     * re-reads the codex CLI's auth.json and picks up a token it refreshed meanwhile. hax-owned
     * credentials refresh through codex_login_ensure_fresh instead. */
    int auth_stale;
    /* The last forced recovery failed transiently, so its 401 advises a retry, not /login. */
    int refresh_transient;
    /* Reloading found credentials for a different account, so requests report that instead of
     * "not logged in". */
    int account_blocked;
    /* Set when a turn's 401 recovery refreshed and retried the current token; a repeat 401 after
     * that allows unpinned sibling failover. Reset on turn start and account adoption. */
    int auth_refreshed_stream;
    /* Set when the current account's refresh grant was rejected and it stays bound (hard pin or
     * no healthy sibling): terminal auth errors name this account, never CODEX_NOT_LOGGED_IN. */
    int relogin_rejected;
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
    session->sel.current = SIZE_MAX;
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
    session->sel.current = codex_account_pool_index(&session->pool, key);
    free(key);
}

static size_t session_pool_count_cb(void *ctx)
{
    return ((struct codex_auth_session *)ctx)->pool.count;
}

static int session_pool_usable_cb(void *ctx, size_t index)
{
    const struct codex_account_cred *cred =
        &((struct codex_auth_session *)ctx)->pool.accounts[index];
    return !cred->disabled && !cred->quota_exhausted && !cred->needs_relogin;
}

static int session_pool_pinnable_cb(void *ctx, size_t index)
{
    const struct codex_account_cred *cred =
        &((struct codex_auth_session *)ctx)->pool.accounts[index];
    return !cred->disabled && !cred->needs_relogin;
}

static void session_pool_mark_quota_cb(void *ctx, size_t index)
{
    ((struct codex_auth_session *)ctx)->pool.accounts[index].quota_exhausted = 1;
}

static size_t session_pool_default_cb(void *ctx)
{
    const struct codex_auth_session *session = ctx;
    return session->pool.active < session->pool.count ? session->pool.active : SIZE_MAX;
}

static char *session_pool_key_cb(void *ctx, size_t index)
{
    return codex_account_cred_pool_key(&((struct codex_auth_session *)ctx)->pool.accounts[index]);
}

static const char *session_pool_id_cb(void *ctx, size_t index)
{
    return ((struct codex_auth_session *)ctx)->pool.accounts[index].account_id;
}

static const char *session_pool_label_cb(void *ctx, size_t index)
{
    const struct codex_auth_session *session = ctx;
    const struct codex_account_cred *cred = &session->pool.accounts[index];
    return codex_account_label(cred->email, cred->account_id);
}

static struct pool_hooks session_pool_hooks(struct codex_auth_session *session)
{
    return (struct pool_hooks){
        .ctx = session,
        .count = session_pool_count_cb,
        .is_usable = session_pool_usable_cb,
        .mark_quota_exhausted = session_pool_mark_quota_cb,
        .default_index = session_pool_default_cb,
        .key_at = session_pool_key_cb,
        .label_at = session_pool_label_cb,
    };
}

static struct pool_target_source session_pool_target_source(struct codex_auth_session *session)
{
    return (struct pool_target_source){
        .count = session->pool.count,
        .ctx = session,
        .key_of = session_pool_key_cb,
        .label_of = session_pool_label_cb,
        .id_of = NULL,
        .is_enabled = session_pool_pinnable_cb,
    };
}

static void set_pool_binding(struct codex_auth_session *session, size_t index)
{
    char *key = session_pool_key_cb(session, index);
    pool_state_bind(&session->sel, key, index, 0);
    free(key);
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
        .source = session->pool.accounts[index].refresh_token &&
                          *session->pool.accounts[index].refresh_token
                      ? CODEX_AUTH_SOURCE_HAX
                      : CODEX_AUTH_SOURCE_CODEX_CLI,
    };
    session->sel.current = index;
    session->pool.active = index;
    session->account_blocked = 0;
    session->auth_stale = 0;
    session->relogin_rejected = 0;
    session->auth_refreshed_stream = 0;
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

    /* Report pool exhaustion only for this response's exhausted failover pass. */
    session->sel.pool_exhausted = 0;
    int guard_slot = session->sel.current < session->pool.count ? (int)session->sel.current : -1;
    if (codex_classify_quota(evidence) != CODEX_QUOTA_CREDENTIAL_ELIGIBLE) {
        event_log_pool_failover(EL_POOL_CODEX, EL_FO_NOT_MARKER, guard_slot, guard_slot,
                                (int)session->pool.count, session->sel.pool_exhausted);
        return 0;
    }
    if (session->sel.pin_explicit) {
        event_log_pool_failover(EL_POOL_CODEX, EL_FO_HARD_PIN, guard_slot, guard_slot,
                                (int)session->pool.count, session->sel.pool_exhausted);
        return 0;
    }
    if (!session->route_quota_failover) {
        event_log_pool_failover(EL_POOL_CODEX, EL_FO_QUOTA_DISABLED, guard_slot, guard_slot,
                                (int)session->pool.count, session->sel.pool_exhausted);
        return 0;
    }
    if (session->auth.source != CODEX_AUTH_SOURCE_HAX) {
        event_log_pool_failover(EL_POOL_CODEX, EL_FO_EXTERNAL_AUTH, guard_slot, guard_slot,
                                (int)session->pool.count, session->sel.pool_exhausted);
        return 0;
    }
    if (session->pool.count == 0) {
        event_log_pool_failover(EL_POOL_CODEX, EL_FO_EMPTY_POOL, guard_slot, guard_slot,
                                (int)session->pool.count, session->sel.pool_exhausted);
        return 0;
    }

    if (session->sel.current == SIZE_MAX || session->sel.current >= session->pool.count)
        sync_current_account(session);
    size_t from = session->sel.current;
    if (from == SIZE_MAX || from >= session->pool.count)
        from = session->pool.active < session->pool.count ? session->pool.active : 0;
    session->sel.current = from;

    int from_slot = session->sel.current < session->pool.count ? (int)session->sel.current : -1;
    struct pool_hooks hooks = session_pool_hooks(session);
    size_t next = pool_quota_failover_step(&session->sel, &hooks, from);
    if (next == SIZE_MAX) {
        event_log_pool_failover(EL_POOL_CODEX, EL_FO_EXHAUSTED, from_slot, -1,
                                (int)session->pool.count, session->sel.pool_exhausted);
        return 0;
    }

    adopt_pool_account(session, next);
    event_log_pool_failover(EL_POOL_CODEX, EL_FO_SWITCHED, from_slot,
                            session->sel.current < session->pool.count ? (int)session->sel.current
                                                                       : -1,
                            (int)session->pool.count, session->sel.pool_exhausted);
    return 1;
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
            char *requested_key = session_pool_key_cb(session, index);
            pool_state_bind(&session->sel, requested_key, session->sel.current, 0);
            free(requested_key);
            return PROVIDER_PREFERRED_UNAVAILABLE;
        }
        if (refreshed == CODEX_REFRESH_REJECTED) {
            codex_auth_release(&candidate);
            session->pool.accounts[index].needs_relogin = 1;
            return PROVIDER_PREFERRED_MISSING;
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
    session->sel.current = index;
    sync_pool_cred(session);
    session->pool.active = index;
    set_pool_binding(session, index);
    session->account_blocked = 0;
    session->auth_stale = 0;
    session->refresh_transient = 0;
    session->sel.pool_exhausted = 0;
    session->sel.rr_hold_once = 1;
    session->relogin_rejected = 0;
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
        pool_state_push_notice(
            &session->sel,
            xasprintf("codex: session account unavailable — multiple accounts match %s; using %s",
                      match_key, label));
    else
        pool_state_push_notice(&session->sel,
                               xasprintf("codex: session account unavailable — using %s", label));
}

static enum provider_preferred_result fallback_missing_account(struct codex_auth_session *session)
{
    struct pool_hooks hooks = session_pool_hooks(session);
    size_t def = store_active_pool_index(session);
    if (def != SIZE_MAX && !session_pool_usable_cb(session, def))
        def = pool_first_usable_from(&hooks, def);
    if (def == SIZE_MAX)
        def = pool_first_usable_from(&hooks, 0);
    if (def == SIZE_MAX)
        return PROVIDER_PREFERRED_MISSING;

    adopt_pool_account(session, def);
    set_pool_binding(session, def);
    session->sel.rr_hold_once = 1;
    session->refresh_transient = 0;
    session->sel.pool_exhausted = 0;
    queue_mismatch_notice(session, def, NULL, 0);
    return PROVIDER_PREFERRED_MISSING;
}

static enum provider_preferred_result codex_pref_log(struct codex_auth_session *session,
                                                     const char *key,
                                                     enum provider_preferred_result rc)
{
    enum event_log_pin_result result = rc == PROVIDER_PREFERRED_OK
                                           ? (key == NULL || !*key ? EL_PIN_CLEARED : EL_PIN_OK)
                                       : rc == PROVIDER_PREFERRED_MISSING     ? EL_PIN_MISSING
                                       : rc == PROVIDER_PREFERRED_UNAVAILABLE ? EL_PIN_UNAVAILABLE
                                                                              : EL_PIN_REJECTED;
    event_log_pool_pin(EL_POOL_CODEX, EL_PIN_OP_PREFERRED, result,
                       session->sel.current < session->pool.count ? (int)session->sel.current : -1,
                       (int)session->pool.count, session->sel.pin_explicit != 0);
    return rc;
}

static enum provider_preferred_result codex_auth_set_preferred(void *auth, const char *key)
{
    struct codex_auth_session *session = auth;
    session->sel.pin_explicit = 0;
    session->sel.pool_exhausted = 0;
    session->account_blocked = 0;
    if (session->pool.count == 0)
        load_session_pool(session);
    sync_current_account(session);

    if (!key || !*key)
        return codex_pref_log(session, key, PROVIDER_PREFERRED_OK);

    char *email = NULL;
    char *account_id = NULL;
    int parsed = pool_key_decode(key, &email, &account_id);
    if (parsed == 0) {
        struct pool_target_source source = session_pool_target_source(session);
        source.id_of = NULL;
        struct pool_target_result res = {0};
        pool_target_resolve(&source, key, &res);
        size_t idx = res.status == POOL_TARGET_OK ? res.index : SIZE_MAX;
        int usable = res.target_enabled;
        pool_target_result_free(&res);
        free(email);
        free(account_id);
        if (idx != SIZE_MAX && usable) {
            enum provider_preferred_result rc = adopt_preferred_account(session, idx);
            if (rc != PROVIDER_PREFERRED_MISSING)
                return codex_pref_log(session, key, rc);
        }
        return codex_pref_log(session, key, fallback_missing_account(session));
    }

    if (parsed == 1 && account_id) {
        size_t nmatches = 0;
        size_t first_match = SIZE_MAX;
        for (size_t i = 0; i < session->pool.count; i++) {
            if (session_pool_pinnable_cb(session, i) &&
                strcmp(session->pool.accounts[i].account_id, account_id) == 0) {
                if (first_match == SIZE_MAX)
                    first_match = i;
                nmatches++;
            }
        }
        if (nmatches == 1) {
            size_t idx = first_match;
            free(email);
            free(account_id);
            enum provider_preferred_result rc = adopt_preferred_account(session, idx);
            if (rc != PROVIDER_PREFERRED_MISSING)
                return codex_pref_log(session, key, rc);
            return codex_pref_log(session, key, fallback_missing_account(session));
        }
        if (nmatches > 1) {
            size_t chosen = first_match;
            size_t def = store_active_pool_index(session);
            for (size_t i = 0; i < session->pool.count; i++) {
                if (i == def && session_pool_pinnable_cb(session, i) &&
                    strcmp(session->pool.accounts[i].account_id, account_id) == 0) {
                    chosen = i;
                    break;
                }
            }
            enum provider_preferred_result rc = adopt_preferred_account(session, chosen);
            if (rc != PROVIDER_PREFERRED_OK) {
                free(email);
                free(account_id);
                return codex_pref_log(
                    session, key,
                    rc == PROVIDER_PREFERRED_MISSING ? fallback_missing_account(session) : rc);
            }
            char *bare = xstrdup(account_id);
            size_t notice_idx = session->sel.current;
            free(email);
            free(account_id);
            queue_mismatch_notice(session, notice_idx, bare, 1);
            free(bare);
            return codex_pref_log(session, key, PROVIDER_PREFERRED_OK);
        }
        free(email);
        free(account_id);
    } else {
        free(email);
        free(account_id);
    }
    return codex_pref_log(session, key, fallback_missing_account(session));
}

static void codex_auth_begin_user_turn(void *auth)
{
    struct codex_auth_session *session = auth;
    session->auth_refreshed_stream = 0;
    int guard_slot = session->sel.current < session->pool.count ? (int)session->sel.current : -1;
    int short_circuit = session->sel.pin_explicit ||
                        session->auth.source != CODEX_AUTH_SOURCE_HAX || session->pool.count == 0;
    enum codex_rotation_strategy strategy = CODEX_ROTATION_FAILOVER;
    if (!short_circuit)
        strategy = codex_rotation_strategy_for(session->config_prefix);
    else if (event_log_is_enabled())
        strategy = codex_rotation_strategy_for_quiet(session->config_prefix);
    int strategy_rr = strategy == CODEX_ROTATION_ROUND_ROBIN;
    if (session->sel.pin_explicit) {
        event_log_pool_rotate(EL_POOL_CODEX, strategy_rr, EL_ROT_HARD_PIN, guard_slot, guard_slot,
                              (int)session->pool.count, session->sel.pin_explicit != 0);
        return;
    }
    if (session->auth.source != CODEX_AUTH_SOURCE_HAX) {
        event_log_pool_rotate(EL_POOL_CODEX, strategy_rr, EL_ROT_EXTERNAL_AUTH, guard_slot,
                              guard_slot, (int)session->pool.count, session->sel.pin_explicit != 0);
        return;
    }
    if (session->pool.count == 0) {
        event_log_pool_rotate(EL_POOL_CODEX, strategy_rr, EL_ROT_EMPTY_POOL, guard_slot, guard_slot,
                              (int)session->pool.count, session->sel.pin_explicit != 0);
        return;
    }
    if (strategy != CODEX_ROTATION_ROUND_ROBIN) {
        event_log_pool_rotate(EL_POOL_CODEX, strategy_rr, EL_ROT_NOT_ROUND_ROBIN, guard_slot,
                              guard_slot, (int)session->pool.count, session->sel.pin_explicit != 0);
        return;
    }

    int from_slot = session->sel.current < session->pool.count ? (int)session->sel.current : -1;
    int had_hold = session->sel.rr_hold_once != 0;
    struct pool_hooks hooks = session_pool_hooks(session);
    size_t next = pool_rr_turn_step(&session->sel, &hooks);
    if (next != SIZE_MAX)
        adopt_pool_account(session, next);
    int to_slot = session->sel.current < session->pool.count ? (int)session->sel.current : -1;
    enum event_log_rotate_pair pair = had_hold && to_slot == from_slot ? EL_ROT_HOLD_ONCE
                                      : to_slot != from_slot           ? EL_ROT_ADVANCED
                                                                       : EL_ROT_NO_USABLE_NEXT;
    event_log_pool_rotate(EL_POOL_CODEX, 1, pair, from_slot, to_slot, (int)session->pool.count,
                          session->sel.pin_explicit != 0);
}

static char *relogin_rejected_message(const struct codex_auth_session *session);

static char *codex_auth_error_message(void *auth, long http_status, const char *error_body)
{
    (void)error_body;
    struct codex_auth_session *session = auth;
    if (session->relogin_rejected)
        return relogin_rejected_message(session);
    if (session->sel.pool_exhausted && http_status == 429)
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
        session->sel.pin_key ? codex_auth_load_account(&refreshed, session->sel.pin_key, NULL)
                             : codex_auth_load(&refreshed, NULL);
    /* The store may not hold the pinned account (or there is no store entry at all): the codex
     * CLI's single login can still carry a renewed token for it. Adoption is decided by the
     * identity comparison below, so a CLI login for a different account stays rejected. */
    if (status != CODEX_AUTH_OK && session->sel.pin_key)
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
    if (session->sel.current == SIZE_MAX || session->sel.current >= session->pool.count)
        return;
    struct codex_account_cred *cred = &session->pool.accounts[session->sel.current];
    /* Never write one account's tokens into another account's pool row when current or the
     * live auth drifted apart. */
    if (!session->auth.access_token || !*session->auth.access_token || !session->auth.account_id ||
        !cred->account_id || strcmp(cred->account_id, session->auth.account_id) != 0)
        return;
    if ((session->auth.email && *session->auth.email) || (cred->email && *cred->email)) {
        if (!session->auth.email || !cred->email || strcmp(cred->email, session->auth.email) != 0)
            return;
    }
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
    return codex_auth_load_account(out, session->sel.pin_key, NULL);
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
        if (session->auth.access_token && session->sel.pin_key && session->auth.account_id) {
            char *cur_key = auth_pool_key(&session->auth);
            int same = cur_key && strcmp(cur_key, session->sel.pin_key) == 0;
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
            enum codex_refresh_result fr =
                codex_login_ensure_fresh(&session->auth, 0, tick, tick_user);
            if (fr == CODEX_REFRESH_FRESH) {
                sync_pool_cred(session);
                session->relogin_rejected = 0;
            } else if (fr == CODEX_REFRESH_REJECTED) {
                if (session->sel.current == SIZE_MAX || session->sel.current >= session->pool.count)
                    sync_current_account(session);
                size_t from = session->sel.current;
                int auth_from_slot =
                    session->sel.current < session->pool.count ? (int)session->sel.current : -1;
                if (from < session->pool.count)
                    session->pool.accounts[from].needs_relogin = 1;
                /* Never serve a definitively rejected credential: switch an unpinned session
                 * to a healthy sibling when available, otherwise report the login dead. */
                if (!session->sel.pin_explicit) {
                    struct pool_hooks hooks = session_pool_hooks(session);
                    size_t next = from != SIZE_MAX ? pool_next_usable(&hooks, from)
                                                   : pool_first_usable_from(&hooks, 0);
                    if (next != SIZE_MAX) {
                        const char *failed_label =
                            from < session->pool.count
                                ? session_pool_label_cb(session, from)
                                : codex_account_label(session->auth.email,
                                                      session->auth.account_id);
                        char *failed_owned = xstrdup(failed_label);
                        const char *next_label = session_pool_label_cb(session, next);
                        char *notice =
                            xasprintf("codex: account %s session expired — refresh rejected; "
                                      "switched to account %s",
                                      failed_owned, next_label);
                        free(failed_owned);
                        adopt_pool_account(session, next);
                        set_pool_binding(session, next);
                        pool_state_push_notice(&session->sel, notice);
                        session->relogin_rejected = 0;
                        event_log_pool_auth_recover(
                            1, EL_AUTH_SWITCHED, auth_from_slot,
                            session->sel.current < session->pool.count ? (int)session->sel.current
                                                                       : -1,
                            (int)session->pool.count, session->sel.pin_explicit != 0);
                        return 0;
                    }
                }
                event_log_pool_auth_recover(
                    1, EL_AUTH_RELOGIN, auth_from_slot,
                    session->sel.current < session->pool.count ? (int)session->sel.current : -1,
                    (int)session->pool.count, session->sel.pin_explicit != 0);
                /* Keep the request path alive so /usage and chat send the current token and
                 * report the account-specific rejection from their own 401 recovery. */
                session->relogin_rejected = 1;
            }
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
    int from_slot = session->sel.current < session->pool.count ? (int)session->sel.current : -1;
    int pool_size = (int)session->pool.count;
    if (*retried || session->auth.source != CODEX_AUTH_SOURCE_HAX) {
        event_log_pool_auth_recover(
            0, *retried != 0 ? EL_AUTH_ALREADY_RETRIED : EL_AUTH_EXTERNAL_SOURCE, from_slot,
            session->sel.current < session->pool.count ? (int)session->sel.current : -1, pool_size,
            session->sel.pin_explicit != 0);
        return 0;
    }
    *retried = 1;
    session->refresh_transient = 0;
    session->auth_refreshed_stream = 0;
    switch (codex_login_ensure_fresh(&session->auth, 1, tick, tick_user)) {
    case CODEX_REFRESH_FRESH:
        /* 401/403 forces a refresh of the current account only; another account is never
         * adopted in response to an authentication failure. */
        sync_pool_cred(session);
        session->relogin_rejected = 0;
        session->auth_refreshed_stream = 1;
        event_log_pool_auth_recover(
            0, EL_AUTH_REFRESHED, from_slot,
            session->sel.current < session->pool.count ? (int)session->sel.current : -1, pool_size,
            session->sel.pin_explicit != 0);
        return 1;
    case CODEX_REFRESH_TRANSIENT:
        /* Credentials stay; the next attempt refreshes again. */
        session->refresh_transient = 1;
        event_log_pool_auth_recover(
            0, EL_AUTH_TRANSIENT, from_slot,
            session->sel.current < session->pool.count ? (int)session->sel.current : -1, pool_size,
            session->sel.pin_explicit != 0);
        return 0;
    case CODEX_REFRESH_REJECTED: {
        /* The grant itself is dead, but the account stays in the store (marked needs_relogin).
         * Hard-pinned sessions keep the pin and fail with an account-specific message;
         * unpinned sessions retry in the same turn on a healthy pool sibling. */
        size_t rejected = session->sel.current;
        char *cur_key = auth_pool_key(&session->auth);
        if (cur_key) {
            size_t found = codex_account_pool_index(&session->pool, cur_key);
            free(cur_key);
            if (found != SIZE_MAX)
                rejected = found;
        }
        if (rejected < session->pool.count)
            session->pool.accounts[rejected].needs_relogin = 1;

        if (!session->sel.pin_explicit) {
            struct pool_hooks hooks = session_pool_hooks(session);
            size_t next = rejected < session->pool.count ? pool_next_usable(&hooks, rejected)
                                                         : pool_first_usable_from(&hooks, 0);
            if (next != SIZE_MAX) {
                const char *failed_label =
                    rejected < session->pool.count
                        ? session_pool_label_cb(session, rejected)
                        : codex_account_label(session->auth.email, session->auth.account_id);
                char *failed_owned = xstrdup(failed_label);
                const char *next_label = session_pool_label_cb(session, next);
                char *notice = xasprintf("codex: account %s session expired — refresh rejected; "
                                         "switched to account %s",
                                         failed_owned, next_label);
                free(failed_owned);
                adopt_pool_account(session, next);
                set_pool_binding(session, next);
                pool_state_push_notice(&session->sel, notice);
                event_log_pool_auth_recover(
                    0, EL_AUTH_SWITCHED, from_slot,
                    session->sel.current < session->pool.count ? (int)session->sel.current : -1,
                    pool_size, session->sel.pin_explicit != 0);
                return 1;
            }
        }

        event_log_pool_auth_recover(
            0, EL_AUTH_RELOGIN, from_slot,
            session->sel.current < session->pool.count ? (int)session->sel.current : -1, pool_size,
            session->sel.pin_explicit != 0);
        session->relogin_rejected = 1;
        return 0;
    }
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
        event_log_pool_auth_recover(
            0, EL_AUTH_DEAD_RELOADED, from_slot,
            session->sel.current < session->pool.count ? (int)session->sel.current : -1, pool_size,
            session->sel.pin_explicit != 0);
        return 1;
    }
    codex_auth_release(&fallback);
    if (session->sel.current != SIZE_MAX && session->sel.current < session->pool.count)
        session->pool.accounts[session->sel.current].disabled = 1;
    codex_auth_release(&session->auth);
    event_log_pool_auth_recover(
        0, EL_AUTH_RELOGIN, from_slot,
        session->sel.current < session->pool.count ? (int)session->sel.current : -1, pool_size,
        session->sel.pin_explicit != 0);
    return 0;
}

static char *relogin_rejected_message(const struct codex_auth_session *session)
{
    const char *account_id = session->auth.account_id ? session->auth.account_id : "unknown";
    char *label = session->auth.email && *session->auth.email
                      ? xasprintf("%s (%s)", session->auth.email, account_id)
                      : xstrdup(account_id);
    char *message =
        xasprintf("codex: account %s session expired — refresh rejected (login required); run "
                  "/accounts add to re-login or /accounts unpin to allow another account",
                  label);
    free(label);
    return message;
}

static char *codex_auth_unauthorized_message(void *auth)
{
    struct codex_auth_session *session = auth;
    if (session->relogin_rejected)
        return relogin_rejected_message(session);
    if (!session->auth.access_token) {
        if (session->account_blocked)
            return xstrdup(CODEX_ACCOUNT_CHANGED);
        json_t *entry = cred_store_get("codex");
        struct codex_account_pool pool = {0};
        int has_pool = entry && codex_account_pool_from_entry(entry, &pool) == 0 && pool.count > 0;
        codex_account_pool_free(&pool);
        json_decref(entry);
        /* Never report the whole provider as logged out while pool entries remain. */
        return xstrdup(has_pool ? "codex pool accounts need re-login — run /accounts list or "
                                  "/accounts add"
                                : CODEX_NOT_LOGGED_IN);
    }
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
    pool_state_free(&session->sel);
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
    int rc = codex_auth_session_pin(session, account_id);
    enum event_log_pin_op op = (!account_id || !*account_id) ? EL_PIN_OP_UNPIN : EL_PIN_OP_PIN;
    enum event_log_pin_result result =
        op == EL_PIN_OP_UNPIN ? EL_PIN_OK : (rc == 0 ? EL_PIN_OK : EL_PIN_REJECTED);
    event_log_pool_pin(EL_POOL_CODEX, op, result,
                       session->sel.current < session->pool.count ? (int)session->sel.current : -1,
                       (int)session->pool.count, session->sel.pin_explicit != 0);
    return rc;
}

static char *codex_auth_op_take_notice(void *auth)
{
    return codex_auth_session_take_rotation_notice(auth);
}

static int codex_auth_op_is_hard_pinned(const void *auth)
{
    return ((const struct codex_auth_session *)auth)->sel.pin_explicit;
}

static size_t codex_auth_pool_size(const void *auth)
{
    const struct codex_auth_session *session = auth;
    return session ? session->pool.count : 0;
}

static const struct http_auth_ops CODEX_AUTH_OPS = {
    .prepare = codex_auth_prepare,
    .headers = codex_auth_headers,
    .recover = codex_auth_recover,
    .failover = codex_auth_failover,
    .pool_size = codex_auth_pool_size,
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
    pool_state_init(&session->sel, "codex");
    session->sel.pin_key = xstrdup(loaded.account_id);
    session->config_prefix = def && def->id ? xasprintf("providers.%s", def->id) : NULL;
    session->route_quota_failover =
        codex_route_quota_failover_enabled(def && def->id ? def->id : "codex");
    session->sel.rr_hold_once = 1;
    load_session_pool(session);
    sync_current_account(session);
    if (session->sel.current < session->pool.count)
        set_pool_binding(session, session->sel.current);
    out->ops = &CODEX_AUTH_OPS;
    out->state = session;
    return 0;
}

void codex_auth_session_reload(struct codex_auth_session *session)
{
    codex_auth_release(&session->auth);
    codex_auth_load(&session->auth, NULL);
    session->sel.pin_explicit = 0;
    session->account_blocked = 0;
    session->auth_stale = 0;
    session->sel.pool_exhausted = 0;
    session->relogin_rejected = 0;
    session->auth_refreshed_stream = 0;
    session->sel.rr_hold_once = 1;
    load_session_pool(session);
    sync_current_account(session);
    if (session->sel.current < session->pool.count)
        set_pool_binding(session, session->sel.current);
    else {
        char *key = auth_pool_key(&session->auth);
        pool_state_bind(&session->sel, key, session->sel.current, 0);
        free(key);
    }
}

int codex_auth_session_pin(struct codex_auth_session *session, const char *account_id)
{
    struct pool_hooks hooks = session_pool_hooks(session);
    if (!account_id || !*account_id) {
        /* /accounts unpin: clear hard pin without disabling pool entries and bind pin_key
         * to the currently serving pool key. */
        session->relogin_rejected = 0;
        char *fallback = auth_pool_key(&session->auth);
        pool_state_unpin(&session->sel, &hooks, fallback, 0);
        free(fallback);
        return 0;
    }

    if (session->pool.count == 0)
        load_session_pool(session);
    struct pool_target_source source = session_pool_target_source(session);
    source.id_of = session_pool_id_cb;
    struct pool_target_result res = {0};
    pool_target_resolve(&source, account_id, &res);
    size_t index = res.status == POOL_TARGET_OK ? res.index : SIZE_MAX;
    int pinnable = res.target_enabled;
    pool_target_result_free(&res);
    /* Reject before mutating any session state: a failed pin must leave the live binding,
     * credentials, pin flags and account_blocked untouched. */
    if (index == SIZE_MAX || !pinnable)
        return -1;

    adopt_pool_account(session, index);
    char *key = session_pool_key_cb(session, index);
    pool_state_bind(&session->sel, key, index, 1);
    free(key);
    return 0;
}

int codex_auth_session_is_pinned(const struct codex_auth_session *session)
{
    return session->sel.pin_explicit;
}

const char *codex_auth_session_account_id(const struct codex_auth_session *session)
{
    return session->sel.pin_key;
}

char *codex_auth_session_take_rotation_notice(struct codex_auth_session *session)
{
    return session ? pool_state_take_notice(&session->sel) : NULL;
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
    return session->sel.current;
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
