/* SPDX-License-Identifier: MIT */
#include "providers/codex_login.h"

#include <ctype.h>
#include <jansson.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "buf.h"
#include "busy.h"
#include "cred_store.h"
#include "diag.h"
#include "trace.h"
#include "xalloc.h"
#include "providers/codex_accounts.h"
#include "providers/codex_auth.h"
#include "system/browser.h"
#include "system/clock.h"
#include "terminal/ansi.h"
#include "terminal/clipboard.h"
#include "terminal/picker.h"
#include "terminal/ui.h"
#include "text/url.h"
#include "transport/api_error.h"
#include "transport/http.h"
#include "transport/oauth.h"
#include "transport/retry.h"

/* The codex CLI's public OAuth client. The device flow is OpenAI's own API rather than RFC 8628:
 * the poll response hands back an authorization code plus a server-generated PKCE verifier, which
 * then go through the ordinary authorization-code exchange. */
#define CODEX_OAUTH_CLIENT_ID "app_EMoamEEZ73f0CkXaXp7hrann"

#define CODEX_AUTHORIZE_ENDPOINT       "https://auth.openai.com/oauth/authorize"
#define CODEX_TOKEN_ENDPOINT           "https://auth.openai.com/oauth/token"
#define CODEX_REVOKE_ENDPOINT          "https://auth.openai.com/oauth/revoke"
#define CODEX_DEVICE_USERCODE_ENDPOINT "https://auth.openai.com/api/accounts/deviceauth/usercode"
#define CODEX_DEVICE_TOKEN_ENDPOINT    "https://auth.openai.com/api/accounts/deviceauth/token"
#define CODEX_DEVICE_VERIFY_URL        "https://auth.openai.com/codex/device"
#define CODEX_DEVICE_REDIRECT_URI      "https://auth.openai.com/deviceauth/callback"

#define CODEX_LOGIN_HTTP_TIMEOUT_S 30
#define CODEX_REVOKE_TIMEOUT_S     10

/* The user code expires after 15 minutes; polling past that can never succeed. */
#define CODEX_DEVICE_DEADLINE_MS (15L * 60L * 1000L)

#define CODEX_BROWSER_CALLBACK_PATH "/auth/callback"
#define CODEX_BROWSER_DEADLINE_MS   (10L * 60L * 1000L)
/* The only loopback ports in the OAuth client's server-side redirect allow-list. */
static const int CODEX_BROWSER_PORTS[] = {1455, 1457};

#define CODEX_POLL_INTERVAL_DEFAULT_S 5
#define CODEX_POLL_INTERVAL_MAX_S     60

/* Refresh this long before access-token expiry: the margin must outlast a request's retry backoff,
 * during which the Authorization header is rebuilt from this credential. */
#define CODEX_TOKEN_REFRESH_MARGIN_S 600

/* ---------- pure protocol helpers ---------- */

static long parse_interval_s(const json_t *interval)
{
    long seconds = 0;
    if (json_is_integer(interval))
        seconds = (long)json_integer_value(interval);
    else if (json_is_string(interval))
        seconds = strtol(json_string_value(interval), NULL, 10);
    if (seconds < 1)
        return CODEX_POLL_INTERVAL_DEFAULT_S;
    if (seconds > CODEX_POLL_INTERVAL_MAX_S)
        return CODEX_POLL_INTERVAL_MAX_S;
    return seconds;
}

int codex_login_parse_usercode(const char *body, struct codex_device_auth *out)
{
    memset(out, 0, sizeof(*out));
    json_t *root = body ? json_loads(body, 0, NULL) : NULL;
    if (!root)
        return -1;

    const char *device_auth_id = json_string_value(json_object_get(root, "device_auth_id"));
    const char *user_code = json_string_value(json_object_get(root, "user_code"));
    /* Older responses spell the field "usercode". */
    if (!user_code || !*user_code)
        user_code = json_string_value(json_object_get(root, "usercode"));
    if (!device_auth_id || !*device_auth_id || !user_code || !*user_code) {
        json_decref(root);
        return -1;
    }

    out->device_auth_id = xstrdup(device_auth_id);
    out->user_code = xstrdup(user_code);
    out->interval_s = parse_interval_s(json_object_get(root, "interval"));
    json_decref(root);
    return 0;
}

void codex_device_auth_release(struct codex_device_auth *device_auth)
{
    free(device_auth->device_auth_id);
    free(device_auth->user_code);
    memset(device_auth, 0, sizeof(*device_auth));
}

/* The endpoint reports errors as error.code, a bare error string, or a top-level code. */
static const char *oauth_error_code(const json_t *root)
{
    json_t *error = json_object_get(root, "error");
    const char *code = json_string_value(json_object_get(error, "code"));
    if (!code)
        code = json_string_value(error);
    if (!code)
        code = json_string_value(json_object_get(root, "code"));
    return code;
}

enum codex_poll_result codex_login_classify_poll(long http_status, const char *body,
                                                 char **authorization_code, char **code_verifier)
{
    json_t *root = body ? json_loads(body, 0, NULL) : NULL;

    if (http_status >= 200 && http_status < 300) {
        const char *code = json_string_value(json_object_get(root, "authorization_code"));
        const char *verifier = json_string_value(json_object_get(root, "code_verifier"));
        enum codex_poll_result result = CODEX_POLL_FAILED;
        if (code && *code && verifier && *verifier) {
            *authorization_code = xstrdup(code);
            *code_verifier = xstrdup(verifier);
            result = CODEX_POLL_AUTHORIZED;
        }
        json_decref(root);
        return result;
    }

    const char *error_code = oauth_error_code(root);
    enum codex_poll_result result;
    if (error_code && strcmp(error_code, "slow_down") == 0)
        result = CODEX_POLL_SLOW_DOWN;
    else if (http_status == 403 || http_status == 404 ||
             (error_code && strstr(error_code, "authorization_pending")))
        result = CODEX_POLL_PENDING;
    else
        result = CODEX_POLL_FAILED;
    json_decref(root);
    return result;
}

char *codex_login_build_exchange_body(const char *authorization_code, const char *code_verifier,
                                      const char *redirect_uri)
{
    struct buf form;
    buf_init(&form);
    buf_append_str(&form, "grant_type=authorization_code&code=");
    url_encode_append(&form, authorization_code);
    buf_append_str(&form, "&redirect_uri=");
    url_encode_append(&form, redirect_uri);
    buf_append_str(&form, "&client_id=");
    url_encode_append(&form, CODEX_OAUTH_CLIENT_ID);
    buf_append_str(&form, "&code_verifier=");
    url_encode_append(&form, code_verifier);
    return buf_steal(&form);
}

char *codex_login_build_authorize_url(const char *code_challenge, const char *state,
                                      const char *redirect_uri)
{
    struct buf url;
    buf_init(&url);
    buf_append_str(&url, CODEX_AUTHORIZE_ENDPOINT
                   "?response_type=code&client_id=" CODEX_OAUTH_CLIENT_ID "&redirect_uri=");
    url_encode_append(&url, redirect_uri);
    buf_append_str(&url, "&scope=");
    url_encode_append(&url, "openid profile email offline_access");
    buf_append_str(&url, "&code_challenge=");
    url_encode_append(&url, code_challenge);
    buf_append_str(&url, "&code_challenge_method=S256&state=");
    url_encode_append(&url, state);
    /* Both extra parameters mirror the codex CLI: organization claims land in the id_token, and
     * the simplified flow selects the ChatGPT-subscription consent page. */
    buf_append_str(&url, "&id_token_add_organizations=true&codex_cli_simplified_flow=true"
                         "&originator=hax");
    return buf_steal(&url);
}

json_t *codex_login_entry_from_exchange(const char *body)
{
    json_t *root = body ? json_loads(body, 0, NULL) : NULL;
    if (!root)
        return NULL;

    const char *id_token = json_string_value(json_object_get(root, "id_token"));
    const char *access_token = json_string_value(json_object_get(root, "access_token"));
    const char *refresh_token = json_string_value(json_object_get(root, "refresh_token"));
    if (!id_token || !*id_token || !access_token || !*access_token || !refresh_token ||
        !*refresh_token) {
        json_decref(root);
        return NULL;
    }

    /* The account id is fixed at login: refresh responses may omit the id_token, so it cannot be
     * re-derived later. */
    char *account_id = codex_jwt_account_id(id_token);
    if (!account_id)
        account_id = codex_jwt_account_id(access_token);
    if (!account_id) {
        json_decref(root);
        return NULL;
    }

    json_t *entry = json_pack("{s:s, s:s, s:s, s:s}", "access_token", access_token, "refresh_token",
                              refresh_token, "id_token", id_token, "account_id", account_id);
    free(account_id);
    json_decref(root);
    return entry;
}

int codex_login_apply_refresh(json_t *entry, const char *body)
{
    json_t *root = body ? json_loads(body, 0, NULL) : NULL;
    if (!root)
        return -1;

    const char *access_token = json_string_value(json_object_get(root, "access_token"));
    if (!access_token || !*access_token) {
        json_decref(root);
        return -1;
    }

    const char *tokens[] = {"access_token", "refresh_token"};
    for (size_t i = 0; i < sizeof(tokens) / sizeof(tokens[0]); i++) {
        const char *value = json_string_value(json_object_get(root, tokens[i]));
        if (value && *value)
            json_object_set_new(entry, tokens[i], json_string(value));
    }

    /* Pool identity is keyed by the id_token email: a refresh response carrying an id_token
     * without an email (or a different email) must never re-key the entry or orphan
     * active_account_id. Absent/omitted id_token likewise keeps the stored one. */
    const char *id_token = json_string_value(json_object_get(root, "id_token"));
    if (id_token && *id_token) {
        char *new_email = codex_jwt_email(id_token);
        const char *old_id_token = json_string_value(json_object_get(entry, "id_token"));
        char *old_email = old_id_token ? codex_jwt_email(old_id_token) : NULL;
        int same_identity = new_email && old_email && strcmp(new_email, old_email) == 0;
        int both_anonymous = !new_email && !old_email;
        free(new_email);
        free(old_email);
        if (same_identity || both_anonymous)
            json_object_set_new(entry, "id_token", json_string(id_token));
    }
    json_decref(root);
    return 0;
}

/* Locate the exact account array slot of `account` in `next`, a deep copy of `entry`, so
 * mutations never hit a sibling that merely shares a bare account_id. */
static json_t *copied_account_slot(json_t *entry, json_t *next, json_t *account)
{
    json_t *array = entry ? json_object_get(entry, "accounts") : NULL;
    if (!json_is_array(array))
        return next;
    json_t *next_array = json_object_get(next, "accounts");
    for (size_t i = 0; i < json_array_size(array); i++) {
        if (json_array_get(array, i) == account)
            return json_array_get(next_array, i);
    }
    return NULL;
}

/* ---------- refresh lifecycle ---------- */

int codex_login_token_as_fresh(const char *candidate, const char *current)
{
    long candidate_exp = codex_jwt_exp(candidate);
    long current_exp = codex_jwt_exp(current);
    if (candidate_exp == 0 || current_exp == 0)
        return 1;
    return candidate_exp >= current_exp;
}

int codex_login_token_expiring(const char *access_token, long margin_s)
{
    long exp = codex_jwt_exp(access_token);
    /* An unreadable exp is left to the 401 recovery path rather than refreshing every request. */
    if (exp == 0)
        return 0;
    return exp <= time(NULL) + margin_s;
}

static char *dump_compact(json_t *root)
{
    char *body = json_dumps(root, JSON_COMPACT);
    json_decref(root);
    return body;
}

static char *pool_key_of_account_object(const json_t *account)
{
    const char *account_id = json_string_value(json_object_get(account, "account_id"));
    if (!account_id || !*account_id)
        return NULL;
    char *email = codex_jwt_email(json_string_value(json_object_get(account, "id_token")));
    char *key = codex_account_pool_key(email, account_id);
    free(email);
    return key;
}

struct refresh_tx {
    /* the credential the caller holds */
    const char *current_access_token;
    const char *current_refresh_token;
    const char *current_pool_key;
    const char *current_email;
    int force;
    http_tick_cb tick;
    void *tick_user;
    json_t *adopted; /* out: owned entry the caller should adopt */
    int refreshed;   /* out: a token POST was attempted */
    int ran;         /* out: the transaction reached its decision (the lock was acquired) */
    int transient;   /* out: the failure was retryable rather than a rejected login */
    int rejected;    /* out: the grant was definitively rejected (entry kept, needs_relogin) */
    char *spent_refresh_token; /* out: heap copy of the store refresh grant actually submitted */
};

int codex_login_refresh_rejected(long http_status, const char *body)
{
    if (http_status < 400 || http_status >= 500)
        return 0;

    json_t *root = body ? json_loads(body, 0, NULL) : NULL;
    const char *code = oauth_error_code(root);
    static const char *const TERMINAL[] = {"invalid_grant", "refresh_token_expired",
                                           "refresh_token_reused", "refresh_token_invalidated"};
    int rejected = 0;
    for (size_t i = 0; code && i < sizeof(TERMINAL) / sizeof(TERMINAL[0]); i++)
        if (strcmp(code, TERMINAL[i]) == 0)
            rejected = 1;
    json_decref(root);
    return rejected;
}

/* A dispatched rotation must complete even when the user cancels the surrounding operation: the
 * server may already have consumed the refresh token, and abandoning the response would strand
 * the login on a spent token. Tick calls still animate progress; only the abort signal is
 * withheld, bounded by the request timeout. */
struct rotation_tick_guard {
    http_tick_cb tick;
    void *tick_user;
};

static int rotation_tick(void *user)
{
    struct rotation_tick_guard *guard = user;
    if (guard->tick)
        guard->tick(guard->tick_user);
    return 0;
}

/* The whole rotation runs under the store lock, so a sibling process that also needs a refresh
 * blocks here, then adopts the rotated entry instead of spending the same refresh token twice.
 * Only store writers wait on the lock; plain reads never do. A missing entry is a concurrent
 * /logout and must not be resurrected. The locked store entry's refresh_token is the lineage
 * authority: an in-memory token superseded on disk (or an external rotation) must never be spent
 * ahead of the store's current refresh_token. */
static enum cred_store_verdict refresh_transaction(json_t *entry, json_t **replacement, void *user)
{
    struct refresh_tx *tx = user;
    tx->ran = 1;
    if (!entry)
        return CRED_STORE_KEEP;

    /* Never adopt or refresh across an account boundary: a /login into a different account must
     * not silently take over this session, nor have this lineage's tokens merged into its entry. */
    json_t *account = codex_accounts_entry_find(entry, tx->current_pool_key);
    if (!account)
        return CRED_STORE_KEEP;

    /* A bare or legacy pool_key can resolve via codex_accounts_entry_find's first-match
     * account_id fallback onto another workspace sibling: never adopt or spend tokens of a
     * row whose known email conflicts with the caller's identity. */
    if (tx->current_email && *tx->current_email) {
        const char *row_id_token = json_string_value(json_object_get(account, "id_token"));
        char *row_email = row_id_token ? codex_jwt_email(row_id_token) : NULL;
        if (!row_email)
            row_email = xstrdup(json_string_value(json_object_get(account, "email")));
        int email_conflict = row_email && *row_email && strcmp(row_email, tx->current_email) != 0;
        free(row_email);
        if (email_conflict)
            return CRED_STORE_KEEP;
    }

    const char *entry_access = json_string_value(json_object_get(account, "access_token"));
    const char *entry_refresh = json_string_value(json_object_get(account, "refresh_token"));
    if (!entry_access || !*entry_access || !entry_refresh || !*entry_refresh)
        return CRED_STORE_KEEP;

    int entry_differs = strcmp(entry_access, tx->current_access_token) != 0 ||
                        strcmp(entry_refresh, tx->current_refresh_token) != 0;
    int entry_as_fresh = codex_login_token_as_fresh(entry_access, tx->current_access_token);
    if (entry_differs && entry_as_fresh &&
        (tx->force || !codex_login_token_expiring(entry_access, CODEX_TOKEN_REFRESH_MARGIN_S))) {
        /* Another process already rotated; adopt its credential without a POST. */
        tx->adopted = json_incref(entry);
        return CRED_STORE_KEEP;
    }

    /* Always spend the locked store row's refresh grant, never a possibly stale in-memory one. */
    (void)entry_as_fresh;
    const char *refresh_token = entry_refresh;
    tx->spent_refresh_token = xstrdup(refresh_token);
    trace_register_secret(refresh_token);
    char *request_body =
        dump_compact(json_pack("{s:s, s:s, s:s}", "client_id", CODEX_OAUTH_CLIENT_ID, "grant_type",
                               "refresh_token", "refresh_token", refresh_token));
    char *response = NULL;
    long status = 0;
    struct rotation_tick_guard tick_guard = {.tick = tx->tick, .tick_user = tx->tick_user};
    int result = http_post(CODEX_TOKEN_ENDPOINT, NULL, "application/json", request_body,
                           strlen(request_body), CODEX_LOGIN_HTTP_TIMEOUT_S, 0, rotation_tick,
                           &tick_guard, &response, &status);
    free(request_body);
    tx->refreshed = 1;
    if (result != 0 || status < 200 || status >= 300 || !response) {
        int rejected = result == 0 && codex_login_refresh_rejected(status, response);
        tx->transient = !rejected;
        tx->rejected = rejected;
        free(response);
        /* A definitively rejected grant is never evicted: mark only this pool entry as
         * needing re-login (siblings byte-identical, count and pin unchanged) so later loads
         * and rotation skip it until an explicit re-login. */
        if (rejected) {
            if (json_is_true(json_object_get(account, "needs_relogin")))
                return CRED_STORE_KEEP;
            json_t *next = json_deep_copy(entry);
            json_t *next_account = next ? copied_account_slot(entry, next, account) : NULL;
            if (!next_account) {
                json_decref(next);
                return CRED_STORE_KEEP;
            }
            json_object_set_new(next_account, "needs_relogin", json_true());
            *replacement = next;
            return CRED_STORE_WRITE;
        }
        return CRED_STORE_KEEP;
    }

    /* entry is borrowed from root: mutate and return an owned deep copy so a failed save or
     * store-side reference count never disturbs or frees the caller's loaded tree. */
    json_t *next = json_deep_copy(entry);
    json_t *next_account = next ? copied_account_slot(entry, next, account) : NULL;
    if (!next_account || codex_login_apply_refresh(next_account, response) != 0) {
        /* A 2xx that does not parse as a token response is gateway interference, not a verdict
         * on the grant. */
        tx->transient = 1;
        json_decref(next);
        free(response);
        return CRED_STORE_KEEP;
    }
    json_object_del(next_account, "needs_relogin");
    free(response);
    tx->adopted = json_deep_copy(next);
    *replacement = next;
    return CRED_STORE_WRITE;
}

struct repersist_ctx {
    const char *pool_key;
    const char *spent_refresh_token;
    json_t *bundle;
};

/* Retry persisting a rotated bundle only while the store still holds the exact spent
 * refresh grant we rotated from; never clobber a newer sibling rotation. */
static enum cred_store_verdict repersist_transaction(json_t *entry, json_t **replacement,
                                                     void *user)
{
    struct repersist_ctx *ctx = user;
    if (!entry || !ctx->pool_key || !ctx->spent_refresh_token || !ctx->bundle)
        return CRED_STORE_KEEP;
    json_t *account = codex_accounts_entry_find(entry, ctx->pool_key);
    const char *cur_refresh =
        account ? json_string_value(json_object_get(account, "refresh_token")) : NULL;
    if (!cur_refresh || strcmp(cur_refresh, ctx->spent_refresh_token) != 0)
        return CRED_STORE_KEEP;
    json_t *src_account = codex_accounts_entry_find(ctx->bundle, ctx->pool_key);
    if (!src_account)
        return CRED_STORE_KEEP;
    json_t *next = json_deep_copy(entry);
    json_t *dst = next ? copied_account_slot(entry, next, account) : NULL;
    if (!dst) {
        json_decref(next);
        return CRED_STORE_KEEP;
    }
    const char *keys[] = {"access_token", "refresh_token", "id_token"};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        json_t *val = json_object_get(src_account, keys[i]);
        if (val)
            json_object_set(dst, keys[i], val);
    }
    json_object_del(dst, "needs_relogin");
    *replacement = next;
    return CRED_STORE_WRITE;
}

enum codex_refresh_result codex_login_ensure_fresh(struct codex_auth *auth, int force,
                                                   http_tick_cb tick, void *tick_user)
{
    if (auth->source != CODEX_AUTH_SOURCE_HAX)
        return force ? CODEX_REFRESH_DEAD : CODEX_REFRESH_FRESH;

    if (!force && !codex_login_token_expiring(auth->access_token, CODEX_TOKEN_REFRESH_MARGIN_S))
        return CODEX_REFRESH_FRESH;

    char *pool_key = codex_account_pool_key(auth->email, auth->account_id);
    struct refresh_tx tx = {
        .current_access_token = auth->access_token,
        .current_refresh_token = auth->refresh_token,
        .current_pool_key = pool_key,
        .current_email = auth->email,
        .force = force,
        .tick = tick,
        .tick_user = tick_user,
    };
    int stored = cred_store_update("codex", refresh_transaction, &tx);
    if (tx.rejected) {
        if (tx.adopted)
            json_decref(tx.adopted);
        free(tx.spent_refresh_token);
        free(pool_key);
        return CODEX_REFRESH_REJECTED;
    }
    if (!tx.adopted) {
        /* An unacquired lock is an environment hiccup, not a verdict on the login. */
        free(tx.spent_refresh_token);
        free(pool_key);
        return tx.transient || !tx.ran ? CODEX_REFRESH_TRANSIENT : CODEX_REFRESH_DEAD;
    }

    /* Losing this write leaves the store a rotation behind; the in-memory adoption below carries
     * this session, and the next rotation's stale-behind overwrite retries the persist. */
    if (tx.refreshed && stored != 1) {
        struct repersist_ctx rctx = {
            .pool_key = tx.current_pool_key,
            .spent_refresh_token = tx.spent_refresh_token,
            .bundle = tx.adopted,
        };
        int repersisted = cred_store_update("codex", repersist_transaction, &rctx);
        if (repersisted != 1) {
            char *path = cred_store_file_path();
            hax_warn("cannot persist refreshed codex login to %s",
                     path ? path : "the state directory");
            free(path);
        }
    }

    free(tx.spent_refresh_token);
    struct codex_auth refreshed;
    json_t *adopted_account =
        tx.current_pool_key ? codex_accounts_entry_find(tx.adopted, tx.current_pool_key) : NULL;
    enum codex_auth_status adopted_status =
        codex_auth_from_store_entry(adopted_account ? adopted_account : tx.adopted, &refreshed);
    json_decref(tx.adopted);
    free(pool_key);
    if (adopted_status != CODEX_AUTH_OK)
        return CODEX_REFRESH_DEAD;
    trace_register_secret(refreshed.refresh_token);

    codex_auth_release(auth);
    *auth = refreshed;
    return CODEX_REFRESH_FRESH;
}

/* ---------- interactive login / logout ---------- */

char *codex_login_status(void)
{
    struct codex_auth auth;
    if (codex_auth_load(&auth, NULL) != CODEX_AUTH_OK)
        return NULL;

    char *description;
    if (auth.source == CODEX_AUTH_SOURCE_HAX)
        description = auth.email ? xasprintf("logged in as %s — hax manages this token", auth.email)
                                 : xstrdup("logged in — hax manages this token");
    else
        description = xasprintf("using codex CLI credentials%s%s (read-only) — log in to let hax "
                                "manage its own token",
                                auth.email ? " of " : "", auth.email ? auth.email : "");
    codex_auth_release(&auth);
    return description;
}

int codex_login_present(void)
{
    json_t *entry = cred_store_get("codex");
    if (!entry)
        return 0;

    struct codex_auth auth;
    int present = codex_auth_from_store_entry(entry, &auth) == CODEX_AUTH_OK;
    json_decref(entry);
    if (present)
        codex_auth_release(&auth);
    return present;
}

static int request_usercode(struct codex_device_auth *device_auth)
{
    char *request_body = dump_compact(json_pack("{s:s}", "client_id", CODEX_OAUTH_CLIENT_ID));

    struct busy *busy = busy_begin("contacting auth.openai.com...");
    char *response = NULL;
    long status = 0;
    int result = http_post(CODEX_DEVICE_USERCODE_ENDPOINT, NULL, "application/json", request_body,
                           strlen(request_body), CODEX_LOGIN_HTTP_TIMEOUT_S, 0, busy_tick, NULL,
                           &response, &status);
    int cancelled = busy_end(busy);
    free(request_body);
    if (cancelled) {
        free(response);
        return 1;
    }

    if (result != 0 || status < 200 || status >= 300) {
        if (status == 404) {
            ui_error("device login is not enabled for this endpoint — log in with the codex CLI "
                     "and hax will pick up its credentials");
        } else {
            char *message = format_api_error(status, response);
            ui_error("device login request failed: %s", message);
            free(message);
        }
        free(response);
        return -1;
    }

    int parsed = codex_login_parse_usercode(response, device_auth);
    free(response);
    if (parsed != 0) {
        ui_error("unrecognized device login response from auth.openai.com");
        return -1;
    }
    return 0;
}

/* Returns like codex_login_run; on 0 the outputs are owned. */
static int poll_for_authorization(const struct codex_device_auth *device_auth,
                                  char **authorization_code, char **code_verifier)
{
    char *poll_body =
        dump_compact(json_pack("{s:s, s:s}", "device_auth_id", device_auth->device_auth_id,
                               "user_code", device_auth->user_code));
    long interval_ms = device_auth->interval_s * 1000;
    long deadline = monotonic_ms() + CODEX_DEVICE_DEADLINE_MS;
    char *error = NULL;
    int cancelled = 0;

    struct busy *busy = busy_begin("waiting for browser approval...");
    for (;;) {
        if (retry_sleep_with_tick(interval_ms, busy_tick, NULL)) {
            cancelled = 1;
            break;
        }
        if (monotonic_ms() >= deadline) {
            error = xstrdup("login timed out — the code expired before it was approved");
            break;
        }

        char *response = NULL;
        long status = 0;
        int result = http_post(CODEX_DEVICE_TOKEN_ENDPOINT, NULL, "application/json", poll_body,
                               strlen(poll_body), CODEX_LOGIN_HTTP_TIMEOUT_S, 0, busy_tick, NULL,
                               &response, &status);
        if (result != 0) {
            free(response);
            error = xstrdup("cannot reach auth.openai.com — check your network");
            break;
        }

        enum codex_poll_result poll_result =
            codex_login_classify_poll(status, response, authorization_code, code_verifier);
        if (poll_result == CODEX_POLL_FAILED) {
            char *message = format_api_error(status, response);
            error = xasprintf("login was rejected: %s", message);
            free(message);
        }
        free(response);
        if (poll_result == CODEX_POLL_AUTHORIZED || poll_result == CODEX_POLL_FAILED)
            break;
        if (poll_result == CODEX_POLL_SLOW_DOWN)
            interval_ms += 5000;
    }
    cancelled |= busy_end(busy);
    free(poll_body);

    if (cancelled) {
        free(error);
        free(*authorization_code);
        free(*code_verifier);
        *authorization_code = NULL;
        *code_verifier = NULL;
        return 1;
    }
    if (error) {
        ui_error("%s", error);
        free(error);
        return -1;
    }
    return 0;
}

/* The percent-encoded form of a credential is as sensitive as the raw value and is what the
 * traced request body actually contains. */
static void register_form_secret(const char *value)
{
    trace_register_secret(value);
    char *encoded_value = url_encode(value);
    trace_register_secret(encoded_value);
    free(encoded_value);
}

static json_t *exchange_authorization_code(const char *authorization_code,
                                           const char *code_verifier, const char *redirect_uri,
                                           int *cancelled)
{
    register_form_secret(authorization_code);
    register_form_secret(code_verifier);
    char *exchange_body =
        codex_login_build_exchange_body(authorization_code, code_verifier, redirect_uri);

    struct busy *busy = busy_begin("completing login...");
    char *response = NULL;
    long status = 0;
    int result = http_post(CODEX_TOKEN_ENDPOINT, NULL, "application/x-www-form-urlencoded",
                           exchange_body, strlen(exchange_body), CODEX_LOGIN_HTTP_TIMEOUT_S, 0,
                           busy_tick, NULL, &response, &status);
    int interrupted = busy_end(busy);
    free(exchange_body);

    /* An Esc queued behind a completed exchange is outranked by it: the authorization code is
     * consumed, so completing the login beats discarding an active credential. Cancellation is
     * honored only when the exchange did not succeed. */
    *cancelled = 0;
    if (result != 0 || status < 200 || status >= 300) {
        if (interrupted) {
            *cancelled = 1;
            free(response);
            return NULL;
        }
        char *message = format_api_error(status, response);
        ui_error("token exchange failed: %s", message);
        free(message);
        free(response);
        return NULL;
    }

    json_t *entry = codex_login_entry_from_exchange(response);
    free(response);
    if (!entry)
        ui_error("token exchange returned an unusable response");
    return entry;
}

/* Best-effort: a token no longer stored anywhere would otherwise stay authorized server-side
 * with no way to revoke it from hax. Returns 0 when the endpoint acknowledged the revocation. */
static int revoke_refresh_token(const char *refresh_token, const char *busy_label)
{
    trace_register_secret(refresh_token);
    char *request_body =
        dump_compact(json_pack("{s:s, s:s, s:s}", "token", refresh_token, "token_type_hint",
                               "refresh_token", "client_id", CODEX_OAUTH_CLIENT_ID));
    struct busy *busy = busy_begin(busy_label);
    char *response = NULL;
    long status = 0;
    int result = http_post(CODEX_REVOKE_ENDPOINT, NULL, "application/json", request_body,
                           strlen(request_body), CODEX_REVOKE_TIMEOUT_S, 0, busy_tick, NULL,
                           &response, &status);
    busy_end(busy);
    free(response);
    free(request_body);
    return result == 0 && status >= 200 && status < 300 ? 0 : -1;
}

int codex_login_revoke_refresh_token(const char *refresh_token, const char *busy_label)
{
    return revoke_refresh_token(refresh_token, busy_label);
}

struct login_install_ctx {
    json_t *replacement;
    char *superseded; /* out: owned refresh token the install displaced, or NULL */
};

/* Installing into the account pool keeps the other accounts' credentials; the new login becomes
 * the active account. Capturing the displaced token in the same transaction keeps the revocation
 * aimed at exactly what was overwritten — and only within the same account: another account's
 * lineage is never revoked by this login. */
static enum cred_store_verdict install_login_entry(json_t *entry, json_t **replacement, void *user)
{
    struct login_install_ctx *ctx = user;
    char *previous_key = pool_key_of_account_object(ctx->replacement);
    json_t *previous_account =
        entry && previous_key ? codex_accounts_entry_find(entry, previous_key) : NULL;
    free(previous_key);
    const char *previous =
        previous_account ? json_string_value(json_object_get(previous_account, "refresh_token"))
                         : NULL;
    const char *incoming = json_string_value(json_object_get(ctx->replacement, "refresh_token"));
    if (previous && *previous && (!incoming || strcmp(previous, incoming) != 0))
        ctx->superseded = xstrdup(previous);
    *replacement = codex_accounts_entry_upsert(entry, ctx->replacement);
    return *replacement ? CRED_STORE_WRITE : CRED_STORE_KEEP;
}

/* Store `entry` (borrowed) as the codex login and report the outcome. Returns 0 on success, -1
 * when the store cannot be written (reported, with the orphaned grant revoked). */
static int install_login_and_report(json_t *entry)
{
    trace_register_secret(json_string_value(json_object_get(entry, "refresh_token")));
    struct login_install_ctx install = {.replacement = entry};
    if (cred_store_update("codex", install_login_entry, &install) != 1) {
        char *path = cred_store_file_path();
        ui_error("cannot write %s", path ? path : "the hax state directory");
        free(path);
        free(install.superseded);
        /* The grant would otherwise stay active with its token stored nowhere. */
        if (revoke_refresh_token(json_string_value(json_object_get(entry, "refresh_token")),
                                 "revoking unsaved login...") != 0)
            ui_note("could not revoke the unsaved login server-side — it expires on its own");
        return -1;
    }
    if (install.superseded) {
        if (revoke_refresh_token(install.superseded, "revoking previous login...") != 0)
            ui_note("could not revoke the previous login server-side — it expires on its own");
        free(install.superseded);
    }

    char *email = codex_jwt_email(json_string_value(json_object_get(entry, "id_token")));
    ui_note("logged in%s%s — hax now manages this token", email ? " as " : "", email ? email : "");
    free(email);
    return 0;
}

/* Returns like codex_login_run. */
static int login_with_device_flow(void)
{
    struct codex_device_auth device_auth;
    int result = request_usercode(&device_auth);
    if (result != 0)
        return result;

    /* Until approval completes, this pair lets any client claim the authorization, so it must not
     * reach a trace file through the poll request body. */
    trace_register_secret(device_auth.device_auth_id);
    trace_register_secret(device_auth.user_code);

    const char *clipboard_error = NULL;
    int copied =
        clipboard_copy(device_auth.user_code, strlen(device_auth.user_code), &clipboard_error) == 0;
    printf("  open " ANSI_BOLD CODEX_DEVICE_VERIFY_URL ANSI_BOLD_OFF "\n");
    printf("  and enter code " ANSI_BOLD "%s" ANSI_BOLD_OFF "%s\n", device_auth.user_code,
           copied ? ANSI_DIM " (copied to clipboard)" ANSI_RESET : "");
    /* A blank line keeps the eventual outcome from running into the instructions. */
    putchar('\n');

    char *authorization_code = NULL;
    char *code_verifier = NULL;
    result = poll_for_authorization(&device_auth, &authorization_code, &code_verifier);
    codex_device_auth_release(&device_auth);
    if (result != 0)
        return result;

    int cancelled = 0;
    json_t *entry = exchange_authorization_code(authorization_code, code_verifier,
                                                CODEX_DEVICE_REDIRECT_URI, &cancelled);
    free(authorization_code);
    free(code_verifier);
    if (!entry)
        return cancelled ? 1 : -1;

    int installed = install_login_and_report(entry);
    json_decref(entry);
    return installed;
}

/* Returns like codex_login_run. */
static int login_with_browser_flow(void)
{
    int port = 0;
    struct oauth_listener *listener = oauth_listener_open(
        CODEX_BROWSER_PORTS, sizeof(CODEX_BROWSER_PORTS) / sizeof(CODEX_BROWSER_PORTS[0]), &port);
    if (!listener) {
        ui_error("cannot listen on localhost port 1455 or 1457 (already in use?) — close the "
                 "conflicting program or use device login");
        return -1;
    }

    char *code_verifier = NULL;
    char *code_challenge = NULL;
    oauth_pkce_generate(&code_verifier, &code_challenge);
    char *state = oauth_state_generate();
    /* The allow-listed redirect URIs are registered against the name "localhost"; the listener
     * covers both loopback address families behind it. */
    char *redirect_uri = xasprintf("http://localhost:%d" CODEX_BROWSER_CALLBACK_PATH, port);
    char *authorize_url = codex_login_build_authorize_url(code_challenge, state, redirect_uri);

    browser_open_url(authorize_url);
    const char *clipboard_error = NULL;
    int copied = clipboard_copy(authorize_url, strlen(authorize_url), &clipboard_error) == 0;
    /* Flush-left so the URL's soft-wrapped rows stay aligned and terminals rejoin them on copy;
     * an indented hard wrap would corrupt the copied URL. The other lines stay short enough not
     * to wrap on narrow terminals. */
    printf("  approve the login in your browser, or open\n");
    printf(ANSI_BOLD "%s" ANSI_BOLD_OFF "\n", authorize_url);
    if (copied)
        printf(ANSI_DIM "  (link copied to clipboard)" ANSI_RESET "\n");
    /* A blank line keeps the eventual outcome from running into the instructions. */
    putchar('\n');

    char *authorization_code = NULL;
    char *denial = NULL;
    struct busy *busy = busy_begin("waiting for browser approval...");
    enum oauth_redirect_result redirect = oauth_listener_wait(
        listener, CODEX_BROWSER_CALLBACK_PATH, state, monotonic_ms() + CODEX_BROWSER_DEADLINE_MS,
        busy_tick, NULL, &authorization_code, &denial);
    int cancelled = busy_end(busy);
    oauth_listener_close(listener);

    int result = -1;
    if (cancelled || redirect == OAUTH_REDIRECT_CANCELLED) {
        result = 1;
    } else if (redirect == OAUTH_REDIRECT_CODE) {
        json_t *entry = exchange_authorization_code(authorization_code, code_verifier, redirect_uri,
                                                    &cancelled);
        if (entry) {
            result = install_login_and_report(entry);
            json_decref(entry);
        } else {
            result = cancelled ? 1 : -1;
        }
    } else if (redirect == OAUTH_REDIRECT_DENIED) {
        ui_error("login was rejected: %s", denial);
    } else if (redirect == OAUTH_REDIRECT_TIMEOUT) {
        ui_error("login timed out — no browser approval arrived");
    } else {
        ui_error("the localhost login listener failed");
    }

    free(denial);
    free(authorization_code);
    free(authorize_url);
    free(redirect_uri);
    free(state);
    free(code_challenge);
    free(code_verifier);
    return result;
}

int codex_login_run(void)
{
    /* Without a TTY the flow picker cannot run, and only the device flow works unattended. */
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO))
        return login_with_device_flow();

    const struct picker_item items[] = {
        {.label = "browser", .detail = "sign in at auth.openai.com on this machine"},
        {.label = "device code", .detail = "enter a code shown here — works over ssh"},
    };
    struct picker_opts options = {
        .title = "log in to ChatGPT with",
        .items = items,
        .item_count = sizeof(items) / sizeof(items[0]),
    };
    long selected = picker_run(&options);
    if (selected < 0)
        return 1;
    return selected == 0 ? login_with_browser_flow() : login_with_device_flow();
}

static const char *CODEX_LOGOUT_ALL_MSG = "--all is not supported by /logout; use /accounts remove "
                                          "<account> to remove a specific account";

int codex_logout_parse_args(const char *argument, char **provider_out, char **error_out)
{
    if (provider_out)
        *provider_out = NULL;
    if (error_out)
        *error_out = NULL;
    if (!argument || !*argument)
        return 0;

    char *copy = xstrdup(argument);
    char *provider = NULL;
    int rc = 0;

    /* First pass: any --all token anywhere wins with the dedicated rejection. */
    for (char *p = copy; *p;) {
        while (*p && isspace((unsigned char)*p))
            p++;
        char *start = p;
        while (*p && !isspace((unsigned char)*p))
            p++;
        char saved = *p;
        *p = '\0';
        if (start != p && strcmp(start, "--all") == 0) {
            if (error_out)
                *error_out = xstrdup(CODEX_LOGOUT_ALL_MSG);
            rc = -1;
            *p = saved;
            break;
        }
        *p = saved;
    }

    if (rc == 0) {
        for (char *p = copy; *p;) {
            while (*p && isspace((unsigned char)*p))
                p++;
            if (!*p)
                break;
            char *start = p;
            while (*p && !isspace((unsigned char)*p))
                p++;
            char saved = *p;
            *p = '\0';
            if (start[0] == '-') {
                if (error_out)
                    *error_out = xasprintf("unknown /logout flag '%s'", start);
                rc = -1;
            } else if (!provider) {
                provider = xstrdup(start);
            } else {
                if (error_out)
                    *error_out = xasprintf("unexpected /logout argument '%s'", start);
                rc = -1;
            }
            *p = saved;
            if (rc != 0)
                break;
        }
    }

    free(copy);
    if (rc != 0) {
        free(provider);
        return -1;
    }
    if (provider_out)
        *provider_out = provider;
    else
        free(provider);
    return 0;
}

struct logout_ctx {
    int removed;
    char *refresh_token;
};

static enum cred_store_verdict logout_transaction(json_t *entry, json_t **replacement, void *user)
{
    struct logout_ctx *logout = user;
    if (!entry)
        return CRED_STORE_KEEP;

    const char *active = json_string_value(json_object_get(entry, "active_account_id"));
    if (!active || !*active)
        active = json_string_value(json_object_get(entry, "account_id"));
    if (!active || !*active) {
        json_t *array = json_object_get(entry, "accounts");
        if (json_is_array(array) && json_array_size(array) > 0) {
            json_t *row0 = json_array_get(array, 0);
            active = json_string_value(json_object_get(row0, "account_id"));
        }
    }
    if (!active || !*active) {
        json_t *array = json_object_get(entry, "accounts");
        if (json_is_array(array) && json_array_size(array) == 0) {
            logout->removed = 1;
            return CRED_STORE_REMOVE;
        }
        return CRED_STORE_KEEP;
    }

    json_t *removed_account = codex_accounts_entry_find(entry, active);
    if (!removed_account)
        return CRED_STORE_KEEP;

    /* Remove only the active account; a sibling account takes over as active. Distinguish
     * OOM (removed stays 0) from removing the final account (last set) so OOM never deletes
     * the whole store entry. */
    int removed = 0, last = 0;
    json_t *next = codex_accounts_entry_remove_checked(entry, active, &removed, &last);
    if (!removed) {
        json_decref(next);
        return CRED_STORE_KEEP;
    }

    const char *token = json_string_value(json_object_get(removed_account, "refresh_token"));
    if (token && *token)
        logout->refresh_token = xstrdup(token);
    logout->removed = 1;
    if (last) {
        json_decref(next);
        return CRED_STORE_REMOVE;
    }
    if (!next)
        return CRED_STORE_KEEP;
    *replacement = next;
    return CRED_STORE_WRITE;
}

int codex_logout_run(void)
{
    /* Fetch-modify-write is one transaction so the revocation targets exactly the removed token;
     * a separate read could revoke a token that a concurrent refresh had already rotated away. */
    struct logout_ctx ctx = {0};
    int updated = cred_store_update("codex", logout_transaction, &ctx);
    if (updated < 0) {
        char *path = cred_store_file_path();
        ui_error("cannot update %s", path ? path : "the hax state directory");
        free(path);
        free(ctx.refresh_token);
        return -1;
    }
    if (!ctx.removed) {
        free(ctx.refresh_token);
        return 0;
    }

    /* Local removal always succeeds — logging out must work offline — so a failed revocation is
     * reported rather than blocking it. */
    if (ctx.refresh_token && revoke_refresh_token(ctx.refresh_token, "revoking token...") != 0)
        ui_note("could not revoke the token server-side — it expires on its own");
    free(ctx.refresh_token);
    return 1;
}
