/* SPDX-License-Identifier: MIT */
#ifndef HAX_PROVIDERS_ACCOUNT_POOL_H
#define HAX_PROVIDERS_ACCOUNT_POOL_H

#include <jansson.h>
#include <stddef.h>

/* Route-agnostic credential pool engine: canonical pool keys, target resolution, vendor adapter
 * descriptors, exact-match quota classifier profiles, and process-local selection/notice state.
 * Link deps: jansson and xalloc only, never codex_login or http_provider. */

struct http_quota_evidence;
struct pool_notice;

/* Encode `<len>:<email>|<account_id>` when email is non-empty (decimal UTF-8 byte length, no
 * leading zeros), else bare `<account_id>`. Owned string, NULL when account_id is NULL/empty. */
char *pool_key_encode(const char *email, const char *account_id);

/* Returns 0 for a composite key (owned email and account_id out), 1 for a bare account_id
 * (*email_out NULL, *account_id_out owned key), -1 for malformed (both out NULL). */
int pool_key_decode(const char *key, char **email_out, char **account_id_out);

enum pool_target_status {
    POOL_TARGET_OK = 0,
    POOL_TARGET_NOT_FOUND = 1,
    POOL_TARGET_AMBIGUOUS = 2,
};

/* Callback view of a pool's members. key_of returns an owned string; label_of and id_of return
 * borrowed strings (either may be NULL or NULL-returning); is_enabled NULL means enabled. */
struct pool_target_source {
    size_t count;
    void *ctx;
    char *(*key_of)(void *ctx, size_t index);
    const char *(*label_of)(void *ctx, size_t index);
    const char *(*id_of)(void *ctx, size_t index);
    int (*is_enabled)(void *ctx, size_t index);
};

struct pool_target_result {
    enum pool_target_status status;
    size_t index;    /* first matched index, or SIZE_MAX when NOT_FOUND */
    size_t *matches; /* owned array of all matched indices; NULL when nmatches == 0 */
    size_t nmatches;
    int target_enabled; /* is_enabled(index) when a match exists, 0 on NOT_FOUND */
};

/* Resolve `target` over ALL members (disabled included, so uniqueness is never faked by skipping
 * disabled rows): exact key_of match first (wins even if another label equals target), then
 * unique label_of match, then unique id_of match. AMBIGUOUS lists every candidate key's index
 * in `matches`. Free with pool_target_result_free. */
enum pool_target_status pool_target_resolve(const struct pool_target_source *source,
                                            const char *target, struct pool_target_result *out);
void pool_target_result_free(struct pool_target_result *result);

/* Standard JSON account-object accessors shared by store-backed adapters. */
const char *pool_account_id_json(const json_t *account); /* "account_id", else "id"; borrowed */
char *pool_account_email_json(const json_t *account); /* owned non-empty "email" string or NULL */
char *pool_account_label_json(const json_t *account); /* owned email else raw id (or NULL) */
int pool_account_is_enabled_json(const json_t *account); /* !disabled && !needs_relogin */

enum pool_capability {
    POOL_CAP_NONE = 0,
    POOL_CAP_STORE = 1u << 0,          /* backed by cred_store accounts[] */
    POOL_CAP_ENV = 1u << 1,            /* backed by api_key_pool_env */
    POOL_CAP_LOGIN = 1u << 2,          /* login_add is supported */
    POOL_CAP_REMOVE = 1u << 3,         /* local removal is supported */
    POOL_CAP_REVOKE = 1u << 4,         /* removal can also revoke the grant server-side */
    POOL_CAP_QUOTA_FAILOVER = 1u << 5, /* route opts into classify_quota failover */
};

enum pool_auth_scheme {
    POOL_AUTH_BEARER = 0,    /* Authorization: Bearer <token> */
    POOL_AUTH_X_API_KEY = 1, /* x-api-key: <token> */
};

/* Vendor adapter for a pool family. Generic callers must branch on capability flags and NULL
 * slots, never on route names. */
struct pool_vendor_ops {
    const char *name;      /* borrowed static label (e.g. "codex"); may be NULL for custom routes */
    unsigned capabilities; /* bitmask of enum pool_capability */
    char *(*key_of_json)(const json_t *account);      /* owned canonical pool key */
    char *(*label_of_json)(const json_t *account);    /* owned display label */
    const char *(*id_of_json)(const json_t *account); /* borrowed raw id */
    int (*is_enabled)(const json_t *account);         /* non-zero when pinnable/servable */
    /* Owned NULL-terminated headers for one account; model, dialect, and body untouched. */
    char **(*credential_headers)(const json_t *account, const char *session_id, int streaming);
    /* Interactive or scripted login. Returns 0 on success, -1 on failure with owned *error_out. */
    int (*login_add)(const char *route_id, const char *config_prefix, char **error_out);
    /* Remove by canonical pool key. Returns 1 removed, 0 absent, -1 on error with owned *error_out.
     * Caller owns deleting the whole store entry when the last account was removed. */
    int (*remove_revoke)(const char *route_id, const char *pool_key, int revoke, char **error_out);
    int (*classify_quota)(const struct http_quota_evidence *evidence);
};

/* Build owned NULL-terminated auth headers for `token` under `scheme`; account_id adds
 * chatgpt-account-id when non-NULL/non-empty (Bearer scheme only). */
char **pool_headers_for_token(const char *token, const char *account_id,
                              enum pool_auth_scheme scheme);

struct pool_header_marker {
    const char *header; /* exact header name associated with evidence->rate_limit_marker */
    const char *value;  /* exact case-sensitive header value */
};

/* Pure exact-match classifier profile: no regex, no eval. Eligible iff status matches
 * (when http_status > 0), died_midstream is allowed by require_not_midstream, and either a
 * header pair matches (when require_header_match or body codes are absent) or, only when
 * require_header_match is 0, an exact JSON `error.code` matches. */
struct pool_classifier_profile {
    const char *name; /* safe lookup name */
    long http_status; /* required HTTP status, or <= 0 for any status */
    int require_not_midstream;
    const struct pool_header_marker *headers;
    size_t nheaders;
    const char *const *error_codes; /* NULL-terminated exact `error.code` strings, or NULL */
    int require_header_match;
};

/* Returns the compiled-in profile for exact `name` ("codex-workspace-usage"), or NULL for
 * unknown/NULL names (callers must fail closed). */
const struct pool_classifier_profile *pool_classifier_find(const char *name);

/* `header_name` names the header field `evidence->rate_limit_marker` was read from; NULL matches
 * no header pair. Returns 1 on eligible, 0 otherwise (NULL profile/evidence -> 0). */
int pool_classifier_match(const struct pool_classifier_profile *profile, const char *header_name,
                          const struct http_quota_evidence *evidence);

/* Exact typed allow-list match: 1 iff evidence is non-NULL, status == 429, !died_midstream, and a
 * marker matches (`markers[i].header` case-insensitive vs `marker_header`, value byte-exact vs
 * evidence->rate_limit_marker) or a JSON error.code in error_body matches `error_codes`
 * byte-exactly. Pure and NULL-safe; no allow-list allocation per call. */
int pool_allowlist_quota_match(const char *marker_header,
                               const struct pool_header_marker *markers, size_t nmarkers,
                               const char *const *error_codes,
                               const struct http_quota_evidence *evidence);

enum pool_rotation_strategy {
    POOL_ROTATION_FAILOVER = 0,
    POOL_ROTATION_ROUND_ROBIN = 1,
};

/* Live callbacks over the caller's pool container (borrowed ctx). is_usable means enabled and
 * not quota-exhausted or marked needs_relogin in memory. */
struct pool_hooks {
    void *ctx;
    size_t (*count)(void *ctx);
    int (*is_usable)(void *ctx, size_t index);
    void (*mark_quota_exhausted)(void *ctx, size_t index); /* optional */
    size_t (*default_index)(void *ctx);                    /* optional; SIZE_MAX allowed */
    char *(*key_at)(void *ctx, size_t index);              /* owned pool key */
    const char *(*label_at)(void *ctx, size_t index);      /* borrowed label or NULL */
};

/* Route-agnostic selection and notice state. All strings are owned by the struct. */
struct pool_state {
    char *pin_key;      /* local pool key binding (D4); quota failover never rewrites it */
    char *route_label;  /* notice prefix, e.g. "codex" */
    int pin_explicit;   /* hard pin blocks failover and round-robin */
    size_t current;     /* serving pool index, or SIZE_MAX */
    int rr_hold_once;   /* hold current serving entry on the next round-robin turn */
    int pool_exhausted; /* last eligible quota failover pass found no remaining candidate */
    struct pool_notice *notices_head;
    struct pool_notice *notices_tail;
};

void pool_state_init(struct pool_state *st, const char *route_label);
void pool_state_free(struct pool_state *st);
/* Copy `key` into pin_key, set current and pin_explicit, clear pool_exhausted. */
void pool_state_bind(struct pool_state *st, const char *key, size_t index, int hard_pin);
/* Clear hard pin and rebind pin_key to key_at(current) when current is in range, else to
 * auth_key_fallback (borrowed; NULL allowed). Sets rr_hold_once to hold_once. */
void pool_state_unpin(struct pool_state *st, const struct pool_hooks *hooks,
                      const char *auth_key_fallback, int hold_once);

/* Cyclic next usable index strictly after `from` (skipping `exclude` unless SIZE_MAX), or
 * SIZE_MAX when none (including from >= count). */
size_t pool_next_usable_ex(const struct pool_hooks *hooks, size_t from, size_t exclude);
size_t pool_next_usable(const struct pool_hooks *hooks, size_t from);
/* Cyclic usable index starting AT `start` (wrapping); SIZE_MAX when pool empty or none usable. */
size_t pool_first_usable_from(const struct pool_hooks *hooks, size_t start);

/* Mark `from` quota-exhausted (via hooks->mark_quota_exhausted when non-NULL), set
 * st->pool_exhausted (0 on switch, 1 when none remain), and on a switch queue
 * "<route_label>: switched to account <label>" and return next index. Leaves st->current and
 * pin_key unchanged so the caller can adopt the returned index. */
size_t pool_quota_failover_step(struct pool_state *st, const struct pool_hooks *hooks, size_t from);

/* Round-robin turn decision (caller checks strategy and !pin_explicit): clears auth-turn state
 * via caller; honors rr_hold_once on the current (or default, then 0) index if usable, otherwise
 * advances to pool_next_usable. Updates rr_hold_once and returns the index to serve (or SIZE_MAX
 * when pool is empty). Leaves st->current unchanged for the caller's adopt step. */
size_t pool_rr_turn_step(struct pool_state *st, const struct pool_hooks *hooks);

/* Notice FIFO: push takes ownership of owned_text; take returns an owned string or NULL. */
void pool_state_push_notice(struct pool_state *st, char *owned_text);
char *pool_state_take_notice(struct pool_state *st);
void pool_state_queue_switch_notice(struct pool_state *st, const char *label);

#endif /* HAX_PROVIDERS_ACCOUNT_POOL_H */
