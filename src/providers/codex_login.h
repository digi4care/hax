/* SPDX-License-Identifier: MIT */
#ifndef HAX_PROVIDERS_CODEX_LOGIN_H
#define HAX_PROVIDERS_CODEX_LOGIN_H

#include <jansson.h>

#include "providers/codex_auth.h"
#include "transport/http.h"

/* ChatGPT login lifecycle for the codex provider, independent of the codex CLI: an OAuth flow
 * obtains tokens, the credential store persists them under "codex", and refresh keeps them
 * rotating. Runs on the foreground thread. */

/* Interactive login. On a TTY, offers a choice between the browser flow (authorization code plus
 * PKCE through a localhost redirect) and the device flow (a code approved on another device, so
 * it works over ssh); a non-TTY runs the device flow directly. Returns 0 on success (result
 * printed), 1 on user cancellation, -1 on failure (reported). */
int codex_login_run(void);

/* Parse `/logout` arguments. Returns 0 with optional owned `*provider_out` (NULL when absent).
 * Returns -1 with owned `*error_out` and no side effects on `--all` (any position), unknown
 * flags, or extra positional arguments. */
int codex_logout_parse_args(const char *argument, char **provider_out, char **error_out);

/* Remove only the active stored credential, revoking its refresh token best-effort; a remaining
 * pool account becomes active, and the entry is deleted only when its last credential leaves.
 * Returns 1 when a login was removed, 0 when none was stored, -1 on failure (reported). */
int codex_logout_run(void);

/* Revoke a refresh token server-side, best-effort, after its credential was already removed
 * locally (/logout, /accounts remove): local removal must work offline, so a failed revocation
 * is reported, not fatal. `busy_label` feeds the progress spinner. Returns 0 when the endpoint
 * acknowledged the revocation. */
int codex_login_revoke_refresh_token(const char *refresh_token, const char *busy_label);

enum codex_refresh_result {
    CODEX_REFRESH_FRESH,     /* `auth` is usable, possibly updated in place */
    CODEX_REFRESH_TRANSIENT, /* refresh did not complete; credentials retained for a later try */
    CODEX_REFRESH_DEAD,      /* removed or replaced by another account; /login again */
    CODEX_REFRESH_REJECTED, /* store entry retained and marked needs_relogin; pool still holds it */
};

/* Keep a hax-owned credential usable: refresh when the access token nears expiry, or
 * unconditionally with `force` after a 401, coordinating token rotation with concurrent hax
 * processes through the store. Borrowed credentials never refresh: FRESH without `force`, DEAD
 * with it. A terminal grant rejection persists `needs_relogin` on that pool entry only and
 * returns CODEX_REFRESH_REJECTED without removing the account. */
enum codex_refresh_result codex_login_ensure_fresh(struct codex_auth *auth, int force,
                                                   http_tick_cb tick, void *tick_user);

/* One line describing the current codex credential state for the login picker: the hax-owned
 * login, or the borrowed codex CLI credentials. NULL when neither exists. The caller frees. */
char *codex_login_status(void);

/* Whether a hax-owned login is stored; borrowed codex CLI credentials do not count. */
int codex_login_present(void);

/* Pure protocol helpers, exposed for tests. */

struct codex_device_auth {
    char *device_auth_id;
    char *user_code;
    long interval_s; /* poll interval, clamped to a sane range; defaulted when unreported */
};

/* Parse the device-authorization response. Returns 0 on success with owned fields, -1 otherwise. */
int codex_login_parse_usercode(const char *body, struct codex_device_auth *out);

void codex_device_auth_release(struct codex_device_auth *device_auth);

enum codex_poll_result {
    CODEX_POLL_AUTHORIZED,
    CODEX_POLL_PENDING,
    CODEX_POLL_SLOW_DOWN, /* pending; lengthen the poll interval */
    CODEX_POLL_FAILED,
};

/* Classify one poll response. On CODEX_POLL_AUTHORIZED the owned authorization code and
 * server-generated PKCE verifier are stored in the out parameters. */
enum codex_poll_result codex_login_classify_poll(long http_status, const char *body,
                                                 char **authorization_code, char **code_verifier);

/* Build the form-urlencoded authorization-code exchange body; all values percent-encoded.
 * `redirect_uri` must repeat the one the authorization was issued against. */
char *codex_login_build_exchange_body(const char *authorization_code, const char *code_verifier,
                                      const char *redirect_uri);

/* Build the browser-flow authorization URL for a PKCE challenge, CSRF state, and localhost
 * redirect URI. The caller frees. */
char *codex_login_build_authorize_url(const char *code_challenge, const char *state,
                                      const char *redirect_uri);

/* Build a credential-store entry from an exchange response, which must carry id_token,
 * access_token, and refresh_token; the account id is decoded from the token claims. Returns the
 * owned entry or NULL. */
json_t *codex_login_entry_from_exchange(const char *body);

/* Merge a refresh response into a store entry. Refresh responses may omit trailing fields;
 * present access_token/refresh_token replace stored ones and account_id is preserved. id_token
 * is replaced only when its email matches the stored id_token email (or neither has an email),
 * so an email-less refresh token response never re-keys a pooled account. Returns 0 when a new
 * access token was merged, -1 otherwise with the entry unchanged. */
int codex_login_apply_refresh(json_t *entry, const char *body);

/* Whether `candidate` is at least as fresh as `current`, ordered by JWT `exp`; an unreadable
 * expiry on either side counts as fresh, so opaque tokens stay adoptable. */
int codex_login_token_as_fresh(const char *candidate, const char *current);

/* Whether the access token's `exp` falls within `margin_s` seconds from now; an unreadable expiry
 * never counts as expiring. The margin expresses how long the caller's request must outlive the
 * token check. */
int codex_login_token_expiring(const char *access_token, long margin_s);

/* Whether a refresh response is an explicit terminal OAuth rejection of the grant. Only such
 * proof justifies marking the entry as needing re-login: proxies and gateways fabricate 4xx
 * statuses that say nothing about the token itself. */
int codex_login_refresh_rejected(long http_status, const char *body);

#endif /* HAX_PROVIDERS_CODEX_LOGIN_H */
