/* SPDX-License-Identifier: MIT */
#ifndef HAX_PROVIDERS_CODEX_ACCOUNTS_H
#define HAX_PROVIDERS_CODEX_ACCOUNTS_H

#include <jansson.h>
#include <stddef.h>

/* Codex multi-account pool: the provider-defined accounts-array schema inside the single "codex"
 * credential-store entry. The store stays agnostic; this module is its only interpreter.
 *
 * Two on-disk shapes are accepted:
 *  - legacy: the entry itself is one credential (access_token, refresh_token, account_id, and
 *    optional id_token); read as a pool of one, its active account;
 *  - pool: {"accounts": [{"account_id", "access_token", "refresh_token", "id_token"?}, ...],
 *           "active_account_id": "..."}.
 * Every write (refresh, install, pin, remove) persists the pool shape. */

struct codex_account_cred {
    char *account_id;
    char *access_token;
    char *refresh_token;
    char *id_token; /* may be NULL */
    char *email;    /* display label decoded from id_token; may be NULL */
    /* Set in-memory when a forced refresh proved this account's grant dead: rotation skips it
     * for the rest of the process lifetime. Never persisted. */
    int disabled;
    /* Set in-memory when this account hit an eligible credential-quota 429: skipped by RR and
     * failover until pool reload or process exit. Never persisted. */
    int quota_exhausted;
    /* Persisted on the pool entry when a refresh grant was definitively rejected. Skipped by
     * rotation and pin until a successful re-login upserts tokens or the entry is removed. */
    int needs_relogin;
};

struct codex_account_pool {
    struct codex_account_cred *accounts;
    size_t count;
    size_t active; /* index of the entry's active account; 0 when count == 0 */
};

void codex_account_cred_free(struct codex_account_cred *cred);
void codex_account_pool_free(struct codex_account_pool *pool);

/* Parse either on-disk shape into an owned pool. Returns 0 when at least one account with the
 * required fields (access_token, refresh_token, account_id) was found, -1 otherwise with the
 * pool zeroed. */
int codex_account_pool_from_entry(const json_t *entry, struct codex_account_pool *out);

/* Canonical local pool key: `<len>:<email>|<account_id>` when email is non-empty (decimal UTF-8
 * byte length of email, no leading zeros), else bare `<account_id>`. Owned string, or NULL when
 * account_id is NULL/empty. Local identity only — wire chatgpt-account-id stays raw account_id. */
char *codex_account_pool_key(const char *email, const char *account_id);
char *codex_account_cred_pool_key(const struct codex_account_cred *cred);
char *codex_accounts_object_pool_key(const json_t *account);

/* Decode a pool key: returns 0 for a canonical composite key (owned email and account_id out),
 * 1 for a legacy bare account_id key (email_out NULL, account_id_out = key), -1 for malformed. */
int codex_account_pool_key_parse(const char *key, char **email_out, char **account_id_out);

/* Display label for notices/pins: email when known, else account_id (borrowed). */
static inline const char *codex_account_label(const char *email, const char *account_id)
{
    return email && *email ? email : account_id;
}

/* Index of the account with canonical pool key `pool_key` (also accepting bare `account_id`
 * when no pool key matches), or SIZE_MAX when absent. */
size_t codex_account_pool_index(const struct codex_account_pool *pool, const char *pool_key);

/* Next pool index after `from`, wrapping around, skipping `exclude` (pass SIZE_MAX for none) and
 * disabled or quota_exhausted accounts. SIZE_MAX when no candidate remains. */
size_t codex_account_pool_next(const struct codex_account_pool *pool, size_t from, size_t exclude);

enum codex_rotation_strategy {
    CODEX_ROTATION_FAILOVER,
    CODEX_ROTATION_ROUND_ROBIN,
};

/* The configured global accounts.strategy (default failover). */
enum codex_rotation_strategy codex_rotation_strategy_current(void);
/* Route strategy: `<prefix>.accounts.strategy` overriding global accounts.strategy. */
enum codex_rotation_strategy codex_rotation_strategy_for(const char *config_prefix);
/* Same route strategy resolution without the invalid-value warning (diagnostic metadata). */
enum codex_rotation_strategy codex_rotation_strategy_for_quiet(const char *config_prefix);

enum codex_accounts_action {
    CODEX_ACCOUNTS_LIST,
    CODEX_ACCOUNTS_ADD,
    CODEX_ACCOUNTS_REMOVE,
    CODEX_ACCOUNTS_PIN,
    CODEX_ACCOUNTS_UNPIN,
    CODEX_ACCOUNTS_INVALID,
};

/* Pure parser for the argument after `/accounts` (without the leading slash). Returns one of
 * the actions above; sets owned `*target_out` for REMOVE/PIN, or owned `*error_out` on INVALID. */
enum codex_accounts_action codex_accounts_parse_command(const char *argument, char **target_out,
                                                        char **error_out);

/* Pure resolution of a `/accounts` target in `entry`: canonical pool key, then unique email,
 * then unique raw account_id. Returns 0 with owned `*pool_key_out` on a unique match, -1 with
 * owned `*error_out` (exact user-facing message) when absent or ambiguous. */
int codex_accounts_resolve_target(const json_t *entry, const char *target, char **pool_key_out,
                                  char **error_out);

/* ---------- entry mutations: pure JSON transforms over the provider entry ---------- */

/* The mutable account object with canonical pool key `pool_key` (or bare `account_id` fallback)
 * in either on-disk shape, or NULL. */
json_t *codex_accounts_entry_find(json_t *entry, const char *pool_key);

/* Migrate a legacy single-credential entry to the pool shape in place; no-op when the entry
 * already has an "accounts" array. Afterward the entry has "accounts" and, when a legacy
 * account_id was present, its canonical pool key as "active_account_id". */
void codex_accounts_entry_migrate(json_t *entry);

/* Overlay `account` (borrowed; must carry account_id, access_token, refresh_token) onto the
 * existing row matched by canonical pool key (or, when `account` has no email, the single existing
 * row with that account_id regardless of its stored email), else append it. Returns NULL without
 * modifying anything when an email-less upsert matches more than one distinct stored row sharing
 * that account_id (ambiguous multi-user workspace). Only non-empty fields present in `account`
 * overwrite stored fields (`id_token` only when its decoded email claim is non-empty and matches
 * any existing `id_token` email, so an email-less JWT never re-keys a composite row) — absent
 * token/note/custom fields on an existing row are preserved; a new row receives the present
 * fields. Makes it active with its final canonical pool key as
 * active_account_id, clears needs_relogin, and returns the owned deep-copied entry. Sibling rows
 * are untouched; `entry` may be NULL or lack legacy credentials. An upsert that would pair
 * tokens with a row carrying a known email identity but no (or a different) incoming email is
 * refused with NULL. */
json_t *codex_accounts_entry_upsert(json_t *entry, const json_t *account);

/* Remove the first account matching canonical pool key `account_id` (bare account_id fallback)
 * from a copy of `entry` and return the owned replacement. Returns json_incref(entry) when the
 * account is absent, and NULL when the entry is NULL or the last account was removed (the
 * caller maps NULL to deleting the whole entry). */
json_t *codex_accounts_entry_remove(json_t *entry, const char *account_id);

/* Same removal as codex_accounts_entry_remove, but distinguishes the "remove provider entry"
 * signal from OOM and absence for callers mapping NULL to CRED_STORE_REMOVE. `*removed_out`
 * (when non-NULL) is set to 1 only when a matching account was actually removed and 0 on
 * absence, invalid input, or allocation failure; `*last_out` (when non-NULL) is set to 1 when
 * that removal consumed the final account (or legacy non-array entry) and the function
 * returns NULL as the removal signal. A non-NULL return must still be written via
 * CRED_STORE_WRITE. */
json_t *codex_accounts_entry_remove_checked(json_t *entry, const char *account_id, int *removed_out,
                                            int *last_out);

/* Set the entry's active account. Returns 0 when the account exists, -1 otherwise with the entry
 * unchanged. Migrates a legacy entry to the pool shape. */
int codex_accounts_entry_set_active(json_t *entry, const char *account_id);

#endif /* HAX_PROVIDERS_CODEX_ACCOUNTS_H */
