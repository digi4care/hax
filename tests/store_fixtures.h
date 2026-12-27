/* SPDX-License-Identifier: MIT */
#ifndef HAX_TESTS_STORE_FIXTURES_H
#define HAX_TESTS_STORE_FIXTURES_H

#include <jansson.h>
#include <stddef.h>

/* Seed `count` synthetic Codex pool accounts into the credential store pointed at by the current
 * XDG_STATE_HOME, using the real cred_store APIs. Returns 0 on success, -1 on failure. */
int store_fixtures_seed_codex_pool(size_t count);

/* Seed an arbitrary owned entry under `provider_id`. Returns cred_store_set's result. */
int store_fixtures_seed_entry(const char *provider_id, json_t *entry);

/* Read the Codex pool's canonical pool keys into a sorted, NUL-terminated caller-owned array.
 * Returns 0 on success with *count_out set, -1 on failure. Free with
 * store_fixtures_free_keys(). */
int store_fixtures_read_codex_pool_keys(char ***keys_out, size_t *count_out);

void store_fixtures_free_keys(char **keys, size_t count);

/* Deep copy of the current Codex pool's accounts array, or NULL. Caller owns. */
json_t *store_fixtures_codex_pool_snapshot(void);

/* Canonical (sorted-key) JSON equality. */
int store_fixtures_codex_pool_equal(json_t *a, json_t *b);

/* Return 1 when every account in `after` whose pool key is not in `excluded_keys` is canonically
 * equal to the matching account in `before` (matched by pool key). */
int store_fixtures_codex_siblings_unchanged(json_t *before, json_t *after,
                                            const char *const *excluded_keys,
                                            size_t excluded_count);

/* Return 1 when auth.json's mode is exactly 0600. */
int store_fixtures_auth_mode_is_0600(void);

/* Block cred_store writes by making the state directory unwritable (or, as root, by placing a
 * directory at the lock path). Returns 0 on success, -1 if injection is not possible. */
int store_fixtures_inject_write_fault(void);

/* Remove a previously injected write fault and restore permissions. */
void store_fixtures_clear_write_fault(void);

/* Resolve the current auth.json path (caller frees), or NULL. */
char *store_fixtures_auth_path(void);

/* Local-only HTTPS CONNECT mock for auth.openai.com and chatgpt.com. Starts (or re-scripts when
 * already running) a 127.0.0.1 TLS proxy trusted through CURL_CA_BUNDLE and routed via HTTPS_PROXY.
 * `initial_script` is JSON: {status, body, close, paths: {<substr>: {...}| [...]}, seq: [...]}.
 * Returns the listening port. Stop with stop_https_token_mock(). */
int start_https_token_mock(const char *initial_script);
void stop_https_token_mock(void);
void set_token_mock_script(int status, const char *body);
void set_token_mock_script_json(const char *script_json);

#endif /* HAX_TESTS_STORE_FIXTURES_H */