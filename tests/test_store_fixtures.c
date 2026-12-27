/* SPDX-License-Identifier: MIT */
#include <jansson.h>
#include <stdlib.h>
#include <string.h>

#include "cred_store.h"
#include "harness.h"
#include "store_fixtures.h"

static void set_state_home(const char *dir)
{
    setenv("XDG_STATE_HOME", dir, 1);
}

static int inside_tempdir(const char *dir, const char *path)
{
    size_t dlen = strlen(dir);
    return strncmp(path, dir, dlen) == 0;
}

static enum cred_store_verdict mutate_first(json_t *entry, json_t **replacement, void *ctx)
{
    (void)ctx;
    json_t *copy = entry ? json_deep_copy(entry) : json_object();
    json_t *accounts = json_object_get(copy, "accounts");
    if (json_is_array(accounts) && json_array_size(accounts) > 0) {
        json_t *acct = json_array_get(accounts, 0);
        json_object_set_new(acct, "access_token", json_string("mutated-access-token"));
    }
    *replacement = copy;
    return CRED_STORE_WRITE;
}

static void test_seed_and_read(void)
{
    char *dir = t_tempdir();
    set_state_home(dir);

    char *path = cred_store_file_path();
    EXPECT(path != NULL);
    EXPECT(inside_tempdir(dir, path));
    free(path);

    EXPECT(store_fixtures_seed_codex_pool(3) == 0);
    EXPECT(store_fixtures_auth_mode_is_0600());

    char **keys = NULL;
    size_t count = 0;
    EXPECT(store_fixtures_read_codex_pool_keys(&keys, &count) == 0);
    EXPECT(count == 3);
    /* sorted */
    for (size_t i = 1; i < count; i++)
        EXPECT(strcmp(keys[i - 1], keys[i]) <= 0);

    json_t *before = store_fixtures_codex_pool_snapshot();
    EXPECT(before != NULL);
    EXPECT(json_array_size(before) == 3);

    /* excluded key = first account key */
    const char *excluded[1] = {keys[0]};
    enum cred_store_verdict (*up)(json_t *, json_t **, void *) = mutate_first;
    int rc = cred_store_update("codex", up, NULL);
    EXPECT(rc == 1);

    json_t *after = store_fixtures_codex_pool_snapshot();
    EXPECT(after != NULL);
    EXPECT(json_array_size(after) == 3);
    EXPECT(store_fixtures_codex_siblings_unchanged(before, after, excluded, 1));

    store_fixtures_free_keys(keys, count);
    json_decref(before);
    json_decref(after);
}

static enum cred_store_verdict remove_one(json_t *entry, json_t **replacement, void *ctx)
{
    (void)ctx;
    /* Produce an entry with one fewer account by dropping the last. */
    json_t *copy = entry ? json_deep_copy(entry) : json_object();
    json_t *accounts = json_object_get(copy, "accounts");
    if (json_is_array(accounts) && json_array_size(accounts) > 0)
        json_array_remove(accounts, json_array_size(accounts) - 1);
    *replacement = copy;
    return CRED_STORE_WRITE;
}

static void test_fault_injection(void)
{
    char *dir = t_tempdir();
    set_state_home(dir);

    char *path = cred_store_file_path();
    EXPECT(path != NULL);
    EXPECT(inside_tempdir(dir, path));
    free(path);

    EXPECT(store_fixtures_seed_codex_pool(3) == 0);
    json_t *before = store_fixtures_codex_pool_snapshot();
    EXPECT(before != NULL);

    EXPECT(store_fixtures_inject_write_fault() == 0);

    /* Attempt a write that would change the pool; must fail. */
    enum cred_store_verdict (*up)(json_t *, json_t **, void *) = remove_one;
    int rc = cred_store_update("codex", up, NULL);
    EXPECT(rc != 0);

    store_fixtures_clear_write_fault();

    /* On-disk pool unchanged. */
    json_t *after = store_fixtures_codex_pool_snapshot();
    EXPECT(after != NULL);
    EXPECT(store_fixtures_codex_pool_equal(before, after));
    EXPECT(store_fixtures_auth_mode_is_0600());

    json_decref(before);
    json_decref(after);
}

int main(void)
{
    test_seed_and_read();
    test_fault_injection();
    T_REPORT();
    return 0;
}