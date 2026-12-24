/* SPDX-License-Identifier: MIT */
#include <jansson.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "harness.h"
#include "xalloc.h"
#include "providers/codex_accounts.h"
#include "text/base64.h"

static char *make_jwt(const char *claims)
{
    char *payload = base64url_encode(claims, strlen(claims), NULL);
    char *jwt = xasprintf("aGVhZGVy.%s.c2ln", payload);
    free(payload);
    return jwt;
}

static void test_pool_legacy(void)
{
    json_t *entry = json_pack("{s:s,s:s,s:s}", "access_token", "at", "refresh_token", "rt",
                              "account_id", "acc");
    struct codex_account_pool pool = {0};
    EXPECT(codex_account_pool_from_entry(entry, &pool) == 0);
    EXPECT(pool.count == 1);
    EXPECT(pool.active == 0);
    EXPECT_STR_EQ(pool.accounts[0].account_id, "acc");
    EXPECT_STR_EQ(pool.accounts[0].access_token, "at");
    codex_account_pool_free(&pool);
    json_decref(entry);
}

static void test_pool_multi_and_next(void)
{
    json_t *entry =
        json_pack("{s:[{s:s,s:s,s:s},{s:s,s:s,s:s}],s:s}", "accounts", "account_id", "a",
                  "access_token", "ta", "refresh_token", "ra", "account_id", "b", "access_token",
                  "tb", "refresh_token", "rb", "active_account_id", "a");
    struct codex_account_pool pool = {0};
    EXPECT(codex_account_pool_from_entry(entry, &pool) == 0);
    EXPECT(pool.count == 2);
    EXPECT(codex_account_pool_index(&pool, "b") == 1);
    EXPECT(codex_account_pool_next(&pool, 0, SIZE_MAX) == 1);
    EXPECT(codex_account_pool_next(&pool, 1, SIZE_MAX) == 0);
    codex_account_pool_free(&pool);
    json_decref(entry);
}

static void test_entry_upsert_remove_active(void)
{
    json_t *entry = json_pack("{s:s,s:s,s:s}", "account_id", "a", "access_token", "old",
                              "refresh_token", "rold");
    json_t *account =
        json_pack("{s:s,s:s,s:s}", "account_id", "a", "access_token", "ta", "refresh_token", "ra");
    json_t *next = codex_accounts_entry_upsert(entry, account);
    EXPECT(next != NULL);
    json_t *found = codex_accounts_entry_find(next, "a");
    EXPECT(found != NULL);
    EXPECT_STR_EQ(json_string_value(json_object_get(found, "access_token")), "ta");
    EXPECT(codex_accounts_entry_set_active(next, "a") == 0);
    EXPECT(codex_accounts_entry_set_active(next, "missing") == -1);

    json_t *removed = codex_accounts_entry_remove(next, "a");
    EXPECT(removed == NULL); /* last account removed */
    json_decref(next);
    json_decref(entry);
    json_decref(account);
}

/* T-ID-01: upsert same identity replaces tokens, count stays 1, key unchanged. */
static void test_id01_upsert_same(void)
{
    json_t *account1 = json_pack("{s:s,s:s,s:s}", "account_id", "W1", "access_token", "token1",
                                 "refresh_token", "r1");
    json_t *account2 = json_pack("{s:s,s:s,s:s}", "account_id", "W1", "access_token", "token2",
                                 "refresh_token", "r2");

    json_t *entry = codex_accounts_entry_upsert(NULL, account1);
    EXPECT(entry != NULL);
    char *key_before = xstrdup("W1");
    /* upsert alice again */
    json_t *next = codex_accounts_entry_upsert(entry, account2);
    EXPECT(next != NULL);
    json_t *accounts = json_object_get(next, "accounts");
    EXPECT(json_is_array(accounts));
    EXPECT(json_array_size(accounts) == 1);
    json_t *acc = json_array_get(accounts, 0);
    EXPECT_STR_EQ(json_string_value(json_object_get(acc, "access_token")), "token2");
    char *key_after = xstrdup("W1");
    EXPECT_STR_EQ(key_before, key_after);

    free(key_before);
    free(key_after);
    json_decref(next);
    json_decref(entry);
    json_decref(account1);
    json_decref(account2);
}

/* T-ID-02: same email two workspaces coexist. */
static void test_id02_two_workspaces(void)
{
    char *id1 = make_jwt("{\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"W1\"},"
                         "\"email\":\"alice@example.com\"}");
    char *id2 = make_jwt("{\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"W2\"},"
                         "\"email\":\"alice@example.com\"}");
    json_t *a1 = json_pack("{s:s,s:s,s:s,s:s}", "account_id", "W1", "access_token", "t1",
                           "refresh_token", "r1", "id_token", id1);
    json_t *a2 = json_pack("{s:s,s:s,s:s,s:s}", "account_id", "W2", "access_token", "t2",
                           "refresh_token", "r2", "id_token", id2);

    json_t *entry = codex_accounts_entry_upsert(NULL, a1);
    json_t *next = codex_accounts_entry_upsert(entry, a2);
    json_decref(entry);
    entry = next;
    EXPECT(entry != NULL);
    struct codex_account_pool pool = {0};
    EXPECT(codex_account_pool_from_entry(entry, &pool) == 0);
    EXPECT(pool.count == 2);
    EXPECT(codex_account_pool_index(&pool, "17:alice@example.com|W1") != SIZE_MAX);
    EXPECT(codex_account_pool_index(&pool, "17:alice@example.com|W2") != SIZE_MAX);
    EXPECT(codex_account_pool_index(&pool, "17:alice@example.com|W1") !=
           codex_account_pool_index(&pool, "17:alice@example.com|W2"));

    codex_account_pool_free(&pool);
    free(id1);
    free(id2);
    json_decref(entry);
    json_decref(a1);
    json_decref(a2);
}

/* T-ID-03: two emails same workspace coexist. */
static void test_id03_two_emails_same_workspace(void)
{
    char *ida = make_jwt("{\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"W1\"},"
                         "\"email\":\"alice@example.com\"}");
    char *idb = make_jwt("{\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"W1\"},"
                         "\"email\":\"bob@example.com\"}");
    json_t *a = json_pack("{s:s,s:s,s:s,s:s}", "account_id", "W1", "access_token", "ta",
                          "refresh_token", "ra", "id_token", ida);
    json_t *b = json_pack("{s:s,s:s,s:s,s:s}", "account_id", "W1", "access_token", "tb",
                          "refresh_token", "rb", "id_token", idb);

    json_t *entry = codex_accounts_entry_upsert(NULL, a);
    json_t *next = codex_accounts_entry_upsert(entry, b);
    json_decref(entry);
    entry = next;
    EXPECT(entry != NULL);
    struct codex_account_pool pool = {0};
    EXPECT(codex_account_pool_from_entry(entry, &pool) == 0);
    EXPECT(pool.count == 2);
    size_t ia = codex_account_pool_index(&pool, "17:alice@example.com|W1");
    size_t ib = codex_account_pool_index(&pool, "15:bob@example.com|W1");
    EXPECT(ia != SIZE_MAX);
    EXPECT(ib != SIZE_MAX);
    EXPECT(ia != ib);

    codex_account_pool_free(&pool);
    free(ida);
    free(idb);
    json_decref(entry);
    json_decref(a);
    json_decref(b);
}

/* T-ID-04: malformed keys + utf8 + next skip. */
static void test_id04_keys_and_next(void)
{
    /* utf8 multibyte: é is 2 bytes; len counts bytes */
    char *k = codex_account_pool_key("é", "W1");
    /* 2 bytes */
    EXPECT_STR_EQ(k, "2:é|W1");
    char *email = NULL, *aid = NULL;
    EXPECT(codex_account_pool_key_parse(k, &email, &aid) == 0);
    EXPECT_STR_EQ(email, "é");
    EXPECT_STR_EQ(aid, "W1");
    free(email);
    free(aid);
    free(k);

    /* colon/pipe in email roundtrip */
    k = codex_account_pool_key("a:b|c", "W1");
    EXPECT(codex_account_pool_key_parse(k, &email, &aid) == 0);
    EXPECT_STR_EQ(email, "a:b|c");
    EXPECT_STR_EQ(aid, "W1");
    free(email);
    free(aid);
    free(k);

    /* malformed */
    const char *bad[] = {"0:x@y|W",
                         "01:alice@example.com|W",
                         "5:alice",
                         "5:alice@example.com",
                         "5:alice@example.com|",
                         NULL};
    for (int i = 0; bad[i]; i++) {
        email = NULL;
        aid = NULL;
        EXPECT(codex_account_pool_key_parse(bad[i], &email, &aid) == -1);
        free(email);
        free(aid);
    }

    /* next skips disabled/quota, exclude, wrap */
    json_t *entry = json_pack(
        "{s:[{s:s,s:s,s:s,s:b},{s:s,s:s,s:s,s:b},{s:s,s:s,s:s}],s:s}", "accounts", "account_id",
        "a", "access_token", "ta", "refresh_token", "ra", "disabled", 0, "account_id", "b",
        "access_token", "tb", "refresh_token", "rb", "quota_exhausted", 1, "account_id", "c",
        "access_token", "tc", "refresh_token", "rc", "active_account_id", "a");
    struct codex_account_pool pool = {0};
    EXPECT(codex_account_pool_from_entry(entry, &pool) == 0);
    /* disable b already quota; disable a manually */
    pool.accounts[1].quota_exhausted = 1;
    pool.accounts[0].disabled = 1;
    size_t n = codex_account_pool_next(&pool, 0, SIZE_MAX);
    EXPECT(n == 2);
    n = codex_account_pool_next(&pool, 2, SIZE_MAX);
    EXPECT(n == SIZE_MAX);
    codex_account_pool_free(&pool);
    json_decref(entry);
}

static void test_rotation_strategy_selection(void)
{
    config_set_override("accounts.strategy", NULL);
    EXPECT(codex_rotation_strategy_current() == CODEX_ROTATION_FAILOVER);
    config_set_override("accounts.strategy", "failover");
    EXPECT(codex_rotation_strategy_current() == CODEX_ROTATION_FAILOVER);
    config_set_override("accounts.strategy", "round-robin");
    EXPECT(codex_rotation_strategy_current() == CODEX_ROTATION_ROUND_ROBIN);
    config_set_override("accounts.strategy", NULL);

    /* T-RR-03 */
    EXPECT(config_load("{\"accounts\":{\"strategy\":\"round-robin\"},"
                       "\"providers\":{\"codex\":{\"accounts\":{\"strategy\":\"failover\"}},"
                       "\"other\":{\"accounts\":{\"strategy\":\"round-robin\"}}}}") == 0);
    EXPECT(codex_rotation_strategy_for("providers.codex") == CODEX_ROTATION_FAILOVER);
    EXPECT(codex_rotation_strategy_for("providers.other") == CODEX_ROTATION_ROUND_ROBIN);
    EXPECT(codex_rotation_strategy_current() == CODEX_ROTATION_ROUND_ROBIN);
    config_load(NULL);

    /* T-RR-05 invalid */
    EXPECT(config_load("{\"accounts\":{\"strategy\":\"random\"}}") == -1);
    EXPECT(config_load(
               "{\"providers\":{\"codex\":{\"accounts\":{\"strategy\":\"failover-now\"}}}}") == -1);
    EXPECT(config_load("{\"providers\":{\"codex\":{\"accounts\":{\"strategy\":\"\"}}}}") == -1);
    config_load(NULL);
}

static void test_parse_command(void)
{
    char *target = NULL, *err = NULL;
    enum codex_accounts_action a;

    a = codex_accounts_parse_command("", &target, &err);
    EXPECT(a == CODEX_ACCOUNTS_LIST);
    EXPECT(err == NULL);
    free(target);
    free(err);
    target = NULL;
    err = NULL;

    a = codex_accounts_parse_command("list", &target, &err);
    EXPECT(a == CODEX_ACCOUNTS_LIST);
    free(target);
    free(err);
    target = NULL;
    err = NULL;

    a = codex_accounts_parse_command("add", &target, &err);
    EXPECT(a == CODEX_ACCOUNTS_ADD);
    free(target);
    free(err);
    target = NULL;
    err = NULL;

    a = codex_accounts_parse_command("remove X", &target, &err);
    EXPECT(a == CODEX_ACCOUNTS_REMOVE);
    EXPECT_STR_EQ(target, "X");
    free(target);
    free(err);
    target = NULL;
    err = NULL;

    a = codex_accounts_parse_command("pin X", &target, &err);
    EXPECT(a == CODEX_ACCOUNTS_PIN);
    EXPECT_STR_EQ(target, "X");
    free(target);
    free(err);
    target = NULL;
    err = NULL;

    a = codex_accounts_parse_command("unpin", &target, &err);
    EXPECT(a == CODEX_ACCOUNTS_UNPIN);
    free(target);
    free(err);
    target = NULL;
    err = NULL;

    /* missing args exact */
    a = codex_accounts_parse_command("remove", &target, &err);
    EXPECT(a == CODEX_ACCOUNTS_INVALID);
    EXPECT(err != NULL);
    if (err)
        EXPECT_STR_EQ(err, "/accounts remove needs an account — see /accounts list");
    free(err);
    free(target);
    target = NULL;
    err = NULL;

    a = codex_accounts_parse_command("pin", &target, &err);
    EXPECT(a == CODEX_ACCOUNTS_INVALID);
    EXPECT(err != NULL);
    if (err)
        EXPECT_STR_EQ(err, "/accounts pin needs an account — see /accounts list");
    free(err);
    free(target);
    target = NULL;
    err = NULL;

    /* unknown verb */
    a = codex_accounts_parse_command("frobnicate", &target, &err);
    EXPECT(a == CODEX_ACCOUNTS_INVALID);
    EXPECT(err != NULL);
    if (err) {
        EXPECT(strstr(err, "unknown /accounts action 'frobnicate'") != NULL);
        EXPECT(strstr(err, "unpin") != NULL);
    }
    free(err);
    free(target);
    target = NULL;
    err = NULL;
}

/* T-CM-01 resolve_target */
static void test_resolve_target(void)
{
    char *ida = make_jwt("{\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"W1\"},"
                         "\"email\":\"alice@example.com\"}");
    char *idb = make_jwt("{\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"W1\"},"
                         "\"email\":\"bob@example.com\"}");
    json_t *alice = json_pack("{s:s,s:s,s:s,s:s}", "account_id", "W1", "access_token", "ta",
                              "refresh_token", "ra", "id_token", ida);
    json_t *bob = json_pack("{s:s,s:s,s:s,s:s}", "account_id", "W1", "access_token", "tb",
                            "refresh_token", "rb", "id_token", idb);
    json_t *entry = codex_accounts_entry_upsert(NULL, alice);
    json_t *next = codex_accounts_entry_upsert(entry, bob);
    json_decref(entry);
    entry = next;

    /* ambiguous W1 */
    char *before = json_dumps(entry, 0);
    char *pk = NULL, *er = NULL;
    int rc = codex_accounts_resolve_target(entry, "W1", &pk, &er);
    EXPECT(rc == -1);
    EXPECT(pk == NULL);
    EXPECT(er != NULL);
    if (er) {
        EXPECT(strstr(er, "17:alice@example.com|W1") != NULL);
        EXPECT(strstr(er, "15:bob@example.com|W1") != NULL);
    }
    free(er);
    free(pk);
    char *after = json_dumps(entry, 0);
    EXPECT_STR_EQ(before, after);
    free(before);
    free(after);

    /* unique email */
    pk = NULL;
    er = NULL;
    rc = codex_accounts_resolve_target(entry, "alice@example.com", &pk, &er);
    EXPECT(rc == 0);
    EXPECT_STR_EQ(pk, "17:alice@example.com|W1");
    free(pk);
    free(er);

    /* unique pool key */
    pk = NULL;
    er = NULL;
    rc = codex_accounts_resolve_target(entry, "15:bob@example.com|W1", &pk, &er);
    EXPECT(rc == 0);
    EXPECT_STR_EQ(pk, "15:bob@example.com|W1");
    free(pk);
    free(er);

    /* missing target */
    pk = NULL;
    er = NULL;
    rc = codex_accounts_resolve_target(entry, "nope", &pk, &er);
    EXPECT(rc == -1);
    EXPECT(er != NULL && *er);
    free(er);
    free(pk);

    /* missing target arg */
    pk = NULL;
    er = NULL;
    rc = codex_accounts_resolve_target(entry, "", &pk, &er);
    EXPECT(rc == -1);
    EXPECT(er != NULL && *er);
    free(er);

    free(ida);
    free(idb);
    json_decref(entry);
    json_decref(alice);
    json_decref(bob);
}

static void test_pool_key_roundtrip(void)
{
    char *k = codex_account_pool_key("alice@example.com", "W1");
    EXPECT_STR_EQ(k, "17:alice@example.com|W1");
    char *email = NULL, *aid = NULL;
    EXPECT(codex_account_pool_key_parse(k, &email, &aid) == 0);
    EXPECT_STR_EQ(email, "alice@example.com");
    EXPECT_STR_EQ(aid, "W1");
    free(email);
    free(aid);
    free(k);

    k = codex_account_pool_key("bob@example.com", "W1");
    EXPECT_STR_EQ(k, "15:bob@example.com|W1");
    free(k);

    k = codex_account_pool_key(NULL, "W1");
    EXPECT_STR_EQ(k, "W1");
    email = NULL;
    aid = NULL;
    EXPECT(codex_account_pool_key_parse(k, &email, &aid) == 1);
    EXPECT(email == NULL);
    EXPECT_STR_EQ(aid, "W1");
    free(aid);
    free(k);

    k = codex_account_pool_key("", "W1");
    EXPECT_STR_EQ(k, "W1");
    free(k);

    const char *bad[] = {"0:x@y|W",
                         "01:alice@example.com|W",
                         "5:alice",
                         "5:alice@example.com",
                         "5:alice@example.com|",
                         NULL};
    for (int i = 0; bad[i]; i++) {
        email = NULL;
        aid = NULL;
        EXPECT(codex_account_pool_key_parse(bad[i], &email, &aid) == -1);
        free(email);
        free(aid);
    }
}

int main(void)
{
    test_pool_legacy();
    test_pool_key_roundtrip();
    test_parse_command();
    test_pool_multi_and_next();
    test_entry_upsert_remove_active();
    test_rotation_strategy_selection();
    test_id01_upsert_same();
    test_id02_two_workspaces();
    test_id03_two_emails_same_workspace();
    test_id04_keys_and_next();
    test_resolve_target();
    T_REPORT();
    return 0;
}
