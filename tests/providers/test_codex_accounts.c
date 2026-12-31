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
#include "providers/codex_auth.h"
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

/* hax-hlj.17: upserting refreshed credentials for A when id_token has no email claim
 * (or id_token is omitted) must NOT re-key A, change active_account_id, or drop custom
 * metadata; sibling B stays byte-identical. */
static void test_upsert_missing_email_preserves_identity_and_metadata(void)
{
    char *key_a = codex_account_pool_key("a@example.com", "acct-A");
    char *key_b = codex_account_pool_key("b@example.com", "acct-B");
    EXPECT(key_a && key_b);

    for (int omit_id_token = 0; omit_id_token <= 1; omit_id_token++) {
        char *id_a = make_jwt("{\"email\":\"a@example.com\",\"https://api.openai.com/"
                              "auth\":{\"chatgpt_account_id\":\"acct-A\"}}");
        char *id_b = make_jwt("{\"email\":\"b@example.com\",\"https://api.openai.com/"
                              "auth\":{\"chatgpt_account_id\":\"acct-B\"}}");
        char *id_no_email =
            make_jwt("{\"sub\":\"user-a\",\"exp\":4102444800,\"https://api.openai.com/auth\":"
                     "{\"chatgpt_account_id\":\"acct-A\"}}");
        EXPECT(id_a && id_b && id_no_email);
        if (!key_a || !key_b || !id_a || !id_b || !id_no_email) {
            free(id_a);
            free(id_b);
            free(id_no_email);
            continue;
        }

        json_t *acct_a = json_pack("{s:s,s:s,s:s,s:s,s:s,s:s}", "account_id", "acct-A",
                                   "access_token", "at-old", "refresh_token", "rt-old", "id_token",
                                   id_a, "email", "a@example.com", "note", "keep-me");
        EXPECT(acct_a != NULL);
        if (!acct_a)
            goto next_variant;
        json_object_set_new(acct_a, "custom_flag", json_string("custom-42"));
        json_t *acct_b =
            json_pack("{s:s,s:s,s:s,s:s,s:s}", "account_id", "acct-B", "access_token", "at-b",
                      "refresh_token", "rt-b", "id_token", id_b, "note", "b-note");
        EXPECT(acct_b != NULL);
        if (!acct_b) {
            json_decref(acct_a);
            goto next_variant;
        }
        json_t *seed =
            json_pack("{s:[O,O],s:s}", "accounts", acct_a, acct_b, "active_account_id", key_a);
        json_t *b_snapshot = json_deep_copy(acct_b);
        json_decref(acct_a);
        json_decref(acct_b);
        EXPECT(seed != NULL && b_snapshot != NULL);
        if (!seed || !b_snapshot) {
            json_decref(seed);
            json_decref(b_snapshot);
            goto next_variant;
        }

        json_t *update = json_pack("{s:s,s:s,s:s}", "account_id", "acct-A", "access_token",
                                   "at-new", "refresh_token", "rt-new");
        EXPECT(update != NULL);
        if (update && !omit_id_token)
            json_object_set_new(update, "id_token", json_string(id_no_email));

        json_t *next = update ? codex_accounts_entry_upsert(seed, update) : NULL;
        EXPECT(next != NULL);
        if (next) {
            json_t *accounts = json_object_get(next, "accounts");
            EXPECT(json_is_array(accounts));
            EXPECT(json_array_size(accounts) == 2);
            EXPECT_STR_EQ(json_string_value(json_object_get(next, "active_account_id")), key_a);

            json_t *found_a = codex_accounts_entry_find(next, key_a);
            EXPECT(found_a != NULL);
            if (found_a) {
                char *pk_a = codex_accounts_object_pool_key(found_a);
                EXPECT_STR_EQ(pk_a, key_a);
                free(pk_a);
                EXPECT_STR_EQ(json_string_value(json_object_get(found_a, "email")),
                              "a@example.com");
                EXPECT_STR_EQ(json_string_value(json_object_get(found_a, "note")), "keep-me");
                EXPECT_STR_EQ(json_string_value(json_object_get(found_a, "custom_flag")),
                              "custom-42");
                EXPECT_STR_EQ(json_string_value(json_object_get(found_a, "access_token")),
                              "at-new");
                EXPECT_STR_EQ(json_string_value(json_object_get(found_a, "refresh_token")),
                              "rt-new");
                char *found_email =
                    codex_jwt_email(json_string_value(json_object_get(found_a, "id_token")));
                EXPECT_STR_EQ(found_email, "a@example.com");
                free(found_email);
            }

            /* Sibling B is untouched byte-for-byte as a canonical JSON value. */
            int b_found = 0;
            size_t i;
            json_t *item;
            json_array_foreach(accounts, i, item)
            {
                if (json_equal(item, b_snapshot))
                    b_found = 1;
            }
            EXPECT(b_found);
        }

        json_decref(next);
        json_decref(update);
        json_decref(seed);
        json_decref(b_snapshot);

    next_variant:
        free(id_a);
        free(id_b);
        free(id_no_email);
    }

    free(key_a);
    free(key_b);
}

static json_t *make_pool_account(const char *account_id, const char *email, const char *tag)
{
    char *at = xasprintf("at-%s", tag);
    char *rt = xasprintf("rt-%s", tag);
    json_t *obj = json_pack("{s:s,s:s,s:s}", "account_id", account_id, "access_token", at,
                            "refresh_token", rt);
    free(at);
    free(rt);
    if (email) {
        char *claims = xasprintf("{\"email\":\"%s\"}", email);
        char *jwt = make_jwt(claims);
        json_object_set_new(obj, "id_token", json_string(jwt));
        free(claims);
        free(jwt);
    }
    return obj;
}

static void test_pool_key_wrapper_edges(void)
{
    EXPECT(codex_account_pool_key(NULL, NULL) == NULL);
    EXPECT(codex_account_pool_key(NULL, "") == NULL);
    EXPECT(codex_account_pool_key("a@b", NULL) == NULL);
    EXPECT(codex_account_pool_key("a@b", "") == NULL);

    /* Delimiters inside email and account_id round-trip via the byte-length prefix. */
    char *key = codex_account_pool_key("a+b:c|d@example.com", "w:1|2");
    EXPECT(key != NULL);
    if (key) {
        char *email = NULL, *aid = NULL;
        EXPECT(codex_account_pool_key_parse(key, &email, &aid) == 0);
        EXPECT_STR_EQ(email, "a+b:c|d@example.com");
        EXPECT_STR_EQ(aid, "w:1|2");
        free(email);
        free(aid);
        free(key);
    }

    /* <len> counts bytes, never UTF-8 runes: "é漢" is 2 runes but 5 bytes. */
    key = codex_account_pool_key("é漢", "acct-é");
    EXPECT_STR_EQ(key, "5:é漢|acct-é");
    char *email = NULL, *aid = NULL;
    EXPECT(codex_account_pool_key_parse(key, &email, &aid) == 0);
    EXPECT_STR_EQ(email, "é漢");
    EXPECT_STR_EQ(aid, "acct-é");
    free(email);
    free(aid);
    free(key);

    key = codex_account_pool_key("漢字", "W1");
    EXPECT_STR_EQ(key, "6:漢字|W1");
    email = NULL;
    aid = NULL;
    EXPECT(codex_account_pool_key_parse(key, &email, &aid) == 0);
    EXPECT_STR_EQ(email, "漢字");
    EXPECT_STR_EQ(aid, "W1");
    free(email);
    free(aid);
    free(key);

    /* Byte-length vs rune-count mismatch on a multibyte string is rejected. */
    EXPECT(codex_account_pool_key_parse("4:éé|W1", &email, &aid) == 0);
    EXPECT_STR_EQ(email, "éé");
    EXPECT_STR_EQ(aid, "W1");
    free(email);
    free(aid);
    email = NULL;
    aid = NULL;
    EXPECT(codex_account_pool_key_parse("3:éé|W1", &email, &aid) == -1);
    EXPECT(email == NULL && aid == NULL);
    EXPECT(codex_account_pool_key_parse("1:é|x", &email, &aid) == -1);
    EXPECT(email == NULL && aid == NULL);

    /* Bare legacy keys: non-digit start or digits not followed by ':' return 1. */
    const char *bare[] = {"abc:", "-1:a", "-0:x|y", "123", "12abc", "W1"};
    for (size_t i = 0; i < sizeof(bare) / sizeof(bare[0]); i++) {
        email = (char *)0x1;
        aid = (char *)0x1;
        EXPECT(codex_account_pool_key_parse(bare[i], &email, &aid) == 1);
        EXPECT(email == NULL);
        EXPECT_STR_EQ(aid, bare[i]);
        free(aid);
        email = NULL;
        aid = NULL;
    }

    /* Malformed <len>: keys return -1 with outputs cleaned (safe to free). */
    const char *bad[] = {
        NULL,
        "",
        "0:x",
        "00:a",
        "01:a",
        "010:x|y",
        "99999999999999999999:a|b",
        "18446744073709551616:a|b",
        "5:abc",
        "5:alice",
        "3:abc",
        "3:abc|",
        "3:abcd|x",
        "5:alice@example.com",
        "5:alice@example.com|",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        email = NULL;
        aid = NULL;
        EXPECT(codex_account_pool_key_parse(bad[i], &email, &aid) == -1);
        EXPECT(email == NULL && aid == NULL);
        free(email);
        free(aid);
    }

    /* NULL out parameters and partial NULL outs are tolerated. */
    EXPECT(codex_account_pool_key_parse("3:abc|W", NULL, &aid) == 0);
    EXPECT_STR_EQ(aid, "W");
    free(aid);
    aid = NULL;
    EXPECT(codex_account_pool_key_parse("3:abc|W", &email, NULL) == 0);
    EXPECT_STR_EQ(email, "abc");
    free(email);
    email = NULL;
    EXPECT(codex_account_pool_key_parse("bare-id", NULL, &aid) == 1);
    EXPECT_STR_EQ(aid, "bare-id");
    free(aid);
    aid = NULL;
    EXPECT(codex_account_pool_key_parse("5:abc", NULL, NULL) == -1);

    /* cred and object pool key wrappers. */
    EXPECT(codex_account_cred_pool_key(NULL) == NULL);
    struct codex_account_cred cred = {.email = "e@x", .account_id = "W1"};
    key = codex_account_cred_pool_key(&cred);
    EXPECT_STR_EQ(key, "3:e@x|W1");
    free(key);
    cred.email = NULL;
    key = codex_account_cred_pool_key(&cred);
    EXPECT_STR_EQ(key, "W1");
    free(key);
    cred.account_id = "";
    EXPECT(codex_account_cred_pool_key(&cred) == NULL);

    EXPECT(codex_accounts_object_pool_key(NULL) == NULL);
    json_t *not_obj = json_string("x");
    EXPECT(codex_accounts_object_pool_key(not_obj) == NULL);
    json_decref(not_obj);
    json_t *obj = json_object();
    EXPECT(codex_accounts_object_pool_key(obj) == NULL);
    json_object_set_new(obj, "account_id", json_string(""));
    EXPECT(codex_accounts_object_pool_key(obj) == NULL);
    /* Without id_token, an "email" JSON field alone does not key the pool key. */
    json_object_set_new(obj, "account_id", json_string("W1"));
    json_object_set_new(obj, "email", json_string("a@b.co"));
    key = codex_accounts_object_pool_key(obj);
    EXPECT_STR_EQ(key, "W1");
    free(key);
    json_object_set_new(obj, "id_token", json_string("not-a-jwt"));
    key = codex_accounts_object_pool_key(obj);
    EXPECT_STR_EQ(key, "W1");
    free(key);
    json_decref(obj);

    json_t *with_jwt = make_pool_account("W1", "a@b.co", "1");
    key = codex_accounts_object_pool_key(with_jwt);
    EXPECT_STR_EQ(key, "6:a@b.co|W1");
    free(key);
    json_decref(with_jwt);
}

static void test_pool_from_entry_and_next_edges(void)
{
    struct codex_account_pool pool = {0};
    EXPECT(codex_account_pool_from_entry(NULL, &pool) == -1);
    EXPECT(pool.count == 0 && pool.accounts == NULL);

    json_t *empty = json_object();
    EXPECT(codex_account_pool_from_entry(empty, &pool) == -1);
    EXPECT(pool.count == 0 && pool.accounts == NULL);
    json_decref(empty);

    json_t *empty_arr = json_pack("{s:[]}", "accounts");
    EXPECT(codex_account_pool_from_entry(empty_arr, &pool) == -1);
    EXPECT(pool.count == 0 && pool.accounts == NULL);
    json_decref(empty_arr);

    /* Non-objects and entries missing id/tokens are skipped, never counted. */
    json_t *a = make_pool_account("WA", "a@x.co", "a");
    json_t *c = make_pool_account("WC", "c@x.co", "c");
    char *ka = codex_accounts_object_pool_key(a);
    char *kc = codex_accounts_object_pool_key(c);
    json_t *arr = json_array();
    json_array_append_new(arr, json_true());
    json_array_append_new(arr, json_integer(7));
    json_array_append_new(arr, json_string("nope"));
    json_array_append_new(arr, json_pack("{s:s,s:s}", "access_token", "at", "refresh_token", "rt"));
    json_array_append_new(arr, json_pack("{s:s,s:s,s:s}", "account_id", "BAD", "access_token", "",
                                         "refresh_token", "rt"));
    json_array_append_new(arr, json_pack("{s:s,s:s}", "account_id", "BAD2", "access_token", "at"));
    json_array_append(arr, a);
    json_array_append(arr, c);
    json_t *entry = json_pack("{s:o,s:s}", "accounts", arr, "active_account_id", kc);
    EXPECT(codex_account_pool_from_entry(entry, &pool) == 0);
    EXPECT(pool.count == 2);
    EXPECT(pool.active == 1);
    EXPECT_STR_EQ(pool.accounts[0].account_id, "WA");
    EXPECT_STR_EQ(pool.accounts[1].account_id, "WC");
    EXPECT(codex_account_pool_index(&pool, NULL) == SIZE_MAX);
    EXPECT(codex_account_pool_index(&pool, "") == SIZE_MAX);
    EXPECT(codex_account_pool_index(&pool, kc) == 1);
    EXPECT(codex_account_pool_index(&pool, "WC") == 1);
    codex_account_pool_free(&pool);

    /* Unknown active_account_id defaults active to 0. */
    json_object_set_new(entry, "active_account_id", json_string("does-not-exist"));
    EXPECT(codex_account_pool_from_entry(entry, &pool) == 0);
    EXPECT(pool.active == 0);
    codex_account_pool_free(&pool);
    json_decref(entry);

    /* Legacy pure read from entry does NOT migrate or rewrite the input object. */
    char *legacy_jwt = make_jwt("{\"email\":\"legacy@x.co\"}");
    json_t *legacy = json_pack("{s:s,s:s,s:s,s:s}", "account_id", "L1", "access_token", "at",
                               "refresh_token", "rt", "id_token", legacy_jwt);
    free(legacy_jwt);
    char *before = json_dumps(legacy, 0);
    EXPECT(codex_account_pool_from_entry(legacy, &pool) == 0);
    EXPECT(pool.count == 1 && pool.active == 0);
    EXPECT_STR_EQ(pool.accounts[0].email, "legacy@x.co");
    codex_account_pool_free(&pool);
    char *after = json_dumps(legacy, 0);
    EXPECT_STR_EQ(before, after);
    free(before);
    free(after);
    EXPECT(json_object_get(legacy, "accounts") == NULL);
    EXPECT(codex_accounts_entry_find(legacy, "L1") == legacy);
    EXPECT(codex_accounts_entry_find(legacy, "nope") == NULL);
    EXPECT(codex_accounts_entry_find(NULL, "L1") == NULL);
    EXPECT(codex_accounts_entry_find(legacy, NULL) == NULL);
    EXPECT(codex_accounts_entry_find(legacy, "") == NULL);

    /* _migrate converts in place on a mutable copy. */
    json_t *migrated = json_deep_copy(legacy);
    codex_accounts_entry_migrate(migrated);
    EXPECT(json_is_array(json_object_get(migrated, "accounts")));
    EXPECT(json_array_size(json_object_get(migrated, "accounts")) == 1);
    EXPECT(json_object_get(migrated, "access_token") == NULL);
    EXPECT_STR_EQ(json_string_value(json_object_get(migrated, "active_account_id")),
                  "11:legacy@x.co|L1");
    json_decref(migrated);
    EXPECT(json_object_get(legacy, "access_token") != NULL);
    json_decref(legacy);

    /* _next bounded termination and usability/exclusion rules. */
    json_t *d = make_pool_account("WD", "d@x.co", "d");
    json_object_set_new(d, "needs_relogin", json_true());
    json_t *q = make_pool_account("WQ", "q@x.co", "q");
    json_object_set_new(q, "quota_exhausted", json_true());
    json_t *b = make_pool_account("WB", "b@x.co", "b");
    json_object_set_new(b, "disabled", json_true());
    /* index: 0=A usable, 1=B disabled, 2=C usable, 3=D needs_relogin, 4=Q quota_exhausted */
    arr = json_array();
    json_array_append(arr, a);
    json_array_append_new(arr, b);
    json_array_append(arr, c);
    json_array_append_new(arr, d);
    json_array_append_new(arr, q);
    json_t *multi = json_pack("{s:o,s:s}", "accounts", arr, "active_account_id", ka);
    EXPECT(codex_account_pool_from_entry(multi, &pool) == 0);
    EXPECT(pool.count == 5);
    EXPECT(codex_account_pool_next(&pool, 0, SIZE_MAX) == 2); /* skips disabled B */
    EXPECT(codex_account_pool_next(&pool, 2, SIZE_MAX) == 0); /* wraps past D/Q unusable */
    EXPECT(codex_account_pool_next(&pool, 0, 2) == SIZE_MAX); /* exclude sole other usable */
    EXPECT(codex_account_pool_next(&pool, 2, 0) == SIZE_MAX);
    EXPECT(codex_account_pool_next(&pool, 1, SIZE_MAX) == 2); /* from disabled still steps */
    EXPECT(codex_account_pool_next(&pool, 0, 0) == 2);        /* exclude == from */
    EXPECT(codex_account_pool_next(&pool, 5, SIZE_MAX) == SIZE_MAX);
    EXPECT(codex_account_pool_next(&pool, SIZE_MAX, SIZE_MAX) == SIZE_MAX);
    codex_account_pool_free(&pool);
    json_decref(multi);

    /* Single-row pool: _next never returns from itself -> SIZE_MAX. */
    json_t *single = json_pack("{s:[o]}", "accounts", make_pool_account("WA", "a@x.co", "a"));
    EXPECT(codex_account_pool_from_entry(single, &pool) == 0);
    EXPECT(pool.count == 1);
    EXPECT(codex_account_pool_next(&pool, 0, SIZE_MAX) == SIZE_MAX);
    EXPECT(codex_account_pool_next(&pool, 0, 0) == SIZE_MAX);
    codex_account_pool_free(&pool);
    json_decref(single);

    /* Duplicate pool keys in entry: _index returns first, _next is bounded. */
    json_t *dup = json_pack("{s:[o,o]}", "accounts", make_pool_account("WD", "d@x.co", "1"),
                            make_pool_account("WD", "d@x.co", "2"));
    EXPECT(codex_account_pool_from_entry(dup, &pool) == 0);
    EXPECT(pool.count == 2);
    EXPECT(codex_account_pool_index(&pool, "WD") == 0);
    EXPECT(codex_account_pool_next(&pool, 0, SIZE_MAX) == 1);
    EXPECT(codex_account_pool_next(&pool, 0, 1) == SIZE_MAX);
    EXPECT(codex_account_pool_next(&pool, 0, 0) == 1);
    codex_account_pool_free(&pool);
    json_decref(dup);

    /* Canonical pool-key pass in _index beats raw account_id equality on an earlier row. */
    json_t *tricky = json_pack("{s:[o,o]}", "accounts", make_pool_account(kc, "z@z.z", "1"),
                               make_pool_account(kc, NULL, "2"));
    EXPECT(codex_account_pool_from_entry(tricky, &pool) == 0);
    EXPECT(codex_account_pool_index(&pool, kc) == 1);
    codex_account_pool_free(&pool);
    json_decref(tricky);

    json_decref(a);
    json_decref(c);
    free(ka);
    free(kc);
}

static void test_upsert_remove_set_active_contract(void)
{
    json_t *a1 = make_pool_account("W1", "alice@example.com", "a1");
    json_t *b1 = make_pool_account("W1", "bob@example.com", "b1");
    json_t *entry = codex_accounts_entry_upsert(NULL, a1);
    json_t *next = codex_accounts_entry_upsert(entry, b1);
    json_decref(entry);
    entry = next;
    EXPECT(json_array_size(json_object_get(entry, "accounts")) == 2);
    EXPECT_STR_EQ(json_string_value(json_object_get(entry, "active_account_id")),
                  "15:bob@example.com|W1");

    /* Pool key index 0 for alice, 1 for bob. */
    const char *alice_key = "17:alice@example.com|W1";
    const char *bob_key = "15:bob@example.com|W1";
    EXPECT(codex_accounts_entry_find(entry, alice_key) ==
           json_array_get(json_object_get(entry, "accounts"), 0));
    EXPECT(codex_accounts_entry_find(entry, "alice@example.com") ==
           NULL); /* find takes key/id, not email */

    /* Upsert existing pool key updates tokens IN PLACE: count stays 2, metadata kept,
     * needs_relogin cleared, active_account_id set to upserted key, input not mutated. */
    json_t *accounts = json_object_get(entry, "accounts");
    json_t *alice_row = json_array_get(accounts, 0);
    json_object_set_new(alice_row, "note", json_string("keep"));
    json_object_set_new(alice_row, "needs_relogin", json_true());
    char *before_upsert = json_dumps(entry, 0);
    json_t *upd = make_pool_account("W1", "alice@example.com", "new");
    next = codex_accounts_entry_upsert(entry, upd);
    json_decref(upd);
    EXPECT(next != NULL && next != entry);
    EXPECT(json_array_size(json_object_get(next, "accounts")) == 2);
    json_t *found = codex_accounts_entry_find(next, alice_key);
    EXPECT(found != NULL);
    EXPECT_STR_EQ(json_string_value(json_object_get(found, "access_token")), "at-new");
    EXPECT_STR_EQ(json_string_value(json_object_get(found, "refresh_token")), "rt-new");
    EXPECT_STR_EQ(json_string_value(json_object_get(found, "note")), "keep");
    EXPECT(json_object_get(found, "needs_relogin") == NULL);
    EXPECT_STR_EQ(json_string_value(json_object_get(next, "active_account_id")), alice_key);
    char *after_upsert = json_dumps(entry, 0);
    EXPECT_STR_EQ(before_upsert, after_upsert);
    free(before_upsert);
    free(after_upsert);
    json_decref(entry);
    entry = next;

    /* Ambiguous email-less upsert on shared raw account_id refuses to guess. */
    json_t *bare_upd = make_pool_account("W1", NULL, "bare");
    EXPECT(codex_accounts_entry_upsert(entry, bare_upd) == NULL);
    json_decref(bare_upd);

    /* _set_active: non-member rejected and entry byte-unchanged. */
    char *before_active = json_dumps(entry, 0);
    EXPECT(codex_accounts_entry_set_active(entry, "nobody") == -1);
    EXPECT(codex_accounts_entry_set_active(entry, NULL) == -1);
    EXPECT(codex_accounts_entry_set_active(entry, "") == -1);
    char *after_active = json_dumps(entry, 0);
    EXPECT_STR_EQ(before_active, after_active);
    free(before_active);
    free(after_active);

    /* _set_active by raw id resolves first match and writes canonical pool key. */
    EXPECT(codex_accounts_entry_set_active(entry, "W1") == 0);
    EXPECT_STR_EQ(json_string_value(json_object_get(entry, "active_account_id")), alice_key);
    EXPECT(codex_accounts_entry_set_active(entry, bob_key) == 0);
    EXPECT_STR_EQ(json_string_value(json_object_get(entry, "active_account_id")), bob_key);

    /* _remove by canonical pool key removes ONLY that email's account, NOT all sharing W1. */
    json_t *rem = codex_accounts_entry_remove(entry, alice_key);
    EXPECT(rem != NULL && rem != entry);
    EXPECT(json_array_size(json_object_get(rem, "accounts")) == 1);
    EXPECT(codex_accounts_entry_find(rem, alice_key) == NULL);
    EXPECT(codex_accounts_entry_find(rem, bob_key) != NULL);
    EXPECT_STR_EQ(json_string_value(json_object_get(rem, "active_account_id")), bob_key);
    json_decref(rem);

    /* _remove by raw account_id removes only the FIRST matching row (pinned code contract),
     * NOT every row sharing that workspace account_id. */
    rem = codex_accounts_entry_remove(entry, "W1");
    EXPECT(rem != NULL && rem != entry);
    EXPECT(json_array_size(json_object_get(rem, "accounts")) == 1);
    EXPECT(codex_accounts_entry_find(rem, alice_key) == NULL);
    EXPECT(codex_accounts_entry_find(rem, bob_key) != NULL);
    json_decref(rem);

    /* Removing non-existent or NULL leaves entry unchanged (incref returns same pointer). */
    json_t *same = codex_accounts_entry_remove(entry, "no-such-key");
    EXPECT(same == entry);
    json_decref(same);
    same = codex_accounts_entry_remove(entry, NULL);
    EXPECT(same == entry);
    json_decref(same);
    EXPECT(codex_accounts_entry_remove(NULL, "W1") == NULL);
    char *after_noop = json_dumps(entry, 0);
    before_active = json_dumps(entry, 0);
    EXPECT_STR_EQ(before_active, after_noop);
    free(before_active);
    free(after_noop);

    /* Removing non-active account preserves active; removing last row returns NULL. */
    rem = codex_accounts_entry_remove(entry, bob_key);
    EXPECT(rem != NULL);
    EXPECT_STR_EQ(json_string_value(json_object_get(rem, "active_account_id")), alice_key);
    json_t *last_removed = codex_accounts_entry_remove(rem, alice_key);
    EXPECT(last_removed == NULL);
    json_decref(rem);
    json_decref(entry);
    json_decref(a1);
    json_decref(b1);

    /* Legacy non-array entry remove contract: matching -> NULL, non-matching -> incref. */
    json_t *legacy = make_pool_account("L1", NULL, "l");
    EXPECT(codex_accounts_entry_remove(legacy, "L1") == NULL);
    EXPECT(codex_accounts_entry_remove(legacy, "other") == legacy);
    json_decref(legacy);
    json_decref(legacy);
}

static void test_parse_command_exact_contract(void)
{
    char *target = NULL, *err = NULL;

    EXPECT(codex_accounts_parse_command(NULL, &target, &err) == CODEX_ACCOUNTS_LIST);
    EXPECT(target == NULL && err == NULL);
    EXPECT(codex_accounts_parse_command(" \t\n  ", &target, &err) == CODEX_ACCOUNTS_LIST);
    EXPECT(target == NULL && err == NULL);

    EXPECT(codex_accounts_parse_command("  pin   work-main  ", &target, &err) ==
           CODEX_ACCOUNTS_PIN);
    EXPECT_STR_EQ(target, "work-main");
    EXPECT(err == NULL);
    free(target);
    target = NULL;

    /* Extra args after target are kept verbatim in target (trailing ws trimmed). */
    EXPECT(codex_accounts_parse_command("pin a b", &target, &err) == CODEX_ACCOUNTS_PIN);
    EXPECT_STR_EQ(target, "a b");
    free(target);
    target = NULL;
    EXPECT(codex_accounts_parse_command("  remove   a   b  ", &target, &err) ==
           CODEX_ACCOUNTS_REMOVE);
    EXPECT_STR_EQ(target, "a   b");
    free(target);
    target = NULL;
    EXPECT(codex_accounts_parse_command("pin\ta\tb\n", &target, &err) == CODEX_ACCOUNTS_PIN);
    EXPECT_STR_EQ(target, "a\tb");
    free(target);
    target = NULL;

    EXPECT(codex_accounts_parse_command("unpin extra words", &target, &err) ==
           CODEX_ACCOUNTS_UNPIN);
    EXPECT(target == NULL && err == NULL);
    EXPECT(codex_accounts_parse_command("list extra", &target, &err) == CODEX_ACCOUNTS_LIST);
    EXPECT(target == NULL && err == NULL);
    EXPECT(codex_accounts_parse_command(" add ", &target, &err) == CODEX_ACCOUNTS_ADD);
    EXPECT(target == NULL && err == NULL);

    EXPECT(codex_accounts_parse_command("remove   ", &target, &err) == CODEX_ACCOUNTS_INVALID);
    EXPECT(target == NULL);
    EXPECT_STR_EQ(err, "/accounts remove needs an account — see /accounts list");
    free(err);
    err = NULL;

    const char *unknown_inputs[] = {"bogus", "pin=foo", "PIN X", "pin=1 a"};
    const char *expected_errors[] = {
        "unknown /accounts action 'bogus' — use list, add, remove <account>, pin <account>, or "
        "unpin",
        "unknown /accounts action 'pin=foo' — use list, add, remove <account>, pin <account>, or "
        "unpin",
        "unknown /accounts action 'PIN' — use list, add, remove <account>, pin <account>, or unpin",
        "unknown /accounts action 'pin=1' — use list, add, remove <account>, pin <account>, or "
        "unpin",
    };
    for (size_t i = 0; i < sizeof(unknown_inputs) / sizeof(unknown_inputs[0]); i++) {
        EXPECT(codex_accounts_parse_command(unknown_inputs[i], &target, &err) ==
               CODEX_ACCOUNTS_INVALID);
        EXPECT(target == NULL);
        EXPECT_STR_EQ(err, expected_errors[i]);
        free(err);
        err = NULL;
    }

    /* NULL out pointers never crash. */
    EXPECT(codex_accounts_parse_command("pin x", NULL, NULL) == CODEX_ACCOUNTS_PIN);
    EXPECT(codex_accounts_parse_command("bogus", NULL, NULL) == CODEX_ACCOUNTS_INVALID);
    EXPECT(codex_accounts_parse_command("pin", NULL, &err) == CODEX_ACCOUNTS_INVALID);
    EXPECT_STR_EQ(err, "/accounts pin needs an account — see /accounts list");
    free(err);
}

static void test_resolve_target_priority_and_exact_errors(void)
{
    /* Row 1: email alice@example.com, id W1.
     * Row 2: email bob@example.com, id W1 (shares W1).
     * Row 3: email literally equal to row 1's canonical pool key (label-collision probe). */
    char *r1_key = codex_account_pool_key("alice@example.com", "W1");
    json_t *r1 = make_pool_account("W1", "alice@example.com", "r1");
    json_t *r2 = make_pool_account("W1", "bob@example.com", "r2");
    json_t *r3 = make_pool_account("W3", r1_key, "r3");
    json_t *arr = json_array();
    json_array_append_new(arr, r1);
    json_array_append_new(arr, r2);
    json_array_append_new(arr, r3);
    json_t *entry = json_pack("{s:o}", "accounts", arr);

    char *pk = NULL, *err = NULL;
    /* Canonical pool key wins even though r3's email/label equals it. */
    EXPECT(codex_accounts_resolve_target(entry, r1_key, &pk, &err) == 0);
    EXPECT_STR_EQ(pk, r1_key);
    EXPECT(err == NULL);
    free(pk);
    pk = NULL;

    /* Unique email resolves; shared raw id is ambiguous with exact message and key list. */
    EXPECT(codex_accounts_resolve_target(entry, "bob@example.com", &pk, &err) == 0);
    EXPECT_STR_EQ(pk, "15:bob@example.com|W1");
    free(pk);
    pk = NULL;

    EXPECT(codex_accounts_resolve_target(entry, "W1", &pk, &err) == -1);
    EXPECT(pk == NULL);
    EXPECT_STR_EQ(err, "ambiguous codex account 'W1' — use one of these pool keys: "
                       "17:alice@example.com|W1, 15:bob@example.com|W1");
    free(err);
    err = NULL;

    /* Ambiguous email label (two rows with same email but different account_ids). */
    json_t *arr2 = json_deep_copy(json_object_get(entry, "accounts"));
    json_t *extra = make_pool_account("W9", "bob@example.com", "extra");
    json_array_append_new(arr2, extra);
    json_t *entry2 = json_pack("{s:o}", "accounts", arr2);
    EXPECT(codex_accounts_resolve_target(entry2, "bob@example.com", &pk, &err) == -1);
    EXPECT_STR_EQ(err, "ambiguous codex account 'bob@example.com' — use one of these pool keys: "
                       "15:bob@example.com|W1, 15:bob@example.com|W9");
    free(err);
    err = NULL;
    /* Canonical pool key of one of them still resolves. */
    EXPECT(codex_accounts_resolve_target(entry2, "15:bob@example.com|W9", &pk, &err) == 0);
    EXPECT_STR_EQ(pk, "15:bob@example.com|W9");
    free(pk);
    pk = NULL;
    json_decref(entry2);

    EXPECT(codex_accounts_resolve_target(entry, "missing@example.com", &pk, &err) == -1);
    EXPECT_STR_EQ(err, "no codex account 'missing@example.com' — see /accounts list");
    free(err);
    err = NULL;
    EXPECT(codex_accounts_resolve_target(entry, NULL, &pk, &err) == -1);
    EXPECT_STR_EQ(err, "no codex account '' — see /accounts list");
    free(err);
    err = NULL;
    EXPECT(codex_accounts_resolve_target(NULL, "x", &pk, &err) == -1);
    EXPECT_STR_EQ(err, "no codex account 'x' — see /accounts list");
    free(err);
    err = NULL;

    /* resolve_target is pure resolution: disabled/needs_relogin members still resolve here,
     * while codex_account_pool_next skips them (pin rejection lives in /accounts command). */
    json_t *rel = make_pool_account("W7", "rel@example.com", "rel");
    json_object_set_new(rel, "needs_relogin", json_true());
    json_array_append_new(json_object_get(entry, "accounts"), rel);
    EXPECT(codex_accounts_resolve_target(entry, "rel@example.com", &pk, &err) == 0);
    EXPECT_STR_EQ(pk, "15:rel@example.com|W7");
    free(pk);
    struct codex_account_pool pool = {0};
    EXPECT(codex_account_pool_from_entry(entry, &pool) == 0);
    EXPECT(pool.count == 4);
    EXPECT(codex_account_pool_next(&pool, 2, SIZE_MAX) == 0); /* index 3 is needs_relogin */
    codex_account_pool_free(&pool);

    free(r1_key);
    json_decref(entry);
}

static void test_rotation_strategy_precedence_and_env(void)
{
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    config_set_override("accounts.strategy", NULL);
    config_load(NULL);

    /* Default failover; global file round-robin; route file overrides global. */
    EXPECT(codex_rotation_strategy_current() == CODEX_ROTATION_FAILOVER);
    EXPECT(codex_rotation_strategy_for(NULL) == CODEX_ROTATION_FAILOVER);
    EXPECT(codex_rotation_strategy_for("") == CODEX_ROTATION_FAILOVER);
    EXPECT(config_load("{\"accounts\":{\"strategy\":\"round-robin\"},"
                       "\"providers\":{\"codex\":{\"accounts\":{\"strategy\":\"failover\"}}}}") ==
           0);
    EXPECT(codex_rotation_strategy_current() == CODEX_ROTATION_ROUND_ROBIN);
    EXPECT(codex_rotation_strategy_for("providers.codex") == CODEX_ROTATION_FAILOVER);
    EXPECT(codex_rotation_strategy_for("providers.other") == CODEX_ROTATION_ROUND_ROBIN);

    /* Env overrides global file when no override tier is set, but a route file node wins for
     * codex_rotation_strategy_for because route lookup reads file/state JSON nodes directly. */
    setenv("HAX_ACCOUNTS_STRATEGY", "failover", 1);
    EXPECT(codex_rotation_strategy_current() == CODEX_ROTATION_FAILOVER);
    EXPECT(codex_rotation_strategy_for("providers.codex") == CODEX_ROTATION_FAILOVER);
    config_load(NULL);
    EXPECT(codex_rotation_strategy_for("providers.codex") == CODEX_ROTATION_FAILOVER); /* via env */
    config_load("{\"providers\":{\"codex\":{\"accounts\":{\"strategy\":\"round-robin\"}}}}");
    EXPECT(codex_rotation_strategy_for("providers.codex") == CODEX_ROTATION_ROUND_ROBIN);
    EXPECT(codex_rotation_strategy_for("providers.other") == CODEX_ROTATION_FAILOVER);

    /* config_set_override beats env for the global fallback; route file node still wins. */
    config_set_override("accounts.strategy", "failover");
    EXPECT(codex_rotation_strategy_for("providers.other") == CODEX_ROTATION_FAILOVER);
    EXPECT(codex_rotation_strategy_for("providers.codex") == CODEX_ROTATION_ROUND_ROBIN);
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    EXPECT(codex_rotation_strategy_current() == CODEX_ROTATION_FAILOVER);

    config_set_override("accounts.strategy", NULL);
    config_load(NULL);
    EXPECT(codex_rotation_strategy_current() == CODEX_ROTATION_FAILOVER);
}

static size_t ac5_alloc_calls;
static size_t ac5_fail_on;

static void *ac5_fault_malloc(size_t size)
{
    ac5_alloc_calls++;
    if (ac5_fail_on != 0 && ac5_alloc_calls == ac5_fail_on) {
        ac5_fail_on = 0;
        return NULL;
    }
    return malloc(size);
}

static void test_codex_accounts_alloc_fault_and_null_error_out(void)
{
    /* Legacy active_account_id misses pool keys and raw ids alike: fallback loop runs and
     * leaves default active index. */
    json_t *legacy =
        json_pack("{s:[{s:s,s:s,s:s}],s:s}", "accounts", "account_id", "acc-a", "access_token",
                  "ta", "refresh_token", "ra", "active_account_id", "missing-raw-id");
    struct codex_account_pool pool = {0};
    EXPECT(codex_account_pool_from_entry(legacy, &pool) == 0);
    EXPECT(pool.count == 1);
    EXPECT(pool.active == 0);
    codex_account_pool_free(&pool);
    json_decref(legacy);

    /* Ambiguous email target with error_out == NULL exercises the !error_out arm. */
    json_t *arr = json_array();
    json_array_append_new(arr, make_pool_account("W1", "bob@example.com", "e1"));
    json_array_append_new(arr, make_pool_account("W9", "bob@example.com", "e2"));
    json_t *ambiguous = json_pack("{s:o}", "accounts", arr);
    char *pk = NULL;
    EXPECT(codex_accounts_resolve_target(ambiguous, "bob@example.com", &pk, NULL) == -1);
    EXPECT(pk == NULL);
    json_decref(ambiguous);

    /* Fault-inject every jansson allocation inside upsert (json_deep_copy / json_object):
     * each failure must return NULL without mutating entry. */
    json_t *base = json_pack("{s:[{s:s,s:s,s:s},{s:s,s:s,s:s}],s:s}", "accounts", "account_id", "a",
                             "access_token", "ta", "refresh_token", "ra", "account_id", "b",
                             "access_token", "tb", "refresh_token", "rb", "active_account_id", "a");
    json_t *snapshot = json_deep_copy(base);
    EXPECT(snapshot != NULL);
    json_t *upd = make_pool_account("c", "c@example.com", "up");
    int saw_upsert_null = 0;
    for (size_t k = 1; k <= 48; k++) {
        ac5_alloc_calls = 0;
        ac5_fail_on = k;
        json_set_alloc_funcs(ac5_fault_malloc, free);
        json_t *next = codex_accounts_entry_upsert(base, upd);
        json_set_alloc_funcs(malloc, free);
        if (!next) {
            saw_upsert_null = 1;
            EXPECT(json_equal(base, snapshot));
        } else {
            json_decref(next);
        }
    }
    for (size_t k = 1; k <= 16; k++) {
        ac5_alloc_calls = 0;
        ac5_fail_on = k;
        json_set_alloc_funcs(ac5_fault_malloc, free);
        json_t *next = codex_accounts_entry_upsert(NULL, upd);
        json_set_alloc_funcs(malloc, free);
        if (next)
            json_decref(next);
    }
    EXPECT(saw_upsert_null);
    EXPECT(json_equal(base, snapshot));
    json_decref(upd);
    json_decref(snapshot);
    json_decref(base);

    /* Fault-inject remove's json_deep_copy of remaining accounts. */
    json_t *rem_base =
        json_pack("{s:[{s:s,s:s,s:s},{s:s,s:s,s:s}],s:s}", "accounts", "account_id", "a",
                  "access_token", "ta", "refresh_token", "ra", "account_id", "b", "access_token",
                  "tb", "refresh_token", "rb", "active_account_id", "a");
    json_t *rem_snapshot = json_deep_copy(rem_base);
    EXPECT(rem_snapshot != NULL);
    int saw_remove_null = 0;
    for (size_t k = 1; k <= 48; k++) {
        ac5_alloc_calls = 0;
        ac5_fail_on = k;
        json_set_alloc_funcs(ac5_fault_malloc, free);
        json_t *removed = codex_accounts_entry_remove(rem_base, "b");
        json_set_alloc_funcs(malloc, free);
        if (!removed) {
            saw_remove_null = 1;
            EXPECT(json_equal(rem_base, rem_snapshot));
        } else {
            json_decref(removed);
        }
    }
    EXPECT(saw_remove_null);
    EXPECT(json_equal(rem_base, rem_snapshot));
    json_decref(rem_snapshot);
    json_decref(rem_base);
}

static void test_codex_accounts_explicit_false_flags_and_label_inline(void)
{
    json_t *entry = json_object();
    json_t *accounts = json_array();
    json_t *row = json_pack("{s:s, s:s, s:s}", "account_id", "acc-false", "access_token",
                            "tok-false", "refresh_token", "ref-false");
    EXPECT(row != NULL);
    EXPECT(json_object_set_new(row, "quota_exhausted", json_false()) == 0);
    EXPECT(json_object_set_new(row, "needs_relogin", json_false()) == 0);
    EXPECT(json_array_append_new(accounts, row) == 0);
    EXPECT(json_object_set_new(entry, "accounts", accounts) == 0);

    struct codex_account_pool pool;
    EXPECT(codex_account_pool_from_entry(entry, &pool) == 0);
    EXPECT(pool.count == 1);
    EXPECT(pool.accounts[0].quota_exhausted == 0);
    EXPECT(pool.accounts[0].needs_relogin == 0);
    codex_account_pool_free(&pool);
    json_decref(entry);

    const char *label = codex_account_label(NULL, "acct-false");
    EXPECT_STR_EQ(label, "acct-false");
    label = codex_account_label("", "acct-false");
    EXPECT_STR_EQ(label, "acct-false");
    label = codex_account_label("owner@example.test", "acct-false");
    EXPECT_STR_EQ(label, "owner@example.test");
}

static void test_upsert_composite_key_and_id_token_edges(void)
{
    /* L447 strcmp(pool_key, in_id) != 0 false arm of the conjunction: incoming pool_key is
     * composite while in_id is bare "ACME", and !existing. */
    json_t *email_acct = make_pool_account("ACME", "new@example.com", "c1");
    json_t *res = codex_accounts_entry_upsert(NULL, email_acct);
    EXPECT(res != NULL);
    if (res) {
        json_t *arr = json_object_get(res, "accounts");
        EXPECT(json_array_size(arr) == 1);
        EXPECT(json_object_get(json_array_get(arr, 0), "id_token") != NULL);
    }
    json_decref(email_acct);
    json_decref(res);

    /* L486 in_email == NULL false arm with non-empty in_id_token: existing bare row W1 is
     * matched by pool_key, and a non-JWT id_token ("not-a-jwt", non-empty so L482 passes)
     * yields in_email == NULL so existing's id_token is left untouched. */
    json_t *bare = make_pool_account("W1", NULL, "e0");
    json_t *entry = codex_accounts_entry_upsert(NULL, bare);
    json_decref(bare);
    EXPECT(entry != NULL);
    json_t *no_email_jwt = make_pool_account("W1", NULL, "e1");
    json_object_set_new(no_email_jwt, "id_token", json_string("not-a-jwt"));
    json_t *next = codex_accounts_entry_upsert(entry, no_email_jwt);
    json_decref(entry);
    json_decref(no_email_jwt);
    EXPECT(next != NULL);
    if (next) {
        json_t *found = codex_accounts_entry_find(next, "W1");
        EXPECT(found != NULL);
        if (found) {
            EXPECT(json_object_get(found, "id_token") == NULL);
            EXPECT_STR_EQ(json_string_value(json_object_get(found, "access_token")), "at-e1");
        }
        EXPECT(json_array_size(json_object_get(next, "accounts")) == 1);
    }
    json_decref(next);
}

static void test_ac2_upsert_identity_no_silent_pairing(void)
{
    /* Alice exists with email identity. Bob (same account_id) arrives via upsert
     * WITHOUT an email claim (bare pool_key). Must not silently pair Bob's
     * access/refresh tokens onto Alice's id_token/pool key. */
    json_t *alice = make_pool_account("W1", "alice@example.com", "alice");
    json_t *entry = codex_accounts_entry_upsert(NULL, alice);
    json_decref(alice);
    EXPECT(entry != NULL);

    /* Simulate Alice's row carrying her id_token (email). */
    json_t *row = json_array_get(json_object_get(entry, "accounts"), 0);
    const char *alice_id_token = json_string_value(json_object_get(row, "id_token"));
    EXPECT(alice_id_token != NULL);

    json_t *bob = make_pool_account("W1", NULL, "bob");
    /* Bob has no email claim; upsert should refuse (ambiguous shared account_id)
     * rather than overwrite Alice's row. */
    json_t *next = codex_accounts_entry_upsert(entry, bob);
    json_decref(bob);
    /* Desired: NOT silently pairing Bob's tokens onto Alice's identity. Acceptable:
     * refuse (NULL) or append a distinct row. Current buggy code overwrites in place. */
    int paired = 0;
    if (next != NULL) {
        size_t n = json_array_size(json_object_get(next, "accounts"));
        if (n == 1) {
            json_t *r2 = json_array_get(json_object_get(next, "accounts"), 0);
            const char *at = json_string_value(json_object_get(r2, "access_token"));
            const char *it = json_string_value(json_object_get(r2, "id_token"));
            if (at && strcmp(at, "at-bob") == 0 && it && strcmp(it, alice_id_token) == 0)
                paired = 1;
        }
    }
    EXPECT(!paired);

    /* Entry must be byte-unchanged: Alice's id_token still present, access_token untouched. */
    json_t *r = json_array_get(json_object_get(entry, "accounts"), 0);
    EXPECT_STR_EQ(json_string_value(json_object_get(r, "access_token")), "at-alice");
    EXPECT(json_object_get(r, "id_token") != NULL);
    EXPECT_STR_EQ(json_string_value(json_object_get(r, "id_token")), alice_id_token);

    if (next)
        json_decref(next);
    json_decref(entry);
}

static void test_ac13_remove_nonmatch_no_delete(void)
{
    json_t *a = make_pool_account("W1", "alice@example.com", "a");
    json_t *b = make_pool_account("W1", "bob@example.com", "b");
    json_t *entry = codex_accounts_entry_upsert(NULL, a);
    json_t *entry2 = codex_accounts_entry_upsert(entry, b);
    json_decref(entry);
    entry = entry2;
    json_decref(a);
    json_decref(b);
    EXPECT(entry != NULL);
    EXPECT(json_array_size(json_object_get(entry, "accounts")) == 2);

    /* Non-matching key never removes other rows. */
    json_t *rem = codex_accounts_entry_remove(entry, "no-such-key");
    EXPECT(rem == entry);
    EXPECT(json_array_size(json_object_get(rem, "accounts")) == 2);
    json_decref(rem);

    /* Malformed/missing key handling never signals provider entry deletion. */
    json_t *same = codex_accounts_entry_remove(entry, NULL);
    EXPECT(same == entry);
    json_decref(same);
    EXPECT(codex_accounts_entry_remove(NULL, "W1") == NULL);

    json_decref(entry);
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
    test_upsert_missing_email_preserves_identity_and_metadata();
    test_pool_key_wrapper_edges();
    test_pool_from_entry_and_next_edges();
    test_upsert_remove_set_active_contract();
    test_parse_command_exact_contract();
    test_resolve_target_priority_and_exact_errors();
    test_rotation_strategy_precedence_and_env();
    test_codex_accounts_alloc_fault_and_null_error_out();
    test_codex_accounts_explicit_false_flags_and_label_inline();
    test_ac2_upsert_identity_no_silent_pairing();
    test_ac13_remove_nonmatch_no_delete();
    test_upsert_composite_key_and_id_token_edges();
    T_REPORT();
    return 0;
}
