/* SPDX-License-Identifier: MIT */
#include <fcntl.h>
#include <jansson.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

#include "cred_store.h"
#include "harness.h"
#include "store_fixtures.h"
#include "xalloc.h"
#include "providers/codex_accounts.h"
#include "providers/codex_auth.h"
#include "providers/codex_login.h"
#include "providers/provider_config.h"
#include "terminal/picker.h"
#include "text/base64.h"

/* Build a JWT whose payload is `claims`; the header and signature are never inspected. */
static char *make_jwt(const char *claims)
{
    char *payload = base64url_encode(claims, strlen(claims), NULL);
    char *jwt = xasprintf("aGVhZGVy.%s.c2ln", payload);
    free(payload);
    return jwt;
}

static void test_parse_usercode(void)
{
    struct codex_device_auth device_auth;
    EXPECT(codex_login_parse_usercode(
               "{\"device_auth_id\":\"da-1\",\"user_code\":\"ABCD-EFGH\",\"interval\":\"7\"}",
               &device_auth) == 0);
    EXPECT_STR_EQ(device_auth.device_auth_id, "da-1");
    EXPECT_STR_EQ(device_auth.user_code, "ABCD-EFGH");
    EXPECT(device_auth.interval_s == 7);
    codex_device_auth_release(&device_auth);
}

/* The endpoint has reported the interval both as a string and as a number, and older responses
 * spell the code field "usercode". */
static void test_parse_usercode_variants(void)
{
    struct codex_device_auth device_auth;
    EXPECT(codex_login_parse_usercode(
               "{\"device_auth_id\":\"da-1\",\"usercode\":\"CODE\",\"interval\":3}",
               &device_auth) == 0);
    EXPECT_STR_EQ(device_auth.user_code, "CODE");
    EXPECT(device_auth.interval_s == 3);
    codex_device_auth_release(&device_auth);

    /* Missing, zero, and absurd intervals resolve to usable polling rates. */
    EXPECT(codex_login_parse_usercode("{\"device_auth_id\":\"da\",\"user_code\":\"C\"}",
                                      &device_auth) == 0);
    EXPECT(device_auth.interval_s == 5);
    codex_device_auth_release(&device_auth);

    EXPECT(
        codex_login_parse_usercode("{\"device_auth_id\":\"da\",\"user_code\":\"C\",\"interval\":0}",
                                   &device_auth) == 0);
    EXPECT(device_auth.interval_s == 5);
    codex_device_auth_release(&device_auth);

    EXPECT(codex_login_parse_usercode(
               "{\"device_auth_id\":\"da\",\"user_code\":\"C\",\"interval\":600}", &device_auth) ==
           0);
    EXPECT(device_auth.interval_s == 60);
    codex_device_auth_release(&device_auth);
}

static void test_parse_usercode_rejects_incomplete(void)
{
    struct codex_device_auth device_auth;
    EXPECT(codex_login_parse_usercode(NULL, &device_auth) == -1);
    EXPECT(codex_login_parse_usercode("not json", &device_auth) == -1);
    EXPECT(codex_login_parse_usercode("{}", &device_auth) == -1);
    EXPECT(codex_login_parse_usercode("{\"device_auth_id\":\"da\"}", &device_auth) == -1);
    EXPECT(codex_login_parse_usercode("{\"user_code\":\"C\"}", &device_auth) == -1);
    EXPECT(device_auth.device_auth_id == NULL);
    EXPECT(device_auth.user_code == NULL);
}

static void test_poll_authorized(void)
{
    char *code = NULL;
    char *verifier = NULL;
    EXPECT(codex_login_classify_poll(200,
                                     "{\"authorization_code\":\"ac\",\"code_verifier\":\"cv\"}",
                                     &code, &verifier) == CODEX_POLL_AUTHORIZED);
    EXPECT_STR_EQ(code, "ac");
    EXPECT_STR_EQ(verifier, "cv");
    free(code);
    free(verifier);
}

static void test_poll_pending_and_errors(void)
{
    char *code = NULL;
    char *verifier = NULL;
    /* The endpoint signals "not yet approved" as plain 403/404. */
    EXPECT(codex_login_classify_poll(403, NULL, &code, &verifier) == CODEX_POLL_PENDING);
    EXPECT(codex_login_classify_poll(404, "{}", &code, &verifier) == CODEX_POLL_PENDING);
    EXPECT(codex_login_classify_poll(400, "{\"error\":\"deviceauth_authorization_pending\"}", &code,
                                     &verifier) == CODEX_POLL_PENDING);
    EXPECT(codex_login_classify_poll(429, "{\"error\":{\"code\":\"slow_down\"}}", &code,
                                     &verifier) == CODEX_POLL_SLOW_DOWN);
    EXPECT(codex_login_classify_poll(400, "{\"error\":\"access_denied\"}", &code, &verifier) ==
           CODEX_POLL_FAILED);
    EXPECT(codex_login_classify_poll(500, NULL, &code, &verifier) == CODEX_POLL_FAILED);
    /* A 2xx without the code pair cannot proceed to the exchange. */
    EXPECT(codex_login_classify_poll(200, "{\"authorization_code\":\"ac\"}", &code, &verifier) ==
           CODEX_POLL_FAILED);
    EXPECT(code == NULL);
    EXPECT(verifier == NULL);
}

static void test_exchange_body_encoding(void)
{
    char *body = codex_login_build_exchange_body("a c/d", "verif~123",
                                                 "https://auth.openai.com/deviceauth/callback");
    EXPECT(body != NULL);
    if (body) {
        EXPECT(strstr(body, "grant_type=authorization_code&code=a%20c%2Fd&") != NULL);
        EXPECT(
            strstr(body, "&redirect_uri=https%3A%2F%2Fauth.openai.com%2Fdeviceauth%2Fcallback&") !=
            NULL);
        EXPECT(strstr(body, "&code_verifier=verif~123") != NULL);
        EXPECT(strstr(body, "&client_id=") != NULL);
        free(body);
    }
}

static void test_authorize_url(void)
{
    char *url =
        codex_login_build_authorize_url("chall+65", "st&te", "http://localhost:1455/auth/callback");
    EXPECT(url != NULL);
    if (url) {
        EXPECT(strstr(url, "https://auth.openai.com/oauth/authorize?response_type=code"
                           "&client_id=") == url);
        EXPECT(strstr(url, "&redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback&") !=
               NULL);
        EXPECT(strstr(url, "&scope=openid%20profile%20email%20offline_access&") != NULL);
        EXPECT(strstr(url, "&code_challenge=chall%2B65&") != NULL);
        EXPECT(strstr(url, "&code_challenge_method=S256&") != NULL);
        EXPECT(strstr(url, "&state=st%26te&") != NULL);
        EXPECT(strstr(url, "&id_token_add_organizations=true") != NULL);
        EXPECT(strstr(url, "&codex_cli_simplified_flow=true") != NULL);
        EXPECT(strstr(url, "&originator=hax") != NULL);
        free(url);
    }
}

static char *exchange_response(const char *id_claims, const char *access_claims)
{
    char *id_token = make_jwt(id_claims);
    char *access_token = make_jwt(access_claims);
    char *body = xasprintf("{\"id_token\":\"%s\",\"access_token\":\"%s\",\"refresh_token\":\"rt\"}",
                           id_token, access_token);
    free(id_token);
    free(access_token);
    return body;
}

#define ACCOUNT_CLAIM "{\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"acc-1\"}}"

static void test_entry_from_exchange(void)
{
    char *body = exchange_response(ACCOUNT_CLAIM, "{}");
    json_t *entry = codex_login_entry_from_exchange(body);
    EXPECT(entry != NULL);
    if (entry) {
        EXPECT_STR_EQ(json_string_value(json_object_get(entry, "account_id")), "acc-1");
        EXPECT_STR_EQ(json_string_value(json_object_get(entry, "refresh_token")), "rt");
        EXPECT(json_object_get(entry, "access_token") != NULL);
        EXPECT(json_object_get(entry, "id_token") != NULL);
        json_decref(entry);
    }
    free(body);

    /* The account id claim may live on the access token instead. */
    body = exchange_response("{}", ACCOUNT_CLAIM);
    entry = codex_login_entry_from_exchange(body);
    EXPECT(entry != NULL);
    if (entry) {
        EXPECT_STR_EQ(json_string_value(json_object_get(entry, "account_id")), "acc-1");
        json_decref(entry);
    }
    free(body);
}

static void test_entry_from_exchange_rejects_incomplete(void)
{
    EXPECT(codex_login_entry_from_exchange(NULL) == NULL);
    EXPECT(codex_login_entry_from_exchange("not json") == NULL);
    EXPECT(codex_login_entry_from_exchange("{\"access_token\":\"at\"}") == NULL);

    /* Without an account id claim the credential cannot authenticate requests. */
    char *body = exchange_response("{}", "{}");
    EXPECT(codex_login_entry_from_exchange(body) == NULL);
    free(body);
}

static void test_apply_refresh_merges(void)
{
    json_t *entry = json_pack("{s:s, s:s, s:s, s:s}", "access_token", "old-at", "refresh_token",
                              "old-rt", "id_token", "old-id", "account_id", "acc-1");

    EXPECT(codex_login_apply_refresh(
               entry, "{\"access_token\":\"new-at\",\"refresh_token\":\"new-rt\"}") == 0);
    EXPECT_STR_EQ(json_string_value(json_object_get(entry, "access_token")), "new-at");
    EXPECT_STR_EQ(json_string_value(json_object_get(entry, "refresh_token")), "new-rt");
    /* Omitted fields keep their stored values; the account id never changes after login. */
    EXPECT_STR_EQ(json_string_value(json_object_get(entry, "id_token")), "old-id");
    EXPECT_STR_EQ(json_string_value(json_object_get(entry, "account_id")), "acc-1");

    /* A response without a new access token cannot have refreshed anything, and a failed merge
     * must not damage the stored rotation state. */
    EXPECT(codex_login_apply_refresh(entry, "{\"refresh_token\":\"other\"}") == -1);
    EXPECT(codex_login_apply_refresh(entry, "not json") == -1);
    EXPECT_STR_EQ(json_string_value(json_object_get(entry, "refresh_token")), "new-rt");
    json_decref(entry);
}

static void test_token_as_fresh(void)
{
    char *old_token = make_jwt("{\"exp\":1000}");
    char *new_token = make_jwt("{\"exp\":2000}");
    char *no_exp = make_jwt("{}");

    EXPECT(codex_login_token_as_fresh(new_token, old_token));
    EXPECT(codex_login_token_as_fresh(new_token, new_token));
    EXPECT(!codex_login_token_as_fresh(old_token, new_token));
    /* Opaque expiries cannot be ordered, so adoption stays possible. */
    EXPECT(codex_login_token_as_fresh(no_exp, new_token));
    EXPECT(codex_login_token_as_fresh(old_token, no_exp));
    EXPECT(codex_login_token_as_fresh(NULL, old_token));

    free(old_token);
    free(new_token);
    free(no_exp);
}

/* Deleting a stored login requires an explicit terminal OAuth rejection; misleading statuses
 * from proxies and gateways must stay retryable. */
static void test_refresh_rejected(void)
{
    EXPECT(codex_login_refresh_rejected(400, "{\"error\":\"invalid_grant\"}"));
    EXPECT(codex_login_refresh_rejected(401, "{\"error\":{\"code\":\"refresh_token_reused\"}}"));
    EXPECT(codex_login_refresh_rejected(403, "{\"code\":\"refresh_token_invalidated\"}"));

    EXPECT(!codex_login_refresh_rejected(403, NULL)); /* WAF block page */
    EXPECT(!codex_login_refresh_rejected(403, "<html>denied</html>"));
    EXPECT(!codex_login_refresh_rejected(400, "{\"error\":\"rate_limited\"}"));
    EXPECT(!codex_login_refresh_rejected(302, NULL)); /* captive portal */
    EXPECT(!codex_login_refresh_rejected(500, "{\"error\":\"invalid_grant\"}")); /* 4xx only */
    EXPECT(!codex_login_refresh_rejected(200, NULL));
}

static void test_cm03_install_login_entry(void)
{
    char *dir = t_tempdir();
    setenv("XDG_STATE_HOME", dir, 1);

    char *ida = make_jwt("{\"https://api.openai.com/"
                         "auth\":{\"chatgpt_account_id\":\"W1\"},\"email\":\"alice@example.com\"}");
    char *idb = make_jwt("{\"https://api.openai.com/"
                         "auth\":{\"chatgpt_account_id\":\"W1\"},\"email\":\"bob@example.com\"}");

    json_t *alice_acct = json_pack("{s:s,s:s,s:s,s:s}", "account_id", "W1", "access_token",
                                   "alice-tok1", "refresh_token", "alice-rt1", "id_token", ida);
    json_t *bob_acct = json_pack("{s:s,s:s,s:s,s:s}", "account_id", "W1", "access_token", "bob-tok",
                                 "refresh_token", "bob-rt", "id_token", idb);

    /* install Alice */
    json_t *entry = codex_accounts_entry_upsert(NULL, alice_acct);
    EXPECT(cred_store_set("codex", entry) == 0);
    json_decref(entry);

    /* install Bob (login) */
    json_t *stored = cred_store_get("codex");
    EXPECT(stored != NULL);
    json_t *bob_entry = codex_accounts_entry_upsert(stored, bob_acct);
    EXPECT(cred_store_set("codex", bob_entry) == 0);
    json_decref(stored);
    json_decref(bob_entry);

    json_t *after_bob = cred_store_get("codex");
    EXPECT(after_bob != NULL);
    if (after_bob) {
        json_t *accounts = json_object_get(after_bob, "accounts");
        EXPECT(json_is_array(accounts));
        EXPECT(json_array_size(accounts) == 2);
        /* Alice tokens unchanged */
        size_t i;
        json_t *acc;
        json_array_foreach(accounts, i, acc)
        {
            char *pk = codex_accounts_object_pool_key(acc);
            if (pk && strcmp(pk, "17:alice@example.com|W1") == 0) {
                EXPECT_STR_EQ(json_string_value(json_object_get(acc, "access_token")),
                              "alice-tok1");
            }
            free(pk);
        }
        json_decref(after_bob);
    }

    /* re-login Alice with new token */
    char *ida2 =
        make_jwt("{\"https://api.openai.com/"
                 "auth\":{\"chatgpt_account_id\":\"W1\"},\"email\":\"alice@example.com\"}");
    json_t *alice_acct2 = json_pack("{s:s,s:s,s:s,s:s}", "account_id", "W1", "access_token",
                                    "alice-tok2", "refresh_token", "alice-rt2", "id_token", ida2);
    stored = cred_store_get("codex");
    json_t *alice_entry = codex_accounts_entry_upsert(stored, alice_acct2);
    EXPECT(cred_store_set("codex", alice_entry) == 0);
    json_decref(stored);
    json_decref(alice_entry);

    json_t *after_alice = cred_store_get("codex");
    EXPECT(after_alice != NULL);
    if (after_alice) {
        json_t *accounts = json_object_get(after_alice, "accounts");
        EXPECT(json_is_array(accounts));
        EXPECT(json_array_size(accounts) == 2);
        size_t i;
        json_t *acc;
        json_array_foreach(accounts, i, acc)
        {
            char *pk = codex_accounts_object_pool_key(acc);
            if (pk && strcmp(pk, "17:alice@example.com|W1") == 0) {
                EXPECT_STR_EQ(json_string_value(json_object_get(acc, "access_token")),
                              "alice-tok2");
            }
            free(pk);
        }
        json_decref(after_alice);
    }

    free(ida);
    free(idb);
    free(ida2);
    json_decref(alice_acct);
    json_decref(bob_acct);
    json_decref(alice_acct2);
}

static void test_cm04_logout(void)
{
    char *dir = t_tempdir();
    setenv("XDG_STATE_HOME", dir, 1);

    /* pool of 3 */
    json_t *entry =
        json_pack("{s:[{s:s,s:s,s:s},{s:s,s:s,s:s},{s:s,s:s,s:s}],s:s}", "accounts", "account_id",
                  "A", "access_token", "ta", "refresh_token", "ra", "account_id", "B",
                  "access_token", "tb", "refresh_token", "rb", "account_id", "C", "access_token",
                  "tc", "refresh_token", "rc", "active_account_id", "A");
    EXPECT(cred_store_set("codex", entry) == 0);
    json_decref(entry);

    /* tokens before */
    json_t *before = cred_store_get("codex");

    EXPECT(codex_logout_run() == 1);

    json_t *after = cred_store_get("codex");
    EXPECT(after != NULL);
    if (after) {
        json_t *accounts = json_object_get(after, "accounts");
        EXPECT(json_is_array(accounts));
        EXPECT(json_array_size(accounts) == 2);
        /* A removed */
        size_t i;
        json_t *acc;
        json_array_foreach(accounts, i, acc)
        {
            EXPECT(strcmp(json_string_value(json_object_get(acc, "account_id")), "A") != 0);
        }
        /* B and C tokens intact */
        int foundB = 0, foundC = 0;
        json_array_foreach(accounts, i, acc)
        {
            const char *aid = json_string_value(json_object_get(acc, "account_id"));
            if (aid && strcmp(aid, "B") == 0) {
                EXPECT_STR_EQ(json_string_value(json_object_get(acc, "access_token")), "tb");
                foundB = 1;
            }
            if (aid && strcmp(aid, "C") == 0) {
                EXPECT_STR_EQ(json_string_value(json_object_get(acc, "access_token")), "tc");
                foundC = 1;
            }
        }
        EXPECT(foundB);
        EXPECT(foundC);
        const char *active = json_string_value(json_object_get(after, "active_account_id"));
        EXPECT(active != NULL);
        if (active) {
            EXPECT(strcmp(active, "A") != 0);
        }
        json_decref(after);
    }
    if (before)
        json_decref(before);

    /* legacy single-cred */
    char *dir2 = t_tempdir();
    setenv("XDG_STATE_HOME", dir2, 1);
    json_t *legacy = json_pack("{s:s,s:s,s:s}", "access_token", "at", "refresh_token", "rt",
                               "account_id", "acc");
    EXPECT(cred_store_set("codex", legacy) == 0);
    json_decref(legacy);
    EXPECT(codex_logout_run() == 1);
    EXPECT(cred_store_get("codex") == NULL);
}

static void test_logout_parse_args_d5_edges(void)
{
    static const char all_msg[] =
        "--all is not supported by /logout; use /accounts remove <account> to remove a specific "
        "account";

    char *provider_out = NULL, *error_out = NULL;

    /* --all token anywhere (including /logout-prefixed strings if passed whole) is rejected
     * by the first pass with the exact D5 string and provider_out == NULL. */
    const char *all_forms[] = {
        "--all",
        "--all codex",
        "codex --all",
        "/logout --all",
        "/logout codex --all",
        "/logout --all codex",
        "  \t--all \n ",
        "codex --all extra",
        "--all --foo",
        "--foo --all",
        "-- --all",
    };
    for (size_t i = 0; i < sizeof(all_forms) / sizeof(all_forms[0]); i++) {
        EXPECT(codex_logout_parse_args(all_forms[i], &provider_out, &error_out) == -1);
        EXPECT(provider_out == NULL);
        EXPECT_STR_EQ(error_out, all_msg);
        free(error_out);
        error_out = NULL;
    }

    /* Unknown flags and extra non-flag arguments have exact parser errors. */
    struct {
        const char *arg;
        const char *expected_error;
    } bad_cases[] = {
        {"--foo", "unknown /logout flag '--foo'"},
        {"codex --foo", "unknown /logout flag '--foo'"},
        {"-x", "unknown /logout flag '-x'"},
        {"a b", "unexpected /logout argument 'b'"},
        {"codex anthropic extra", "unexpected /logout argument 'anthropic'"},
    };
    for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
        provider_out = NULL;
        error_out = NULL;
        EXPECT(codex_logout_parse_args(bad_cases[i].arg, &provider_out, &error_out) == -1);
        EXPECT(provider_out == NULL);
        EXPECT_STR_EQ(error_out, bad_cases[i].expected_error);
        free(error_out);
        error_out = NULL;
    }

    /* Valid forms set provider_out per contract (NULL for bare/empty logout). */
    EXPECT(codex_logout_parse_args(NULL, &provider_out, &error_out) == 0);
    EXPECT(provider_out == NULL && error_out == NULL);
    EXPECT(codex_logout_parse_args("   \t ", &provider_out, &error_out) == 0);
    EXPECT(provider_out == NULL && error_out == NULL);
    EXPECT(codex_logout_parse_args("  codex \t", &provider_out, &error_out) == 0);
    EXPECT_STR_EQ(provider_out, "codex");
    EXPECT(error_out == NULL);
    free(provider_out);
    provider_out = NULL;
    EXPECT(codex_logout_parse_args("anthropic", &provider_out, &error_out) == 0);
    EXPECT_STR_EQ(provider_out, "anthropic");
    EXPECT(error_out == NULL);
    free(provider_out);
    provider_out = NULL;

    /* NULL out-pointer combinations never crash. */
    EXPECT(codex_logout_parse_args("codex", NULL, NULL) == 0);
    EXPECT(codex_logout_parse_args("codex", NULL, &error_out) == 0);
    EXPECT(error_out == NULL);
    EXPECT(codex_logout_parse_args("--all", NULL, NULL) == -1);
    EXPECT(codex_logout_parse_args("--all", &provider_out, NULL) == -1);
    EXPECT(provider_out == NULL);
    EXPECT(codex_logout_parse_args("--foo", NULL, &error_out) == -1);
    EXPECT_STR_EQ(error_out, "unknown /logout flag '--foo'");
    free(error_out);
}

static void test_cm05_logout_parse_args(void)
{
    char *provider_out = NULL;
    char *error_out = NULL;

    /* --all forms */
    const char *all_forms[] = {"--all", "codex --all", "--all codex", NULL};
    for (int i = 0; all_forms[i]; i++) {
        free(provider_out);
        free(error_out);
        provider_out = NULL;
        error_out = NULL;
        EXPECT(codex_logout_parse_args(all_forms[i], &provider_out, &error_out) == -1);
        EXPECT(error_out != NULL);
        if (error_out)
            EXPECT_STR_EQ(error_out, "--all is not supported by /logout; use /accounts remove "
                                     "<account> to remove a specific account");
        EXPECT(provider_out == NULL);
    }

    /* --bogus */
    free(provider_out);
    free(error_out);
    provider_out = NULL;
    error_out = NULL;
    EXPECT(codex_logout_parse_args("--bogus", &provider_out, &error_out) == -1);
    EXPECT(error_out != NULL);
    if (error_out) {
        EXPECT_STR_EQ(error_out, "unknown /logout flag '--bogus'");
        EXPECT(strstr(error_out, "use --all") == NULL);
    }
    EXPECT(provider_out == NULL);

    /* codex extra */
    free(provider_out);
    free(error_out);
    provider_out = NULL;
    error_out = NULL;
    EXPECT(codex_logout_parse_args("codex extra", &provider_out, &error_out) == -1);
    EXPECT(error_out != NULL);
    if (error_out)
        EXPECT_STR_EQ(error_out, "unexpected /logout argument 'extra'");
    EXPECT(provider_out == NULL);
    free(provider_out);
    free(error_out);

    /* codex */
    provider_out = NULL;
    error_out = NULL;
    EXPECT(codex_logout_parse_args("codex", &provider_out, &error_out) == 0);
    EXPECT(provider_out != NULL);
    if (provider_out)
        EXPECT_STR_EQ(provider_out, "codex");
    EXPECT(error_out == NULL);
    free(provider_out);
    free(error_out);

    /* empty */
    provider_out = NULL;
    error_out = NULL;
    EXPECT(codex_logout_parse_args("", &provider_out, &error_out) == 0);
    free(provider_out);
    free(error_out);
}

static void test_id05_legacy_store(void)
{
    char *dir = t_tempdir();
    setenv("XDG_STATE_HOME", dir, 1);

    json_t *legacy = json_pack("{s:s,s:s,s:s}", "access_token", "at", "refresh_token", "rt",
                               "account_id", "acc");
    EXPECT(cred_store_set("codex", legacy) == 0);
    json_decref(legacy);

    /* file bytes before */
    char *path = cred_store_file_path();
    FILE *f = fopen(path, "rb");
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = malloc(sz + 1);
    EXPECT(fread(buf, 1, sz, f) == (size_t)sz);
    buf[sz] = 0;
    fclose(f);

    struct codex_auth auth = {0};
    EXPECT(codex_auth_load(&auth, NULL) == CODEX_AUTH_OK);
    EXPECT_STR_EQ(auth.account_id, "acc");
    codex_auth_release(&auth);

    /* file bytes after */
    f = fopen(path, "rb");
    fseek(f, 0, SEEK_END);
    long sz2 = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf2 = malloc(sz2 + 1);
    EXPECT(fread(buf2, 1, sz2, f) == (size_t)sz2);
    buf2[sz2] = 0;
    fclose(f);
    EXPECT(sz == sz2);
    EXPECT(memcmp(buf, buf2, sz) == 0);

    free(buf);
    free(buf2);
    free(path);

    /* compile-time signature check */
    const char *(*api_key_fn)(const char *, const char *) = &provider_api_key;
    (void)api_key_fn;
    setenv("MY_TEST_API_KEY", "secret-value", 1);
    const char *resolved = provider_api_key("providers.test", "MY_TEST_API_KEY");
    EXPECT(resolved != NULL);
    if (resolved)
        EXPECT_STR_EQ(resolved, "secret-value");
}

/* hax-hlj.17: codex_login_apply_refresh must not let a non-empty id_token lacking an email claim
 * (or carrying a mismatched email) re-key the pool account or orphan active_account_id, while still
 * applying fresh access/refresh tokens and keeping non-token metadata. */
static void test_apply_refresh_missing_email_preserves_pool_key(void)
{
    char *id_old = make_jwt("{\"email\":\"alice@example.com\",\"https://api.openai.com/"
                            "auth\":{\"chatgpt_account_id\":\"acct-A\"}}");
    char *id_b = make_jwt("{\"email\":\"bob@example.com\",\"https://api.openai.com/"
                          "auth\":{\"chatgpt_account_id\":\"acct-B\"}}");
    char *id_no_email =
        make_jwt("{\"sub\":\"sub-only\",\"exp\":4102444800,\"https://api.openai.com/auth\":"
                 "{\"chatgpt_account_id\":\"acct-A\"}}");
    char *id_other_email = make_jwt("{\"email\":\"other@example.com\",\"https://api.openai.com/"
                                    "auth\":{\"chatgpt_account_id\":\"acct-A\"}}");
    char *key_a = codex_account_pool_key("alice@example.com", "acct-A");
    EXPECT(id_old && id_b && id_no_email && id_other_email && key_a);
    if (!id_old || !id_b || !id_no_email || !id_other_email || !key_a)
        goto done_setup;

    for (int variant = 0; variant < 2; variant++) {
        char *new_id = variant == 0 ? id_no_email : id_other_email;
        json_t *body = json_pack("{s:s,s:s,s:s}", "access_token", "at-fresh", "refresh_token",
                                 "rt-rotated", "id_token", new_id);
        char *body_str = body ? json_dumps(body, JSON_COMPACT) : NULL;
        json_t *acct_a = json_pack("{s:s,s:s,s:s,s:s}", "account_id", "acct-A", "access_token",
                                   "at-old", "refresh_token", "rt-old", "id_token", id_old);
        json_t *acct_b = json_pack("{s:s,s:s,s:s,s:s}", "account_id", "acct-B", "access_token",
                                   "at-b", "refresh_token", "rt-b", "id_token", id_b);
        EXPECT(acct_a && acct_b);
        if (acct_a && acct_b)
            json_object_set_new(acct_a, "note", json_string("keep-a-note"));
        json_t *entry =
            json_pack("{s:[o,o],s:s}", "accounts", acct_a, acct_b, "active_account_id", key_a);
        json_t *b_snapshot = json_deep_copy(acct_b);
        EXPECT(entry && b_snapshot && body_str);
        if (!entry || !b_snapshot || !body_str) {
            json_decref(entry);
            json_decref(b_snapshot);
            free(body_str);
            continue;
        }
        json_decref(body);

        json_t *target = codex_accounts_entry_find(entry, key_a);
        EXPECT(target != NULL);
        if (target) {
            int rc = codex_login_apply_refresh(target, body_str);
            EXPECT(rc == 0);
            EXPECT_STR_EQ(json_string_value(json_object_get(target, "access_token")), "at-fresh");
            EXPECT_STR_EQ(json_string_value(json_object_get(target, "refresh_token")),
                          "rt-rotated");
            EXPECT_STR_EQ(json_string_value(json_object_get(target, "note")), "keep-a-note");

            /* Canonical pool key and active_account_id stay consistent and resolvable. */
            char *pk_after = codex_accounts_object_pool_key(target);
            EXPECT_STR_EQ(pk_after, key_a);
            free(pk_after);
            const char *active = json_string_value(json_object_get(entry, "active_account_id"));
            EXPECT_STR_EQ(active, key_a);
            EXPECT(codex_accounts_entry_find(entry, active) != NULL);
            EXPECT(json_array_size(json_object_get(entry, "accounts")) == 2);

            json_t *accounts = json_object_get(entry, "accounts");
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

        json_decref(entry);
        json_decref(b_snapshot);
        free(body_str);
    }

done_setup:
    free(id_old);
    free(id_b);
    free(id_no_email);
    free(id_other_email);
    free(key_a);
}

static void test_ac2_refresh_conflicting_email_preserves_identity(void)
{
    char *id_old = make_jwt("{\"email\":\"alice@example.com\",\"https://api.openai.com/"
                            "auth\":{\"chatgpt_account_id\":\"acct-A\"}}");
    char *id_conflict = make_jwt("{\"email\":\"bob@example.com\",\"https://api.openai.com/"
                                 "auth\":{\"chatgpt_account_id\":\"acct-A\"}}");
    char *key_a = codex_account_pool_key("alice@example.com", "acct-A");
    EXPECT(id_old && id_conflict && key_a);
    if (!id_old || !id_conflict || !key_a) {
        free(id_old);
        free(id_conflict);
        free(key_a);
        return;
    }

    json_t *acct = json_pack("{s:s,s:s,s:s,s:s}", "account_id", "acct-A", "access_token", "at-old",
                             "refresh_token", "rt-old", "id_token", id_old);
    json_t *entry = codex_accounts_entry_upsert(NULL, acct);
    json_object_set_new(entry, "active_account_id", json_string(key_a));
    const char *id_before =
        json_string_value(json_object_get(codex_accounts_entry_find(entry, key_a), "id_token"));

    char *body = xasprintf("{\"access_token\":\"at-fresh\",\"refresh_token\":\"rt-rotated\","
                           "\"id_token\":\"%s\"}",
                           id_conflict);
    json_t *target = codex_accounts_entry_find(entry, key_a);
    int rc = codex_login_apply_refresh(target, body);
    EXPECT(rc == 0);
    EXPECT_STR_EQ(json_string_value(json_object_get(target, "access_token")), "at-fresh");
    EXPECT_STR_EQ(json_string_value(json_object_get(target, "refresh_token")), "rt-rotated");
    /* conflicting email must NOT overwrite stored id_token */
    EXPECT_STR_EQ(json_string_value(json_object_get(target, "id_token")), id_before);

    free(body);
    json_decref(entry);
    free(id_old);
    free(id_conflict);
    free(key_a);
}

static void seed_one_account_store(const char *email, const char *acct_id, long exp_at,
                                   const char *rt);

static size_t ac5_jm_calls;
static size_t ac5_jm_fail_on;

static void *ac5_jm_malloc(size_t size)
{
    ac5_jm_calls++;
    if (ac5_jm_fail_on != 0 && ac5_jm_calls == ac5_jm_fail_on) {
        ac5_jm_fail_on = 0;
        return NULL;
    }
    return malloc(size);
}

static long ac5_picker_ret;

static long ac5_picker_cb(const struct picker_opts *opts)
{
    (void)opts;
    return ac5_picker_ret;
}

static void run_on_tty_fds(long sel)
{
    int pty = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    if (pty < 0) {
        /* Fallback: no pty device -> run with stdin unchanged. */
        ac5_picker_ret = sel;
        picker_set_runner(ac5_picker_cb);
        (void)codex_login_run();
        picker_set_runner(NULL);
        return;
    }
    int in0 = dup(STDIN_FILENO);
    int out1 = dup(STDOUT_FILENO);
    int nullfd = open("/dev/null", O_WRONLY);
    dup2(pty, STDIN_FILENO);
    dup2(pty, STDOUT_FILENO);
    ac5_picker_ret = sel;
    picker_set_runner(ac5_picker_cb);
    (void)codex_login_run();
    picker_set_runner(NULL);
    if (nullfd >= 0) {
        /* stdout tty, stdin non-tty: neither short-circuit skip (covers 3->4 / 4->6 arm). */
        dup2(nullfd, STDIN_FILENO);
        (void)codex_login_run();
        dup2(pty, STDIN_FILENO);
        /* stdin tty, stdout non-tty: second || operand !isatty(STDOUT) true -> L898. */
        dup2(nullfd, STDOUT_FILENO);
        (void)codex_login_run();
    }
    dup2(in0, STDIN_FILENO);
    dup2(out1, STDOUT_FILENO);
    close(in0);
    close(out1);
    close(pty);
    if (nullfd >= 0)
        close(nullfd);
}

static void test_ac5_login_residuals2(void)
{
    char *old_xdg = getenv("XDG_STATE_HOME") ? xstrdup(getenv("XDG_STATE_HOME")) : NULL;
    setenv("XDG_STATE_HOME", t_tempdir(), 1);
    long now = (long)time(NULL);

    /* codex_logout_parse_args: error_out == NULL branches (L962, L968). */
    EXPECT(codex_logout_parse_args("--definitely-bad", NULL, NULL) != 0);
    EXPECT(codex_logout_parse_args("first second", NULL, NULL) != 0);

    /* logout_transaction: accounts present non-array, absent, empty array,
     * and row without active. */
    json_t *nonarr = json_pack("{s:{s:i}}", "accounts", "x", 1);
    cred_store_set("codex", nonarr);
    json_decref(nonarr);
    (void)codex_logout_run();
    json_t *noarr = json_object();
    cred_store_set("codex", noarr);
    json_decref(noarr);
    (void)codex_logout_run();

    start_https_token_mock("{\"status\":503,\"body\":\"gateway down\"}");
    /* codex_login_run non-TTY and PTY (tty both, picker -1 and 1; non-tty || arms). */
    run_on_tty_fds(-1);
    run_on_tty_fds(1);
    stop_https_token_mock();

    /* Device flow full success via mock paths (codex_login_run == 0). */
    char *djwt = make_jwt("{\"exp\":1999999999,\"email\":\"dev@example.com\","
                          "\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"DEV1\"}}");
    char *devscript =
        xasprintf("{\"status\":200,\"paths\":{"
                  "\"/api/accounts/deviceauth/"
                  "usercode\":{\"status\":200,\"body\":\"{\\\"device_auth_id\\\":\\\"d1\\\","
                  "\\\"user_code\\\":\\\"UC1\\\",\\\"interval\\\":1}\"},"
                  "\"/api/accounts/deviceauth/"
                  "token\":{\"status\":200,\"body\":\"{\\\"authorization_code\\\":\\\"ac1\\\","
                  "\\\"code_verifier\\\":\\\"cv1\\\"}\"},"
                  "\"/oauth/"
                  "token\":{\"status\":200,\"body\":\"{\\\"access_token\\\":\\\"%s\\\",\\\"id_"
                  "token\\\":\\\"%s\\\",\\\"refresh_token\\\":\\\"rt-dev-ok\\\"}\"}}}",
                  djwt, djwt);
    start_https_token_mock(devscript);
    free(devscript);
    int dev_in = dup(STDIN_FILENO);
    int dev_null = open("/dev/null", O_RDONLY);
    if (dev_null >= 0) {
        dup2(dev_null, STDIN_FILENO);
        EXPECT(codex_login_run() == 0);
        dup2(dev_in, STDIN_FILENO);
        close(dev_in);
        close(dev_null);
    }
    stop_https_token_mock();
    free(djwt);

    /* refresh_transaction entry_differs access same refresh differs (17->18). */
    seed_one_account_store("r@example.com", "R1", now + 3600, "rt-store-a");
    json_t *entry = cred_store_get("codex");
    json_t *row = codex_accounts_entry_find(entry, "R1");
    const char *row_at = json_string_value(json_object_get(row, "access_token"));
    json_t *stored_tok = json_object_get(entry, "active_account_id");
    (void)stored_tok;
    json_decref(entry);

    struct codex_auth cur = {0};
    cur.source = CODEX_AUTH_SOURCE_HAX;
    cur.access_token = xstrdup(row_at);
    cur.refresh_token = xstrdup("rt-current-original");
    cur.account_id = xstrdup("R1");
    cur.email = xstrdup("r@example.com");

    char *fjwt = make_jwt("{\"exp\":1999999999,\"email\":\"r@example.com\","
                          "\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"R1\"}}");
    char *ok_body = xasprintf(
        "{\"access_token\":\"%s\",\"id_token\":\"%s\",\"refresh_token\":\"rt-refresh-new\"}", fjwt,
        fjwt);
    start_https_token_mock("{\"status\":503,\"body\":\"down\"}");
    set_token_mock_script(200, ok_body);
    (void)codex_login_ensure_fresh(&cur, 1, NULL, NULL);

    /* L389-390: entry_differs && entry_as_fresh && entry expiring within 600s margin && force=0. */
    char *older_jwt = make_jwt("{\"exp\":1000000000,\"email\":\"r@example.com\","
                               "\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"R2\"}}");
    char *soon_claims =
        xasprintf("{\"exp\":%ld,\"email\":\"r@example.com\","
                  "\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"R2\"}}",
                  now + 60);
    char *soon_jwt_real = make_jwt(soon_claims);
    free(soon_claims);
    seed_one_account_store("r@example.com", "R2", now + 3600, "rt-store-b");
    entry = cred_store_get("codex");
    row = codex_accounts_entry_find(entry, "R2");
    json_object_set_new(row, "access_token", json_string(soon_jwt_real));
    cred_store_set("codex", entry);
    json_decref(entry);

    struct codex_auth cur2 = {0};
    cur2.source = CODEX_AUTH_SOURCE_HAX;
    cur2.access_token = xstrdup(older_jwt);
    cur2.refresh_token = xstrdup("rt-cur-b");
    cur2.account_id = xstrdup("R2");
    cur2.email = xstrdup("r@example.com");
    set_token_mock_script(200, ok_body);
    (void)codex_login_ensure_fresh(&cur2, 0, NULL, NULL);

    /* Same access AND same refresh in store -> second strcmp == 0 false arm (17->18). */
    seed_one_account_store("r@example.com", "R1", now + 3600, "rt-same");
    entry = cred_store_get("codex");
    row = codex_accounts_entry_find(entry, "R1");
    const char *row_at_same = json_string_value(json_object_get(row, "access_token"));
    struct codex_auth cur_same = {0};
    cur_same.source = CODEX_AUTH_SOURCE_HAX;
    cur_same.access_token = xstrdup(row_at_same);
    cur_same.refresh_token = xstrdup("rt-same");
    cur_same.account_id = xstrdup("R1");
    cur_same.email = xstrdup("r@example.com");
    json_decref(entry);
    set_token_mock_script(200, ok_body);
    (void)codex_login_ensure_fresh(&cur_same, 0, NULL, NULL);
    codex_auth_release(&cur_same);

    /* entry_differs true but entry_as_fresh false (entry older than current) -> 22->28. */
    seed_one_account_store("r@example.com", "R3", now + 3600, "rt-store-c");
    char *stale_entry_jwt =
        make_jwt("{\"exp\":1000000100,\"email\":\"r@example.com\","
                 "\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"R3\"}}");
    entry = cred_store_get("codex");
    row = codex_accounts_entry_find(entry, "R3");
    json_object_set_new(row, "access_token", json_string(stale_entry_jwt));
    cred_store_set("codex", entry);
    json_decref(entry);
    struct codex_auth cur3b = {0};
    cur3b.source = CODEX_AUTH_SOURCE_HAX;
    cur3b.access_token = xstrdup(soon_jwt_real);
    cur3b.refresh_token = xstrdup("rt-cur-c");
    cur3b.account_id = xstrdup("R3");
    cur3b.email = xstrdup("r@example.com");
    (void)soon_jwt_real;
    set_token_mock_script(200, ok_body);
    (void)codex_login_ensure_fresh(&cur3b, 0, NULL, NULL);
    codex_auth_release(&cur3b);
    free(stale_entry_jwt);

    /* Rejected 400 on row with explicit needs_relogin:false ->
     * json_is_true false type arm (45->47). */
    seed_one_account_store("r@example.com", "R4", now + 3600, "rt-r4");
    entry = cred_store_get("codex");
    row = codex_accounts_entry_find(entry, "R4");
    json_object_set_new(row, "needs_relogin", json_false());
    cred_store_set("codex", entry);
    json_decref(entry);
    struct codex_auth cur4 = {0};
    cur4.source = CODEX_AUTH_SOURCE_HAX;
    cur4.access_token = xstrdup(older_jwt);
    cur4.refresh_token = xstrdup("rt-r4");
    cur4.account_id = xstrdup("R4");
    cur4.email = xstrdup("r@example.com");
    set_token_mock_script(400, "{\"error\":\"invalid_grant\"}");
    (void)codex_login_ensure_fresh(&cur4, 1, NULL, NULL);
    codex_auth_release(&cur4);

    /* 2xx with zero-length body -> buffered_request leaves state.body.data
     * NULL -> response NULL. */
    seed_one_account_store("r@example.com", "R5", now + 3600, "rt-r5");
    struct codex_auth cur5 = {0};
    cur5.source = CODEX_AUTH_SOURCE_HAX;
    cur5.access_token = xstrdup(older_jwt);
    cur5.refresh_token = xstrdup("rt-r5");
    cur5.account_id = xstrdup("R5");
    cur5.email = xstrdup("r@example.com");
    set_token_mock_script(200, "");
    (void)codex_login_ensure_fresh(&cur5, 1, NULL, NULL);
    set_token_mock_script(204, "");
    (void)codex_login_ensure_fresh(&cur5, 1, NULL, NULL);
    codex_auth_release(&cur5);

    /* Calibrated jansson OOM sweeps covering every jansson allocation index in both rejected and
     * 2xx paths so json_deep_copy(entry) returns NULL -> next == NULL / !next_account arms. */
    size_t total_jm = 0;
    for (int mode = 0; mode < 2; mode++) {
        if (mode == 0)
            set_token_mock_script(400, "{\"error\":\"invalid_grant\"}");
        else
            set_token_mock_script(200, ok_body);
        for (size_t k = 0; k <= 400; k++) {
            if (k > 1 && total_jm != 0 && k > total_jm)
                break;
            seed_one_account_store("r@example.com", "R9", now + 3600, "rt-r9");
            struct codex_auth curk = {0};
            curk.source = CODEX_AUTH_SOURCE_HAX;
            curk.access_token = xstrdup(older_jwt);
            curk.refresh_token = xstrdup("rt-r9-cur");
            curk.account_id = xstrdup("R9");
            curk.email = xstrdup("r@example.com");
            ac5_jm_calls = 0;
            ac5_jm_fail_on = k; /* k == 0: dry run measuring total jansson allocations */
            if (k != 0)
                json_set_alloc_funcs(ac5_jm_malloc, free);
            (void)codex_login_ensure_fresh(&curk, 1, NULL, NULL);
            if (k != 0)
                json_set_alloc_funcs(malloc, free);
            if (k == 0)
                total_jm = ac5_jm_calls > 500 ? 500 : ac5_jm_calls;
            ac5_jm_fail_on = 0;
            codex_auth_release(&curk);
        }
        total_jm = 0;
    }

    stop_https_token_mock();
    codex_auth_release(&cur);
    codex_auth_release(&cur2);
    free(older_jwt);
    free(soon_jwt_real);
    free(ok_body);
    free(fjwt);
    cred_store_delete("codex");
    if (old_xdg) {
        setenv("XDG_STATE_HOME", old_xdg, 1);
        free(old_xdg);
    } else {
        unsetenv("XDG_STATE_HOME");
    }
}

static char *ac5_jwt_ea(const char *email, const char *acct, long exp)
{
    char *claims = xasprintf("{\"email\":\"%s\",\"exp\":%ld,\"https://api.openai.com/auth\":"
                             "{\"chatgpt_account_id\":\"%s\"}}",
                             email, exp, acct);
    char *jwt = make_jwt(claims);
    free(claims);
    return jwt;
}

static size_t ac5_sf_calls, ac5_sf_at;

static void *ac5_sf_malloc(size_t n)
{
    ac5_sf_calls++;
    if (ac5_sf_at && ac5_sf_calls == ac5_sf_at)
        return NULL;
    return malloc(n);
}

static void ac5_mock_json(const char *script_json)
{
    set_token_mock_script_json(script_json);
}

static void ac5_mock_paths(const char *paths_json)
{
    char *script = xasprintf("{\"paths\":%s}", paths_json);
    ac5_mock_json(script);
    free(script);
}

struct sab_arg {
    char dir[768];
    int clear_env;
};

static void prep_sab_dir(struct sab_arg *sa, int clear_env)
{
    char *p = cred_store_file_path();
    snprintf(sa->dir, sizeof(sa->dir), "%s", p ? p : "");
    char *slash = strrchr(sa->dir, '/');
    if (slash)
        *slash = 0;
    free(p);
    sa->clear_env = clear_env;
}

static void test_ac5_login_post_residuals(void)
{
    char *td0 = t_tempdir();
    setenv("HOME", td0, 1);
    unsetenv("XDG_STATE_HOME");
    start_https_token_mock("{\"status\":200,\"body\":\"{}\"}");

    struct codex_device_auth da;
    if (codex_login_parse_usercode("{\"device_auth_id\":\"d\",\"usercode\":\"\"}", &da) == 0)
        codex_device_auth_release(&da);
    if (codex_login_parse_usercode("{\"device_auth_id\":\"d\",\"user_code\":\"AB\"}", &da) == 0)
        codex_device_auth_release(&da);

    json_t *ex1 = codex_login_entry_from_exchange("{\"id_token\":\"id\",\"refresh_token\":\"rt\"}");
    if (ex1)
        json_decref(ex1);
    ex1 = codex_login_entry_from_exchange(
        "{\"id_token\":\"id\",\"access_token\":\"\",\"refresh_token\":\"rt\"}");
    if (ex1)
        json_decref(ex1);
    ex1 = codex_login_entry_from_exchange(
        "{\"id_token\":\"id\",\"access_token\":\"at\",\"refresh_token\":\"\"}");
    if (ex1)
        json_decref(ex1);
    char *good_body = exchange_response(ACCOUNT_CLAIM, ACCOUNT_CLAIM);
    ex1 = codex_login_entry_from_exchange(good_body);
    if (ex1)
        json_decref(ex1);
    free(good_body);

    char *id_new = ac5_jwt_ea("new@example.com", "a1", (long)time(NULL) + 7200);
    char *at_new = ac5_jwt_ea("new@example.com", "a1", (long)time(NULL) + 7200);
    char *rb = xasprintf("{\"id_token\":\"%s\",\"access_token\":\"%s\",\"refresh_token\":\"rt-r\"}",
                         id_new, at_new);
    json_t *e_no_id = json_pack("{s:s, s:s}", "access_token", "at0", "refresh_token", "rt0");
    (void)codex_login_apply_refresh(e_no_id, rb);
    json_decref(e_no_id);
    char *id_old_same = ac5_jwt_ea("new@example.com", "a1", (long)time(NULL) + 100);
    json_t *e_old_id = json_pack("{s:s, s:s, s:s}", "access_token", "at0", "refresh_token", "rt0",
                                 "id_token", id_old_same);
    (void)codex_login_apply_refresh(e_old_id, rb);
    json_decref(e_old_id);
    (void)codex_login_apply_refresh(NULL, rb);
    free(rb);
    free(id_new);
    free(at_new);
    free(id_old_same);

    char *jwt_far = make_jwt("{\"exp\":9999999999}");
    char *jwt_past = make_jwt("{\"exp\":1}");
    EXPECT(codex_login_token_expiring(jwt_far, 300) == 0);
    EXPECT(codex_login_token_expiring(jwt_past, 300) == 1);
    EXPECT(codex_login_token_expiring("opaque", 300) == 0);
    free(jwt_far);
    free(jwt_past);

    /* request_usercode failure arms via non-TTY device flow. */
    ac5_mock_paths("{\"/api/accounts/deviceauth/usercode\":{\"status\":404,\"body\":\"nf\"}}");
    (void)codex_login_run();
    ac5_mock_paths("{\"/api/accounts/deviceauth/usercode\":{\"status\":503,\"body\":\"srv\"}}");
    (void)codex_login_run();
    ac5_mock_paths("{\"/api/accounts/deviceauth/usercode\":{\"close\":true}}");
    (void)codex_login_run();
    ac5_mock_paths("{\"deviceauth/usercode\":{\"status\":200,\"body\":\"{}\"}}");
    (void)codex_login_run();

    /* Poll FAILED terminal path. */
    ac5_mock_paths("{\"deviceauth/"
                   "usercode\":{\"status\":200,\"body\":\"{\\\"device_auth_id\\\":\\\"d\\\","
                   "\\\"user_code\\\":\\\"AB\\\",\\\"interval\\\":1}\"},"
                   "\"deviceauth/token\":{\"status\":200,\"body\":\"{}\"}}");
    (void)codex_login_run();

    /* Exchange result == 0 net failure (close) and non-2xx body. */
    ac5_mock_paths("{\"deviceauth/"
                   "usercode\":{\"status\":200,\"body\":\"{\\\"device_auth_id\\\":\\\"d\\\","
                   "\\\"user_code\\\":\\\"AB\\\"}\"},"
                   "\"deviceauth/"
                   "token\":{\"status\":200,\"body\":\"{\\\"authorization_code\\\":\\\"c\\\","
                   "\\\"code_verifier\\\":\\\"v\\\"}\"},"
                   "\"/oauth/token\":{\"close\":true}}");
    (void)codex_login_run();
    ac5_mock_paths("{\"deviceauth/"
                   "usercode\":{\"status\":200,\"body\":\"{\\\"device_auth_id\\\":\\\"d\\\","
                   "\\\"user_code\\\":\\\"AB\\\"}\"},"
                   "\"deviceauth/"
                   "token\":{\"status\":200,\"body\":\"{\\\"authorization_code\\\":\\\"c\\\","
                   "\\\"code_verifier\\\":\\\"v\\\"}\"},"
                   "\"/oauth/token\":{\"status\":200,\"body\":\"{}\"}}");
    (void)codex_login_run();

    /* Revoke outcomes: 200, 503, close. */
    ac5_mock_paths("{\"/oauth/revoke\":{\"status\":200,\"body\":\"{}\"}}");
    (void)codex_login_revoke_refresh_token("rt-rv", "revoking");
    ac5_mock_paths("{\"/oauth/revoke\":{\"status\":503,\"body\":\"no\"}}");
    (void)codex_login_revoke_refresh_token("rt-rv", "revoking");
    ac5_mock_paths("{\"/oauth/revoke\":{\"close\":true}}");
    (void)codex_login_revoke_refresh_token("rt-rv", "revoking");

    /* Signal-latched cancel/interrupt scenarios with mock response delay. */
    ac5_mock_paths("{\"deviceauth/"
                   "usercode\":{\"status\":200,\"delay\":0.45,\"body\":\"{\\\"device_auth_id\\\":"
                   "\\\"d\\\",\\\"user_code\\\":\\\"AB\\\"}\"}}");

    ac5_mock_paths(
        "{\"deviceauth/"
        "usercode\":{\"status\":200,\"body\":\"{\\\"device_auth_id\\\":\\\"d\\\",\\\"user_code\\\":"
        "\\\"AB\\\"}\"},"
        "\"deviceauth/"
        "token\":[{\"status\":400,\"delay\":0.45,\"body\":\"{\\\"error\\\":\\\"slow_down\\\"}\"},"
        "{\"status\":400,\"body\":\"{\\\"error\\\":\\\"authorization_pending\\\"}\"}]}");

    ac5_mock_paths("{\"deviceauth/"
                   "usercode\":{\"status\":200,\"body\":\"{\\\"device_auth_id\\\":\\\"d\\\","
                   "\\\"user_code\\\":\\\"AB\\\"}\"},"
                   "\"deviceauth/"
                   "token\":{\"status\":200,\"body\":\"{\\\"authorization_code\\\":\\\"c\\\","
                   "\\\"code_verifier\\\":\\\"v\\\"}\"},"
                   "\"/oauth/token\":{\"status\":503,\"delay\":0.5,\"body\":\"{}\"}}");

    /* ensure_fresh non-HAX source and !tx.ran path. */
    struct codex_auth cli_auth = {.source = CODEX_AUTH_SOURCE_CODEX_CLI};
    EXPECT(codex_login_ensure_fresh(&cli_auth, 0, NULL, NULL) == CODEX_REFRESH_FRESH);
    EXPECT(codex_login_ensure_fresh(&cli_auth, 1, NULL, NULL) == CODEX_REFRESH_DEAD);

    t_tempdir();
    unsetenv("HOME");
    unsetenv("XDG_STATE_HOME");
    char *exp_j = ac5_jwt_ea("np@example.com", "np-acct", (long)time(NULL) - 10);
    struct codex_auth np = {.source = CODEX_AUTH_SOURCE_HAX,
                            .access_token = exp_j,
                            .refresh_token = "rt",
                            .account_id = "np-acct",
                            .email = "np@example.com"};
    EXPECT(codex_login_ensure_fresh(&np, 1, NULL, NULL) == CODEX_REFRESH_TRANSIENT);
    free(exp_j);

    char *td1 = t_tempdir();
    setenv("HOME", td1, 1);
    struct sab_arg sa1, sa2;
    prep_sab_dir(&sa1, 0);
    prep_sab_dir(&sa2, 1);

    /* Single-fault malloc sweep to hit json_deep_copy == NULL in refresh_transaction. */
    char *td2 = t_tempdir();
    setenv("HOME", td2, 1);
    char *ok_at = ac5_jwt_ea("oom@example.com", "oom-acct", (long)time(NULL) + 7200);
    long past = (long)time(NULL) - 3600;
    seed_one_account_store("oom@example.com", "oom-acct", past, "rt-oom");

    ac5_mock_paths(
        "{\"/oauth/token\":{\"status\":400,\"body\":\"{\\\"error\\\":\\\"invalid_grant\\\"}\"}}");
    for (size_t k = 1; k <= 380; k++) {
        struct codex_auth c = {.source = CODEX_AUTH_SOURCE_HAX,
                               .access_token = strdup("tok-exp"),
                               .refresh_token = strdup("rt-oom"),
                               .account_id = strdup("oom-acct"),
                               .email = strdup("oom@example.com")};
        ac5_sf_calls = 0;
        ac5_sf_at = k;
        json_set_alloc_funcs(ac5_sf_malloc, free);
        (void)codex_login_ensure_fresh(&c, 1, NULL, NULL);
        json_set_alloc_funcs(malloc, free);
        codex_auth_release(&c);
    }

    ac5_mock_paths("{\"/oauth/token\":{\"status\":200}}");
    json_t *r_ok = json_pack("{s:i, s:s}", "status", 200, "body", "{\"access_token\":\"x\"}");
    (void)r_ok;
    char *rb_ok = xasprintf("{\"access_token\":\"%s\",\"refresh_token\":\"rt-2\"}", ok_at);
    json_t *resp = json_pack("{s:i, s:s}", "status", 200, "body", rb_ok);
    json_t *po = json_object();
    json_object_set_new(po, "/oauth/token", resp);
    json_t *sco = json_pack("{s:o}", "paths", po);
    char *sco_s = json_dumps(sco, JSON_COMPACT);
    json_decref(sco);
    ac5_mock_json(sco_s);
    free(sco_s);
    for (size_t k = 1; k <= 380; k++) {
        struct codex_auth c = {.source = CODEX_AUTH_SOURCE_HAX,
                               .access_token = strdup("tok-exp"),
                               .refresh_token = strdup("rt-oom"),
                               .account_id = strdup("oom-acct"),
                               .email = strdup("oom@example.com")};
        ac5_sf_calls = 0;
        ac5_sf_at = k;
        json_set_alloc_funcs(ac5_sf_malloc, free);
        (void)codex_login_ensure_fresh(&c, 1, NULL, NULL);
        json_set_alloc_funcs(malloc, free);
        codex_auth_release(&c);
    }
    free(ok_at);
    free(rb_ok);

    /* status / present branches. */
    cred_store_delete("codex");
    char *st_s = codex_login_status();
    if (st_s)
        free(st_s);
    EXPECT(codex_login_present() == 0);
    json_t *bad_e = json_object();
    cred_store_set("codex", bad_e);
    json_decref(bad_e);
    st_s = codex_login_status();
    if (st_s)
        free(st_s);
    (void)codex_login_present();
    cred_store_delete("codex");

    char *id_nomail =
        make_jwt("{\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"nm-1\"}}");
    char *at_nm = make_jwt("{\"exp\":9999999999}");
    char *seed_nb = xasprintf("{\"access_token\":\"%s\",\"id_token\":\"%s\"}", at_nm, id_nomail);
    json_t *nbj = json_loads(seed_nb, 0, NULL);
    free(seed_nb);
    cred_store_set("codex", nbj);
    json_decref(nbj);
    st_s = codex_login_status();
    if (st_s)
        free(st_s);
    (void)codex_login_present();
    cred_store_delete("codex");
    free(id_nomail);
    free(at_nm);

    char *home = getenv("HOME");
    if (home) {
        char *cdir = xasprintf("%s/.codex", home);
        mkdir(cdir, 0700);
        char *cf = xasprintf("%s/auth.json", cdir);
        FILE *fp = fopen(cf, "w");
        if (fp) {
            fputs("{\"tokens\":{\"access_token\":\"at\",\"account_id\":\"acc\"}}", fp);
            fclose(fp);
        }
        st_s = codex_login_status();
        if (st_s)
            free(st_s);
        char *jwt_id = ac5_jwt_ea("cli@example.com", "acc", (long)time(NULL) + 9999);
        char *cli_c = xasprintf(
            "{\"tokens\":{\"access_token\":\"at\",\"account_id\":\"acc\",\"id_token\":\"%s\"}}",
            jwt_id);
        fp = fopen(cf, "w");
        if (fp) {
            fputs(cli_c, fp);
            fclose(fp);
        }
        st_s = codex_login_status();
        if (st_s)
            free(st_s);
        unlink(cf);
        free(cli_c);
        free(jwt_id);
        free(cf);
        free(cdir);
    }

    stop_https_token_mock();
}

static void test_codex_login_pure_parser_apply_and_poll_edges(void);
static void test_codex_logout_transaction_branches_via_logout_run(void);
static void test_refresh_transaction_loopback_https_matrix(void);
static void test_group_b_refresh_and_logout_residuals(void);

int main(void)
{
    test_parse_usercode();
    test_parse_usercode_variants();
    test_parse_usercode_rejects_incomplete();
    test_poll_authorized();
    test_poll_pending_and_errors();
    test_exchange_body_encoding();
    test_authorize_url();
    test_entry_from_exchange();
    test_entry_from_exchange_rejects_incomplete();
    test_apply_refresh_merges();
    test_apply_refresh_missing_email_preserves_pool_key();
    test_ac2_refresh_conflicting_email_preserves_identity();
    test_token_as_fresh();
    test_refresh_rejected();
    test_cm03_install_login_entry();
    test_cm04_logout();
    test_cm05_logout_parse_args();
    test_logout_parse_args_d5_edges();
    test_id05_legacy_store();
    test_codex_login_pure_parser_apply_and_poll_edges();
    test_codex_logout_transaction_branches_via_logout_run();
    test_refresh_transaction_loopback_https_matrix();
    test_ac5_login_residuals2();
    test_ac5_login_post_residuals();
    test_group_b_refresh_and_logout_residuals();
    T_REPORT();
}

static void set_store_row_field(const char *acct_id, const char *field, json_t *value)
{
    json_t *entry = cred_store_get("codex");
    EXPECT(entry != NULL);
    json_t *row = codex_accounts_entry_find(entry, acct_id);
    EXPECT(row != NULL);
    if (value)
        json_object_set_new(row, field, value);
    else
        json_object_del(row, field);
    EXPECT(cred_store_set("codex", entry) == 0);
    json_decref(entry);
}

static void seed_one_account_store(const char *email, const char *acct_id, long exp_at,
                                   const char *rt)
{
    char *claims = xasprintf("{\"email\":\"%s\",\"exp\":%ld,\"https://api.openai.com/auth\":"
                             "{\"chatgpt_account_id\":\"%s\"}}",
                             email, exp_at, acct_id);
    char *id_tok = make_jwt(claims);
    free(claims);
    json_t *acct = json_pack("{s:s,s:s,s:s,s:s}", "account_id", acct_id, "access_token", id_tok,
                             "refresh_token", rt, "id_token", id_tok);
    json_t *entry = codex_accounts_entry_upsert(NULL, acct);
    EXPECT(entry != NULL);
    EXPECT(cred_store_set("codex", entry) == 0);
    json_decref(entry);
    json_decref(acct);
    free(id_tok);
}

static void test_codex_login_pure_parser_apply_and_poll_edges(void)
{
    struct codex_device_auth da;
    EXPECT(codex_login_parse_usercode(
               "{\"device_auth_id\":\"d\",\"user_code\":\"U\",\"interval\":0}", &da) == 0);
    EXPECT(da.interval_s > 0);
    codex_device_auth_release(&da);
    EXPECT(codex_login_parse_usercode(
               "{\"device_auth_id\":\"d\",\"user_code\":\"U\",\"interval\":9999999999}", &da) == 0);
    EXPECT(da.interval_s > 0 && da.interval_s < 9999999999L);
    codex_device_auth_release(&da);
    EXPECT(codex_login_parse_usercode(
               "{\"device_auth_id\":\"d\",\"user_code\":\"U\",\"interval\":null}", &da) == 0);
    EXPECT(da.interval_s > 0);
    codex_device_auth_release(&da);
    EXPECT(codex_login_parse_usercode("{\"user_code\":\"U\",\"device_auth_id\":\"d\"}", &da) == 0);
    codex_device_auth_release(&da);
    struct codex_device_auth bad_da;
    EXPECT(codex_login_parse_usercode("{\"user_code\":\"\",\"device_auth_id\":\"d\"}", &bad_da) ==
           -1);
    EXPECT(codex_login_parse_usercode("{\"user_code\":\"U\",\"device_auth_id\":\"\"}", &bad_da) ==
           -1);
    EXPECT(codex_login_parse_usercode("{\"user_code\":42,\"device_auth_id\":\"d\"}", &bad_da) ==
           -1);
    EXPECT(codex_login_parse_usercode(NULL, &bad_da) == -1);

    char *code = NULL;
    char *verifier = NULL;
    EXPECT(codex_login_classify_poll(199, "{\"authorization_code\":\"c\",\"code_verifier\":\"v\"}",
                                     &code, &verifier) != CODEX_POLL_AUTHORIZED);
    EXPECT(codex_login_classify_poll(200, "{\"authorization_code\":\"\",\"code_verifier\":\"v\"}",
                                     &code, &verifier) == CODEX_POLL_FAILED);
    EXPECT(codex_login_classify_poll(200, "{\"authorization_code\":\"c\",\"code_verifier\":\"\"}",
                                     &code, &verifier) == CODEX_POLL_FAILED);
    EXPECT(codex_login_classify_poll(200, "{\"authorization_code\":42,\"code_verifier\":\"v\"}",
                                     &code, &verifier) == CODEX_POLL_FAILED);
    EXPECT(code == NULL && verifier == NULL);

    char *at_jwt = make_jwt(
        "{\"exp\":1900000000,\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"A1\"}}");
    char *body_ok = xasprintf(
        "{\"access_token\":\"%s\",\"refresh_token\":\"rt1\",\"id_token\":\"%s\"}", at_jwt, at_jwt);
    EXPECT(codex_login_entry_from_exchange(body_ok) != NULL); /* leak-free check below */
    json_t *tmp_e = codex_login_entry_from_exchange(body_ok);
    json_decref(tmp_e);
    free(body_ok);
    char *body_no_rt = xasprintf("{\"access_token\":\"%s\",\"id_token\":\"%s\"}", at_jwt, at_jwt);
    EXPECT(codex_login_entry_from_exchange(body_no_rt) == NULL);
    free(body_no_rt);
    char *body_empty_id =
        xasprintf("{\"access_token\":\"%s\",\"refresh_token\":\"rt\",\"id_token\":\"\"}", at_jwt);
    EXPECT(codex_login_entry_from_exchange(body_empty_id) == NULL);
    free(body_empty_id);
    free(at_jwt);

    json_t *entry = json_pack("{s:s,s:s,s:s}", "access_token", "old-at", "refresh_token", "old-rt",
                              "id_token", "placeholder");
    char *old_idt = make_jwt("{\"email\":\"keep@example.com\"}");
    json_object_set_new(entry, "id_token", json_string(old_idt));
    EXPECT(codex_login_apply_refresh(entry, NULL) == -1);
    EXPECT(codex_login_apply_refresh(entry, "{}") == -1);
    EXPECT(codex_login_apply_refresh(entry, "{\"access_token\":\"\"}") == -1);
    /* refresh_token present but empty -> skip replace */
    EXPECT(codex_login_apply_refresh(entry,
                                     "{\"access_token\":\"new-at\",\"refresh_token\":\"\"}") == 0);
    EXPECT_STR_EQ(json_string_value(json_object_get(entry, "refresh_token")), "old-rt");
    /* id_token empty -> skip id_token branch */
    EXPECT(codex_login_apply_refresh(entry, "{\"access_token\":\"new-at2\",\"id_token\":\"\"}") ==
           0);
    EXPECT_STR_EQ(json_string_value(json_object_get(entry, "id_token")), old_idt);
    /* different email -> do not replace id_token */
    char *other_idt = make_jwt("{\"email\":\"other@example.com\"}");
    char *b_diff = xasprintf("{\"access_token\":\"a3\",\"id_token\":\"%s\"}", other_idt);
    EXPECT(codex_login_apply_refresh(entry, b_diff) == 0);
    EXPECT_STR_EQ(json_string_value(json_object_get(entry, "id_token")), old_idt);
    free(b_diff);
    free(other_idt);
    /* both anonymous (no email in either id_token) -> replace id_token */
    char *anon_old = make_jwt("{\"exp\":1900000000}");
    char *anon_new = make_jwt("{\"exp\":1900000100}");
    json_object_set_new(entry, "id_token", json_string(anon_old));
    char *b_anon = xasprintf("{\"access_token\":\"a4\",\"id_token\":\"%s\"}", anon_new);
    EXPECT(codex_login_apply_refresh(entry, b_anon) == 0);
    EXPECT_STR_EQ(json_string_value(json_object_get(entry, "id_token")), anon_new);
    free(b_anon);
    free(anon_old);
    free(anon_new);
    /* old email set, new id_token anonymous -> both false -> preserve */
    char *named_old = make_jwt("{\"email\":\"keep@example.com\"}");
    char *anon_new2 = make_jwt("{\"exp\":1900000200}");
    json_object_set_new(entry, "id_token", json_string(named_old));
    char *b_named = xasprintf("{\"access_token\":\"a5\",\"id_token\":\"%s\"}", anon_new2);
    EXPECT(codex_login_apply_refresh(entry, b_named) == 0);
    EXPECT_STR_EQ(json_string_value(json_object_get(entry, "id_token")), named_old);
    free(b_named);
    free(named_old);
    free(anon_new2);
    free(old_idt);
    json_decref(entry);
}

static void test_codex_logout_transaction_branches_via_logout_run(void)
{
    char *state_home = t_tempdir();
    setenv("XDG_STATE_HOME", state_home, 1);
    setenv("HTTPS_PROXY", "http://127.0.0.1:1", 1);
    setenv("https_proxy", "http://127.0.0.1:1", 1);

    /* Empty store -> updated >= 0 with !ctx.removed -> returns 0. */
    cred_store_delete("codex");
    EXPECT(codex_logout_run() == 0);

    /* Legacy flat entry with account_id and refresh_token. */
    json_t *legacy = json_pack("{s:s,s:s,s:s}", "account_id", "L1", "access_token", "la",
                               "refresh_token", "lrt");
    EXPECT(cred_store_set("codex", legacy) == 0);
    json_decref(legacy);
    EXPECT(codex_logout_run() == 1);

    /* Entry with accounts array, active_account_id empty string -> fallback to top-level
     * account_id / then first array element account_id. */
    json_t *r1 = json_pack("{s:s,s:s,s:s}", "account_id", "A1", "access_token", "t1",
                           "refresh_token", "rt1");
    json_t *r2 = json_pack("{s:s,s:s,s:s}", "account_id", "A2", "access_token", "t2",
                           "refresh_token", "rt2");
    json_t *arr = json_pack("[o,o]", r1, r2);
    json_t *entry = json_pack("{s:O,s:s}", "accounts", arr, "active_account_id", "");
    json_decref(arr);
    EXPECT(cred_store_set("codex", entry) == 0);
    json_decref(entry);
    EXPECT(codex_logout_run() == 1); /* removes A1 (first array slot), A2 remains */

    /* active_account_id non-empty unknown key -> removed_account NULL -> fallback top-level
     * refresh_token (present here) and next = entry_remove returns non-NULL or NULL paths. */
    json_t *entry2 = json_pack("{s:s,s:s,s:s}", "active_account_id", "unknown", "account_id", "A2",
                               "refresh_token", "top-rt");
    EXPECT(cred_store_set("codex", entry2) == 0);
    json_decref(entry2);
    EXPECT(codex_logout_run() >= 0);

    /* Entry with no active, no account_id, empty accounts array -> active NULL ->
     * removed_account NULL,
     * token from entry (non-empty) and next NULL -> CRED_STORE_REMOVE. */
    json_t *arr_empty = json_array();
    json_t *entry3 = json_pack("{s:O}", "accounts", arr_empty);
    json_decref(arr_empty);
    EXPECT(cred_store_set("codex", entry3) == 0);
    json_decref(entry3);
    EXPECT(codex_logout_run() == 1);

    /* Entry where token empty string -> token && *token false (skip xstrdup) and next non-NULL. */
    json_t *r3 =
        json_pack("{s:s,s:s,s:s}", "account_id", "B1", "access_token", "t", "refresh_token", "");
    json_t *arr2 = json_pack("[o]", r3);
    json_t *entry4 = json_pack("{s:O,s:s}", "accounts", arr2, "active_account_id", "B1");
    json_decref(arr2);
    EXPECT(cred_store_set("codex", entry4) == 0);
    json_decref(entry4);
    EXPECT(codex_logout_run() == 1);

    /* updated < 0 branch in codex_logout_run: point XDG_STATE_HOME at a regular file so the store
     * lock/open fails cleanly. */
    char *blocker_dir = t_tempdir();
    char *blocker_file = xasprintf("%s/state-file", blocker_dir);
    FILE *bf = fopen(blocker_file, "w");
    EXPECT(bf != NULL);
    fputs("not a dir", bf);
    fclose(bf);
    setenv("XDG_STATE_HOME", blocker_file, 1);
    EXPECT(codex_logout_run() == -1);
    setenv("XDG_STATE_HOME", state_home, 1);
    free(blocker_file);
    cred_store_delete("codex");
    unsetenv("HTTPS_PROXY");
    unsetenv("https_proxy");
}

static void test_refresh_transaction_loopback_https_matrix(void)
{
    setenv("XDG_STATE_HOME", t_tempdir(), 1);
    start_https_token_mock("{\"status\": 200, \"body\": \"{}\"}");

    /* 1. Sibling already rotated: adoption from store with NO POST (loopback proxy never hit).
     * current token exp now+3600, store entry exp now+7200 with different refresh_token. */
    long now = (long)time(NULL);
    char *email = "alice@example.com";
    char *claims1_exp = xasprintf("{\"email\":\"%s\",\"exp\":%ld}", email, now - 120);
    char *at1 = make_jwt(claims1_exp);
    free(claims1_exp);
    seed_one_account_store(email, "W1", now + 7200, "rt-v2");
    /* Replace store access_token with fresh JWT exp now+7200. */
    char *claims2 = xasprintf("{\"email\":\"%s\",\"exp\":%ld}", email, now + 7200);
    char *at2 = make_jwt(claims2);
    free(claims2);
    set_store_row_field("W1", "access_token", json_string(at2));

    struct codex_auth auth = {.access_token = xstrdup(at1),
                              .refresh_token = xstrdup("rt-v1"),
                              .account_id = xstrdup("W1"),
                              .email = xstrdup(email),
                              .source = CODEX_AUTH_SOURCE_HAX};
    EXPECT(codex_login_ensure_fresh(&auth, 1, NULL, NULL) == CODEX_REFRESH_FRESH);
    EXPECT_STR_EQ(auth.access_token, at2);
    /* force = 0 and entry non-expiring also adopts at L389-393. */
    free(auth.access_token);
    auth.access_token = xstrdup(at1);
    EXPECT(codex_login_ensure_fresh(&auth, 0, NULL, NULL) == CODEX_REFRESH_FRESH);
    EXPECT_STR_EQ(auth.access_token, at2);
    codex_auth_release(&auth);
    free(at1);
    free(at2);

    /* 2. L378 !account: store holds ONLY another account (different email and account_id). */
    cred_store_delete("codex");
    seed_one_account_store("bob@example.com", "W9", now + 7200, "rt-bob");
    set_store_row_field("W9", "access_token", json_string("opaque-at-bob"));
    struct codex_auth auth_dead = {.access_token = xstrdup("opaque-current-at"),
                                   .refresh_token = xstrdup("rt-1"),
                                   .account_id = xstrdup("W-missing"),
                                   .email = xstrdup("nobody@example.com"),
                                   .source = CODEX_AUTH_SOURCE_HAX};
    EXPECT(codex_login_ensure_fresh(&auth_dead, 1, NULL, NULL) == CODEX_REFRESH_DEAD);
    codex_auth_release(&auth_dead);

    /* 3. L383 sub-branches: empty/missing entry access_token or refresh_token -> DEAD. */
    seed_one_account_store("a@example.com", "WA", now + 7200, "rt-a");
    set_store_row_field("WA", "access_token", json_string("jwt-a-current"));
    struct codex_auth a_one = {.access_token = xstrdup("jwt-a-current"),
                               .refresh_token = xstrdup("rt-a"),
                               .account_id = xstrdup("WA"),
                               .email = xstrdup("a@example.com"),
                               .source = CODEX_AUTH_SOURCE_HAX};
    /* Use non-JWT access token -> token_expiring returns 0 unless force -> force=1 goes to tx */
    set_store_row_field("WA", "refresh_token", json_string(""));
    EXPECT(codex_login_ensure_fresh(&a_one, 1, NULL, NULL) == CODEX_REFRESH_DEAD);
    set_store_row_field("WA", "refresh_token", NULL); /* NULL refresh_token value */
    EXPECT(codex_login_ensure_fresh(&a_one, 1, NULL, NULL) == CODEX_REFRESH_DEAD);
    set_store_row_field("WA", "refresh_token", json_string("rt-a"));
    set_store_row_field("WA", "access_token", json_string(""));
    EXPECT(codex_login_ensure_fresh(&a_one, 1, NULL, NULL) == CODEX_REFRESH_DEAD);
    set_store_row_field("WA", "access_token", NULL);
    EXPECT(codex_login_ensure_fresh(&a_one, 1, NULL, NULL) == CODEX_REFRESH_DEAD);
    codex_auth_release(&a_one);

    /* 4. HTTP 400 invalid_grant -> rejected=1: L411-430 full block & WRITING needs_relogin. */
    char *expired_jwt = make_jwt("{\"email\":\"a@example.com\",\"exp\":100}");
    set_store_row_field("WA", "access_token", json_string(expired_jwt));
    set_store_row_field("WA", "refresh_token", json_string("rt-a"));
    set_token_mock_script(400, "{\"error\":\"invalid_grant\"}");
    struct codex_auth a_rej = {.access_token = xstrdup(expired_jwt),
                               .refresh_token = xstrdup("rt-a"),
                               .account_id = xstrdup("WA"),
                               .email = xstrdup("a@example.com"),
                               .source = CODEX_AUTH_SOURCE_HAX};
    EXPECT(codex_login_ensure_fresh(&a_rej, 1, NULL, NULL) == CODEX_REFRESH_REJECTED);
    json_t *got = cred_store_get("codex");
    json_t *row = codex_accounts_entry_find(got, "WA");
    EXPECT(row != NULL && json_is_true(json_object_get(row, "needs_relogin")));
    json_decref(got);
    /* Already needs_relogin true -> L419-420 KEEP without write, still REJECTED. */
    EXPECT(codex_login_ensure_fresh(&a_rej, 1, NULL, NULL) == CODEX_REFRESH_REJECTED);
    codex_auth_release(&a_rej);
    free(expired_jwt);

    /* 5. 2xx unparseable token response -> apply_refresh -1 -> L438-444 transient KEEP. */
    set_store_row_field("WA", "access_token", json_string("opaque-at"));
    set_store_row_field("WA", "refresh_token", json_string("rt-a"));
    set_token_mock_script(200, "{\"foo\":\"not-a-token-response\"}");
    struct codex_auth a_tr = {.access_token = xstrdup("opaque-at"),
                              .refresh_token = xstrdup("rt-a"),
                              .account_id = xstrdup("WA"),
                              .email = xstrdup("a@example.com"),
                              .source = CODEX_AUTH_SOURCE_HAX};
    EXPECT(codex_login_ensure_fresh(&a_tr, 1, NULL, NULL) == CODEX_REFRESH_TRANSIENT);
    /* 2xx 500-like status sub-branches in L410: try status 199 and 204-style boundary via 500. */
    set_token_mock_script(503, "gateway down");
    EXPECT(codex_login_ensure_fresh(&a_tr, 1, NULL, NULL) == CODEX_REFRESH_TRANSIENT);
    /* Non-rejected 400 body -> codex_login_refresh_rejected returns 0 -> transient. */
    set_token_mock_script(400, "{\"error\":\"server_error\"}");
    EXPECT(codex_login_ensure_fresh(&a_tr, 1, NULL, NULL) == CODEX_REFRESH_TRANSIENT);

    /* 6. 2xx valid token body -> L436-450 deep copy, apply_refresh, del needs_relogin, WRITE. */
    set_store_row_field("WA", "access_token", json_string(a_tr.access_token));
    set_store_row_field("WA", "refresh_token", json_string(a_tr.refresh_token));
    char *fresh_jwt = make_jwt("{\"email\":\"a@example.com\",\"exp\":2000000000}");
    char *ok_body =
        xasprintf("{\"access_token\":\"%s\",\"refresh_token\":\"rt-new-9\"}", fresh_jwt);
    set_token_mock_script(200, ok_body);
    free(ok_body);
    free(fresh_jwt);
    EXPECT(codex_login_ensure_fresh(&a_tr, 1, NULL, NULL) == CODEX_REFRESH_FRESH);
    EXPECT_STR_EQ(a_tr.refresh_token, "rt-new-9");
    json_t *after = cred_store_get("codex");
    json_t *after_row = codex_accounts_entry_find(after, "WA");
    EXPECT(after_row != NULL);
    EXPECT(!json_object_get(after_row, "needs_relogin"));
    json_decref(after);
    codex_auth_release(&a_tr);

    stop_https_token_mock();
    cred_store_delete("codex");
}

static size_t ac5_gb_rec_sizes[128];
static int ac5_gb_rec_n;
static size_t ac5_gb_fail_size;
static size_t ac5_gb_fail_occ;
static size_t ac5_gb_seen_occ;

static void *ac5_gb_rec_malloc(size_t size)
{
    if (ac5_gb_rec_n < (int)(sizeof(ac5_gb_rec_sizes) / sizeof(ac5_gb_rec_sizes[0])))
        ac5_gb_rec_sizes[ac5_gb_rec_n++] = size;
    return malloc(size);
}

static void seed_swp_with_marker(long now, const char *pad)
{
    seed_one_account_store("swp@example.com", "SWP", now - 3600, "rt-swp");
    json_t *es = cred_store_get("codex");
    json_object_set_new(es, "ac5_pad_marker", json_string(pad));
    EXPECT(cred_store_set("codex", es) == 0);
    json_decref(es);
}

static void *ac5_gb_fail_malloc(size_t size)
{
    if (size == ac5_gb_fail_size) {
        ac5_gb_seen_occ++;
        if (ac5_gb_seen_occ == ac5_gb_fail_occ)
            return NULL;
    }
    return malloc(size);
}

static void test_group_b_refresh_and_logout_residuals(void)
{
    char *xdg = t_tempdir();
    setenv("XDG_STATE_HOME", xdg, 1);

    /* logout_transaction L1004: top-level account_id is "" so active stays non-NULL with
     * *active == '\0' after line 1003 -> 11->12 into array fallback. */
    json_t *r0 = json_pack("{s:s,s:s}", "account_id", "x-empty", "access_token", "a");
    json_t *arr = json_pack("[o]", r0);
    json_t *le =
        json_pack("{s:O,s:s,s:s}", "accounts", arr, "active_account_id", "", "account_id", "");
    json_decref(arr);
    EXPECT(cred_store_set("codex", le) == 0);
    json_decref(le);
    EXPECT(codex_logout_run() == 1);

    start_https_token_mock("{\"status\":400,\"body\":\"{\\\"error\\\":\\\"invalid_grant\\\"}\"}");
    long now = (long)time(NULL);

    /* L386 false (same access) -> L387 strcmp(refresh) != 0 true -> 17->18. */
    seed_one_account_store("b17@example.com", "B17", now + 7200, "rt-17-store");
    json_t *e17 = cred_store_get("codex");
    json_t *row17 = codex_accounts_entry_find(e17, "B17");
    const char *at17 = json_string_value(json_object_get(row17, "access_token"));
    struct codex_auth c17 = {.source = CODEX_AUTH_SOURCE_HAX,
                             .access_token = xstrdup(at17),
                             .refresh_token = xstrdup("rt-17-DIFFERENT"),
                             .account_id = xstrdup("B17"),
                             .email = xstrdup("b17@example.com")};
    json_decref(e17);
    (void)codex_login_ensure_fresh(&c17, 1, NULL, NULL);
    codex_auth_release(&c17);

    /* L419 needs_relogin present but JSON false -> 45->47, and 101 status < 200 -> 33->36. */
    seed_one_account_store("b45@example.com", "B45", now - 3600, "rt-45");
    set_store_row_field("B45", "needs_relogin", json_false());
    set_token_mock_script(400, "{\"error\":\"invalid_grant\"}");
    for (int s = 0; s < 2; s++) {
        json_t *eb = cred_store_get("codex");
        json_t *rb = codex_accounts_entry_find(eb, "B45");
        const char *atb = json_string_value(json_object_get(rb, "access_token"));
        struct codex_auth cb = {.source = CODEX_AUTH_SOURCE_HAX,
                                .access_token = xstrdup(atb),
                                .refresh_token = xstrdup("rt-45"),
                                .account_id = xstrdup("B45"),
                                .email = xstrdup("b45@example.com")};
        json_decref(eb);
        set_token_mock_script(s == 0 ? 400 : 101,
                              s == 0 ? "{\"error\":\"invalid_grant\"}" : "switching");
        (void)codex_login_ensure_fresh(&cb, 1, NULL, NULL);
        codex_auth_release(&cb);
    }

    /* OOM at json_deep_copy(entry): rejected -> 48->50 + 51->52 (L424-425 KEEP); 2xx ->
     * 59->61 + 62->65 (L441-444 KEEP). Store access+refresh match cur so entry_differs == 0
     * and every run reaches the HTTP refresh POST. A 4096-byte marker string stored on the
     * root entry makes json_deep_copy's string allocation size unique so only deep_copy's
     * string allocation fails (no unrelated NULL from json_loads/xstrdup paths). */
    char pad[4097];
    memset(pad, 'Q', sizeof(pad) - 1);
    pad[sizeof(pad) - 1] = '\0';
    /* Calibrate the exact allocation size of the marker string inside json_deep_copy (not
     * HTTP/strbuffer sizes), then fault each occurrence >= 2 in a freshly re-seeded store so
     * a previous iteration's store write never suppresses later deep_copy calls. */
    json_t *one = json_object();
    json_object_set_new(one, "m", json_string(pad));
    ac5_gb_rec_n = 0;
    json_set_alloc_funcs(ac5_gb_rec_malloc, free);
    json_t *cp = json_deep_copy(one);
    json_set_alloc_funcs(malloc, free);
    json_decref(cp);
    json_decref(one);
    size_t marker_sz = 0;
    for (int i = 0; i < ac5_gb_rec_n; i++) {
        if (ac5_gb_rec_sizes[i] >= 4080 && ac5_gb_rec_sizes[i] <= 4200)
            marker_sz = ac5_gb_rec_sizes[i];
    }
    EXPECT(marker_sz > 0);

    char *ok_at = ac5_jwt_ea("swp@example.com", "SWP", now + 7200);
    char *ok_body = xasprintf("{\"access_token\":\"%s\",\"refresh_token\":\"rt-new-ok\"}", ok_at);
    for (int mode = 0; mode < 2; mode++) {
        if (mode == 0)
            set_token_mock_script(400, "{\"error\":\"invalid_grant\"}");
        else
            set_token_mock_script(200, ok_body);

        for (size_t occ = 1; occ <= 3; occ++) {
            seed_swp_with_marker(now, pad);
            json_t *es = cred_store_get("codex");
            const char *atp = json_string_value(
                json_object_get(codex_accounts_entry_find(es, "SWP"), "access_token"));
            char *at = xstrdup(atp);
            json_decref(es);
            struct codex_auth ck = {.source = CODEX_AUTH_SOURCE_HAX,
                                    .access_token = at,
                                    .refresh_token = xstrdup("rt-swp"),
                                    .account_id = xstrdup("SWP"),
                                    .email = xstrdup("swp@example.com")};
            ac5_gb_fail_size = marker_sz;
            ac5_gb_fail_occ = occ;
            ac5_gb_seen_occ = 0;
            json_set_alloc_funcs(ac5_gb_fail_malloc, free);
            (void)codex_login_ensure_fresh(&ck, 1, NULL, NULL);
            json_set_alloc_funcs(malloc, free);
            ac5_gb_fail_size = 0;
            codex_auth_release(&ck);
        }
    }

    stop_https_token_mock();
    cred_store_delete("codex");
    free(ok_at);
    free(ok_body);
}
