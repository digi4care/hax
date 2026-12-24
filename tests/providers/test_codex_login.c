/* SPDX-License-Identifier: MIT */
#include <jansson.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cred_store.h"
#include "harness.h"
#include "xalloc.h"
#include "providers/codex_accounts.h"
#include "providers/codex_auth.h"
#include "providers/codex_login.h"
#include "providers/provider_config.h"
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
    test_token_as_fresh();
    test_refresh_rejected();
    test_cm03_install_login_entry();
    test_cm04_logout();
    test_cm05_logout_parse_args();
    test_id05_legacy_store();
    T_REPORT();
}
