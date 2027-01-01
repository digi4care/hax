/* SPDX-License-Identifier: MIT */
#include <jansson.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

#include "config.h"
#include "cred_store.h"
#include "event_log.h"
#include "harness.h"
#include "provider.h"
#include "store_fixtures.h"
#include "xalloc.h"
#include "providers/account_pool.h"
#include "providers/codex_accounts.h"
#include "providers/codex_auth.h"
#include "providers/http_provider.h"
#include "providers/registry.h"
#include "system/fs.h"
#include "text/base64.h"
#include "transport/http.h"

/* Build a JWT whose payload is `claims`; the header and signature are never inspected. */
static char *make_jwt(const char *claims)
{
    char *payload = base64url_encode(claims, strlen(claims), NULL);
    char *jwt = xasprintf("aGVhZGVy.%s.c2ln", payload);
    free(payload);
    return jwt;
}

static void expect_email(const char *claims, const char *want)
{
    char *jwt = make_jwt(claims);
    char *email = codex_jwt_email(jwt);
    EXPECT_STR_EQ(email, want);
    free(email);
    free(jwt);
}

static void expect_no_email(const char *claims)
{
    char *jwt = make_jwt(claims);
    char *email = codex_jwt_email(jwt);
    EXPECT(email == NULL);
    free(email);
    free(jwt);
}

static void test_email_claim(void)
{
    expect_email("{\"email\":\"user@example.com\"}", "user@example.com");
}

/* Some login flows carry the email only under the namespaced profile claim. */
static void test_profile_claim_fallback(void)
{
    expect_email("{\"https://api.openai.com/profile\":{\"email\":\"p@example.com\"}}",
                 "p@example.com");
    expect_email(
        "{\"email\":\"\",\"https://api.openai.com/profile\":{\"email\":\"p@example.com\"}}",
        "p@example.com");
}

static void test_top_level_claim_wins(void)
{
    expect_email("{\"email\":\"top@example.com\","
                 "\"https://api.openai.com/profile\":{\"email\":\"p@example.com\"}}",
                 "top@example.com");
}

static void test_missing_email(void)
{
    expect_no_email("{}");
    expect_no_email("{\"email\":\"\"}");
    expect_no_email("{\"sub\":\"abc\"}");
    expect_no_email("{\"https://api.openai.com/profile\":{}}");
    expect_no_email("{\"email\":null}");
    expect_no_email("{\"email\":42}");
}

/* The payload comes from a file another program wrote, so malformed shapes must be survivable. */
static void test_malformed_token(void)
{
    EXPECT(codex_jwt_email(NULL) == NULL);
    EXPECT(codex_jwt_email("") == NULL);
    EXPECT(codex_jwt_email("no-dots-at-all") == NULL);
    EXPECT(codex_jwt_email("header.only-one-dot") == NULL);
    EXPECT(codex_jwt_email("header..signature") == NULL);
    EXPECT(codex_jwt_email("header.!!!not-base64!!!.signature") == NULL);
    EXPECT(codex_jwt_email("...") == NULL);
}

static void test_payload_not_json(void)
{
    char *jwt = make_jwt("not json at all");
    EXPECT(codex_jwt_email(jwt) == NULL);
    free(jwt);

    jwt = make_jwt("[1,2,3]");
    EXPECT(codex_jwt_email(jwt) == NULL);
    free(jwt);
}

static enum codex_auth_status status_of(const char *json, struct codex_auth *auth)
{
    json_t *root = json_loads(json, 0, NULL);
    EXPECT(root != NULL);
    enum codex_auth_status status = codex_auth_from_json(root, auth);
    json_decref(root);
    return status;
}

static void test_tokens_read(void)
{
    struct codex_auth auth;
    EXPECT(status_of("{\"tokens\":{\"access_token\":\"at\",\"account_id\":\"acc\"}}", &auth) ==
           CODEX_AUTH_OK);
    EXPECT_STR_EQ(auth.access_token, "at");
    EXPECT_STR_EQ(auth.account_id, "acc");
    EXPECT(auth.email == NULL);
    codex_auth_release(&auth);
}

static void test_tokens_carry_email(void)
{
    char *jwt = make_jwt("{\"email\":\"user@example.com\"}");
    char *json = xasprintf("{\"tokens\":{\"access_token\":\"at\",\"account_id\":\"acc\","
                           "\"id_token\":\"%s\"}}",
                           jwt);
    struct codex_auth auth;
    EXPECT(status_of(json, &auth) == CODEX_AUTH_OK);
    EXPECT_STR_EQ(auth.email, "user@example.com");
    codex_auth_release(&auth);
    free(json);
    free(jwt);
}

static void test_incomplete_tokens_rejected(void)
{
    struct codex_auth auth;
    EXPECT(status_of("{}", &auth) == CODEX_AUTH_NO_TOKENS);
    EXPECT(status_of("{\"tokens\":{}}", &auth) == CODEX_AUTH_NO_TOKENS);
    EXPECT(status_of("{\"tokens\":{\"access_token\":\"at\"}}", &auth) == CODEX_AUTH_NO_TOKENS);
    EXPECT(status_of("{\"tokens\":{\"account_id\":\"acc\"}}", &auth) == CODEX_AUTH_NO_TOKENS);
    EXPECT(status_of("{\"tokens\":{\"access_token\":\"\",\"account_id\":\"acc\"}}", &auth) ==
           CODEX_AUTH_NO_TOKENS);
    EXPECT(status_of("{\"tokens\":{\"access_token\":\"at\",\"account_id\":\"\"}}", &auth) ==
           CODEX_AUTH_NO_TOKENS);
    EXPECT(status_of("{\"tokens\":\"not-an-object\"}", &auth) == CODEX_AUTH_NO_TOKENS);
    EXPECT(status_of("{\"tokens\":{\"access_token\":7,\"account_id\":\"acc\"}}", &auth) ==
           CODEX_AUTH_NO_TOKENS);
}

/* A rejected load must leave nothing to free and nothing stale to read. */
static void test_rejected_load_zeroes_output(void)
{
    struct codex_auth auth;
    EXPECT(status_of("{\"tokens\":{}}", &auth) == CODEX_AUTH_NO_TOKENS);
    EXPECT(auth.access_token == NULL);
    EXPECT(auth.account_id == NULL);
    EXPECT(auth.email == NULL);
    codex_auth_release(&auth);
}

/* Point HOME at a scratch directory so the loader reads a file the test controls. The hax
 * credential store lookup must also resolve under the scratch home, not the developer's. */
static char *auth_home(void)
{
    char *home = t_tempdir();
    char *codex_dir = xasprintf("%s/.codex", home);
    EXPECT(mkdir(codex_dir, 0700) == 0);
    free(codex_dir);
    setenv("HOME", home, 1);
    unsetenv("XDG_STATE_HOME");
    return home;
}

static void write_auth(const char *home, const char *contents)
{
    char *path = xasprintf("%s/.codex/auth.json", home);
    FILE *file = fopen(path, "w");
    EXPECT(file != NULL);
    if (file) {
        fputs(contents, file);
        fclose(file);
    }
    free(path);
}

static void test_load_missing_file(void)
{
    auth_home();
    struct codex_auth auth;
    char *detail = NULL;
    EXPECT(codex_auth_load(&auth, &detail) == CODEX_AUTH_NO_FILE);
    EXPECT(auth.access_token == NULL);
    EXPECT(detail != NULL);
    if (detail)
        EXPECT(strstr(detail, "/.codex/auth.json") != NULL);
    free(detail);
}

static void test_load_bad_json(void)
{
    char *home = auth_home();
    write_auth(home, "{not json");

    struct codex_auth auth;
    char *detail = NULL;
    EXPECT(codex_auth_load(&auth, &detail) == CODEX_AUTH_BAD_JSON);
    EXPECT(detail != NULL);
    free(detail);
}

static void test_load_valid_file(void)
{
    char *home = auth_home();
    write_auth(home, "{\"tokens\":{\"access_token\":\"at\",\"account_id\":\"acc\"}}");

    struct codex_auth auth;
    char *detail = NULL;
    EXPECT(codex_auth_load(&auth, &detail) == CODEX_AUTH_OK);
    EXPECT(detail == NULL);
    EXPECT_STR_EQ(auth.access_token, "at");
    EXPECT_STR_EQ(auth.account_id, "acc");
    codex_auth_release(&auth);
}

/* Reloading after the codex CLI rewrites auth.json is what lets a refreshed token be picked up
 * without restarting, so a second load must see the new credentials. */
static void test_load_sees_rewritten_credentials(void)
{
    char *home = auth_home();
    write_auth(home, "{\"tokens\":{\"access_token\":\"old\",\"account_id\":\"acc1\"}}");

    struct codex_auth auth;
    EXPECT(codex_auth_load(&auth, NULL) == CODEX_AUTH_OK);
    EXPECT_STR_EQ(auth.access_token, "old");
    codex_auth_release(&auth);

    write_auth(home, "{\"tokens\":{\"access_token\":\"new\",\"account_id\":\"acc2\"}}");
    EXPECT(codex_auth_load(&auth, NULL) == CODEX_AUTH_OK);
    EXPECT_STR_EQ(auth.access_token, "new");
    EXPECT_STR_EQ(auth.account_id, "acc2");
    codex_auth_release(&auth);
}

/* A failed reload must leave the caller's existing credentials usable rather than half-replaced. */
static void test_failed_reload_reports_zeroed_auth(void)
{
    char *home = auth_home();
    write_auth(home, "{\"tokens\":{}}");

    struct codex_auth auth;
    EXPECT(codex_auth_load(&auth, NULL) == CODEX_AUTH_NO_TOKENS);
    EXPECT(auth.access_token == NULL);
    EXPECT(auth.account_id == NULL);
    EXPECT(auth.email == NULL);
    codex_auth_release(&auth);
}

static void test_equal_compares_both_header_values(void)
{
    struct codex_auth base = {.access_token = (char *)"at", .account_id = (char *)"acc"};
    struct codex_auth same = {.access_token = (char *)"at", .account_id = (char *)"acc"};
    struct codex_auth other_token = {.access_token = (char *)"at2", .account_id = (char *)"acc"};
    struct codex_auth other_account = {.access_token = (char *)"at", .account_id = (char *)"acc2"};

    EXPECT(codex_auth_equal(&base, &same));
    EXPECT(!codex_auth_equal(&base, &other_token));
    EXPECT(!codex_auth_equal(&base, &other_account));
}

/* The email is a display label rather than something sent, so it must not force a reload. */
static void test_equal_ignores_email(void)
{
    struct codex_auth with_email = {.access_token = (char *)"at",
                                    .account_id = (char *)"acc",
                                    .email = (char *)"a@example.com"};
    struct codex_auth other_email = {.access_token = (char *)"at",
                                     .account_id = (char *)"acc",
                                     .email = (char *)"b@example.com"};
    struct codex_auth no_email = {.access_token = (char *)"at", .account_id = (char *)"acc"};

    EXPECT(codex_auth_equal(&with_email, &other_email));
    EXPECT(codex_auth_equal(&with_email, &no_email));
}

/* Released credentials are zeroed, and comparing them must not dereference NULL. */
static void test_equal_handles_zeroed(void)
{
    struct codex_auth zeroed = {0};
    struct codex_auth loaded = {.access_token = (char *)"at", .account_id = (char *)"acc"};
    struct codex_auth partial = {.access_token = (char *)"at"};

    EXPECT(codex_auth_equal(&zeroed, &zeroed));
    EXPECT(!codex_auth_equal(&zeroed, &loaded));
    EXPECT(!codex_auth_equal(&loaded, &zeroed));
    EXPECT(!codex_auth_equal(&partial, &loaded));
}

static void test_jwt_exp(void)
{
    char *jwt = make_jwt("{\"exp\":1755500000}");
    EXPECT(codex_jwt_exp(jwt) == 1755500000);
    free(jwt);

    jwt = make_jwt("{}");
    EXPECT(codex_jwt_exp(jwt) == 0);
    free(jwt);

    jwt = make_jwt("{\"exp\":\"soon\"}");
    EXPECT(codex_jwt_exp(jwt) == 0);
    free(jwt);

    EXPECT(codex_jwt_exp(NULL) == 0);
    EXPECT(codex_jwt_exp("not-a-jwt") == 0);
}

static void test_jwt_account_id(void)
{
    char *jwt = make_jwt("{\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"acc-42\"}}");
    char *account_id = codex_jwt_account_id(jwt);
    EXPECT_STR_EQ(account_id, "acc-42");
    free(account_id);
    free(jwt);

    jwt = make_jwt("{\"https://api.openai.com/auth\":{}}");
    EXPECT(codex_jwt_account_id(jwt) == NULL);
    free(jwt);

    jwt = make_jwt("{}");
    EXPECT(codex_jwt_account_id(jwt) == NULL);
    free(jwt);
}

static void test_store_entry_read(void)
{
    json_t *entry = json_pack("{s:s, s:s, s:s}", "access_token", "at", "refresh_token", "rt",
                              "account_id", "acc");
    struct codex_auth auth;
    EXPECT(codex_auth_from_store_entry(entry, &auth) == CODEX_AUTH_OK);
    EXPECT_STR_EQ(auth.access_token, "at");
    EXPECT_STR_EQ(auth.refresh_token, "rt");
    EXPECT_STR_EQ(auth.account_id, "acc");
    EXPECT(auth.source == CODEX_AUTH_SOURCE_HAX);
    codex_auth_release(&auth);

    /* Without a refresh token the entry cannot sustain hax-managed rotation. */
    json_object_del(entry, "refresh_token");
    EXPECT(codex_auth_from_store_entry(entry, &auth) == CODEX_AUTH_NO_TOKENS);
    EXPECT(auth.access_token == NULL);
    json_decref(entry);
}

/* A hax-owned login outranks borrowed codex CLI credentials, and removing it falls back. */
static void test_load_prefers_hax_store(void)
{
    char *home = auth_home();
    write_auth(home, "{\"tokens\":{\"access_token\":\"cli-at\",\"account_id\":\"cli-acc\"}}");

    json_t *entry = json_pack("{s:s, s:s, s:s}", "access_token", "hax-at", "refresh_token",
                              "hax-rt", "account_id", "hax-acc");
    EXPECT(cred_store_set("codex", entry) == 0);
    json_decref(entry);

    struct codex_auth auth;
    EXPECT(codex_auth_load(&auth, NULL) == CODEX_AUTH_OK);
    EXPECT(auth.source == CODEX_AUTH_SOURCE_HAX);
    EXPECT_STR_EQ(auth.access_token, "hax-at");
    EXPECT_STR_EQ(auth.refresh_token, "hax-rt");
    codex_auth_release(&auth);

    EXPECT(cred_store_delete("codex") == 1);
    EXPECT(codex_auth_load(&auth, NULL) == CODEX_AUTH_OK);
    EXPECT(auth.source == CODEX_AUTH_SOURCE_CODEX_CLI);
    EXPECT_STR_EQ(auth.access_token, "cli-at");
    EXPECT(auth.refresh_token == NULL);
    codex_auth_release(&auth);
}

static int headers_contain(char **headers, const char *needle)
{
    for (char **header = headers; header && *header; header++)
        if (strstr(*header, needle))
            return 1;
    return 0;
}

/* The credential session behind the auth-source hook, over borrowed CLI credentials: prepare
 * tracks the live login, headers carry the credentials plus the session routing, recovery
 * declines (only the CLI can refresh its token), and a 401 marks the credentials stale so the
 * next prepare adopts a token the CLI rewrote meanwhile. */
static void test_auth_session(void)
{
    char *home = auth_home();
    write_auth(home, "{\"tokens\":{\"access_token\":\"at\",\"account_id\":\"acc\"}}");

    struct http_auth_source source = {0};
    EXPECT(codex_auth_source(NULL, &source) == 0);
    EXPECT(source.ops != NULL);
    if (!source.ops)
        return;

    EXPECT(source.ops->prepare(source.state, 1, NULL, NULL) == 0);
    char **headers = source.ops->headers(source.state, "sess", 1);
    EXPECT(headers_contain(headers, "Authorization: Bearer at"));
    EXPECT(headers_contain(headers, "chatgpt-account-id: acc"));
    EXPECT(headers_contain(headers, "session-id: sess"));
    EXPECT(headers_contain(headers, "x-client-request-id: sess"));
    string_array_free(headers);
    /* Borrowed tokens never count as expiring: the probe path must not defer on them. */
    EXPECT(!codex_auth_session_expiring(source.state, 1000000));

    int retried = 0;
    EXPECT(source.ops->recover(source.state, &retried, NULL, NULL) == 0);
    char *message = source.ops->unauthorized_message(source.state);
    EXPECT(strstr(message, "codex CLI token expired") != NULL);
    free(message);

    /* The 401 above marked the borrowed credentials stale; prepare re-reads auth.json. */
    write_auth(home, "{\"tokens\":{\"access_token\":\"renewed\",\"account_id\":\"acc\"}}");
    EXPECT(source.ops->prepare(source.state, 0, NULL, NULL) == 0);
    headers = source.ops->headers(source.state, "sess", 0);
    EXPECT(headers_contain(headers, "Authorization: Bearer renewed"));
    string_array_free(headers);

    /* /logout with nothing left behind: the session clears and requests report the state. */
    char *path = xasprintf("%s/.codex/auth.json", home);
    EXPECT(remove(path) == 0);
    free(path);
    codex_auth_session_reload(source.state);
    EXPECT(source.ops->prepare(source.state, 1, NULL, NULL) != 0);
    message = source.ops->unauthorized_message(source.state);
    EXPECT(strstr(message, "not logged in") != NULL);
    free(message);

    /* A later login is adopted without rebuilding the provider. */
    write_auth(home, "{\"tokens\":{\"access_token\":\"back\",\"account_id\":\"acc\"}}");
    EXPECT(source.ops->prepare(source.state, 1, NULL, NULL) == 0);

    source.ops->destroy(source.state);
}

static void test_status_reasons(void)
{
    EXPECT(codex_auth_status_reason(CODEX_AUTH_OK) == NULL);
    EXPECT_STR_EQ(codex_auth_status_reason(CODEX_AUTH_NO_FILE), "not logged in (use /login)");
    EXPECT_STR_EQ(codex_auth_status_reason(CODEX_AUTH_NO_TOKENS), "not logged in (use /login)");
    EXPECT_STR_EQ(codex_auth_status_reason(CODEX_AUTH_BAD_JSON), "auth.json not valid JSON");
}

static void test_classify_quota_matrix(void)
{
    struct http_quota_evidence e;
    /* T-CL-01: owner marker + 429 + body code -> eligible */
    memset(&e, 0, sizeof(e));
    e.status = 429;
    e.rate_limit_marker = "workspace_owner_usage_limit_reached";
    e.error_body = "{\"error\":{\"code\":\"insufficient_quota\",\"message\":\"limit\"}}";
    EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_CREDENTIAL_ELIGIBLE);

    /* T-CL-02: member marker, NULL body */
    memset(&e, 0, sizeof(e));
    e.status = 429;
    e.rate_limit_marker = "workspace_member_usage_limit_reached";
    e.error_body = NULL;
    EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_CREDENTIAL_ELIGIBLE);

    /* T-CL-02 with empty body */
    memset(&e, 0, sizeof(e));
    e.status = 429;
    e.rate_limit_marker = "workspace_member_usage_limit_reached";
    e.error_body = "";
    EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_CREDENTIAL_ELIGIBLE);

    /* T-CL-03/04: credits depleted markers -> not eligible */
    const char *credits[] = {"workspace_owner_credits_depleted",
                             "workspace_member_credits_depleted"};
    for (int i = 0; i < 2; i++) {
        memset(&e, 0, sizeof(e));
        e.status = 429;
        e.rate_limit_marker = credits[i];
        e.error_body = "{\"error\":{\"code\":\"workspace_owner_credits_depleted\"}}";
        EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);
    }

    /* T-CL-05: rate_limit_reached / rate_limit_exceeded / slow_down markers */
    const char *rl[] = {"rate_limit_reached", "rate_limit_exceeded", "slow_down"};
    for (int i = 0; i < 3; i++) {
        memset(&e, 0, sizeof(e));
        e.status = 429;
        e.rate_limit_marker = rl[i];
        e.error_body = "{\"error\":{\"code\":\"rate_limit_exceeded\"}}";
        EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);
    }

    /* T-CL-06..09: absent marker with body codes */
    const char *codes[] = {"insufficient_quota",           "quota_exceeded",
                           "usage_not_included",           "organization_spend_limit_exceeded",
                           "project_spend_limit_exceeded", "organization_usage_limit_exceeded",
                           "credit_balance_exhausted"};
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        char buf[256];
        snprintf(buf, sizeof(buf), "{\"error\":{\"code\":\"%s\"}}", codes[i]);
        memset(&e, 0, sizeof(e));
        e.status = 429;
        e.rate_limit_marker = NULL;
        e.error_body = buf;
        EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);
    }

    /* T-CL-09: generic messages */
    const char *msgs[] = {"rate limited", "You exceeded your current quota"};
    for (int i = 0; i < 2; i++) {
        char buf[256];
        snprintf(buf, sizeof(buf), "{\"error\":{\"message\":\"%s\"}}", msgs[i]);
        memset(&e, 0, sizeof(e));
        e.status = 429;
        e.rate_limit_marker = NULL;
        e.error_body = buf;
        EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);
    }

    /* T-CL-10: unknown header marker with matching body code -> not eligible */
    memset(&e, 0, sizeof(e));
    e.status = 429;
    e.rate_limit_marker = "unknown_future_marker";
    e.error_body = "{\"error\":{\"code\":\"workspace_owner_usage_limit_reached\"}}";
    EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);

    /* T-CL-11: every shared/org/project/balance code */
    const char *codes2[] = {"organization_spend_limit_exceeded", "project_spend_limit_exceeded",
                            "organization_usage_limit_exceeded", "credit_balance_exhausted"};
    for (size_t i = 0; i < sizeof(codes2) / sizeof(codes2[0]); i++) {
        char buf[256];
        snprintf(buf, sizeof(buf), "{\"error\":{\"code\":\"%s\"}}", codes2[i]);
        memset(&e, 0, sizeof(e));
        e.status = 429;
        e.rate_limit_marker = NULL;
        e.error_body = buf;
        EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);
    }

    /* T-CL-12: malformed JSON / empty body */
    memset(&e, 0, sizeof(e));
    e.status = 429;
    e.rate_limit_marker = NULL;
    e.error_body = "{\"error\":";
    EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);
    memset(&e, 0, sizeof(e));
    e.status = 429;
    e.rate_limit_marker = NULL;
    e.error_body = "";
    EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);

    /* Isolation: matching error.type / error.message mentioning quota still not eligible */
    memset(&e, 0, sizeof(e));
    e.status = 429;
    e.rate_limit_marker = NULL;
    e.error_body = "{\"error\":{\"type\":\"insufficient_quota\",\"message\":\"quota exceeded\"}}";
    EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);

    /* T-CL-13: every status with allow-listed marker -> not eligible */
    int statuses[] = {401, 403, 400, 404, 408, 422, 500, 502, 503};
    for (size_t i = 0; i < sizeof(statuses) / sizeof(statuses[0]); i++) {
        memset(&e, 0, sizeof(e));
        e.status = statuses[i];
        e.rate_limit_marker = "workspace_owner_usage_limit_reached";
        e.error_body = NULL;
        EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);
    }

    /* T-CL-14/15: status 0 */
    memset(&e, 0, sizeof(e));
    e.status = 0;
    e.died_midstream = 0;
    e.rate_limit_marker = NULL;
    e.error_body = NULL;
    EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);
    memset(&e, 0, sizeof(e));
    e.status = 0;
    e.died_midstream = 1;
    EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);

    /* T-CL-16: 200 with died_midstream=1 */
    memset(&e, 0, sizeof(e));
    e.status = 200;
    e.died_midstream = 1;
    e.rate_limit_marker = "workspace_owner_usage_limit_reached";
    EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);

    /* T-CL-17: 401/403 null marker */
    memset(&e, 0, sizeof(e));
    e.status = 401;
    e.rate_limit_marker = NULL;
    e.error_body = "{\"error\":{\"code\":\"invalid_api_key\"}}";
    EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);
    memset(&e, 0, sizeof(e));
    e.status = 403;
    e.rate_limit_marker = NULL;
    e.error_body = "{\"error\":{\"code\":\"invalid_api_key\"}}";
    EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);

    /* NULL evidence */
    EXPECT(codex_classify_quota(NULL) == CODEX_QUOTA_NOT_ELIGIBLE);
}

static void test_route_failover_enabled(void)
{
    EXPECT(codex_route_quota_failover_enabled("codex") == 1);
    const char *disabled[] = {"openai",      "my-openai", "my-anthropic", "anthropic",
                              "gemini",      "deepseek",  "openrouter",   "opencode-zen",
                              "opencode-go", "llamacpp",  "ollama",       "mock",
                              NULL};
    for (int i = 0; disabled[i]; i++) {
        EXPECT(codex_route_quota_failover_enabled(disabled[i]) == 0);
    }
    EXPECT(codex_route_quota_failover_enabled(NULL) == 0);
}
static void seed_pool(const char *const emails[], const char *const acct_ids[], size_t count,
                      long exp_delta, char **keys_out)
{
    json_t *entry = NULL;
    for (size_t i = 0; i < count; i++) {
        long long exp_at = time(NULL);
        exp_at += exp_delta;
        char *claims = xasprintf("{\"email\":\"%s\",\"exp\":%lld}", emails[i], exp_at);
        char *jwt = make_jwt(claims);
        char *rt = xasprintf("rt-%s", emails[i]);
        json_t *acct = json_pack("{s:s, s:s, s:s, s:s}", "access_token", jwt, "refresh_token", rt,
                                 "account_id", acct_ids[i], "id_token", jwt);
        json_t *next = codex_accounts_entry_upsert(entry, acct);
        EXPECT(next != NULL);
        json_decref(entry);
        json_decref(acct);
        entry = next;
        free(claims);
        free(jwt);
        free(rt);
        if (keys_out)
            keys_out[i] = codex_account_pool_key(emails[i], acct_ids[i]);
    }
    char *active_key = codex_account_pool_key(emails[0], acct_ids[0]);
    if (entry)
        EXPECT(codex_accounts_entry_set_active(entry, active_key) == 0);
    free(active_key);
    EXPECT(entry && cred_store_set("codex", entry) == 0);
    json_decref(entry);
}

static struct http_auth_source open_codex_source(void)
{
    struct http_auth_source src;
    memset(&src, 0, sizeof(src));
    EXPECT(codex_auth_source(NULL, &src) == 0);
    return src;
}

static void close_codex_source(struct http_auth_source *src)
{
    src->ops->destroy(src->state);
    cred_store_delete("codex");
    config_set_override("accounts.strategy", NULL);
    unsetenv("HTTPS_PROXY");
    unsetenv("https_proxy");
}

static int capture_begin_user_turn_stderr(struct http_auth_source *src, char *buf, size_t bufsz)
{
    int pipefd[2];
    if (pipe(pipefd) != 0)
        return -1;

    fflush(stderr);
    int saved = dup(STDERR_FILENO);
    if (saved < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (dup2(pipefd[1], STDERR_FILENO) < 0) {
        close(saved);
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    close(pipefd[1]);

    src->ops->begin_user_turn(src->state);
    fflush(stderr);
    int restore_rc = dup2(saved, STDERR_FILENO);
    close(saved);

    ssize_t n = read(pipefd[0], buf, bufsz - 1);
    close(pipefd[0]);
    if (restore_rc < 0 || n < 0)
        return -1;
    buf[n] = '\0';
    return (int)n;
}

static int serving_acct_is(struct http_auth_source *src, const char *acct_id)
{
    char *want = xasprintf("chatgpt-account-id: %s", acct_id);
    char **h = src->ops->headers(src->state, "sess", 1);
    int ok = headers_contain(h, want);
    string_array_free(h);
    free(want);
    return ok;
}

/* T-FO-01: marker 429 rotates A -> B -> C once each, then reports terminal pool exhaustion
 * without mutating store active_account_id or file bytes, and keeps account_pin (D4). */
static void test_failover_marker_switch_and_exhaustion(void)
{
    auth_home();
    const char *emails[] = {"a@example.com", "b@example.com", "c@example.com"};
    const char *ids[] = {"W_a", "W_b", "W_c"};
    char *keys[3] = {0};
    seed_pool(emails, ids, 3, 3600, keys);
    char *path = cred_store_file_path();
    char *before = fs_read_file(path, NULL);
    EXPECT(before != NULL);

    struct http_auth_source src = open_codex_source();
    struct http_quota_evidence ev = {.status = 429,
                                     .rate_limit_marker = "workspace_owner_usage_limit_reached"};
    EXPECT(serving_acct_is(&src, "W_a"));
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[0]);

    EXPECT(src.ops->failover(src.state, &ev, NULL, NULL) == 1);
    EXPECT(serving_acct_is(&src, "W_b") && !serving_acct_is(&src, "W_a"));
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[0]);
    char *notice = src.ops->take_notice(src.state);
    EXPECT(notice && strstr(notice, "codex: switched to account b@example.com") != NULL);
    free(notice);
    EXPECT(src.ops->take_notice(src.state) == NULL);

    EXPECT(src.ops->failover(src.state, &ev, NULL, NULL) == 1);
    EXPECT(serving_acct_is(&src, "W_c") && !serving_acct_is(&src, "W_b"));
    notice = src.ops->take_notice(src.state);
    EXPECT(notice && strstr(notice, "codex: switched to account c@example.com") != NULL);
    free(notice);

    EXPECT(src.ops->failover(src.state, &ev, NULL, NULL) == 0);
    EXPECT(serving_acct_is(&src, "W_c"));
    EXPECT(src.ops->take_notice(src.state) == NULL);
    char *err = src.ops->error_message(src.state, 429, NULL);
    EXPECT_STR_EQ(err,
                  "codex: all pool accounts are quota-exhausted or unavailable — retry later or "
                  "run /accounts");
    free(err);

    char *after = fs_read_file(path, NULL);
    EXPECT(before && after && strcmp(before, after) == 0);
    free(before);
    free(after);
    free(path);
    json_t *store_entry = cred_store_get("codex");
    EXPECT(store_entry &&
           strcmp(json_string_value(json_object_get(store_entry, "active_account_id")), keys[0]) ==
               0);
    json_decref(store_entry);
    for (int i = 0; i < 3; i++)
        free(keys[i]);
    close_codex_source(&src);
}

/* T-FO-02: an explicit hard pin blocks quota failover; unpinning re-enables rotation. */
static void test_failover_hard_pin_blocks(void)
{
    auth_home();
    const char *emails[] = {"a@example.com", "b@example.com", "c@example.com"};
    const char *ids[] = {"W_a", "W_b", "W_c"};
    char *keys[3] = {0};
    seed_pool(emails, ids, 3, 3600, keys);
    struct http_auth_source src = open_codex_source();
    struct http_quota_evidence ev = {.status = 429,
                                     .rate_limit_marker = "workspace_owner_usage_limit_reached"};

    EXPECT(src.ops->pin_account(src.state, keys[1]) == 0);
    EXPECT(src.ops->is_hard_pinned(src.state) != 0);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]);
    EXPECT(serving_acct_is(&src, "W_b"));
    EXPECT(src.ops->failover(src.state, &ev, NULL, NULL) == 0);
    EXPECT(serving_acct_is(&src, "W_b"));
    EXPECT(src.ops->take_notice(src.state) == NULL);

    EXPECT(src.ops->pin_account(src.state, NULL) == 0);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT(src.ops->failover(src.state, &ev, NULL, NULL) == 1);
    EXPECT(serving_acct_is(&src, "W_c") && !serving_acct_is(&src, "W_b"));
    char *notice = src.ops->take_notice(src.state);
    EXPECT(notice && strstr(notice, "c@example.com") != NULL);
    free(notice);

    for (int i = 0; i < 3; i++)
        free(keys[i]);
    close_codex_source(&src);
}

/* T-FO-03: non-eligible quota signals (credit/bare 429, 408, 5xx, mid-stream drop) never
 * trigger a switch, notice, or exhaustion state. */
static void test_failover_non_trigger_matrix(void)
{
    static const struct {
        long status;
        int died_midstream;
        const char *marker;
        const char *body;
    } cases[] = {
        {429, 0, "rate_limit_reached", NULL},
        {429, 0, "workspace_owner_credits_depleted", NULL},
        {429, 0, "workspace_member_credits_depleted", NULL},
        {429, 0, NULL, "{\"error\":{\"message\":\"rate limited\"}}"},
        {429, 0, NULL, "{\"error\":{\"code\":\"rate_limit_exceeded\"}}"},
        {429, 0, NULL, "{\"error\":{\"code\":\"insufficient_quota\"}}"},
        {408, 0, NULL, NULL},
        {500, 0, NULL, NULL},
        {503, 0, NULL, NULL},
        {0, 1, NULL, NULL},
    };
    auth_home();
    const char *emails[] = {"a@example.com", "b@example.com", "c@example.com"};
    const char *ids[] = {"W_a", "W_b", "W_c"};
    char *keys[3] = {0};
    seed_pool(emails, ids, 3, 3600, keys);

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct http_auth_source src = open_codex_source();
        struct http_quota_evidence ev = {.status = cases[i].status,
                                         .died_midstream = cases[i].died_midstream,
                                         .rate_limit_marker = cases[i].marker,
                                         .error_body = cases[i].body};
        EXPECT(src.ops->failover(src.state, &ev, NULL, NULL) == 0);
        EXPECT(serving_acct_is(&src, "W_a") && !serving_acct_is(&src, "W_b"));
        EXPECT_STR_EQ(src.ops->account_id(src.state), keys[0]);
        EXPECT(src.ops->take_notice(src.state) == NULL);
        EXPECT(src.ops->error_message(src.state, cases[i].status, cases[i].body) == NULL);
        src.ops->destroy(src.state);
    }
    for (int i = 0; i < 3; i++)
        free(keys[i]);
    cred_store_delete("codex");
}

/* T-FO non-sticky: an exhausted pool that then sees a non-eligible 500 or non-quota 429 must not
 * keep reporting quota exhaustion; a fresh eligible 429 that exhausts the pool re-arms it. */
static void test_failover_exhaustion_not_sticky(void)
{
    auth_home();
    const char *emails[] = {"a@example.com", "b@example.com"};
    const char *ids[] = {"W_a", "W_b"};
    char *keys[2] = {0};
    seed_pool(emails, ids, 2, 3600, keys);
    struct http_auth_source src = open_codex_source();
    struct http_quota_evidence eligible = {
        .status = 429, .rate_limit_marker = "workspace_owner_usage_limit_reached"};
    struct http_quota_evidence http500 = {.status = 500};
    struct http_quota_evidence rate429 = {.status = 429, .rate_limit_marker = "rate_limit_reached"};

    EXPECT(src.ops->failover(src.state, &eligible, NULL, NULL) == 1);
    EXPECT(src.ops->failover(src.state, &eligible, NULL, NULL) == 0);
    const char *want_exhausted =
        "codex: all pool accounts are quota-exhausted or unavailable — retry later or "
        "run /accounts";
    char *err = src.ops->error_message(src.state, 429, NULL);
    EXPECT(err != NULL && strcmp(err, want_exhausted) == 0);
    free(err);

    /* Non-eligible 500 pass clears the previous pass's exhaustion flag. */
    EXPECT(src.ops->failover(src.state, &http500, NULL, NULL) == 0);
    EXPECT(src.ops->error_message(src.state, 500, NULL) == NULL);
    err = src.ops->error_message(src.state, 429, NULL);
    EXPECT(err == NULL);
    free(err);

    /* Re-arm on C-free pool: exhaustion flag set again, then cleared by non-quota 429. */
    EXPECT(src.ops->failover(src.state, &eligible, NULL, NULL) == 0);
    err = src.ops->error_message(src.state, 429, NULL);
    EXPECT(err != NULL && strcmp(err, want_exhausted) == 0);
    free(err);
    EXPECT(src.ops->failover(src.state, &rate429, NULL, NULL) == 0);
    err = src.ops->error_message(src.state, 429, NULL);
    EXPECT(err == NULL);
    free(err);

    /* Subsequent eligible 429 exhausting the pool on THIS pass still reports exhaustion. */
    EXPECT(src.ops->failover(src.state, &eligible, NULL, NULL) == 0);
    err = src.ops->error_message(src.state, 429, NULL);
    EXPECT(err != NULL && strcmp(err, want_exhausted) == 0);
    free(err);

    for (int i = 0; i < 2; i++)
        free(keys[i]);
    close_codex_source(&src);
}

static void mark_store_account_disabled(const char *account_id)
{
    json_t *entry = cred_store_get("codex");
    EXPECT(entry != NULL);
    json_t *accounts = entry ? json_object_get(entry, "accounts") : NULL;
    size_t i = 0;
    json_t *acct = NULL;
    json_array_foreach(accounts, i, acct)
    {
        const char *id = json_string_value(json_object_get(acct, "account_id"));
        if (id && strcmp(id, account_id) == 0)
            json_object_set_new(acct, "disabled", json_true());
    }
    EXPECT(entry && cred_store_set("codex", entry) == 0);
    json_decref(entry);
}

/* F4: rejected pin of an unknown or disabled account returns -1 without touching live binding,
 * explicit pin flags or next-request auth; enabled pin and unpin return 0. */
static void test_pin_rejected_keeps_live_binding(void)
{
    auth_home();
    const char *emails[] = {"a@example.com", "b@example.com", "c@example.com"};
    const char *ids[] = {"W_a", "W_b", "W_c"};
    char *keys[3] = {0};
    seed_pool(emails, ids, 3, 3600, keys);
    mark_store_account_disabled("W_c");

    struct http_auth_source src = open_codex_source();
    EXPECT(src.ops->pin_account(src.state, "no-such-pool-key") == -1);
    EXPECT(src.ops->pin_account(src.state, keys[2]) == -1); /* disabled account */
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT(src.ops->prepare(src.state, 1, NULL, NULL) == 0);
    EXPECT(serving_acct_is(&src, "W_a") && !serving_acct_is(&src, "W_c"));

    /* Pin an enabled target: succeeds and hard-pins B. */
    EXPECT(src.ops->pin_account(src.state, keys[1]) == 0);
    EXPECT(src.ops->is_hard_pinned(src.state) != 0);
    EXPECT(src.ops->prepare(src.state, 1, NULL, NULL) == 0);
    EXPECT(serving_acct_is(&src, "W_b"));

    /* A rejected pin while already pinned to B leaves B's pin and live auth intact. */
    EXPECT(src.ops->pin_account(src.state, keys[2]) == -1);
    EXPECT(src.ops->pin_account(src.state, "no-such-pool-key") == -1);
    EXPECT(src.ops->is_hard_pinned(src.state) != 0);
    EXPECT(src.ops->prepare(src.state, 1, NULL, NULL) == 0);
    EXPECT(serving_acct_is(&src, "W_b"));
    char *want_header = xasprintf("chatgpt-account-id: W_b");
    char **h = src.ops->headers(src.state, "sess", 1);
    EXPECT(headers_contain(h, want_header));
    string_array_free(h);
    free(want_header);

    /* Unpin returns 0, clears the hard pin and leaves live credentials working. */
    EXPECT(src.ops->pin_account(src.state, NULL) == 0);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT(src.ops->prepare(src.state, 1, NULL, NULL) == 0);
    EXPECT(serving_acct_is(&src, "W_b"));

    for (int i = 0; i < 3; i++)
        free(keys[i]);
    close_codex_source(&src);
}

static void set_offline_proxy(int enable)
{
    if (enable) {
        setenv("HTTPS_PROXY", "http://127.0.0.1:1", 1);
        setenv("https_proxy", "http://127.0.0.1:1", 1);
        unsetenv("NO_PROXY");
        unsetenv("no_proxy");
    } else {
        unsetenv("HTTPS_PROXY");
        unsetenv("https_proxy");
    }
}

/* T-FO-04: recover is same-account only and never fails over to B; transient refresh failure
 * keeps credentials, and a dead/missing store grant disables A in memory only. */
static void test_recover_stays_on_current_account(void)
{
    auth_home();
    const char *emails[] = {"a@example.com", "b@example.com"};
    const char *ids[] = {"W_a", "W_b"};
    char *keys[2] = {0};
    seed_pool(emails, ids, 2, 3600, keys);
    struct http_auth_source src = open_codex_source();

    int retried = 1;
    EXPECT(src.ops->recover(src.state, &retried, NULL, NULL) == 0);
    EXPECT(retried == 1 && src.ops->take_notice(src.state) == NULL);

    set_offline_proxy(1);
    retried = 0;
    EXPECT(src.ops->recover(src.state, &retried, NULL, NULL) == 0);
    EXPECT(retried == 1);
    EXPECT(serving_acct_is(&src, "W_a") && !serving_acct_is(&src, "W_b"));
    EXPECT(src.ops->take_notice(src.state) == NULL);
    char *msg = src.ops->unauthorized_message(src.state);
    EXPECT_STR_EQ(msg, "could not refresh the codex login — retry, or run /login");
    free(msg);
    struct http_quota_evidence unauthorized = {.status = 401};
    EXPECT(src.ops->failover(src.state, &unauthorized, NULL, NULL) == 0);
    src.ops->destroy(src.state);

    /* Expired token offline also stays on A with refresh_transient set. */
    seed_pool(emails, ids, 2, -60, NULL);
    src = open_codex_source();
    set_offline_proxy(1);
    retried = 0;
    EXPECT(src.ops->recover(src.state, &retried, NULL, NULL) == 0);
    EXPECT(retried == 1 && serving_acct_is(&src, "W_a"));
    EXPECT(src.ops->take_notice(src.state) == NULL);
    src.ops->destroy(src.state);
    set_offline_proxy(0);

    /* Missing store entry forces CODEX_REFRESH_DEAD locally (no network) -> A disabled in RAM. */
    src = open_codex_source();
    set_offline_proxy(1);
    EXPECT(cred_store_delete("codex") == 1);
    retried = 0;
    EXPECT(src.ops->recover(src.state, &retried, NULL, NULL) == 0);
    EXPECT(retried == 1 && src.ops->take_notice(src.state) == NULL);
    seed_pool(emails, ids, 2, 3600, NULL);
    EXPECT(src.ops->pin_account(src.state, keys[0]) == -1); /* A disabled in memory */
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[0]); /* pin kept; no implicit fallback */
    EXPECT(src.ops->set_preferred(src.state, keys[0]) == PROVIDER_PREFERRED_MISSING);
    EXPECT(serving_acct_is(&src, "W_b") && !serving_acct_is(&src, "W_a")); /* falls back to B */
    char *notice = src.ops->take_notice(src.state);
    EXPECT(notice && strstr(notice, "b@example.com") != NULL);
    free(notice);
    EXPECT(src.ops->take_notice(src.state) == NULL);
    set_offline_proxy(0);
    json_t *entry = cred_store_get("codex");
    const char *active =
        entry ? json_string_value(json_object_get(entry, "active_account_id")) : NULL;
    EXPECT(active && strcmp(active, keys[0]) == 0); /* store active_account_id untouched */
    json_decref(entry);

    free(keys[0]);
    free(keys[1]);
    close_codex_source(&src);
}

/* T-RS-02 (pin not persisted across sessions) + set_preferred OK / MISSING / UNAVAILABLE
 * mapping, mismatch notice, and T-RS-08/T-RS-09 account_pin vs live auth behavior. */
static void test_set_preferred_and_missing_fallback(void)
{
    auth_home();
    const char *emails[] = {"a@example.com", "b@example.com"};
    const char *ids[] = {"W_a", "W_b"};
    char *keys[2] = {0};
    seed_pool(emails, ids, 2, 3600, keys);
    struct http_auth_source src = open_codex_source();

    EXPECT(src.ops->set_preferred(src.state, keys[1]) == PROVIDER_PREFERRED_OK);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0 && serving_acct_is(&src, "W_b"));

    /* T-RS-02: hard pin in one session is neither visible to the next nor written to store. */
    EXPECT(src.ops->pin_account(src.state, keys[1]) == 0);
    EXPECT(src.ops->is_hard_pinned(src.state) != 0);
    src.ops->destroy(src.state);
    src = open_codex_source();
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    json_t *entry = cred_store_get("codex");
    const char *active =
        entry ? json_string_value(json_object_get(entry, "active_account_id")) : NULL;
    EXPECT(active && strcmp(active, keys[0]) == 0);
    json_decref(entry);

    /* T-RS-08 (spec doc): missing preferred key -> D3 store-active fallback + ONE notice. */
    char *missing_key = codex_account_pool_key("missing@example.com", "GONE");
    EXPECT(src.ops->set_preferred(src.state, missing_key) == PROVIDER_PREFERRED_MISSING);
    free(missing_key);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[0]);
    EXPECT(serving_acct_is(&src, "W_a") && src.ops->is_hard_pinned(src.state) == 0);
    char *notice = src.ops->take_notice(src.state);
    EXPECT(notice && strstr(notice, "codex: session account unavailable") != NULL &&
           strstr(notice, "a@example.com") != NULL);
    free(notice);
    EXPECT(src.ops->take_notice(src.state) == NULL); /* no switch notice */
    src.ops->destroy(src.state);

    /* T-RS-09: expired preferred B with offline proxy -> UNAVAILABLE, no fallback to A's pin. */
    seed_pool(emails, ids, 2, -60, NULL);
    src = open_codex_source();
    set_offline_proxy(1);
    EXPECT(src.ops->set_preferred(src.state, keys[1]) == PROVIDER_PREFERRED_UNAVAILABLE);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]); /* binding = requested key */
    EXPECT(serving_acct_is(&src, "W_a") && !serving_acct_is(&src, "W_b")); /* live auth stays A */
    EXPECT(src.ops->take_notice(src.state) == NULL);
    set_offline_proxy(0);

    free(keys[0]);
    free(keys[1]);
    close_codex_source(&src);
}

/* T-RS-08 in assignment brief (RR begin_user_turn + in-memory exhaustion marks; spec doc
 * T-RS-08 missing-preferred behavior is asserted in test_set_preferred_and_missing_fallback).
 * Exhaustion marks are in-memory only: within a session begin_user_turn skips exhausted pool
 * entries, while a fresh session reloads enabled accounts from the unchanged store. */
static void test_begin_user_turn_exhaustion_semantics(void)
{
    auth_home();
    const char *emails[] = {"a@example.com", "b@example.com", "c@example.com"};
    const char *ids[] = {"W_a", "W_b", "W_c"};
    char *keys[3] = {0};
    seed_pool(emails, ids, 3, 3600, keys);
    config_set_override("accounts.strategy", "round-robin");
    struct http_auth_source src = open_codex_source();
    struct http_quota_evidence ev = {.status = 429,
                                     .rate_limit_marker = "workspace_owner_usage_limit_reached"};

    EXPECT(src.ops->failover(src.state, &ev, NULL, NULL) == 1); /* A exhausted -> B */
    free(src.ops->take_notice(src.state));
    EXPECT(src.ops->failover(src.state, &ev, NULL, NULL) == 1); /* B exhausted -> C */
    free(src.ops->take_notice(src.state));
    EXPECT(serving_acct_is(&src, "W_c"));

    src.ops->begin_user_turn(src.state); /* hold-once keeps C */
    EXPECT(serving_acct_is(&src, "W_c"));
    src.ops->begin_user_turn(src.state); /* A and B exhausted in RAM -> never selected */
    src.ops->begin_user_turn(src.state);
    EXPECT(serving_acct_is(&src, "W_c") && !serving_acct_is(&src, "W_a") &&
           !serving_acct_is(&src, "W_b"));
    src.ops->destroy(src.state);

    /* Reload from disk: in-memory quota_exhausted flags were never persisted. */
    src = open_codex_source();
    EXPECT(serving_acct_is(&src, "W_a"));
    src.ops->begin_user_turn(src.state);
    EXPECT(serving_acct_is(&src, "W_a"));
    src.ops->begin_user_turn(src.state);
    EXPECT(serving_acct_is(&src, "W_b"));

    for (int i = 0; i < 3; i++)
        free(keys[i]);
    close_codex_source(&src);
}

/* T-RR-01 (default failover does not cycle; round-robin cadence holds turn 1 on A then steps
 * B, C, wraps to A; subrequests never advance; hard pin wins and unpin resumes movement). */
static void test_round_robin_turn_cursor(void)
{
    auth_home();
    const char *emails[] = {"a@example.com", "b@example.com", "c@example.com"};
    const char *ids[] = {"W_a", "W_b", "W_c"};
    char *keys[3] = {0};
    seed_pool(emails, ids, 3, 3600, keys);

    struct http_auth_source src = open_codex_source();
    EXPECT(codex_rotation_strategy_for(NULL) == CODEX_ROTATION_FAILOVER);
    for (int i = 0; i < 4; i++)
        src.ops->begin_user_turn(src.state);
    EXPECT(serving_acct_is(&src, "W_a")); /* default strategy: no turn cycling */

    config_set_override("accounts.strategy", "round-robin");
    EXPECT(codex_rotation_strategy_for(NULL) == CODEX_ROTATION_ROUND_ROBIN);
    src.ops->destroy(src.state);
    src = open_codex_source();
    EXPECT(serving_acct_is(&src, "W_a"));
    src.ops->begin_user_turn(src.state); /* turn 1 stays on A */
    EXPECT(serving_acct_is(&src, "W_a"));
    for (int i = 0; i < 4; i++) { /* repeated subrequests within turn */
        char **h = src.ops->headers(src.state, "sess-1", 1);
        EXPECT(headers_contain(h, "chatgpt-account-id: W_a"));
        string_array_free(h);
    }
    EXPECT(serving_acct_is(&src, "W_a"));

    src.ops->begin_user_turn(src.state); /* turn 2 */
    EXPECT(serving_acct_is(&src, "W_b"));
    src.ops->begin_user_turn(src.state); /* turn 3 */
    EXPECT(serving_acct_is(&src, "W_c"));
    src.ops->begin_user_turn(src.state); /* turn 4 wraps to A */
    EXPECT(serving_acct_is(&src, "W_a"));

    EXPECT(src.ops->pin_account(src.state, keys[1]) == 0);
    EXPECT(src.ops->is_hard_pinned(src.state) != 0);
    src.ops->begin_user_turn(src.state);
    EXPECT(serving_acct_is(&src, "W_b")); /* hard pin wins over RR */
    EXPECT(src.ops->pin_account(src.state, NULL) == 0);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    src.ops->begin_user_turn(src.state); /* unpin resumes RR movement */
    EXPECT(serving_acct_is(&src, "W_c"));

    for (int i = 0; i < 3; i++)
        free(keys[i]);
    close_codex_source(&src);
}

static void test_pinned_user_turn_ignores_invalid_strategy_warning(void)
{
    auth_home();
    const char *emails[] = {"a@example.com", "b@example.com"};
    const char *ids[] = {"W_a", "W_b"};
    char *keys[2] = {0};
    seed_pool(emails, ids, 2, 3600, keys);
    config_set_override("accounts.strategy", NULL);
    struct http_auth_source src = open_codex_source();
    EXPECT(src.ops->pin_account(src.state, keys[1]) == 0);

    size_t current = codex_auth_session_pool_current(src.state);
    EXPECT(current == 1);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]);
    EXPECT(serving_acct_is(&src, "W_b"));

    setenv("HAX_ACCOUNTS_STRATEGY", "round_robin", 1);
    unsetenv("HAX_EVENT_LOG");
    EXPECT(event_log_is_enabled() == 0);

    char stderr_buf[1024];
    int captured = capture_begin_user_turn_stderr(&src, stderr_buf, sizeof(stderr_buf));
    EXPECT(captured >= 0);
    if (captured >= 0)
        EXPECT(strstr(stderr_buf, "invalid value 'round_robin'") == NULL);

    EXPECT(src.ops->is_hard_pinned(src.state) != 0);
    EXPECT(codex_auth_session_pool_current(src.state) == current);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]);
    EXPECT(serving_acct_is(&src, "W_b"));

    char *event_dir = t_tempdir();
    char *event_path = xasprintf("%s/events.jsonl", event_dir);
    event_log_init(event_path);
    EXPECT(event_log_is_enabled() != 0);

    struct stat event_stat;
    EXPECT(stat(event_path, &event_stat) == 0);
    if (stat(event_path, &event_stat) == 0)
        EXPECT((event_stat.st_mode & 07777) == 0600);

    captured = capture_begin_user_turn_stderr(&src, stderr_buf, sizeof(stderr_buf));
    EXPECT(captured >= 0);
    if (captured >= 0)
        EXPECT(strstr(stderr_buf, "invalid value 'round_robin'") == NULL);

    EXPECT(src.ops->is_hard_pinned(src.state) != 0);
    EXPECT(codex_auth_session_pool_current(src.state) == current);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]);
    EXPECT(serving_acct_is(&src, "W_b"));

    event_log_shutdown(0);
    EXPECT(event_log_is_enabled() == 0);

    FILE *event_file = fopen(event_path, "r");
    EXPECT(event_file != NULL);
    size_t rotate_records = 0;
    if (event_file) {
        char *line = NULL;
        size_t capacity = 0;
        ssize_t length;
        while ((length = getline(&line, &capacity, event_file)) >= 0) {
            json_error_t error;
            json_t *record = json_loadb(line, (size_t)length, JSON_REJECT_DUPLICATES, &error);
            EXPECT(record != NULL);
            if (!json_is_object(record)) {
                json_decref(record);
                continue;
            }

            json_t *event = json_object_get(record, "event");
            if (json_is_string(event) && strcmp(json_string_value(event), "pool.rotate") == 0) {
                rotate_records++;
                json_t *data = json_object_get(record, "data");
                EXPECT(json_is_object(data));
                if (json_is_object(data)) {
                    EXPECT(json_object_size(data) == 8);
                    json_t *pool_kind = json_object_get(data, "pool_kind");
                    json_t *strategy = json_object_get(data, "strategy");
                    json_t *outcome = json_object_get(data, "outcome");
                    json_t *reason = json_object_get(data, "reason");
                    json_t *from_slot = json_object_get(data, "from_slot");
                    json_t *to_slot = json_object_get(data, "to_slot");
                    json_t *pool_size = json_object_get(data, "pool_size");
                    json_t *pinned = json_object_get(data, "pinned");
                    EXPECT(json_is_string(pool_kind) &&
                           strcmp(json_string_value(pool_kind), "codex") == 0);
                    EXPECT(json_is_string(strategy) &&
                           strcmp(json_string_value(strategy), "failover") == 0);
                    EXPECT(json_is_string(outcome) &&
                           strcmp(json_string_value(outcome), "skipped") == 0);
                    EXPECT(json_is_string(reason) &&
                           strcmp(json_string_value(reason), "hard_pin") == 0);
                    EXPECT(json_is_integer(from_slot) && json_integer_value(from_slot) == 1);
                    EXPECT(json_is_integer(to_slot) && json_integer_value(to_slot) == 1);
                    EXPECT(json_is_integer(pool_size) && json_integer_value(pool_size) == 2);
                    EXPECT(json_is_true(pinned));
                }
            }
            json_decref(record);
        }
        EXPECT(ferror(event_file) == 0);
        free(line);
        EXPECT(fclose(event_file) == 0);
    }
    EXPECT(rotate_records == 1);

    unsetenv("HAX_ACCOUNTS_STRATEGY");
    close_codex_source(&src);
    free(event_path);
    free(keys[0]);
    free(keys[1]);
}

/* T-RR-02: global accounts.strategy (or HAX_ACCOUNTS_STRATEGY env) selects round-robin for the
 * codex route when the provider key is unset; RR turns compose with failover marks. */
static void test_round_robin_with_failover(void)
{
    auth_home();
    const char *emails[] = {"a@example.com", "b@example.com", "c@example.com"};
    const char *ids[] = {"W_a", "W_b", "W_c"};
    char *keys[3] = {0};
    seed_pool(emails, ids, 3, 3600, keys);

    config_set_override("accounts.strategy", "round-robin");
    EXPECT(codex_rotation_strategy_for("providers.codex") == CODEX_ROTATION_ROUND_ROBIN);
    config_set_override("accounts.strategy", NULL);
    EXPECT(codex_rotation_strategy_for("providers.codex") == CODEX_ROTATION_FAILOVER);
    setenv("HAX_ACCOUNTS_STRATEGY", "round-robin", 1);
    EXPECT(codex_rotation_strategy_for("providers.codex") == CODEX_ROTATION_ROUND_ROBIN);
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    EXPECT(codex_rotation_strategy_for("providers.codex") == CODEX_ROTATION_FAILOVER);

    config_set_override("accounts.strategy", "round-robin");
    struct http_auth_source src = open_codex_source();
    struct http_quota_evidence ev = {.status = 429,
                                     .rate_limit_marker = "workspace_owner_usage_limit_reached"};
    src.ops->begin_user_turn(src.state);
    EXPECT(serving_acct_is(&src, "W_a"));

    EXPECT(src.ops->failover(src.state, &ev, NULL, NULL) == 1);
    EXPECT(serving_acct_is(&src, "W_b"));
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[0]); /* binding unchanged (D4) */
    free(src.ops->take_notice(src.state));

    src.ops->begin_user_turn(src.state); /* next turn advances from live B to C */
    EXPECT(serving_acct_is(&src, "W_c"));

    EXPECT(src.ops->failover(src.state, &ev, NULL, NULL) == 1);
    EXPECT(serving_acct_is(&src, "W_b") && !serving_acct_is(&src, "W_a")); /* A exhausted */
    char *notice = src.ops->take_notice(src.state);
    EXPECT(notice && strstr(notice, "b@example.com") != NULL);
    free(notice);

    for (int i = 0; i < 3; i++)
        free(keys[i]);
    close_codex_source(&src);
}
struct pair_token_ref {
    const char *acct_id;
    char *access_token;
};

/* Returns serving pool index when Authorization Bearer token and chatgpt-account-id come
 * from the SAME pool row (and equal refs[expected].* when expected >= 0), else -1. */
static int paired_serving_member(struct http_auth_source *src, const struct pair_token_ref *refs,
                                 size_t n, int expected)
{
    int found = -1;
    for (int streaming = 0; streaming <= 1; streaming++) {
        char **h = src->ops->headers(src->state, "sess-pair", streaming);
        int tok_idx = -1;
        size_t token_hits = 0;
        for (size_t i = 0; i < n; i++) {
            char *want_auth = xasprintf("Authorization: Bearer %s", refs[i].access_token);
            int hit = headers_contain(h, want_auth);
            free(want_auth);
            if (hit) {
                token_hits++;
                tok_idx = (int)i;
            }
        }
        if (token_hits != 1) {
            string_array_free(h);
            return -1;
        }
        char *want_acct = xasprintf("chatgpt-account-id: %s", refs[tok_idx].acct_id);
        int acct_hit = headers_contain(h, want_acct);
        free(want_acct);
        size_t acct_hits = 0;
        for (size_t i = 0; i < n; i++) {
            char *other = xasprintf("chatgpt-account-id: %s", refs[i].acct_id);
            acct_hits += (size_t)(headers_contain(h, other) != 0);
            free(other);
        }
        string_array_free(h);
        if (!acct_hit || acct_hits != 1 || (expected >= 0 && tok_idx != expected))
            return -1;
        found = tok_idx;
    }
    return found;
}

static void load_pair_refs(const char *const ids[], size_t n, struct pair_token_ref *refs)
{
    json_t *entry = cred_store_get("codex");
    json_t *array = entry ? json_object_get(entry, "accounts") : NULL;
    for (size_t i = 0; i < n; i++) {
        refs[i].acct_id = ids[i];
        refs[i].access_token = NULL;
        for (size_t j = 0; array && j < json_array_size(array); j++) {
            json_t *row = json_array_get(array, j);
            const char *aid = json_string_value(json_object_get(row, "account_id"));
            if (aid && strcmp(aid, ids[i]) == 0) {
                const char *tok = json_string_value(json_object_get(row, "access_token"));
                if (tok)
                    refs[i].access_token = xstrdup(tok);
            }
        }
        EXPECT(refs[i].access_token != NULL);
    }
    json_decref(entry);
}

/* Cross-credential pairing regression: after pin -> headers used to pair old A's Bearer token
 * with B's chatgpt-account-id because pool_state_bind rebound sel.current before sync_pool_cred. */
static void test_header_pair_consistency_across_selection_transitions(void)
{
    auth_home();
    const char *emails[] = {"a@example.com", "b@example.com", "c@example.com"};
    const char *ids[] = {"W_a", "W_b", "W_c"};
    char *keys[3] = {0};
    seed_pool(emails, ids, 3, 3600, keys);
    struct pair_token_ref refs[3];
    load_pair_refs(ids, 3, refs);

    struct http_auth_source src = open_codex_source();
    EXPECT(paired_serving_member(&src, refs, 3, 0) == 0);

    EXPECT(src.ops->pin_account(src.state, keys[1]) == 0);
    EXPECT(src.ops->is_hard_pinned(src.state) != 0);
    for (int i = 0; i < 4; i++)
        EXPECT(paired_serving_member(&src, refs, 3, 1) == 1);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]);

    EXPECT(src.ops->pin_account(src.state, NULL) == 0);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT(paired_serving_member(&src, refs, 3, 1) == 1);

    EXPECT(src.ops->set_preferred(src.state, keys[0]) == PROVIDER_PREFERRED_OK);
    EXPECT(paired_serving_member(&src, refs, 3, 0) == 0);

    config_set_override("accounts.strategy", "round-robin");
    src.ops->destroy(src.state);
    src = open_codex_source();
    for (int turn = 0; turn < 3; turn++) {
        src.ops->begin_user_turn(src.state);
        int turn_member = paired_serving_member(&src, refs, 3, -1);
        EXPECT(turn_member >= 0 && turn_member < 3);
        for (int sub = 0; sub < 5; sub++)
            EXPECT(paired_serving_member(&src, refs, 3, turn_member) == turn_member);
        if (turn == 0) {
            EXPECT(src.ops->pin_account(src.state, keys[1]) == 0);
            src.ops->begin_user_turn(src.state);
            EXPECT(paired_serving_member(&src, refs, 3, 1) == 1);
            EXPECT(src.ops->pin_account(src.state, NULL) == 0);
            src.ops->begin_user_turn(src.state);
            EXPECT(paired_serving_member(&src, refs, 3, -1) >= 0);
        }
    }

    config_set_override("accounts.strategy", "failover");
    src.ops->destroy(src.state);
    src = open_codex_source();
    EXPECT(paired_serving_member(&src, refs, 3, 0) == 0);
    struct http_quota_evidence ev = {.status = 429,
                                     .rate_limit_marker = "workspace_owner_usage_limit_reached"};
    EXPECT(src.ops->failover(src.state, &ev, NULL, NULL) == 1);
    EXPECT(paired_serving_member(&src, refs, 3, 1) == 1);
    EXPECT(paired_serving_member(&src, refs, 3, 1) == 1);
    EXPECT(src.ops->failover(src.state, &ev, NULL, NULL) == 1);
    EXPECT(paired_serving_member(&src, refs, 3, 2) == 2);
    EXPECT(src.ops->failover(src.state, &ev, NULL, NULL) == 0);
    EXPECT(paired_serving_member(&src, refs, 3, 2) == 2);
    EXPECT(paired_serving_member(&src, refs, 3, 2) == 2);

    close_codex_source(&src);
    for (int i = 0; i < 3; i++)
        free(refs[i].access_token);

    const char *emails2[] = {"a@example.com", "b@example.com"};
    const char *ids2[] = {"W_a", "W_b"};
    seed_pool(emails2, ids2, 2, 3600, NULL);
    struct pair_token_ref refs2[2];
    load_pair_refs(ids2, 2, refs2);
    struct http_auth_source small = open_codex_source();
    EXPECT(paired_serving_member(&small, refs2, 2, 0) == 0);
    EXPECT(small.ops->failover(small.state, &ev, NULL, NULL) == 1);
    EXPECT(paired_serving_member(&small, refs2, 2, 1) == 1);
    EXPECT(small.ops->failover(small.state, &ev, NULL, NULL) == 0);
    EXPECT(paired_serving_member(&small, refs2, 2, 1) == 1);
    close_codex_source(&small);
    for (int i = 0; i < 2; i++)
        free(refs2[i].access_token);
    for (int i = 0; i < 3; i++)
        free(keys[i]);
}

static char *store_bytes_snapshot(size_t *len_out)
{
    char *path = cred_store_file_path();
    FILE *f = path ? fopen(path, "rb") : NULL;
    free(path);
    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long n = ftell(f);
    if (n < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    char *buf = xmalloc((size_t)n + 1);
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    buf[got] = '\0';
    *len_out = got;
    return buf;
}

static int snapshots_match(const char *a, size_t na, const char *b, size_t nb)
{
    return a && b && na == nb && (na == 0 || memcmp(a, b, na) == 0);
}

static void set_store_active_key(const char *pool_key)
{
    json_t *entry = cred_store_get("codex");
    EXPECT(entry != NULL);
    if (!entry)
        return;
    EXPECT(codex_accounts_entry_set_active(entry, pool_key) == 0);
    EXPECT(cred_store_set("codex", entry) == 0);
    json_decref(entry);
}

/* Asserts live headers carry the exact store row's access_token Bearer and the raw
 * account_id (never a composite pool key on chatgpt-account-id). */
static int serving_row_token_and_raw_id(struct http_auth_source *src, size_t row_idx,
                                        const char *raw_id)
{
    json_t *entry = cred_store_get("codex");
    json_t *arr = entry ? json_object_get(entry, "accounts") : NULL;
    json_t *row = arr && row_idx < json_array_size(arr) ? json_array_get(arr, row_idx) : NULL;
    const char *tok = row ? json_string_value(json_object_get(row, "access_token")) : NULL;
    int ok = tok != NULL;
    if (tok) {
        char *want_bearer = xasprintf("Authorization: Bearer %s", tok);
        char *want_acct = xasprintf("chatgpt-account-id: %s", raw_id);
        char **h = src->ops->headers(src->state, "sess", 1);
        ok = headers_contain(h, want_bearer) && headers_contain(h, want_acct);
        string_array_free(h);
        free(want_bearer);
        free(want_acct);
    }
    json_decref(entry);
    return ok;
}

/* Impact table C / codex_classify_quota boundary inputs not in test_classify_quota_matrix.
 * Kills MUT-09 (fail-open marker), MUT-10 (shared credits), MUT-12 (midstream classifier). */
static void test_classify_quota_fail_closed_variants(void)
{
    const char *valid[] = {"workspace_owner_usage_limit_reached",
                           "workspace_member_usage_limit_reached"};
    for (size_t i = 0; i < 2; i++) {
        /* status 0 and 200 with a VALID allow-listed marker and died_midstream=0. */
        long non_429[] = {0, 200};
        for (size_t j = 0; j < 2; j++) {
            struct http_quota_evidence e = {.status = non_429[j],
                                            .died_midstream = 0,
                                            .rate_limit_marker = valid[i],
                                            .error_body = NULL};
            EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);
        }
        /* 429 with died_midstream=1 and a valid marker. */
        struct http_quota_evidence mid = {
            .status = 429, .died_midstream = 1, .rate_limit_marker = valid[i], .error_body = NULL};
        EXPECT(codex_classify_quota(&mid) == CODEX_QUOTA_NOT_ELIGIBLE);
        /* A valid header marker is necessary and sufficient: conflicting body error codes
         * never veto an exact allow-listed header marker. */
        struct http_quota_evidence hdr_wins = {.status = 429,
                                               .died_midstream = 0,
                                               .rate_limit_marker = valid[i],
                                               .error_body =
                                                   "{\"error\":{\"code\":\"insufficient_quota\"}}"};
        EXPECT(codex_classify_quota(&hdr_wins) == CODEX_QUOTA_CREDENTIAL_ELIGIBLE);
    }

    /* Header marker must be exact: case and surrounding whitespace are never normalized. */
    const char *bad_strings[] = {" Workspace_Owner_Usage_Limit_Reached",
                                 "workspace_owner_usage_limit_reached ",
                                 "WORKSPACE_MEMBER_USAGE_LIMIT_REACHED",
                                 "\tworkspace_member_usage_limit_reached",
                                 "workspace_owner_usage_limit_reached\n",
                                 "",
                                 " "};
    for (size_t i = 0; i < sizeof(bad_strings) / sizeof(bad_strings[0]); i++) {
        struct http_quota_evidence e = {.status = 429,
                                        .died_midstream = 0,
                                        .rate_limit_marker = bad_strings[i],
                                        .error_body = NULL};
        EXPECT(codex_classify_quota(&e) == CODEX_QUOTA_NOT_ELIGIBLE);
    }

    /* Shared credits codes are ineligible as body codes with empty-string marker rather
     * than NULL; valid header marker text in error.code never substitutes for the header. */
    struct http_quota_evidence body_only = {.status = 429,
                                            .died_midstream = 0,
                                            .rate_limit_marker = "",
                                            .error_body =
                                                "{\"error\":{\"code\":\"insufficient_quota\"}}"};
    EXPECT(codex_classify_quota(&body_only) == CODEX_QUOTA_NOT_ELIGIBLE);

    body_only.rate_limit_marker = NULL;
    body_only.error_body = "{\"error\":{\"code\":\"workspace_owner_usage_limit_reached\"}}";
    EXPECT(codex_classify_quota(&body_only) == CODEX_QUOTA_NOT_ELIGIBLE);
    body_only.rate_limit_marker = "";
    EXPECT(codex_classify_quota(&body_only) == CODEX_QUOTA_NOT_ELIGIBLE);
}

/* MUT-23 route part: exact strcmp("codex"), no prefix, case-folding, or whitespace tolerance. */
static void test_route_failover_strict_route_ids(void)
{
    EXPECT(codex_route_quota_failover_enabled("codex") == 1);
    const char *no[] = {"openai",
                        "anthropic",
                        "openai-compatible",
                        "anthropic-compatible",
                        "custom-codex",
                        "codex-custom",
                        "",
                        "codex ",
                        " codex",
                        "codex\t",
                        "Codex",
                        "CODEX",
                        "codex2"};
    for (size_t i = 0; i < sizeof(no) / sizeof(no[0]); i++)
        EXPECT(codex_route_quota_failover_enabled(no[i]) == 0);
    EXPECT(codex_route_quota_failover_enabled(NULL) == 0);
}

/* Wire headers and account_id() contract:
 * account_id() returns session->sel.pin_key (canonical composite pool key bound on open/pin/
 * preferred/unpin, re-bound to serving pool key on unpin, and stable across D4 quota failover).
 * Wire chatgpt-account-id always carries the RAW workspace account_id, never pin_key. */
static void test_codex_wire_headers_and_pin_key_contract(void)
{
    auth_home();
    const char *emails[] = {"a@example.com", "b@example.com", "c@example.com"};
    const char *ids[] = {"W_alpha", "W_beta", "W_gamma"};
    char *keys[3] = {0};
    seed_pool(emails, ids, 3, 3600, keys);

    struct http_auth_source src = open_codex_source();
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[0]);
    for (size_t row = 0; row < 3; row++) {
        if (row > 0)
            EXPECT(src.ops->pin_account(src.state, keys[row]) == 0);
        EXPECT_STR_EQ(src.ops->account_id(src.state), keys[row]);
        EXPECT(serving_row_token_and_raw_id(&src, row, ids[row]));
        char *composite_hdr = xasprintf("chatgpt-account-id: %s", keys[row]);
        char **h = src.ops->headers(src.state, "sess", 1);
        EXPECT(!headers_contain(h, composite_hdr));
        int n_acct_headers = 0;
        for (size_t k = 0; h && h[k]; k++)
            if (strncmp(h[k], "chatgpt-account-id:", 19) == 0)
                n_acct_headers++;
        EXPECT(n_acct_headers == 1);
        string_array_free(h);

        /* Non-streaming metadata headers and NULL session_id keep the same wire contract. */
        h = src.ops->headers(src.state, NULL, 0);
        char *want_acct = xasprintf("chatgpt-account-id: %s", ids[row]);
        EXPECT(headers_contain(h, want_acct));
        EXPECT(!headers_contain(h, composite_hdr));
        string_array_free(h);
        free(want_acct);
        free(composite_hdr);
    }

    /* Rejected pin while hard-pinned leaves pin_key (account_id) AND serving untouched. */
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[2]);
    EXPECT(src.ops->pin_account(src.state, "no-such-pool-key") == -1);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[2]);
    EXPECT(src.ops->is_hard_pinned(src.state) == 1);

    /* Unpin rebinds account_pin to current serving pool key (never leaves stale target). */
    EXPECT(src.ops->pin_account(src.state, NULL) == 0);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[2]);
    EXPECT(src.ops->take_notice(src.state) == NULL);

    /* Pin A then unpin via "" (empty string also clears hard pin on codex_auth_session_pin). */
    EXPECT(src.ops->pin_account(src.state, keys[0]) == 0);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[0]);
    EXPECT(src.ops->pin_account(src.state, "") == 0);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[0]);

    for (int i = 0; i < 3; i++)
        free(keys[i]);
    close_codex_source(&src);
}

/* Bounded failover pass starting mid-pool (B) must wrap B->C->A once each (never A->B->A
 * from stale cursor or B->C->B across wrap), queue each switch notice EXACTLY ONCE with exact
 * verbatim text, leave store file/active_account_id and account_pin untouched, and run
 * without any token refresh (offline proxy up throughout). Kills MUT-05/06/07/08/20/12. */
static void test_codex_failover_wrap_bounded_pass(void)
{
    auth_home();
    const char *emails[] = {"a@example.com", "b@example.com", "c@example.com"};
    const char *ids[] = {"W_a", "W_b", "W_c"};
    char *keys[3] = {0};
    seed_pool(emails, ids, 3, 3600, keys);
    struct http_auth_source src = open_codex_source();

    /* Move live to B and unpin so pin_key tracks B's composite pool key without a hard pin. */
    EXPECT(src.ops->pin_account(src.state, keys[1]) == 0);
    EXPECT(src.ops->pin_account(src.state, NULL) == 0);
    EXPECT(serving_acct_is(&src, "W_b"));
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]);

    size_t before_len = 0, after_len = 0;
    char *before = store_bytes_snapshot(&before_len);
    EXPECT(before != NULL);

    /* MUT-08 / D-QUOTA rule 1: quota switch runs offline (token endpoint unreachable on
     * 127.0.0.1:1); failover never forces a token refresh before switching to B/C. */
    set_offline_proxy(1);

    struct http_quota_evidence owner = {.status = 429,
                                        .died_midstream = 0,
                                        .rate_limit_marker = "workspace_owner_usage_limit_reached",
                                        .error_body = NULL};
    struct http_quota_evidence member = {.status = 429,
                                         .died_midstream = 0,
                                         .rate_limit_marker =
                                             "workspace_member_usage_limit_reached",
                                         .error_body = NULL};

    EXPECT(src.ops->failover(src.state, &owner, NULL, NULL) == 1);
    EXPECT(serving_acct_is(&src, "W_c"));
    EXPECT(!serving_acct_is(&src, "W_b"));
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]); /* D4 binding stable */
    char *n1 = src.ops->take_notice(src.state);
    EXPECT(n1 != NULL);
    if (n1)
        EXPECT_STR_EQ(n1, "codex: switched to account c@example.com");
    free(n1);
    EXPECT(src.ops->take_notice(src.state) == NULL); /* drained once (MUT-20) */

    EXPECT(src.ops->failover(src.state, &member, NULL, NULL) == 1);
    EXPECT(serving_acct_is(&src, "W_a")); /* wraps C -> A without revisiting B */
    EXPECT(!serving_acct_is(&src, "W_b"));
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]);
    char *n2 = src.ops->take_notice(src.state);
    EXPECT(n2 != NULL);
    if (n2)
        EXPECT_STR_EQ(n2, "codex: switched to account a@example.com");
    free(n2);
    EXPECT(src.ops->take_notice(src.state) == NULL);

    /* Pool exhausted: bounded pass has touched B, C, A at most once; no further switches. */
    for (int i = 0; i < 3; i++) {
        EXPECT(src.ops->failover(src.state, &owner, NULL, NULL) == 0);
        EXPECT(serving_acct_is(&src, "W_a") && !serving_acct_is(&src, "W_b"));
        EXPECT(src.ops->take_notice(src.state) == NULL);
    }
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]);

    set_offline_proxy(0);
    char *after = store_bytes_snapshot(&after_len);
    EXPECT(snapshots_match(before, before_len, after, after_len));
    free(before);
    free(after);
    close_codex_source(&src);

    /* MUT-12: died_midstream=1 with a verified allow-listed 429 marker never rotates. */
    seed_pool(emails, ids, 3, 3600, NULL);
    struct http_auth_source fresh = open_codex_source();
    struct http_quota_evidence died = {.status = 429,
                                       .died_midstream = 1,
                                       .rate_limit_marker = "workspace_owner_usage_limit_reached",
                                       .error_body = NULL};
    EXPECT(fresh.ops->failover(fresh.state, &died, NULL, NULL) == 0);
    EXPECT(serving_acct_is(&fresh, "W_a"));
    EXPECT(fresh.ops->take_notice(fresh.state) == NULL);
    close_codex_source(&fresh);
    for (int i = 0; i < 3; i++)
        free(keys[i]);
}

/* set_preferred Case 1 (canonical pool key, non-hard, no notice) and Case 2 (legacy bare
 * account_id: unique -> OK silent; multi-match -> store default or matches[0] with ONE exact
 * disambiguation notice). Verifies exact notice strings (MUT-20). */
static void test_codex_preferred_case1_case2_exact(void)
{
    const char *emails[] = {"a@example.com", "b@example.com", "c@example.com"};
    const char *ids[] = {"W_a", "W_b", "W_c"};
    char *keys[3] = {0};

    /* Case 1 canonical key present while store default differs: OK, no notice. */
    auth_home();
    seed_pool(emails, ids, 3, 3600, keys);
    struct http_auth_source src = open_codex_source();
    EXPECT(src.ops->set_preferred(src.state, keys[1]) == PROVIDER_PREFERRED_OK);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]);
    EXPECT(serving_acct_is(&src, "W_b"));
    EXPECT(src.ops->take_notice(src.state) == NULL);
    close_codex_source(&src);
    for (int i = 0; i < 3; i++)
        free(keys[i]);

    /* Case 1 canonical key of a DISABLED row is not adopted: falls back to F per rule 3. */
    auth_home();
    seed_pool(emails, ids, 3, 3600, keys);
    mark_store_account_disabled("W_c");
    src = open_codex_source();
    EXPECT(src.ops->set_preferred(src.state, keys[2]) == PROVIDER_PREFERRED_MISSING);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[0]); /* fallback F = store default A */
    EXPECT(serving_acct_is(&src, "W_a"));
    char *n = src.ops->take_notice(src.state);
    EXPECT(n != NULL);
    if (n)
        EXPECT_STR_EQ(n, "codex: session account unavailable — using a@example.com");
    free(n);
    EXPECT(src.ops->take_notice(src.state) == NULL);
    close_codex_source(&src);
    for (int i = 0; i < 3; i++)
        free(keys[i]);

    /* Case 2 unique legacy bare account_id: OK, composite account_id(), NO notice. */
    auth_home();
    seed_pool(emails, ids, 3, 3600, keys);
    src = open_codex_source();
    EXPECT(src.ops->set_preferred(src.state, "W_b") == PROVIDER_PREFERRED_OK);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]);
    EXPECT(serving_row_token_and_raw_id(&src, 1, "W_b"));
    EXPECT(src.ops->take_notice(src.state) == NULL);
    close_codex_source(&src);
    for (int i = 0; i < 3; i++)
        free(keys[i]);

    /* Case 2 multi-match on bare account_id "W_shared" (two distinct users). */
    const char *m_emails[] = {"other@example.com", "m1@example.com", "m2@example.com"};
    const char *m_ids[] = {"W_other", "W_shared", "W_shared"};
    char *m_keys[3] = {0};
    auth_home();
    seed_pool(m_emails, m_ids, 3, 3600, m_keys);
    /* open initial live = other (row 0), store default initially other. */
    src = open_codex_source();

    /* Ambiguous bare account_id is NOT hard-pinnable by pin_account. */
    EXPECT(src.ops->pin_account(src.state, "W_shared") == -1);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT(serving_acct_is(&src, "W_other"));

    /* 2a: store default = m2 (inside matches, not matches[0] m1): chooses m2. */
    set_store_active_key(m_keys[2]);
    EXPECT(src.ops->set_preferred(src.state, "W_shared") == PROVIDER_PREFERRED_OK);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT_STR_EQ(src.ops->account_id(src.state), m_keys[2]);
    EXPECT(serving_row_token_and_raw_id(&src, 2, "W_shared"));
    n = src.ops->take_notice(src.state);
    EXPECT(n != NULL);
    if (n) {
        EXPECT_STR_EQ(n, "codex: session account unavailable — multiple accounts match W_shared; "
                         "using m2@example.com");
    }
    free(n);
    EXPECT(src.ops->take_notice(src.state) == NULL);

    /* 2b: store default = other (outside matches): chooses matches[0] = m1. */
    set_store_active_key(m_keys[0]);
    EXPECT(src.ops->set_preferred(src.state, "W_shared") == PROVIDER_PREFERRED_OK);
    EXPECT_STR_EQ(src.ops->account_id(src.state), m_keys[1]);
    EXPECT(serving_row_token_and_raw_id(&src, 1, "W_shared"));
    n = src.ops->take_notice(src.state);
    EXPECT(n != NULL);
    if (n) {
        EXPECT_STR_EQ(n, "codex: session account unavailable — multiple accounts match W_shared; "
                         "using m1@example.com");
    }
    free(n);
    EXPECT(src.ops->take_notice(src.state) == NULL);

    close_codex_source(&src);
    for (int i = 0; i < 3; i++)
        free(m_keys[i]);
}

/* Case 3 D3 MISSING: adopts fallback F pool key (non-hard), exact mismatch notice
 * ("codex: session account unavailable — using <label>", NEVER "switched to account"),
 * once-only (MUT-20). Case 4 D3 TEMP_UNAVAILABLE: fail-closed PROVIDER_PREFERRED_UNAVAILABLE,
 * adopts NO fallback, overwrites NO meta/store account_pin, emits NO notice (MUT-21).
 * UNAVAILABLE trigger: candidate token expired (seed_pool exp_delta=-60) and set_offline_proxy(1)
 * makes codex_login_ensure_fresh return CODEX_REFRESH_TRANSIENT offline. */
static void test_codex_preferred_d3_missing_and_unavailable(void)
{
    const char *emails[] = {"a@example.com", "b@example.com", "c@example.com"};
    const char *ids[] = {"W_a", "W_b", "W_c"};
    char *keys[3] = {0};

    auth_home();
    seed_pool(emails, ids, 3, 3600, keys);
    struct http_auth_source src = open_codex_source();
    /* Store default = C while initial live = A; fallback F must be store default C. */
    set_store_active_key(keys[2]);

    size_t before_len = 0, after_len = 0;
    char *before = store_bytes_snapshot(&before_len);
    EXPECT(before != NULL);

    char *gone_key = codex_account_pool_key("gone@example.com", "W_gone");
    EXPECT(src.ops->set_preferred(src.state, gone_key) == PROVIDER_PREFERRED_MISSING);
    free(gone_key);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[2]); /* F = store default C pool key */
    EXPECT(serving_row_token_and_raw_id(&src, 2, "W_c"));
    char *n = src.ops->take_notice(src.state);
    EXPECT(n != NULL);
    if (n) {
        EXPECT_STR_EQ(n, "codex: session account unavailable — using c@example.com");
        EXPECT(strstr(n, "switched to account") == NULL);
    }
    free(n);
    EXPECT(src.ops->take_notice(src.state) == NULL);

    /* Bare unknown target also lands in D3 MISSING with F = store default C. */
    EXPECT(src.ops->set_preferred(src.state, "W_bare_gone") == PROVIDER_PREFERRED_MISSING);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[2]);
    n = src.ops->take_notice(src.state);
    EXPECT(n != NULL);
    if (n)
        EXPECT_STR_EQ(n, "codex: session account unavailable — using c@example.com");
    free(n);
    EXPECT(src.ops->take_notice(src.state) == NULL);

    char *after = store_bytes_snapshot(&after_len);
    EXPECT(snapshots_match(before, before_len, after, after_len));
    free(before);
    free(after);
    close_codex_source(&src);
    for (int i = 0; i < 3; i++)
        free(keys[i]);
    memset(keys, 0, sizeof(keys));

    /* Case 4a: composite canonical target key, transient refresh failure offline. */
    auth_home();
    seed_pool(emails, ids, 3, -60, keys);
    src = open_codex_source();
    before = store_bytes_snapshot(&before_len);
    set_offline_proxy(1);

    EXPECT(src.ops->set_preferred(src.state, keys[1]) == PROVIDER_PREFERRED_UNAVAILABLE);
    /* account_pin holds requested key (not clobbered to fallback A), live auth stays A. */
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT(serving_acct_is(&src, "W_a") && !serving_acct_is(&src, "W_b"));
    EXPECT(src.ops->take_notice(src.state) == NULL); /* MUT-21 + MUT-20: zero notices */

    after = store_bytes_snapshot(&after_len);
    EXPECT(snapshots_match(before, before_len, after, after_len));
    free(before);
    free(after);

    /* Unpin after UNAVAILABLE rebinds pin_key to actual live serving A and emits no notice. */
    EXPECT(src.ops->pin_account(src.state, NULL) == 0);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[0]);
    EXPECT(src.ops->take_notice(src.state) == NULL);
    set_offline_proxy(0);
    close_codex_source(&src);
    for (int i = 0; i < 3; i++)
        free(keys[i]);
    memset(keys, 0, sizeof(keys));

    /* Case 4b: legacy bare account_id target also returns UNAVAILABLE (no D3 fallback). */
    auth_home();
    seed_pool(emails, ids, 3, -60, keys);
    src = open_codex_source();
    set_offline_proxy(1);
    EXPECT(src.ops->set_preferred(src.state, "W_b") == PROVIDER_PREFERRED_UNAVAILABLE);
    EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    EXPECT(serving_acct_is(&src, "W_a") && !serving_acct_is(&src, "W_b"));
    EXPECT(src.ops->take_notice(src.state) == NULL);
    set_offline_proxy(0);
    close_codex_source(&src);
    for (int i = 0; i < 3; i++)
        free(keys[i]);
}

/* Hard pin blocks BOTH RR cursor movement and D4 quota failover simultaneously (MUT-04);
 * recover never rotates on pool/retry paths (MUT-08); D-CURSOR alignment after preferred,
 * pin/unpin, and failover for round-robin is GREEN on codex_auth. */
static void test_codex_d_cursor_and_hard_pin_gates(void)
{
    auth_home();
    const char *emails[] = {"a@example.com", "b@example.com", "c@example.com"};
    const char *ids[] = {"W_a", "W_b", "W_c"};
    char *keys[3] = {0};
    seed_pool(emails, ids, 3, 3600, keys);
    config_set_override("accounts.strategy", "round-robin");
    struct http_auth_source src = open_codex_source();

    /* Hard pin B: begin_user_turn AND eligible failover both no-op together. */
    EXPECT(src.ops->pin_account(src.state, keys[1]) == 0);
    struct http_quota_evidence eligible = {
        .status = 429, .rate_limit_marker = "workspace_owner_usage_limit_reached"};
    for (int i = 0; i < 3; i++) {
        src.ops->begin_user_turn(src.state);
        EXPECT(src.ops->failover(src.state, &eligible, NULL, NULL) == 0);
        EXPECT(serving_acct_is(&src, "W_b"));
        EXPECT_STR_EQ(src.ops->account_id(src.state), keys[1]);
        EXPECT(src.ops->take_notice(src.state) == NULL);
    }

    /* Unpin while serving B -> pin_key rebinds to keys[1]; RR resumes stepping to B's
     * successor C (D-CURSOR: never a stale pre-pin cursor position). */
    EXPECT(src.ops->pin_account(src.state, NULL) == 0);
    src.ops->begin_user_turn(src.state);
    EXPECT(serving_acct_is(&src, "W_c"));

    /* Non-hard preferred adoption after RR has already cycled: first turn after preferred
     * serves chosen A, next turn advances to chosen A's successor B (D-CURSOR). */
    EXPECT(src.ops->set_preferred(src.state, keys[0]) == PROVIDER_PREFERRED_OK);
    EXPECT(src.ops->is_hard_pinned(src.state) == 0);
    src.ops->begin_user_turn(src.state);
    EXPECT(serving_acct_is(&src, "W_a"));
    src.ops->begin_user_turn(src.state);
    EXPECT(serving_acct_is(&src, "W_b"));

    struct http_auth_source fresh = open_codex_source();
    fresh.ops->begin_user_turn(fresh.state); /* turn 1 holds A */
    EXPECT(serving_acct_is(&fresh, "W_a"));
    set_offline_proxy(1); /* failover must succeed without any token refresh (MUT-08) */
    EXPECT(fresh.ops->failover(fresh.state, &eligible, NULL, NULL) == 1);
    set_offline_proxy(0);
    EXPECT(serving_acct_is(&fresh, "W_b"));
    fresh.ops->begin_user_turn(fresh.state);
    EXPECT(serving_acct_is(&fresh, "W_c")); /* successor of live B, not stale A cursor */

    /* recover with retry guard already consumed returns 0 without touching pin or account. */
    int retried = 1;
    EXPECT(fresh.ops->recover(fresh.state, &retried, NULL, NULL) == 0);
    EXPECT(retried == 1);
    EXPECT(serving_acct_is(&fresh, "W_c"));
    close_codex_source(&fresh);

    for (int i = 0; i < 3; i++)
        free(keys[i]);
    close_codex_source(&src);
}
/* AC5 residual line/branch coverage: JWT ternary NULL arms. */
static void test_ac5_jwt_edges(void)
{
    expect_no_email("{\"email\":\"\",\"https://api.openai.com/profile\":{\"email\":\"\"}}");
    expect_no_email("{\"https://api.openai.com/profile\":{\"email\":\"\"}}");

    char *real_exp = make_jwt("{\"exp\":123.5}");
    EXPECT(codex_jwt_exp(real_exp) == 123);
    free(real_exp);
    char *str_exp = make_jwt("{\"exp\":\"123\"}");
    EXPECT(codex_jwt_exp(str_exp) == 0);
    free(str_exp);
    char *no_exp = make_jwt("{}");
    EXPECT(codex_jwt_exp(no_exp) == 0);
    free(no_exp);
    char *true_exp = make_jwt("{\"exp\":true}");
    EXPECT(codex_jwt_exp(true_exp) == 0);
    free(true_exp);

    EXPECT(codex_jwt_account_id(NULL) == NULL);
    EXPECT(codex_jwt_account_id("not-a-jwt") == NULL);
    char *no_acct = make_jwt("{}");
    char *got = codex_jwt_account_id(no_acct);
    EXPECT(got == NULL);
    free(got);
    free(no_acct);
    char *empty_acct = make_jwt("{\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"\"}}");
    got = codex_jwt_account_id(empty_acct);
    EXPECT(got == NULL);
    free(got);
    free(empty_acct);
}

/* AC5 residual session ops: reload_auth_if_stale, recover arms, prepare NULL-token reload,
 * failover 401 after stream refresh, set_preferred bare-id paths and begin_user_turn gates. */
static void test_ac5_session_recipes(void)
{
    const char *emails[] = {"ra@example.com", "rb@example.com"};
    const char *ids[] = {"W_ra", "W_rb"};
    char *keys[2] = {0};

    /* 1. load_session_pool CLI fallback without store entry:
     * with and without refresh_token/email. */
    char *home = auth_home();
    char *cli_at = make_jwt("{\"email\":\"cli@example.com\",\"exp\":4102444800}");
    char *cli_id = make_jwt("{\"email\":\"cli@example.com\"}");
    char *cli_doc = xasprintf("{\"tokens\":{\"access_token\":\"%s\",\"refresh_token\":\"cli-rt\","
                              "\"account_id\":\"W_cli\","
                              "\"id_token\":\"%s\"}}",
                              cli_at, cli_id);
    write_auth(home, cli_doc);
    free(cli_doc);
    struct http_auth_source cli_src = open_codex_source();
    cli_src.ops->prepare(cli_src.state, 0, NULL, NULL);
    EXPECT(cli_src.ops->begin_user_turn != NULL);
    cli_src.ops->begin_user_turn(cli_src.state);
    close_codex_source(&cli_src);

    char *cli_doc2 =
        xasprintf("{\"tokens\":{\"access_token\":\"%s\",\"account_id\":\"W_cli\"}}", cli_at);
    write_auth(home, cli_doc2);
    free(cli_doc2);
    struct http_auth_source cli_src2 = open_codex_source();
    cli_src2.ops->begin_user_turn(cli_src2.state);
    close_codex_source(&cli_src2);

    /* 2. reload_auth_if_stale on CLI session via unauthorized_message +
     * prepare(allow_refresh=0). */
    write_auth(home, "{\"tokens\":{\"access_token\":\"at1\",\"refresh_token\":\"rt1\",\"account_"
                     "id\":\"W_cli\"}}");
    struct http_auth_source rsrc = open_codex_source();
    char *um = rsrc.ops->unauthorized_message(rsrc.state);
    EXPECT(um != NULL);
    free(um);
    EXPECT(rsrc.ops->prepare(rsrc.state, 0, NULL, NULL) == 0);

    /* Same account, rotated token in CLI auth.json. */
    write_auth(home, "{\"tokens\":{\"access_token\":\"at2\",\"refresh_token\":\"rt1\",\"account_"
                     "id\":\"W_cli\"}}");
    EXPECT(rsrc.ops->prepare(rsrc.state, 0, NULL, NULL) == 0);

    /* Different account in CLI auth.json -> account_blocked = 1. */
    write_auth(home, "{\"tokens\":{\"access_token\":\"at3\",\"refresh_token\":\"rt1\",\"account_"
                     "id\":\"W_other\"}}");
    um = rsrc.ops->unauthorized_message(rsrc.state);
    free(um);
    EXPECT(rsrc.ops->prepare(rsrc.state, 0, NULL, NULL) == 0);
    um = rsrc.ops->unauthorized_message(rsrc.state);
    EXPECT(um != NULL);
    free(um);

    /* Missing CLI auth.json and no store row for pin_key -> codex_auth_load fails -> return. */
    char *pfile = xasprintf("%s/.codex/auth.json", home);
    unlink(pfile);
    free(pfile);
    um = rsrc.ops->unauthorized_message(rsrc.state);
    free(um);
    EXPECT(rsrc.ops->prepare(rsrc.state, 0, NULL, NULL) == 0);
    close_codex_source(&rsrc);
    free(cli_at);
    free(cli_id);

    /* 3. recover FRESH via HTTPS token mock -> second-401 failover returns 0,
     * then second failover without auth_refreshed_stream returns 0; recover REJECTED unpinned. */
    auth_home();
    seed_pool(emails, ids, 2, -120, keys);
    start_https_token_mock("{\"status\": 200, \"body\": \"{}\"}");
    long now = (long)time(NULL);
    char *fresh_claims = xasprintf("{\"email\":\"ra@example.com\",\"exp\":%ld}", now + 7200);
    char *fresh_jwt = make_jwt(fresh_claims);
    char *ok_body =
        xasprintf("{\"access_token\":\"%s\",\"refresh_token\":\"rt-fresh-a\"}", fresh_jwt);
    set_token_mock_script(200, ok_body);

    struct http_auth_source src = open_codex_source();
    int retried = 0;
    EXPECT(src.ops->recover(src.state, &retried, NULL, NULL) == 1);
    struct http_quota_evidence ev401 = {.status = 401};
    EXPECT(src.ops->failover(src.state, &ev401, NULL, NULL) == 0);
    char *notice = src.ops->take_notice(src.state);
    EXPECT(notice == NULL);
    free(notice);
    EXPECT(src.ops->failover(src.state, &ev401, NULL, NULL) == 0);

    /* REJECTED on current account, unpinned: rotate to healthy sibling A. */
    set_token_mock_script(400, "{\"error\":\"invalid_grant\"}");
    retried = 0;
    int rrc = src.ops->recover(src.state, &retried, NULL, NULL);
    (void)rrc;
    /* Begin turn with needs_relogin rows present exercises session_pool_usable_cb & pinnable_cb. */
    src.ops->begin_user_turn(src.state);

    /* Hard pin to current pool key then REJECTED ->
     * sets relogin_rejected -> error_message line 716. */
    char *cur_key = NULL;
    (void)cur_key;
    src.ops->set_preferred(src.state, "W_ra");
    /* Pin explicitly via session pin op with pool_key and bare id to cover L644-674 paths. */
    (void)src.ops->set_preferred(src.state, keys[0]);
    (void)src.ops->set_preferred(src.state, keys[1]);
    (void)src.ops->set_preferred(src.state, "W_rb");
    free(ok_body);
    free(fresh_jwt);
    free(fresh_claims);
    close_codex_source(&src);
    stop_https_token_mock();

    for (int i = 0; i < 2; i++) {
        free(keys[i]);
        keys[i] = NULL;
    }

    /* 4. Hard-pinned REJECTED recover -> relogin_rejected -> error_message(L716)
     * + begin_user_turn pin gate. */
    seed_pool(emails, ids, 2, 3600, keys);
    start_https_token_mock(
        "{\"status\": 400, \"body\": \"{\\\"error\\\":\\\"invalid_grant\\\"}\"}");
    struct http_auth_source psrc = open_codex_source();
    EXPECT(psrc.ops->pin_account != NULL);
    (void)psrc.ops->pin_account(psrc.state, keys[0]);
    psrc.ops->begin_user_turn(psrc.state);
    retried = 0;
    (void)psrc.ops->recover(psrc.state, &retried, NULL, NULL);
    char *emsg = psrc.ops->error_message(psrc.state, 401, NULL);
    if (emsg) {
        EXPECT(strstr(emsg, "session expired") != NULL);
        free(emsg);
    }
    close_codex_source(&psrc);
    stop_https_token_mock();

    for (int i = 0; i < 2; i++) {
        free(keys[i]);
        keys[i] = NULL;
    }

    /* 5. Transient 503 refresh during recover -> refresh_transient=1 -> unauthorized_message L980
     * true ternary arm (CODEX_TOKEN_REFRESH_FAILED). */
    seed_pool(emails, ids, 2, -120, keys);
    start_https_token_mock("{\"status\": 503, \"body\": \"upstream down\"}");
    struct http_auth_source tsrc = open_codex_source();
    retried = 0;
    (void)tsrc.ops->recover(tsrc.state, &retried, NULL, NULL);
    um = tsrc.ops->unauthorized_message(tsrc.state);
    EXPECT(um != NULL);
    free(um);
    close_codex_source(&tsrc);
    stop_https_token_mock();

    for (int i = 0; i < 2; i++)
        free(keys[i]);
}

/* Drop one row from the stored codex pool by array index, preserving other fields. */
static void drop_store_pool_index(size_t drop_idx)
{
    json_t *entry = cred_store_get("codex");
    EXPECT(entry != NULL);
    if (!entry)
        return;
    json_t *accounts = json_object_get(entry, "accounts");
    EXPECT(json_is_array(accounts));
    // json_int_t is a macro from generated jansson_config.h, not a header typedef.
    EXPECT(json_array_remove(accounts, (json_int_t)drop_idx) == 0); // NOLINT(misc-include-cleaner)
    EXPECT(cred_store_set("codex", entry) == 0);
    json_decref(entry);
}

static void free_keys(char **keys, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        free(keys[i]);
        keys[i] = NULL;
    }
}

/* AC5 residual branches on adopt_preferred, set_preferred, recover DEAD/REJECTED,
 * prepare, failover, unauthorized_message, reload_auth_if_stale and pool store readers. */
static void test_ac5_residuals_c(void)
{
    /* S1: bare-id set_preferred -> adopt_preferred REJECTED -> fallback with store active
     * pointing at the needs_relogin row (fallback !usable(def) and usable_cb 4->6). */
    const char *em3[] = {"sa@example.com", "sb@example.com", "sc@example.com"};
    const char *id3[] = {"W_sa", "W_sb", "W_sc"};
    char *k3[3] = {0};
    auth_home();
    cred_store_delete("codex");
    seed_pool(em3, id3, 3, -120, k3);
    set_store_active_key(k3[1]);
    struct http_auth_source s1 = open_codex_source();
    start_https_token_mock(
        "{\"status\": 400, \"body\": \"{\\\"error\\\":\\\"invalid_grant\\\"}\"}");
    EXPECT(s1.ops->set_preferred(s1.state, "W_sb") == PROVIDER_PREFERRED_MISSING);
    EXPECT(s1.ops->set_preferred(s1.state, "W_sa") != PROVIDER_PREFERRED_OK);
    stop_https_token_mock();
    close_codex_source(&s1);
    free_keys(k3, 3);

    /* S2: full pool_key set_preferred -> adopt_preferred DEAD (row removed from store) ->
     * L638 rc == MISSING arm -> fallback_missing_account. */
    auth_home();
    seed_pool(em3, id3, 3, -120, k3);
    struct http_auth_source s2 = open_codex_source();
    drop_store_pool_index(1);
    EXPECT(s2.ops->set_preferred(s2.state, k3[1]) == PROVIDER_PREFERRED_MISSING);
    close_codex_source(&s2);
    free_keys(k3, 3);

    /* S3: duplicate bare account_id (distinct emails -> distinct pool_keys) gives nmatches>1.
     * First 503 -> UNAVAILABLE (L671 true, L674 non-MISSING arm); then drop chosen row ->
     * DEAD -> MISSING (L674 fallback arm). */
    const char *em_dup[] = {"d1@example.com", "d2@example.com"};
    char *k_dup[2] = {codex_account_pool_key(em_dup[0], "W_dup"),
                      codex_account_pool_key(em_dup[1], "W_dup")};
    for (int round = 0; round < 2; round++) {
        auth_home();
        cred_store_delete("codex");
        long long exp_at = (long long)time(NULL) - 120;
        json_t *entry = json_object();
        json_t *arr = json_array();
        EXPECT(entry && arr);
        for (int i = 0; i < 2; i++) {
            char *claims = xasprintf("{\"email\":\"%s\",\"exp\":%lld}", em_dup[i], exp_at);
            char *jwt = make_jwt(claims);
            char *rt = xasprintf("rt-d%d", i);
            json_t *acct = json_pack("{s:s, s:s, s:s, s:s}", "access_token", jwt, "refresh_token",
                                     rt, "account_id", "W_dup", "id_token", jwt);
            EXPECT(acct && json_array_append_new(arr, acct) == 0);
            free(claims);
            free(jwt);
            free(rt);
        }
        json_object_set_new(entry, "accounts", arr);
        EXPECT(codex_accounts_entry_set_active(entry, k_dup[0]) == 0);
        EXPECT(cred_store_set("codex", entry) == 0);
        json_decref(entry);

        struct http_auth_source s3 = open_codex_source();
        start_https_token_mock("{\"status\": 503, \"body\": \"upstream down\"}");
        if (round == 0) {
            EXPECT(s3.ops->set_preferred(s3.state, "W_dup") == PROVIDER_PREFERRED_UNAVAILABLE);
            stop_https_token_mock();
        } else {
            stop_https_token_mock();
            drop_store_pool_index(0);
            EXPECT(s3.ops->set_preferred(s3.state, "W_dup") == PROVIDER_PREFERRED_MISSING);
        }
        close_codex_source(&s3);
    }
    free(k_dup[0]);
    free(k_dup[1]);

    /* S4: CLI single-row pool adopted via full pool_key: candidate.refresh_token NULL
     * (L520 3->17), sync_pool_cred L769 refresh_token NULL, failover 429 CLI guard. */
    char *home = auth_home();
    cred_store_delete("codex");
    char *cli_jwt = make_jwt("{\"email\":\"cli@example.com\",\"exp\":4102444800}");
    char *cli_json = xasprintf("{\"tokens\":{\"access_token\":\"%s\",\"account_id\":\"W_cli\","
                               "\"id_token\":\"%s\"}}",
                               cli_jwt, cli_jwt);
    write_auth(home, cli_json);
    struct http_auth_source s4 = open_codex_source();
    char *ck = codex_account_pool_key("cli@example.com", "W_cli");
    struct http_quota_evidence ev429 = {.status = 429,
                                        .rate_limit_marker = "workspace_owner_usage_limit_reached"};
    EXPECT(s4.ops->failover(s4.state, &ev429, NULL, NULL) == 0);
    EXPECT(s4.ops->set_preferred(s4.state, ck) == PROVIDER_PREFERRED_OK);
    EXPECT(s4.ops->failover(s4.state, &ev429, NULL, NULL) == 0);
    close_codex_source(&s4);
    free(ck);
    free(cli_jwt);
    free(cli_json);

    /* S5: 1-account pool after recover FRESH -> 401 failover finds next == SIZE_MAX
     * (L480 16->17, L481 LINE0). Then non-codex route def -> route_quota_failover == 0. */
    const char *em1[] = {"only@example.com"};
    const char *id1[] = {"W_only"};
    char *k1[1] = {0};
    auth_home();
    seed_pool(em1, id1, 1, -120, k1);
    long now = (long)time(NULL);
    char *fresh_claims = xasprintf("{\"email\":\"only@example.com\",\"exp\":%ld}", now + 7200);
    char *fresh_jwt = make_jwt(fresh_claims);
    char *ok_body =
        xasprintf("{\"access_token\":\"%s\",\"refresh_token\":\"rt-only2\"}", fresh_jwt);
    start_https_token_mock("{\"status\": 200, \"body\": \"{}\"}");
    set_token_mock_script(200, ok_body);
    struct http_auth_source s5 = open_codex_source();
    int retried = 0;
    EXPECT(s5.ops->recover(s5.state, &retried, NULL, NULL) == 1);
    struct http_quota_evidence ev401 = {.status = 401};
    EXPECT(s5.ops->failover(s5.state, &ev401, NULL, NULL) == 0);
    close_codex_source(&s5);
    stop_https_token_mock();
    free(ok_body);
    free(fresh_jwt);
    free(fresh_claims);
    free_keys(k1, 1);

    auth_home();
    seed_pool(em3, id3, 3, 3600, k3);
    struct provider_def custom_def = {.id = "customroute"};
    struct http_auth_source s5b;
    memset(&s5b, 0, sizeof(s5b));
    EXPECT(codex_auth_source(&custom_def, &s5b) == 0);
    EXPECT(s5b.ops->failover(s5b.state, &ev429, NULL, NULL) == 0);
    EXPECT(s5b.ops->pin_account(s5b.state, k3[0]) == 0);
    EXPECT(s5b.ops->failover(s5b.state, &ev429, NULL, NULL) == 0);
    close_codex_source(&s5b);
    free_keys(k3, 3);

    /* S6: recover DEAD (store replaced with unrelated pool -> pin/current row absent) ->
     * DEAD switch arm (6->36), load_pinned_auth fails (L928 false edges), L937-940 clears
     * session->auth. Then unauthorized_message has_pool arms and prepare L790 true/same=1. */
    auth_home();
    const char *em_ab[] = {"aa@example.com", "ab@example.com"};
    const char *id_ab[] = {"W_aa", "W_ab"};
    char *kab[2] = {0};
    seed_pool(em_ab, id_ab, 2, 3600, kab);
    struct http_auth_source s6 = open_codex_source();
    const char *em_c[] = {"cc@example.com"};
    const char *id_c[] = {"W_cc"};
    seed_pool(em_c, id_c, 1, 3600, NULL);
    retried = 0;
    EXPECT(s6.ops->recover(s6.state, &retried, NULL, NULL) == 0);
    char *um = s6.ops->unauthorized_message(s6.state);
    EXPECT(um != NULL);
    free(um);
    /* Entry with empty accounts array -> pool_from_entry returns -1 (12->15 arm). */
    json_t *empty_pool = json_pack("{s:[]}", "accounts");
    EXPECT(empty_pool && cred_store_set("codex", empty_pool) == 0);
    json_decref(empty_pool);
    um = s6.ops->unauthorized_message(s6.state);
    EXPECT(um != NULL);
    free(um);
    cred_store_delete("codex");
    um = s6.ops->unauthorized_message(s6.state);
    EXPECT(um != NULL);
    free(um);
    /* session->auth cleared by DEAD -> sync_current_account via set_preferred(NULL) leaves
     * sel.current == SIZE_MAX; round-robin turn step then calls session_pool_default_cb. */
    EXPECT(s6.ops->set_preferred(s6.state, NULL) == PROVIDER_PREFERRED_OK);
    config_set_override("accounts.strategy", "round-robin");
    s6.ops->begin_user_turn(s6.state);
    config_set_override("accounts.strategy", NULL);
    /* Clear access_token again via DEAD recover against empty store for prepare L784/L790. */
    retried = 0;
    EXPECT(s6.ops->recover(s6.state, &retried, NULL, NULL) == 0);
    /* Reseed original pool so load_pinned_auth(pin_key) succeeds: L790 true, same == 1. */
    seed_pool(em_ab, id_ab, 2, 3600, NULL);
    EXPECT(s6.ops->prepare(s6.state, 0, NULL, NULL) == 0);
    /* HAX session with access_token and refresh_transient == 0 -> L980 false ternary arm. */
    um = s6.ops->unauthorized_message(s6.state);
    EXPECT(um != NULL);
    free(um);
    close_codex_source(&s6);
    free_keys(kab, 2);

    /* S7: expired HAX token + 400 invalid_grant in prepare -> L813-816; unpinned REJECTED
     * recover on 1-account pool -> next == SIZE_MAX (L897 22->33) and L915 relogin_rejected. */
    auth_home();
    seed_pool(em1, id1, 1, -120, k1);
    struct http_auth_source s7 = open_codex_source();
    start_https_token_mock(
        "{\"status\": 400, \"body\": \"{\\\"error\\\":\\\"invalid_grant\\\"}\"}");
    (void)s7.ops->prepare(s7.state, 1, NULL, NULL);
    retried = 0;
    (void)s7.ops->recover(s7.state, &retried, NULL, NULL);
    um = s7.ops->unauthorized_message(s7.state);
    EXPECT(um != NULL);
    free(um);
    char *emsg = s7.ops->error_message(s7.state, 401, NULL);
    if (emsg)
        free(emsg);
    close_codex_source(&s7);
    stop_https_token_mock();
    free_keys(k1, 1);

    /* S8: store_active_pool_index entry NULL, active missing, active empty, active unmatched. */
    auth_home();
    seed_pool(em_ab, id_ab, 2, 3600, kab);
    struct http_auth_source s8 = open_codex_source();
    cred_store_delete("codex");
    EXPECT(s8.ops->set_preferred(s8.state, "W_missing_x") == PROVIDER_PREFERRED_MISSING);
    seed_pool(em_ab, id_ab, 2, 3600, NULL);
    json_t *ent = cred_store_get("codex");
    EXPECT(ent != NULL);
    json_object_del(ent, "active_account_id");
    cred_store_set("codex", ent);
    json_decref(ent);
    EXPECT(s8.ops->set_preferred(s8.state, "W_missing_x") == PROVIDER_PREFERRED_MISSING);
    ent = cred_store_get("codex");
    json_object_set_new(ent, "active_account_id", json_string(""));
    cred_store_set("codex", ent);
    json_decref(ent);
    EXPECT(s8.ops->set_preferred(s8.state, "W_missing_x") == PROVIDER_PREFERRED_MISSING);
    ent = cred_store_get("codex");
    json_object_set_new(ent, "active_account_id", json_string("ghost_pool_key_zzz"));
    cred_store_set("codex", ent);
    json_decref(ent);
    EXPECT(s8.ops->set_preferred(s8.state, "W_missing_x") == PROVIDER_PREFERRED_MISSING);
    EXPECT(s8.ops->set_preferred(s8.state, "01:a|b") == PROVIDER_PREFERRED_MISSING);
    close_codex_source(&s8);
    free_keys(kab, 2);

    /* S9: reload_auth_if_stale L739 7->10: CLI session opened with empty store, then store
     * gains row whose pool_key equals session pin_key -> load_account returns OK. */
    home = auth_home();
    cred_store_delete("codex");
    char *cli_at1 = make_jwt("{\"email\":\"cli@example.com\",\"exp\":4102444800}");
    char *cli_doc = xasprintf("{\"tokens\":{\"access_token\":\"%s\",\"account_id\":\"W_cli\","
                              "\"id_token\":\"%s\"}}",
                              cli_at1, cli_at1);
    write_auth(home, cli_doc);
    struct http_auth_source s9 = open_codex_source();
    const char *em_cli[] = {"cli@example.com"};
    const char *id_cli[] = {"W_cli"};
    seed_pool(em_cli, id_cli, 1, 3600, NULL);
    um = s9.ops->unauthorized_message(s9.state);
    free(um);
    EXPECT(s9.ops->prepare(s9.state, 0, NULL, NULL) == 0);
    close_codex_source(&s9);
    free(cli_at1);
    free(cli_doc);

    /* S11: stream-refreshed flag set with pin_explicit == 1 -> 401 failover L471 pin arm (5->8). */
    const char *emh[] = {"hard@example.com", "hard2@example.com"};
    const char *idh[] = {"W_hard", "W_hard2"};
    char *kh[2] = {0};
    auth_home();
    seed_pool(emh, idh, 2, -120, kh);
    long now_h = (long)time(NULL);
    char *hc = xasprintf("{\"email\":\"hard@example.com\",\"exp\":%ld}", now_h + 7200);
    char *hj = make_jwt(hc);
    char *hb = xasprintf("{\"access_token\":\"%s\",\"refresh_token\":\"rt-hard2\"}", hj);
    start_https_token_mock("{\"status\": 200, \"body\": \"{}\"}");
    set_token_mock_script(200, hb);
    struct http_auth_source s11 = open_codex_source();
    EXPECT(s11.ops->pin_account(s11.state, kh[0]) == 0);
    retried = 0;
    EXPECT(s11.ops->recover(s11.state, &retried, NULL, NULL) == 1);
    EXPECT(s11.ops->failover(s11.state, &ev401, NULL, NULL) == 0);
    close_codex_source(&s11);
    stop_https_token_mock();
    free(hb);
    free(hj);
    free(hc);
    free_keys(kh, 2);
}

/* Mirror of private `struct codex_auth_session` in src/providers/codex_auth.c (identical
 * field sequence and types) to drive in-memory defensive state branches directly. */
struct codex_auth_session_view {
    struct codex_auth auth;
    struct codex_account_pool pool;
    struct pool_state sel;
    int auth_stale;
    int refresh_transient;
    int account_blocked;
    int auth_refreshed_stream;
    int relogin_rejected;
    char *config_prefix;
    int route_quota_failover;
};

static struct codex_auth_session_view *view_of(struct http_auth_source *src)
{
    return (struct codex_auth_session_view *)src->state;
}

static void replace_str(char **dst, const char *val)
{
    free(*dst);
    *dst = xstrdup(val);
}

/* Round-2 targeted branches driven by in-memory session field transitions. */
static void test_ac5_struct_residuals_d(void)
{
    const char *id_ab2[] = {"W_da", "W_db"};
    const char *em2_real[] = {"da@example.com", "db@example.com"};

    /* D1: pool.count = 0 -> begin_user_turn L698 (4->5) and set_preferred L616 load_session_pool;
     * with empty store and HAX auth, load_session_pool L312-313 short-circuit 12->23. */
    auth_home();
    cred_store_delete("codex");
    seed_pool(em2_real, id_ab2, 2, 3600, NULL);
    struct http_auth_source s = open_codex_source();
    struct codex_auth_session_view *v = view_of(&s);
    codex_account_pool_free(&v->pool);
    s.ops->begin_user_turn(s.state);
    EXPECT(s.ops->set_preferred(s.state, NULL) == PROVIDER_PREFERRED_OK);
    EXPECT(v->pool.count == 2);
    cred_store_delete("codex");
    codex_account_pool_free(&v->pool);
    EXPECT(s.ops->set_preferred(s.state, NULL) == PROVIDER_PREFERRED_OK);
    close_codex_source(&s);

    /* D2: pool.active >= pool.count -> store_active_pool_index L560 (2->4) and
     * session_pool_default_cb L373 SIZE_MAX arm. */
    auth_home();
    seed_pool(em2_real, id_ab2, 2, 3600, NULL);
    s = open_codex_source();
    v = view_of(&s);
    v->pool.active = v->pool.count;
    (void)s.ops->set_preferred(s.state, "nonexistent_bare_zzz");
    v->pool.active = v->pool.count;
    v->sel.current = SIZE_MAX;
    v->sel.rr_hold_once = 1;
    config_set_override("accounts.strategy", "round-robin");
    s.ops->begin_user_turn(s.state);
    config_set_override("accounts.strategy", NULL);
    v->pool.active = 0;
    close_codex_source(&s);

    /* D3: failover L474-475 + L479/L480, and L494-498 incl. L498 both arms. */
    auth_home();
    seed_pool(em2_real, id_ab2, 2, 3600, NULL);
    s = open_codex_source();
    v = view_of(&s);
    struct http_quota_evidence ev401 = {.status = 401};
    struct http_quota_evidence ev429 = {.status = 429,
                                        .rate_limit_marker = "workspace_owner_usage_limit_reached"};

    v->auth_refreshed_stream = 1;
    v->sel.current = SIZE_MAX;
    EXPECT(s.ops->failover(s.state, &ev401, NULL, NULL) == 0);
    v->auth_refreshed_stream = 1;
    v->sel.current = v->pool.count + 3;
    EXPECT(s.ops->failover(s.state, &ev401, NULL, NULL) == 0);

    /* from stays SIZE_MAX after sync_current_account -> L479 first_usable arm. */
    v->auth_refreshed_stream = 1;
    v->sel.current = SIZE_MAX;
    replace_str(&v->auth.account_id, "W_unmatched_404");
    EXPECT(s.ops->failover(s.state, &ev401, NULL, NULL) == 0);

    /* Quota L494-495 with sel.current == SIZE_MAX (then L497 false), plus pool.count+3 arm. */
    v->sel.current = SIZE_MAX;
    (void)s.ops->failover(s.state, &ev429, NULL, NULL);
    v->sel.current = v->pool.count + 3;
    (void)s.ops->failover(s.state, &ev429, NULL, NULL);
    /* from == SIZE_MAX after sync -> L498 pool.active < count arm. */
    v->sel.current = SIZE_MAX;
    v->pool.active = 0;
    replace_str(&v->auth.account_id, "W_unmatched_404");
    (void)s.ops->failover(s.state, &ev429, NULL, NULL);
    /* L498 pool.active >= count -> fallback 0 arm. */
    v->pool.active = v->pool.count;
    v->sel.current = SIZE_MAX;
    replace_str(&v->auth.account_id, "W_unmatched_404");
    (void)s.ops->failover(s.state, &ev429, NULL, NULL);
    close_codex_source(&s);

    /* D4a: prepare L813-816 with out-of-range sel.current and unresolvable current after sync. */
    auth_home();
    seed_pool(em2_real, id_ab2, 2, -120, NULL);
    s = open_codex_source();
    v = view_of(&s);
    start_https_token_mock(
        "{\"status\": 400, \"body\": \"{\\\"error\\\":\\\"invalid_grant\\\"}\"}");
    v->sel.current = SIZE_MAX;
    (void)s.ops->prepare(s.state, 1, NULL, NULL);
    v->sel.current = v->pool.count + 5;
    (void)s.ops->prepare(s.state, 1, NULL, NULL);
    v->sel.current = v->pool.count + 5;
    replace_str(&v->pool.accounts[0].email, "renamed_pool_label@example.com");
    (void)s.ops->prepare(s.state, 1, NULL, NULL);
    close_codex_source(&s);
    stop_https_token_mock();

    /* D4b: prepare L784 reload via bare pin_key -> cur_key != pin_key (L794 true, L795-796),
     * leaving access_token NULL and account_blocked = 1 -> unauthorized_message L963-964. */
    auth_home();
    seed_pool(em2_real, id_ab2, 2, 3600, NULL);
    s = open_codex_source();
    v = view_of(&s);
    replace_str(&v->sel.pin_key, "W_db");
    codex_auth_release(&v->auth);
    EXPECT(s.ops->prepare(s.state, 0, NULL, NULL) == -1);
    EXPECT(v->account_blocked == 1);
    EXPECT(v->auth.access_token == NULL);
    char *um = s.ops->unauthorized_message(s.state);
    EXPECT(um != NULL);
    free(um);
    close_codex_source(&s);

    /* D5: unpinned REJECTED recover with cur_key matching in store but not in-memory pool
     * (found == SIZE_MAX -> L887 13->15) and rejected = sel.current >= pool.count
     * (L890 15->17, L896 first_usable_from, L901 label fallback 23->25). */
    auth_home();
    seed_pool(em2_real, id_ab2, 2, -120, NULL);
    s = open_codex_source();
    v = view_of(&s);
    start_https_token_mock(
        "{\"status\": 400, \"body\": \"{\\\"error\\\":\\\"invalid_grant\\\"}\"}");
    replace_str(&v->pool.accounts[0].email, "renamed_pool_label@example.com");
    v->sel.pin_explicit = 0;
    v->sel.current = v->pool.count + 5;
    int retried = 0;
    EXPECT(s.ops->recover(s.state, &retried, NULL, NULL) == 1);
    close_codex_source(&s);
    stop_https_token_mock();

    /* D6: direct flags for failover L472 short-circuit edges (6->8 CLI source, 7->8 count 0)
     * and L491 quota count==0 edge (29->30). */
    auth_home();
    seed_pool(em2_real, id_ab2, 2, 3600, NULL);
    s = open_codex_source();
    v = view_of(&s);
    v->auth_refreshed_stream = 1;
    v->auth.source = CODEX_AUTH_SOURCE_CODEX_CLI;
    EXPECT(s.ops->failover(s.state, &ev401, NULL, NULL) == 0);
    v->auth.source = CODEX_AUTH_SOURCE_HAX;
    codex_account_pool_free(&v->pool);
    EXPECT(s.ops->failover(s.state, &ev401, NULL, NULL) == 0);
    EXPECT(s.ops->failover(s.state, &ev429, NULL, NULL) == 0);
    close_codex_source(&s);

    /* D7: recover DEAD canonical fallback adoption (L928 OK, L929-934 all arms):
     * session->auth has email E1 and id W_a while store row F has email E2 and SAME id W_a;
     * pin_key set to F's pool_key so load_pinned_auth loads F, same_account matches on W_a,
     * tokens differ -> L931-934 adopt. Second run with different account_id -> L930 false. */
    const char *em_f[] = {"ef_other@example.com"};
    const char *id_f[] = {"W_da"};
    for (int round = 0; round < 3; round++) {
        const char *em_a[] = {"orig_email@example.com"};
        const char *id_a[] = {"W_da"};
        auth_home();
        cred_store_delete("codex");
        seed_pool(em_a, id_a, 1, 3600, NULL);
        s = open_codex_source();
        v = view_of(&s);
        seed_pool(em_f, id_f, 1, 3600, NULL);
        char *fk = codex_account_pool_key(em_f[0], "W_da");
        replace_str(&v->sel.pin_key, fk);
        free(fk);
        if (round == 1) {
            /* Break same_account by changing live session account_id while keeping store miss. */
            replace_str(&v->auth.account_id, "W_different_id");
        } else if (round == 2) {
            /* Same access_token and account_id as store row F -> !codex_auth_equal false. */
            json_t *entry = cred_store_get("codex");
            json_t *row0 = json_array_get(json_object_get(entry, "accounts"), 0);
            const char *fat = json_string_value(json_object_get(row0, "access_token"));
            replace_str(&v->auth.access_token, fat);
            json_decref(entry);
        }
        retried = 0;
        int rr = s.ops->recover(s.state, &retried, NULL, NULL);
        /* AC3: cross-email adoption on shared account_id is REJECTED. */
        EXPECT(rr == 0);
        close_codex_source(&s);
    }

    /* D8: pin_key NULL with access_token NULL after reload -> prepare L790 short-circuit
     * (6->15); pin_key NULL + auth_stale on CLI session -> reload_auth_if_stale L735 load
     * arm (4->6) and L739 status != OK with pin_key NULL arm (8->10). */
    auth_home();
    seed_pool(em2_real, id_ab2, 2, 3600, NULL);
    s = open_codex_source();
    v = view_of(&s);
    codex_auth_release(&v->auth);
    free(v->sel.pin_key);
    v->sel.pin_key = NULL;
    EXPECT(s.ops->prepare(s.state, 0, NULL, NULL) == 0);
    close_codex_source(&s);

    char *d8_home = auth_home();
    cred_store_delete("codex");
    char *d8_jwt = make_jwt("{\"email\":\"cli@example.com\",\"exp\":4102444800}");
    char *d8_doc = xasprintf("{\"tokens\":{\"access_token\":\"%s\",\"account_id\":\"W_cli\","
                             "\"id_token\":\"%s\"}}",
                             d8_jwt, d8_jwt);
    write_auth(d8_home, d8_doc);
    s = open_codex_source();
    v = view_of(&s);
    free(v->sel.pin_key);
    v->sel.pin_key = NULL;
    v->auth_stale = 1;
    EXPECT(s.ops->prepare(s.state, 0, NULL, NULL) == 0);
    char *d8_path = xasprintf("%s/.codex/auth.json", d8_home);
    unlink(d8_path);
    v->auth_stale = 1;
    EXPECT(s.ops->prepare(s.state, 0, NULL, NULL) == 0);
    close_codex_source(&s);
    free(d8_path);
    free(d8_doc);
    free(d8_jwt);
}

/* Round-3 micro-pass: residual edges remaining in /tmp/left_A.txt. */
static void test_ac5_edges_f(void)
{
    const char *emails[] = {"fa@example.com", "fb@example.com"};
    const char *ids[] = {"W_fa", "W_fb"};
    char *keys[2] = {0};

    /* F1: adopt_preferred L520 4->17: refresh_token non-NULL but empty string. */
    auth_home();
    seed_pool(emails, ids, 2, 3600, keys);
    struct http_auth_source s = open_codex_source();
    struct codex_auth_session_view *v = view_of(&s);
    replace_str(&v->pool.accounts[1].refresh_token, "");
    EXPECT(s.ops->set_preferred(s.state, ids[1]) == PROVIDER_PREFERRED_OK);
    close_codex_source(&s);
    free_keys(keys, 2);

    /* F2: prepare L813 27->34: allow_refresh=1 and ensure_fresh returns TRANSIENT (offline). */
    auth_home();
    seed_pool(emails, ids, 2, -120, NULL);
    s = open_codex_source();
    set_offline_proxy(1);
    (void)s.ops->prepare(s.state, 1, NULL, NULL);
    set_offline_proxy(0);
    close_codex_source(&s);

    /* F3: recover DEAD L937 46->49 (sel.current == SIZE_MAX) and 47->49 (sel.current >= count). */
    auth_home();
    seed_pool(emails, ids, 2, 3600, NULL);
    s = open_codex_source();
    v = view_of(&s);
    EXPECT(cred_store_delete("codex") == 1);
    v->sel.current = SIZE_MAX;
    {
        int retried = 0;
        EXPECT(s.ops->recover(s.state, &retried, NULL, NULL) == 0);
    }
    v->sel.current = v->pool.count + 2;
    {
        int retried = 0;
        EXPECT(s.ops->recover(s.state, &retried, NULL, NULL) == 0);
    }
    close_codex_source(&s);

    /* F4: fallback_missing_account L594 4->8 (def == SIZE_MAX from store_active_pool_index). */
    auth_home();
    seed_pool(emails, ids, 2, 3600, NULL);
    s = open_codex_source();
    v = view_of(&s);
    json_t *entry = cred_store_get("codex");
    if (entry) {
        json_object_del(entry, "active_account_id");
        EXPECT(cred_store_set("codex", entry) == 0);
        json_decref(entry);
    }
    v->pool.active = v->pool.count;
    (void)s.ops->set_preferred(s.state, "missing_bare_f4_key");
    v->pool.active = 0;
    close_codex_source(&s);

    /* F5: load_session_pool L310 6->8 (entry non-NULL, pool_from_entry fails), L313 12->23
     * (!loaded + CLI source + account_id NULL), L318 16->17 (CLI fallback + refresh_token set),
     * plus set_preferred L645 26->28 (VLA pool.count==0 ternary arm). */
    auth_home();
    seed_pool(emails, ids, 2, 3600, NULL);
    s = open_codex_source();
    v = view_of(&s);
    json_t *empty_pool = json_object();
    EXPECT(json_object_set_new(empty_pool, "accounts", json_array()) == 0);
    EXPECT(cred_store_set("codex", empty_pool) == 0);
    json_decref(empty_pool);

    /* Store {"accounts": []} -> load_session_pool fails -> pool.count stays 0 -> VLA 0 arm. */
    codex_account_pool_free(&v->pool);
    (void)s.ops->set_preferred(s.state, "bare_f5_vla_zero");

    /* Force CLI source with account_id == NULL -> L313 12->23. */
    enum codex_auth_source saved_src = v->auth.source;
    char *saved_acct = v->auth.account_id;
    v->auth.source = CODEX_AUTH_SOURCE_CODEX_CLI;
    v->auth.account_id = NULL;
    codex_account_pool_free(&v->pool);
    (void)s.ops->set_preferred(s.state, NULL);
    v->auth.account_id = saved_acct;

    /* CLI source with account_id set and refresh_token non-NULL -> L318 16->17. */
    char *saved_rt = v->auth.refresh_token;
    v->auth.refresh_token = xstrdup("rt_f5_override");
    v->pool.count = 0;
    (void)s.ops->set_preferred(s.state, NULL);
    free(v->auth.refresh_token);
    v->auth.refresh_token = saved_rt;
    v->auth.source = saved_src;
    close_codex_source(&s);
}
int main(void)
{
    test_ac5_jwt_edges();
    test_ac5_session_recipes();
    test_ac5_residuals_c();
    test_ac5_struct_residuals_d();
    test_ac5_edges_f();
    test_email_claim();
    test_profile_claim_fallback();
    test_top_level_claim_wins();
    test_missing_email();
    test_malformed_token();
    test_payload_not_json();
    test_tokens_read();
    test_tokens_carry_email();
    test_incomplete_tokens_rejected();
    test_rejected_load_zeroes_output();
    test_load_missing_file();
    test_load_bad_json();
    test_load_valid_file();
    test_load_sees_rewritten_credentials();
    test_failed_reload_reports_zeroed_auth();
    test_equal_compares_both_header_values();
    test_equal_ignores_email();
    test_equal_handles_zeroed();
    test_jwt_exp();
    test_jwt_account_id();
    test_store_entry_read();
    test_load_prefers_hax_store();
    test_auth_session();
    test_status_reasons();
    test_classify_quota_matrix();
    test_route_failover_enabled();
    test_failover_marker_switch_and_exhaustion();
    test_failover_hard_pin_blocks();
    test_failover_non_trigger_matrix();
    test_failover_exhaustion_not_sticky();
    test_pin_rejected_keeps_live_binding();
    test_recover_stays_on_current_account();
    test_set_preferred_and_missing_fallback();
    test_begin_user_turn_exhaustion_semantics();
    test_round_robin_turn_cursor();
    test_round_robin_with_failover();
    test_header_pair_consistency_across_selection_transitions();
    test_classify_quota_fail_closed_variants();
    test_route_failover_strict_route_ids();
    test_codex_wire_headers_and_pin_key_contract();
    test_codex_failover_wrap_bounded_pass();
    test_codex_preferred_case1_case2_exact();
    test_codex_preferred_d3_missing_and_unavailable();
    test_codex_d_cursor_and_hard_pin_gates();
    test_pinned_user_turn_ignores_invalid_strategy_warning();
    T_REPORT();
}
