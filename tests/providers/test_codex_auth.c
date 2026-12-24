/* SPDX-License-Identifier: MIT */
#include <jansson.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>

#include "config.h"
#include "cred_store.h"
#include "harness.h"
#include "provider.h"
#include "xalloc.h"
#include "providers/codex_accounts.h"
#include "providers/codex_auth.h"
#include "providers/http_provider.h"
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
int main(void)
{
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
    T_REPORT();
}
