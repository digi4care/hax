/* SPDX-License-Identifier: MIT */
#include <jansson.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

#include "config.h"
#include "diag.h"
#include "effort.h"
#include "harness.h"
#include "provider.h"
#include "store_fixtures.h"
#include "xalloc.h"
#include "providers/codex.h"
#include "providers/http_provider.h"
#include "providers/registry.h"
#include "terminal/interrupt.h"
#include "transport/http.h"

static void test_empty_success_response(void)
{
    char *message = codex_model_catalog_error(200);
    EXPECT_STR_EQ(message, "codex sent an empty or truncated model catalog response");
    free(message);
}

static void test_http_error(void)
{
    char *message = codex_model_catalog_error(503);
    EXPECT_STR_EQ(message, "codex model catalog fetch failed (HTTP 503)");
    free(message);
}

static void test_unreachable(void)
{
    char *message = codex_model_catalog_error(0);
    EXPECT_STR_EQ(message, "could not reach chatgpt.com to list models — check your network");
    free(message);
}

/* Point $HOME at a scratch directory holding a fake codex CLI login, so constructions neither
 * touch a real login nor fail for the lack of one. Returns 0 on success. */
static int setup_scratch_login(void)
{
    char *home = t_tempdir();
    if (!home)
        return -1;

    char path[4096];
    snprintf(path, sizeof(path), "%s/.codex", home);
    if (mkdir(path, 0700) != 0)
        return -1;
    snprintf(path, sizeof(path), "%s/.codex/auth.json", home);
    FILE *auth_file = fopen(path, "w");
    if (!auth_file)
        return -1;
    fputs("{\"tokens\": {\"access_token\": \"t\", \"account_id\": \"a\"}}", auth_file);
    fclose(auth_file);

    setenv("HOME", home, 1);
    /* Keep the developer's own hax credential store out of the auth lookup. */
    unsetenv("XDG_STATE_HOME");
    unsetenv("HAX_MODEL");
    return 0;
}

static void test_display_name_from_own_block(void)
{
    if (setup_scratch_login() != 0)
        T_SKIP("cannot create a scratch codex login");

    struct provider *codex = provider_construct(provider_find("codex"));
    EXPECT(codex != NULL);
    if (codex) {
        EXPECT_STR_EQ(codex->name, "codex");
        /* Costs default to OpenAI-equivalent API rates. */
        EXPECT_STR_EQ(codex->catalog_id, "openai");
        codex->destroy(codex);
    }

    /* The block can rename the catalog identity or opt out of it entirely. */
    config_set_override("providers.codex.catalog_id", "my-rates");
    codex = provider_construct(provider_find("codex"));
    EXPECT(codex != NULL);
    if (codex) {
        EXPECT_STR_EQ(codex->catalog_id, "my-rates");
        codex->destroy(codex);
    }
    config_set_override("providers.codex.catalog_id", "");
    codex = provider_construct(provider_find("codex"));
    EXPECT(codex != NULL);
    if (codex) {
        EXPECT(codex->catalog_id == NULL);
        codex->destroy(codex);
    }
    config_set_override("providers.codex.catalog_id", NULL);

    /* The provider's own block labels the banner; reasoning provenance keeps the stable id. */
    config_set_override("providers.codex.display_name", "Work ChatGPT");
    codex = provider_construct(provider_find("codex"));
    EXPECT(codex != NULL);
    if (codex) {
        EXPECT_STR_EQ(codex->name, "Work ChatGPT");
        EXPECT_STR_EQ(codex->id, "codex");
        codex->destroy(codex);
    }
    config_set_override("providers.codex.display_name", NULL);
}

static int headers_contain(char **headers, const char *needle)
{
    for (char **header = headers; header && *header; header++)
        if (strstr(*header, needle))
            return 1;
    return 0;
}

/* The def wires codex through the generic constructor: its hooks land on the provider, the
 * effort vocabulary replaces the shared ladder, and every request carries the credential and
 * client-identity headers. */
static void test_def_construction_surface(void)
{
    if (setup_scratch_login() != 0)
        T_SKIP("cannot create a scratch codex login");

    /* The def's endpoint-required body members must parse; the pinned endpoint keeps a request
     * capture out of reach, so the shipped literal is validated here. */
    const struct provider_def *def = provider_find("codex");
    json_t *def_extra_body = def->extra_body ? json_loads(def->extra_body, 0, NULL) : NULL;
    EXPECT(json_is_object(json_object_get(def_extra_body, "text")));
    json_decref(def_extra_body);

    struct provider *codex = provider_construct(def);
    EXPECT(codex != NULL);
    if (!codex)
        return;

    EXPECT(codex->list_models == codex_list_models);
    EXPECT(codex->probe_model == codex_probe_model);
    EXPECT(codex->query_usage == codex_query_usage);

    /* The shared ladder is the pre-metadata offer; the codex catalog narrows it per model. */
    const char *const *efforts = NULL;
    EXPECT(codex->list_efforts(codex, &efforts) == EFFORT_LADDER_N);
    EXPECT(efforts == EFFORT_LADDER);

    char **metadata_headers = http_provider_metadata_headers(codex);
    EXPECT(headers_contain(metadata_headers, "Authorization: Bearer t"));
    EXPECT(headers_contain(metadata_headers, "chatgpt-account-id: a"));
    EXPECT(headers_contain(metadata_headers, "originator: codex_cli_rs"));
    EXPECT(headers_contain(metadata_headers, "Accept: application/json"));
    string_array_free(metadata_headers);

    /* Session behavior itself is covered in providers/codex_auth; here only the wiring. */
    EXPECT(http_provider_auth(codex)->ops != NULL);

    codex->destroy(codex);

    /* Credentials come from the auth source, so a static key must warn, not silently vanish. */
    EXPECT(config_load("{\"providers\": {\"codex\": {\"api_key\": \"sk-unused\"}}}") == 0);
    unsigned long diagnostics_before = hax_diag_sequence();
    codex = provider_construct(provider_find("codex"));
    EXPECT(hax_diag_sequence() == diagnostics_before + 1);
    EXPECT(codex != NULL);
    if (codex)
        codex->destroy(codex);
    EXPECT(config_load(NULL) == 0);
}

static void write_scratch_auth(const char *contents)
{
    char *home = getenv("HOME");
    char path[4096];
    snprintf(path, sizeof(path), "%s/.codex/auth.json", home);
    FILE *f = fopen(path, "w");
    EXPECT(f != NULL);
    if (f) {
        fputs(contents, f);
        fclose(f);
    }
}

static void remove_scratch_auth(void)
{
    char *home = getenv("HOME");
    char path[4096];
    snprintf(path, sizeof(path), "%s/.codex/auth.json", home);
    unlink(path);
}

/* Send SIGUSR1 bursts from another thread: lands inside busy_begin..busy_end without any
 * forked process or sleep over 0.05s. */
static void *sigusr1_poker(void *arg)
{
    atomic_int *stop = arg;
    struct timespec pause = {0, 1000000L};
    while (!atomic_load(stop)) {
        kill(getpid(), SIGUSR1);
        nanosleep(&pause, NULL);
    }
    return NULL;
}

static int prepare_pause_calls;

static int prepare_pause_and_fail(void *auth, int allow_refresh, http_tick_cb tick, void *tick_user)
{
    (void)auth;
    (void)allow_refresh;
    (void)tick;
    (void)tick_user;
    prepare_pause_calls++;
    kill(getpid(), SIGUSR1);
    return -1;
}

static int prepare_plain_fail(void *auth, int allow_refresh, http_tick_cb tick, void *tick_user)
{
    (void)auth;
    (void)allow_refresh;
    (void)tick;
    (void)tick_user;
    return -1;
}

static void test_query_usage_mocked_paths(void)
{
    if (setup_scratch_login() != 0)
        T_SKIP("cannot create a scratch codex login");
    char *state_dir = t_tempdir();
    setenv("XDG_STATE_HOME", state_dir, 1);
    interrupt_install_request_signal_handlers();
    start_https_token_mock("{\"status\":200,\"body\":\"{}\"}");

    /* Email NULL (no id_token): L183 33->36; rate_limit object: L186 -> L187-188. */
    write_scratch_auth("{\"tokens\":{\"access_token\":\"t\",\"account_id\":\"a\"}}");
    set_token_mock_script(200, "{\"plan_type\":\"plus\",\"rate_limit\":{\"primary_window\":"
                               "{\"used_percent\":12.5,\"reset_at\":1700000000,"
                               "\"limit_window_seconds\":3600},\"secondary_window\":"
                               "{\"used_percent\":3,\"reset_at\":1700003600,"
                               "\"limit_window_seconds\":86400}}}");
    struct provider *codex = provider_construct(provider_find("codex"));
    EXPECT(codex != NULL);
    if (codex) {
        EXPECT(codex_query_usage(codex) == 0);
        codex->destroy(codex);
    }

    /* Email present non-empty (covers 33->34->35 label choice alongside 33->36). */
    write_scratch_auth("{\"tokens\":{\"access_token\":\"t\",\"account_id\":\"a\","
                       "\"id_token\":\"h.eyJlbWFpbCI6InVAZS5jb20ifQ.s\"}}");
    set_token_mock_script(200, "{\"plan_type\":\"pro\"}");
    codex = provider_construct(provider_find("codex"));
    if (codex) {
        /* rate_limit missing: L186 38->45 -> L190 no-windows note. */
        EXPECT(codex_query_usage(codex) == 0);
        codex->destroy(codex);
    }

    /* rate_limit JSON null: L186 json_is_null true -> L190 else branch. */
    set_token_mock_script(200, "{\"plan_type\":\"pro\",\"rate_limit\":null}");
    codex = provider_construct(provider_find("codex"));
    if (codex) {
        EXPECT(codex_query_usage(codex) == 0);
        codex->destroy(codex);
    }

    /* Invalid JSON: L171 25->26 -> L172-173. */
    set_token_mock_script(200, "not-json");
    codex = provider_construct(provider_find("codex"));
    if (codex) {
        EXPECT(codex_query_usage(codex) == -1);
        codex->destroy(codex);
    }

    /* Non-401 HTTP failure: L156 17->18, L157 18->22 -> L162 generic error. */
    set_token_mock_script(503, "upstream down");
    codex = provider_construct(provider_find("codex"));
    if (codex) {
        EXPECT(codex_query_usage(codex) == -1);
        codex->destroy(codex);
    }

    /* Prepare failure without cancel: clear live tokens via reload after deleting login. */
    set_token_mock_script(200, "{}");
    write_scratch_auth("{\"tokens\":{\"access_token\":\"t\",\"account_id\":\"a\"}}");
    codex = provider_construct(provider_find("codex"));
    EXPECT(codex != NULL);
    if (codex) {
        remove_scratch_auth();
        codex_provider_reload_auth(codex);
        interrupt_clear_requests();
        EXPECT(codex_query_usage(codex) == -1);
        codex->destroy(codex);
    }

    /* Prepare failure WITH pause latched synchronously inside prepare: busy_begin at L138 clears
     * requests first, so only a latch set during prepare survives to busy_end (L140 7->11). */
    write_scratch_auth("{\"tokens\":{\"access_token\":\"t\",\"account_id\":\"a\"}}");
    codex = provider_construct(provider_find("codex"));
    EXPECT(codex != NULL);
    if (codex) {
        struct http_auth_source *mut_auth = (struct http_auth_source *)http_provider_auth(codex);
        const struct http_auth_ops *saved_ops = mut_auth->ops;
        struct http_auth_ops pause_ops = *saved_ops;
        pause_ops.prepare = prepare_pause_and_fail;
        interrupt_install_request_signal_handlers();
        interrupt_clear_requests();
        mut_auth->ops = &pause_ops;
        int rc = codex_query_usage(codex);
        mut_auth->ops = saved_ops;
        interrupt_clear_requests();
        EXPECT(rc == -1);
        EXPECT(prepare_pause_calls == 1);
        codex->destroy(codex);
    }

    /* Prepare failure WITHOUT pause latched: busy_end returns 0 -> L140 false arm (7->11). */
    write_scratch_auth("{\"tokens\":{\"access_token\":\"t\",\"account_id\":\"a\"}}");
    codex = provider_construct(provider_find("codex"));
    EXPECT(codex != NULL);
    if (codex) {
        struct http_auth_source *mut_auth = (struct http_auth_source *)http_provider_auth(codex);
        const struct http_auth_ops *saved_ops = mut_auth->ops;
        struct http_auth_ops plain_ops = *saved_ops;
        plain_ops.prepare = prepare_plain_fail;
        interrupt_clear_requests();
        mut_auth->ops = &plain_ops;
        int rc = codex_query_usage(codex);
        mut_auth->ops = saved_ops;
        interrupt_clear_requests();
        EXPECT(rc == -1);
        codex->destroy(codex);
    }

    /* Cancel mid-GET: L152 cancelled true -> L153-154 return -1. */
    write_scratch_auth("{\"tokens\":{\"access_token\":\"t\",\"account_id\":\"a\"}}");
    set_token_mock_script_json(
        "{\"status\":200,\"delay\":0.08,\"body\":\"{\\\"plan_type\\\":\\\"plus\\\"}\"}");
    codex = provider_construct(provider_find("codex"));
    if (codex) {
        interrupt_clear_requests();
        atomic_int stop = 0;
        pthread_t th;
        EXPECT(pthread_create(&th, NULL, sigusr1_poker, &stop) == 0);
        int rc = codex_query_usage(codex);
        atomic_store(&stop, 1);
        pthread_join(th, NULL);
        interrupt_clear_requests();
        EXPECT(rc == -1);
        codex->destroy(codex);
    }

    config_load(NULL);
}

int main(void)
{
    test_empty_success_response();
    test_http_error();
    test_unreachable();
    test_display_name_from_own_block();
    test_def_construction_surface();
    test_query_usage_mocked_paths();
    T_REPORT();
}
