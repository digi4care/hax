/* SPDX-License-Identifier: MIT */
#include <errno.h>
#include <jansson.h>
#include <limits.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include "catalog.h"
#include "config.h"
#include "cred_store.h"
#include "diag.h"
#include "effort.h"
#include "harness.h"
#include "item.h"
#include "loopback.h"
#include "provider.h"
#include "xalloc.h"
#include "providers/account_pool.h"
#include "providers/http_provider.h"
#include "providers/openai_models.h"
#include "providers/provider_config.h"
#include "providers/registry.h"
#include "transport/api_error.h"
#include "transport/http.h"

/* The full ladder is the default offer; no_efforts opts a def out entirely. */
static void test_list_efforts_wiring(void)
{
    struct provider_def with_efforts = {
        .id = "with-efforts",
        .base_url = "http://example.invalid/v1",
    };
    struct provider *provider = http_provider_new(&with_efforts);
    EXPECT(provider != NULL);
    if (provider) {
        EXPECT(provider->list_models != NULL);
        EXPECT(provider->list_efforts != NULL);
        const char *const *efforts = NULL;
        size_t n_efforts = provider->list_efforts(provider, &efforts);
        EXPECT(n_efforts == EFFORT_LADDER_N);
        EXPECT(efforts != NULL && strcmp(efforts[0], "none") == 0);
        EXPECT(strcmp(efforts[n_efforts - 1], "max") == 0);
        provider->destroy(provider);
    }

    struct provider_def without_efforts = {
        .id = "without-efforts",
        .base_url = "http://example.invalid/v1",
        .no_efforts = 1,
    };
    provider = http_provider_new(&without_efforts);
    EXPECT(provider != NULL);
    if (provider) {
        const char *const *efforts = NULL;
        EXPECT(provider->list_efforts(provider, &efforts) == 0);
        provider->destroy(provider);
    }
}

/* On the Messages wire the effort ladder steers adaptive thinking, so only a budget/off pin,
 * configured or shipped in the def, hides it: an unpinned mode upgrades when an effort is
 * chosen. */
static void test_messages_efforts_follow_thinking_mode(void)
{
    struct provider_def def = {
        .id = "x",
        .api = "anthropic-messages",
        .base_url = "http://example.invalid/v1",
    };
    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        /* A pure Messages provider drops "minimal" (no Messages meaning) but keeps "none"
         * (thinking off). */
        const char *const *efforts = NULL;
        EXPECT(provider->list_efforts(provider, &efforts) == EFFORT_LADDER_N - 1);
        EXPECT(efforts != NULL && strcmp(efforts[0], "none") == 0);
        EXPECT(strcmp(efforts[1], "low") == 0);

        EXPECT(config_load("{\"providers\": {\"x\": {\"thinking_mode\": \"budget\"}}}") == 0);
        EXPECT(provider->list_efforts(provider, &efforts) == 0);

        EXPECT(config_load("{\"providers\": {\"x\": {\"thinking_mode\": \"adaptive\"}}}") == 0);
        EXPECT(provider->list_efforts(provider, &efforts) == EFFORT_LADDER_N - 1);
        EXPECT(config_load("{\"providers\": {\"x\": {\"thinking_mode\": \"auto\"}}}") == 0);
        EXPECT(provider->list_efforts(provider, &efforts) == EFFORT_LADDER_N - 1);

        /* A typo is not a pin: requests fall back to the default, so the ladder stays. */
        EXPECT(config_load("{\"providers\": {\"x\": {\"thinking_mode\": \"bugdet\"}}}") == 0);
        EXPECT(provider->list_efforts(provider, &efforts) == EFFORT_LADDER_N - 1);
        EXPECT(config_load(NULL) == 0);
        provider->destroy(provider);
    }

    /* On a mixed provider — a model_apis rule routes some models to another wire — a budget pin
     * affects only the Messages models, so the ladder must survive for the routed ones. */
    EXPECT(config_load("{\"providers\": {\"x\": {\"thinking_mode\": \"budget\","
                       " \"model_apis\": {\"gpt-*\": \"openai-completions\"}}}}") == 0);
    provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        const char *const *efforts = NULL;
        EXPECT(provider->list_efforts(provider, &efforts) == EFFORT_LADDER_N);
        provider->destroy(provider);
    }
    EXPECT(config_load(NULL) == 0);

    /* A def pin means the same as a configured one. */
    struct provider_def pinned = {
        .id = "x",
        .api = "anthropic-messages",
        .base_url = "http://example.invalid/v1",
        .thinking_mode = "budget",
    };
    provider = http_provider_new(&pinned);
    EXPECT(provider != NULL);
    if (provider) {
        const char *const *efforts = NULL;
        EXPECT(provider->list_efforts(provider, &efforts) == 0);
        provider->destroy(provider);
    }
}

static int headers_have_version(char **headers)
{
    for (char **header = headers; header && *header; header++)
        if (strncmp(*header, "anthropic-version:", 18) == 0)
            return 1;
    return 0;
}

/* providers.<id>.api overlays an unpinned def's dialect in either direction — a custom Messages
 * endpoint is declared exactly this way — with the metadata auth scheme following the resolved
 * wire (the version header marks the Messages side). An unsupported value fails construction
 * rather than guessing a protocol. */
static void test_api_override_moves_wire(void)
{
    struct provider_def def = {
        .id = "x",
        .base_url = "http://example.invalid/v1",
    };
    EXPECT(config_load("{\"providers\": {\"x\": {\"api\": \"anthropic-messages\"}}}") == 0);
    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        char **headers = http_provider_metadata_headers(provider);
        EXPECT(headers_have_version(headers));
        string_array_free(headers);
        provider->destroy(provider);
    }

    struct provider_def messages_def = {
        .id = "x",
        .api = "anthropic-messages",
        .base_url = "http://example.invalid/v1",
    };
    EXPECT(config_load("{\"providers\": {\"x\": {\"api\": \"responses\"}}}") == 0);
    provider = http_provider_new(&messages_def);
    EXPECT(provider != NULL);
    if (provider) {
        char **headers = http_provider_metadata_headers(provider);
        EXPECT(!headers_have_version(headers));
        string_array_free(headers);
        provider->destroy(provider);
    }

    EXPECT(config_load("{\"providers\": {\"x\": {\"api\": \"bogus\"}}}") == 0);
    unsigned long diagnostics_before = hax_diag_sequence();
    EXPECT(http_provider_new(&def) == NULL);
    EXPECT(hax_diag_sequence() == diagnostics_before + 1);
    EXPECT(config_load(NULL) == 0);
}

/* The /models dialect and its auth scheme follow metadata_api, not the request wire: a Messages
 * endpoint can front an OpenAI-shaped catalog and vice versa. The version header marks the
 * Anthropic side. */
static void test_metadata_api_override(void)
{
    EXPECT(config_load("{\"providers\": {\"x\": {\"metadata_api\": \"openai\"}}}") == 0);
    struct provider_def messages_def = {
        .id = "x",
        .api = "anthropic-messages",
        .base_url = "http://example.invalid/v1",
    };
    struct provider *provider = http_provider_new(&messages_def);
    EXPECT(provider != NULL);
    if (provider) {
        char **headers = http_provider_metadata_headers(provider);
        EXPECT(!headers_have_version(headers));
        EXPECT(provider->probe_model == openai_probe_model);
        string_array_free(headers);
        provider->destroy(provider);
    }

    EXPECT(config_load("{\"providers\": {\"x\": {\"metadata_api\": \"anthropic\"}}}") == 0);
    struct provider_def chat_def = {
        .id = "x",
        .base_url = "http://example.invalid/v1",
    };
    provider = http_provider_new(&chat_def);
    EXPECT(provider != NULL);
    if (provider) {
        char **headers = http_provider_metadata_headers(provider);
        EXPECT(headers_have_version(headers));
        EXPECT(provider->probe_model != NULL);
        string_array_free(headers);
        provider->destroy(provider);
    }
    EXPECT(config_load(NULL) == 0);
}

static void refine_nothing(const json_t *entry, struct model_info *out)
{
    (void)entry;
    (void)out;
}

/* On the OpenAI side the probe reads the full listing, authenticated like the listing itself, and
 * a parse_model hook refines the model's entry. */
static void test_parse_model_probes_listing(void)
{
    EXPECT(config_load("{\"providers\": {\"x\": {\"api_key\": \"sk-test\"}}}") == 0);
    struct provider_def def = {
        .id = "x",
        .base_url = "http://example.invalid/v1",
        .parse_model = refine_nothing,
    };
    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL && provider->probe_model != NULL);
    if (provider && provider->probe_model) {
        struct model_probe probe = {0};
        EXPECT(provider->probe_model(provider, "m", &probe) == 0);
        EXPECT_STR_EQ(probe.url, "http://example.invalid/v1/models");
        EXPECT(probe.headers && strcmp(probe.headers[0], "Authorization: Bearer sk-test") == 0);
        EXPECT(probe.parse_entry == refine_nothing);
        model_probe_clear(&probe);
        /* Without a model the same request serves the listing alone. */
        EXPECT(provider->probe_model(provider, NULL, &probe) == 0);
        EXPECT_STR_EQ(probe.url, "http://example.invalid/v1/models");
        model_probe_clear(&probe);
    }
    if (provider)
        provider->destroy(provider);

    /* Without parse_model the listing still serves its ids. */
    def.parse_model = NULL;
    provider = http_provider_new(&def);
    EXPECT(provider != NULL && provider->probe_model != NULL);
    if (provider && provider->probe_model) {
        struct model_probe probe = {0};
        EXPECT(provider->probe_model(provider, "m", &probe) == 0);
        EXPECT_STR_EQ(probe.url, "http://example.invalid/v1/models");
        EXPECT(probe.parse_entry == NULL);
        model_probe_clear(&probe);
    }
    if (provider)
        provider->destroy(provider);
    EXPECT(config_load(NULL) == 0);
}

struct error_log {
    int n_errors;
    char message[256];
    enum api_error_kind kind;
};

static int log_error(const struct stream_event *event, void *user)
{
    struct error_log *log = user;
    if (event->kind == EV_PROVIDER_ERROR) {
        log->n_errors++;
        snprintf(log->message, sizeof(log->message), "%s", event->u.error.message);
        log->kind = event->u.error.kind;
    }
    return 0;
}

/* Point the catalog cache tier at a private snapshot naming each model's wire. */
static void write_catalog_fixture(void)
{
    char *dir = t_tempdir();
    setenv("XDG_CACHE_HOME", dir, 1);
    char path[512];
    snprintf(path, sizeof(path), "%s/hax", dir);
    mkdir(path, 0755);
    snprintf(path, sizeof(path), "%s/hax/catalog.json", dir);
    FILE *f = fopen(path, "w");
    if (!f)
        FAIL("fopen %s: %s", path, strerror(errno));
    fputs("{\"zen-test\": {\"npm\": \"@ai-sdk/openai-compatible\", \"models\": {"
          "\"claude-hint\": {\"provider\": {\"npm\": \"@ai-sdk/anthropic\"}},"
          "\"claude-adaptive\": {\"provider\": {\"npm\": \"@ai-sdk/anthropic\"},"
          " \"reasoning_options\": [{\"type\": \"effort\", \"values\": [\"low\", \"high\"]},"
          " {\"type\": \"budget_tokens\"}]},"
          "\"claude-budget\": {\"provider\": {\"npm\": \"@ai-sdk/anthropic\"},"
          " \"reasoning_options\": [{\"type\": \"budget_tokens\"}]},"
          "\"gemini-hint\": {\"provider\": {\"npm\": \"@ai-sdk/google\"}},"
          "\"think-hint\": {\"interleaved\": {\"field\": \"reasoning_content\"}},"
          "\"no-replay\": {\"interleaved\": false}}}}",
          f);
    fclose(f);
}

/* One provider, one endpoint, three wires: model_apis rules and catalog hints pick each
 * request's protocol, path, and auth scheme; unmatched models keep the default wire. */
static void test_model_wire_routing(void)
{
    write_catalog_fixture();
    struct loopback server = {
        .response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
        .n_requests = 9,
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    EXPECT(config_load("{\"providers\": {\"zen\": {\"api_key\": \"sk-test\","
                       " \"model_apis\": {\"claude-rule-*\": \"anthropic-messages\","
                       " \"r-*\": \"openai-responses\"}}},"
                       " \"catalog\": {\"models\": {\"zen-test\": {"
                       " \"cfg-pin\": {\"api\": \"anthropic-messages\"}}}}}") == 0);
    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {
        .id = "zen",
        .api = "catalog",
        .base_url = base_url,
        .catalog_id = "zen-test",
    };
    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (!provider)
        return;

    struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
    struct context context = {.items = items, .n_items = 1, .image_input = 1};
    struct error_log log = {0};
    provider->stream(provider, &context, "claude-rule-1", log_error, &log, NULL, NULL);
    provider->stream(provider, &context, "r-1", log_error, &log, NULL, NULL);
    provider->stream(provider, &context, "claude-hint", log_error, &log, NULL, NULL);
    provider->stream(provider, &context, "plain", log_error, &log, NULL, NULL);
    context.effort = "high";
    provider->stream(provider, &context, "claude-hint", log_error, &log, NULL, NULL);
    context.effort = NULL;
    provider->stream(provider, &context, "cfg-pin", log_error, &log, NULL, NULL);
    context.effort = "minimal";
    provider->stream(provider, &context, "claude-rule-1", log_error, &log, NULL, NULL);
    context.effort = NULL;
    provider->stream(provider, &context, "claude-adaptive", log_error, &log, NULL, NULL);
    context.effort = "high";
    provider->stream(provider, &context, "claude-budget", log_error, &log, NULL, NULL);
    context.effort = NULL;
    loopback_stop(&server);
    EXPECT(atomic_load(&server.served) == 9);

    EXPECT(strncmp(server.requests[0], "POST /messages HTTP", 19) == 0);
    EXPECT(strstr(server.requests[0], "x-api-key: sk-test\r\n") != NULL);
    EXPECT(strstr(server.requests[0], "anthropic-version: 2023-06-01\r\n") != NULL);
    EXPECT(strstr(server.requests[0], "\"max_tokens\"") != NULL);
    /* No effort selected: the compat-safe budget default. */
    EXPECT(strstr(server.requests[0], "\"budget_tokens\"") != NULL);

    EXPECT(strncmp(server.requests[1], "POST /responses HTTP", 20) == 0);
    EXPECT(strstr(server.requests[1], "Authorization: Bearer sk-test\r\n") != NULL);

    EXPECT(strncmp(server.requests[2], "POST /messages HTTP", 19) == 0);

    EXPECT(strncmp(server.requests[3], "POST /chat/completions HTTP", 27) == 0);
    EXPECT(strstr(server.requests[3], "Authorization: Bearer sk-test\r\n") != NULL);

    /* A selected effort upgrades the unconfigured default to adaptive thinking. */
    EXPECT(strncmp(server.requests[4], "POST /messages HTTP", 19) == 0);
    EXPECT(strstr(server.requests[4], "\"adaptive\"") != NULL);
    EXPECT(strstr(server.requests[4], "\"effort\":\"high\"") != NULL);
    EXPECT(strstr(server.requests[4], "\"budget_tokens\"") == NULL);

    /* A catalog.models api pin routes like a snapshot hint. */
    EXPECT(strncmp(server.requests[5], "POST /messages HTTP", 19) == 0);

    /* "minimal" can reach a rule-routed Messages model on a mixed provider; the wire cannot
     * spell it, so the request clamps to the Messages minimum instead. */
    EXPECT(strncmp(server.requests[6], "POST /messages HTTP", 19) == 0);
    EXPECT(strstr(server.requests[6], "\"adaptive\"") != NULL);
    EXPECT(strstr(server.requests[6], "\"effort\":\"low\"") != NULL);
    EXPECT(strstr(server.requests[6], "\"minimal\"") == NULL);

    /* Catalog effort levels select adaptive thinking before any effort is chosen; with none
     * chosen, the model picks its own. */
    EXPECT(strncmp(server.requests[7], "POST /messages HTTP", 19) == 0);
    EXPECT(strstr(server.requests[7], "\"adaptive\"") != NULL);
    EXPECT(strstr(server.requests[7], "\"output_config\"") == NULL);
    EXPECT(strstr(server.requests[7], "\"budget_tokens\"") == NULL);

    /* An effort accepted before the catalog landed does not force adaptive thinking on a
     * model the catalog now marks budget-only. */
    EXPECT(strstr(server.requests[8], "\"budget_tokens\"") != NULL);
    EXPECT(strstr(server.requests[8], "\"adaptive\"") == NULL);
    EXPECT(strstr(server.requests[8], "\"output_config\"") == NULL);

    EXPECT(log.n_errors == 9); /* every canned reply is a 400 */
    provider->destroy(provider);
    EXPECT(config_load(NULL) == 0);
}

/* The def-declared Messages defaults reach the request: prefer-adaptive thinking gives a model
 * (restored). */
/* Mixed-wire gateway with a credential POOL: default wire Chat, model_apis routes a model to
 * Messages. The Messages request must still use x-api-key + anthropic-version, NOT Bearer. */
static void test_model_wire_routing_pool(void)
{
    write_catalog_fixture();
    struct loopback server = {
        .response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
        .n_requests = 1,
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    setenv("ZEN_POOL_KEY", "sk-pool", 1);
    EXPECT(config_load("{\"providers\": {\"zen\": {\"api_key_pool_env\": \"ZEN_POOL_KEY\","
                       " \"model_apis\": {\"claude-rule-*\": \"anthropic-messages\"}}},"
                       " \"catalog\": {\"models\": {\"zen-test\": {}}}}") == 0);
    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {
        .id = "zen",
        .api = "catalog",
        .base_url = base_url,
        .catalog_id = "zen-test",
    };
    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (!provider) {
        loopback_stop(&server);
        unsetenv("ZEN_POOL_KEY");
        EXPECT(config_load(NULL) == 0);
        return;
    }

    struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
    struct context context = {.items = items, .n_items = 1};
    struct error_log log = {0};
    provider->stream(provider, &context, "claude-rule-1", log_error, &log, NULL, NULL);
    loopback_stop(&server);

    EXPECT(strncmp(server.requests[0], "POST /messages HTTP", 19) == 0);
    EXPECT(strstr(server.requests[0], "x-api-key: sk-pool\r\n") != NULL);
    EXPECT(strstr(server.requests[0], "anthropic-version: 2023-06-01\r\n") != NULL);
    EXPECT(strstr(server.requests[0], "Authorization: Bearer") == NULL);

    provider->destroy(provider);
    unsetenv("ZEN_POOL_KEY");
    EXPECT(config_load(NULL) == 0);
}
/* The catalog does not know adaptive (not a compat-safe budget) while a catalogued budget-only
 * ladder still gets budget, and prompt-cache markers come without the def asking for them.
 * Effort "none" has no Messages spelling, so it disables thinking instead of riding
 * output_config. A configured cache=false is the only thing that drops the markers. */
static void test_messages_defaults_follow_def(void)
{
    struct loopback server = {
        .response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
        .n_requests = 4,
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {
        .id = "fp",
        .api = "anthropic-messages",
        .base_url = base_url,
        .thinking_mode = "prefer-adaptive",
        .strict_signatures = 1,
    };
    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (!provider)
        return;

    struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
    struct context context = {.items = items, .n_items = 1, .image_input = 1};
    struct error_log log = {0};
    provider->stream(provider, &context, "claude-x", log_error, &log, NULL, NULL);
    context.effort = "none";
    provider->stream(provider, &context, "claude-x", log_error, &log, NULL, NULL);
    EXPECT(config_load("{\"providers\": {\"fp\": {\"cache\": false}}}") == 0);
    provider->stream(provider, &context, "claude-x", log_error, &log, NULL, NULL);
    context.effort = NULL;
    EXPECT(config_load("{\"catalog\": {\"models\": {\"fp\": {\"claude-budget\": {"
                       "\"reasoning_options\": [{\"type\": \"budget_tokens\"}]}}}}}") == 0);
    provider->stream(provider, &context, "claude-budget", log_error, &log, NULL, NULL);
    loopback_stop(&server);
    EXPECT(atomic_load(&server.served) == 4);

    EXPECT(strstr(server.requests[0], "\"adaptive\"") != NULL);
    EXPECT(strstr(server.requests[0], "\"budget_tokens\"") == NULL);
    EXPECT(strstr(server.requests[0], "\"cache_control\"") != NULL);

    EXPECT(strstr(server.requests[1], "\"thinking\"") == NULL);
    EXPECT(strstr(server.requests[1], "\"output_config\"") == NULL);
    EXPECT(strstr(server.requests[1], "\"cache_control\"") != NULL);

    EXPECT(strstr(server.requests[2], "\"cache_control\"") == NULL);

    EXPECT(strstr(server.requests[3], "\"budget_tokens\"") != NULL);
    EXPECT(strstr(server.requests[3], "\"adaptive\"") == NULL);
    provider->destroy(provider);
    EXPECT(config_load(NULL) == 0);
}

struct fake_auth {
    int logged_out;
    int can_recover;
    int prepared;
    int token_generation;
    int destroyed;
};

static int fake_auth_prepare(void *auth_state, int allow_refresh, http_tick_cb tick,
                             void *tick_user)
{
    (void)allow_refresh;
    (void)tick;
    (void)tick_user;
    struct fake_auth *auth = auth_state;
    auth->prepared++;
    return auth->logged_out ? -1 : 0;
}

static char **fake_auth_headers(const void *auth_state, const char *session_id, int streaming)
{
    const struct fake_auth *auth = auth_state;
    char *bearer = xasprintf("Authorization: Bearer fake-%d", auth->token_generation);
    char *session = xasprintf("x-fake-session: %s", session_id);
    const char *fixed[] = {bearer, session, streaming ? "x-fake-stream: 1" : NULL, NULL};
    char **headers = string_array_concat(fixed, NULL);
    free(bearer);
    free(session);
    return headers;
}

static int fake_auth_recover(void *auth_state, int *retried, http_tick_cb tick, void *tick_user)
{
    (void)tick;
    (void)tick_user;
    struct fake_auth *auth = auth_state;
    if (*retried || !auth->can_recover)
        return 0;
    *retried = 1;
    auth->token_generation++;
    return 1;
}

static char *fake_auth_unauthorized_message(void *auth_state)
{
    struct fake_auth *auth = auth_state;
    return xstrdup(auth->logged_out ? "fake logged out" : "fake token expired");
}

static void fake_auth_destroy(void *auth_state)
{
    ((struct fake_auth *)auth_state)->destroyed++;
}

static const struct http_auth_ops FAKE_AUTH_OPS = {
    .prepare = fake_auth_prepare,
    .headers = fake_auth_headers,
    .recover = fake_auth_recover,
    .unauthorized_message = fake_auth_unauthorized_message,
    .destroy = fake_auth_destroy,
};

/* The state the next fake_auth_source hands out; the def hook takes no test-owned context. */
static struct fake_auth *fake_auth_next;

static int fake_auth_source(const struct provider_def *def, struct http_auth_source *out)
{
    (void)def;
    out->ops = &FAKE_AUTH_OPS;
    out->state = fake_auth_next;
    return 0;
}

/* An auth source replaces the API key: prepare gates the stream, its headers authenticate every
 * attempt, a 401 gets one bounded recovery with rotated credentials, and a terminal 401 reports
 * the source's message. */
static void test_auth_source_stream(void)
{
    struct loopback server = {
        .response = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
        .n_requests = 3,
    };
    server.responses[1] =
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno";
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct fake_auth auth = {.can_recover = 1, .token_generation = 1};
    fake_auth_next = &auth;
    struct provider_def def = {
        .id = "fa",
        .base_url = base_url,
        .auth_source = fake_auth_source,
    };
    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (!provider)
        return;

    struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
    struct context context = {
        .items = items, .n_items = 1, .image_input = 1, .session_id = "conv-a"};
    struct error_log log = {0};
    provider->stream(provider, &context, "m", log_error, &log, NULL, NULL);
    auth.can_recover = 0;
    provider->stream(provider, &context, "m", log_error, &log, NULL, NULL);
    loopback_stop(&server);
    EXPECT(atomic_load(&server.served) == 3);

    EXPECT(strstr(server.requests[0], "Authorization: Bearer fake-1\r\n") != NULL);
    EXPECT(strstr(server.requests[0], "x-fake-stream: 1\r\n") != NULL);
    /* The conversation's id reaches the source through the request facts. */
    EXPECT(strstr(server.requests[0], "x-fake-session: conv-a\r\n") != NULL);
    /* The recovery rotated the token and the retry re-built its headers. */
    EXPECT(strstr(server.requests[1], "Authorization: Bearer fake-2\r\n") != NULL);
    EXPECT(strstr(server.requests[2], "Authorization: Bearer fake-2\r\n") != NULL);

    EXPECT(auth.prepared == 2);
    EXPECT(log.n_errors == 2);
    EXPECT(strstr(log.message, "fake token expired") != NULL);

    provider->destroy(provider);
    EXPECT(auth.destroyed == 1);
}

/* A logged-out source fails the stream before any request, with its own message. */
static void test_auth_source_logged_out(void)
{
    struct fake_auth auth = {.logged_out = 1};
    fake_auth_next = &auth;
    struct provider_def def = {
        .id = "fa",
        .base_url = "http://127.0.0.1:1",
        .auth_source = fake_auth_source,
    };
    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (!provider)
        return;

    struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
    struct context context = {.items = items, .n_items = 1, .image_input = 1};
    struct error_log log = {0};
    EXPECT(provider->stream(provider, &context, "m", log_error, &log, NULL, NULL) == -1);
    EXPECT(auth.prepared == 1);
    EXPECT(log.n_errors == 1);
    EXPECT(strstr(log.message, "fake logged out") != NULL);
    provider->destroy(provider);
}

static void fake_load_defaults(char **default_model, char **default_effort)
{
    *default_model = xstrdup("companion-model");
    *default_effort = xstrdup("high");
}

/* Def-declared body members ride every request under the user's extra_body, and
 * companion-tool defaults land on the provider. */
static void test_def_extra_body_and_defaults(void)
{
    struct loopback server = {
        .response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
        .n_requests = 2,
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {
        .id = "fx",
        .base_url = base_url,
        .extra_body = "{\"text\": {\"verbosity\": \"low\"}}",
        .load_defaults = fake_load_defaults,
    };
    struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
    struct context context = {.items = items, .n_items = 1, .image_input = 1};
    struct error_log log = {0};

    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        EXPECT_STR_EQ(provider->default_model, "companion-model");
        EXPECT_STR_EQ(provider->default_effort, "high");
        provider->stream(provider, &context, "m", log_error, &log, NULL, NULL);
        provider->destroy(provider);
    }

    /* The user's member overrides the def's. */
    EXPECT(config_load("{\"providers\": {\"fx\": {\"extra_body\":"
                       " {\"text\": {\"verbosity\": \"high\"}}}}}") == 0);
    provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        provider->stream(provider, &context, "m", log_error, &log, NULL, NULL);
        provider->destroy(provider);
    }

    loopback_stop(&server);
    EXPECT(atomic_load(&server.served) == 2);
    EXPECT(strstr(server.requests[0], "\"verbosity\":\"low\"") != NULL);
    EXPECT(strstr(server.requests[1], "\"verbosity\":\"high\"") != NULL);
    EXPECT(strstr(server.requests[1], "\"low\"") == NULL);
    EXPECT(config_load(NULL) == 0);
}

/* The def's system message placement reaches the Responses body, and config overrides it. */
static void test_system_message_follows_def(void)
{
    struct loopback server = {
        .response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
        .n_requests = 2,
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {
        .id = "fs",
        .api = "openai-responses",
        .base_url = base_url,
        .system_message = "developer",
    };
    struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
    struct context context = {
        .system_prompt = "sys", .items = items, .n_items = 1, .image_input = 1};
    struct error_log log = {0};

    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        provider->stream(provider, &context, "m", log_error, &log, NULL, NULL);
        provider->destroy(provider);
    }

    EXPECT(config_load("{\"providers\": {\"fs\": {\"system_message\": \"instructions\"}}}") == 0);
    provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        provider->stream(provider, &context, "m", log_error, &log, NULL, NULL);
        provider->destroy(provider);
    }

    loopback_stop(&server);
    EXPECT(atomic_load(&server.served) == 2);
    EXPECT(strstr(server.requests[0], "\"role\":\"developer\"") != NULL);
    EXPECT(strstr(server.requests[0], "\"instructions\"") == NULL);
    EXPECT(strstr(server.requests[1], "\"instructions\":\"sys\"") != NULL);
    EXPECT(strstr(server.requests[1], "\"developer\"") == NULL);
    EXPECT(config_load(NULL) == 0);
}

/* Def-declared headers ride every request with the conversation's id in the session placeholder
 * and as the prompt-cache key; without a conversation the process id stands in; config headers
 * replace same-named defaults. */
static void test_def_extra_headers_follow_conversation(void)
{
    struct loopback server = {
        .response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
        .n_requests = 3,
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {
        .id = "fh",
        .base_url = base_url,
        .send_cache_key = 1,
        .extra_headers = "{\"x-def-session\": \"{session_id}\", \"x-def-client\": \"hax\"}",
    };
    struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
    struct context context = {
        .items = items, .n_items = 1, .image_input = 1, .session_id = "conv-1"};
    struct error_log log = {0};

    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        provider->stream(provider, &context, "m", log_error, &log, NULL, NULL);
        context.session_id = NULL;
        provider->stream(provider, &context, "m", log_error, &log, NULL, NULL);
        provider->destroy(provider);
    }

    EXPECT(config_load("{\"providers\": {\"fh\": {\"extra_headers\":"
                       " {\"X-Def-Client\": \"custom\"}}}}") == 0);
    context.session_id = "conv-1";
    provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        provider->stream(provider, &context, "m", log_error, &log, NULL, NULL);
        provider->destroy(provider);
    }

    loopback_stop(&server);
    EXPECT(atomic_load(&server.served) == 3);

    EXPECT(strstr(server.requests[0], "x-def-session: conv-1\r\n") != NULL);
    EXPECT(strstr(server.requests[0], "x-def-client: hax\r\n") != NULL);
    EXPECT(strstr(server.requests[0], "\"prompt_cache_key\":\"conv-1\"") != NULL);

    char process_header[80];
    snprintf(process_header, sizeof(process_header), "x-def-session: %s\r\n",
             provider_process_session_id());
    EXPECT(strstr(server.requests[1], process_header) != NULL);

    EXPECT(strstr(server.requests[2], "x-def-session: conv-1\r\n") != NULL);
    EXPECT(strstr(server.requests[2], "X-Def-Client: custom\r\n") != NULL);
    EXPECT(strstr(server.requests[2], "x-def-client: hax") == NULL);
    EXPECT(config_load(NULL) == 0);
}

static void stream_one_reasoned_turn(struct provider *provider, char *model, struct error_log *log)
{
    struct item items[] = {
        {.kind = ITEM_USER_MESSAGE, .text = "hello"},
        {.kind = ITEM_REASONING,
         .reasoning_text = "thought",
         .reasoning_field = "reasoning",
         .provider = "zen",
         .model = model},
        {.kind = ITEM_ASSISTANT_MESSAGE, .text = "hi"},
    };
    struct context context = {.items = items, .n_items = 3};
    provider->stream(provider, &context, model, log_error, log, NULL, NULL);
}

/* Replay precedence: a configured setting (even "off"), a catalog hint (a member or off), the def
 * default, then the recorded member. "auto" and "on" ask for the default order. */
static void test_interleaved_reasoning_replay(void)
{
    write_catalog_fixture();
    catalog_shutdown(); /* drop lookups memoized against an earlier fixture */
    struct loopback server = {
        .response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
        .n_requests = 9,
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {
        .id = "zen",
        .base_url = base_url,
        .catalog_id = "zen-test",
    };
    struct error_log log = {0};

    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        stream_one_reasoned_turn(provider, "think-hint", &log);
        stream_one_reasoned_turn(provider, "plain", &log);
        stream_one_reasoned_turn(provider, "no-replay", &log);
        provider->destroy(provider);
    }

    EXPECT(config_load("{\"providers\": {\"zen\": {\"reasoning_roundtrip\": \"reasoning\"}}}") ==
           0);
    provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        stream_one_reasoned_turn(provider, "think-hint", &log);
        provider->destroy(provider);
    }

    EXPECT(config_load("{\"providers\": {\"zen\": {\"reasoning_roundtrip\": \"off\"}}}") == 0);
    provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        stream_one_reasoned_turn(provider, "think-hint", &log);
        provider->destroy(provider);
    }

    EXPECT(config_load("{\"providers\": {\"zen\": {\"reasoning_roundtrip\": \"auto\"}}}") == 0);
    provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        stream_one_reasoned_turn(provider, "think-hint", &log);
        provider->destroy(provider);
    }

    EXPECT(config_load("{\"providers\": {\"zen\": {\"reasoning_roundtrip\": \"on\"}}}") == 0);
    provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        stream_one_reasoned_turn(provider, "plain", &log);
        stream_one_reasoned_turn(provider, "no-replay", &log);
        provider->destroy(provider);
    }

    EXPECT(config_load(NULL) == 0);
    def.reasoning_roundtrip = "reasoning_content";
    provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        stream_one_reasoned_turn(provider, "plain", &log);
        provider->destroy(provider);
    }

    loopback_stop(&server);
    EXPECT(atomic_load(&server.served) == 9);

    EXPECT(strstr(server.requests[0], "\"reasoning_content\":\"thought\"") != NULL);
    EXPECT(strstr(server.requests[1], "\"reasoning\":\"thought\"") != NULL);
    EXPECT(strstr(server.requests[2], "thought") == NULL);
    EXPECT(strstr(server.requests[3], "\"reasoning\":\"thought\"") != NULL);
    EXPECT(strstr(server.requests[4], "thought") == NULL);
    /* "auto" names the default resolution, not a member called "auto". */
    EXPECT(strstr(server.requests[5], "\"reasoning_content\":\"thought\"") != NULL);
    EXPECT(strstr(server.requests[5], "\"auto\"") == NULL);
    EXPECT(strstr(server.requests[6], "\"reasoning\":\"thought\"") != NULL);
    EXPECT(strstr(server.requests[7], "thought") == NULL);
    EXPECT(strstr(server.requests[8], "\"reasoning_content\":\"thought\"") != NULL);

    EXPECT(config_load(NULL) == 0);
}

/* A reasoning-less tool call keeps the member where the def requires it, whether the member comes
 * from a catalog hint or the def, and even when the catalog hints against replay. Otherwise it is
 * required where the catalog names the model's member, under a pinned name if one is configured.
 * providers.<id>.reasoning_required overrides either way. */
static void test_required_reasoning_replay(void)
{
    write_catalog_fixture();
    catalog_shutdown();
    struct loopback server = {
        .response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
        .n_requests = 10,
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {
        .id = "zen",
        .base_url = base_url,
        .catalog_id = "zen-test",
        .reasoning_roundtrip = "reasoning_content",
        .reasoning_required = 1,
    };
    struct provider_def plain_def = {
        .id = "zen",
        .base_url = base_url,
        .catalog_id = "zen-test",
    };
    struct item items[] = {
        {.kind = ITEM_USER_MESSAGE, .text = "hello"},
        {.kind = ITEM_TOOL_CALL, .call_id = "c1", .tool_name = "read", .tool_arguments_json = "{}"},
        {.kind = ITEM_TOOL_RESULT, .call_id = "c1", .output = "x"},
    };
    struct context context = {.items = items, .n_items = 3};
    struct error_log log = {0};
    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        provider->stream(provider, &context, "think-hint", log_error, &log, NULL, NULL);
        provider->stream(provider, &context, "plain", log_error, &log, NULL, NULL);
        provider->stream(provider, &context, "no-replay", log_error, &log, NULL, NULL);
        provider->destroy(provider);
    }

    provider = http_provider_new(&plain_def);
    EXPECT(provider != NULL);
    if (provider) {
        provider->stream(provider, &context, "think-hint", log_error, &log, NULL, NULL);
        provider->stream(provider, &context, "plain", log_error, &log, NULL, NULL);
        provider->stream(provider, &context, "no-replay", log_error, &log, NULL, NULL);
        provider->destroy(provider);
    }

    EXPECT(config_load("{\"providers\": {\"zen\": {\"reasoning_required\": \"off\"}}}") == 0);
    provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        provider->stream(provider, &context, "think-hint", log_error, &log, NULL, NULL);
        provider->destroy(provider);
    }
    provider = http_provider_new(&plain_def);
    EXPECT(provider != NULL);
    if (provider) {
        provider->stream(provider, &context, "think-hint", log_error, &log, NULL, NULL);
        provider->destroy(provider);
    }

    EXPECT(config_load("{\"providers\": {\"zen\": {\"reasoning_required\": \"on\","
                       " \"reasoning_roundtrip\": \"reasoning_content\"}}}") == 0);
    provider = http_provider_new(&plain_def);
    EXPECT(provider != NULL);
    if (provider) {
        provider->stream(provider, &context, "plain", log_error, &log, NULL, NULL);
        provider->destroy(provider);
    }

    EXPECT(config_load("{\"providers\": {\"zen\": {\"reasoning_roundtrip\": \"reasoning\"}}}") ==
           0);
    provider = http_provider_new(&plain_def);
    EXPECT(provider != NULL);
    if (provider) {
        provider->stream(provider, &context, "think-hint", log_error, &log, NULL, NULL);
        provider->destroy(provider);
    }

    EXPECT(config_load(NULL) == 0);

    loopback_stop(&server);
    EXPECT(atomic_load(&server.served) == 10);
    EXPECT(strstr(server.requests[0], "\"reasoning_content\":\"\"") != NULL);
    EXPECT(strstr(server.requests[1], "\"reasoning_content\":\"\"") != NULL);
    EXPECT(strstr(server.requests[2], "\"reasoning_content\":\"\"") != NULL);
    EXPECT(strstr(server.requests[3], "\"reasoning_content\":\"\"") != NULL);
    EXPECT(strstr(server.requests[4], "reasoning_content") == NULL);
    EXPECT(strstr(server.requests[5], "reasoning_content") == NULL);
    EXPECT(strstr(server.requests[6], "reasoning_content") == NULL);
    EXPECT(strstr(server.requests[7], "reasoning_content") == NULL);
    EXPECT(strstr(server.requests[8], "\"reasoning_content\":\"\"") != NULL);
    EXPECT(strstr(server.requests[9], "\"reasoning\":\"\"") != NULL);
    EXPECT(strstr(server.requests[9], "reasoning_content") == NULL);
}

static int construction_warns(const struct provider_def *def, const char *config)
{
    EXPECT(config_load(config) == 0);
    unsigned long diagnostics_before = hax_diag_sequence();
    struct provider *provider = http_provider_new(def);
    EXPECT(provider != NULL);
    if (provider)
        provider->destroy(provider);
    EXPECT(config_load(NULL) == 0);
    return hax_diag_sequence() != diagnostics_before;
}

/* The requirement goes unmet without a field to send, so construction says so: when replay is
 * off, and when nothing names the field a reasoning-less message would need. */
static void test_unmet_reasoning_requirement_warns(void)
{
    struct provider_def def = {.id = "x", .base_url = "http://example.invalid/v1"};
    EXPECT(construction_warns(&def, "{\"providers\": {\"x\": {\"reasoning_required\": true}}}"));
    EXPECT(construction_warns(&def, "{\"providers\": {\"x\": {\"reasoning_required\": true,"
                                    " \"reasoning_roundtrip\": \"off\"}}}"));
    EXPECT(!construction_warns(&def, "{\"providers\": {\"x\": {\"reasoning_required\": true,"
                                     " \"reasoning_roundtrip\": \"reasoning_content\"}}}"));
    EXPECT(!construction_warns(&def, "{\"providers\": {\"x\": {\"reasoning_required\": true,"
                                     " \"catalog_id\": \"deepseek\"}}}"));
    EXPECT(!construction_warns(&def, NULL));
}

/* Runtime-id catalog.models configuration routes wires and reasoning replay even when the
 * provider has no catalog identity to resolve the snapshot under. */
static void test_config_only_routing_without_catalog_id(void)
{
    catalog_shutdown(); /* drop lookups memoized against an earlier fixture */
    struct loopback server = {
        .response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
        .n_requests = 2,
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    EXPECT(config_load("{\"catalog\": {\"models\": {\"zen\": {"
                       " \"claude-pin\": {\"api\": \"anthropic-messages\"},"
                       " \"think-pin\": {\"interleaved\": {\"field\": \"reasoning_content\"}}"
                       "}}}}") == 0);
    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {
        .id = "zen",
        .api = "catalog",
        .base_url = base_url,
    };
    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (!provider)
        return;

    struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
    struct context context = {.items = items, .n_items = 1, .image_input = 1};
    struct error_log log = {0};
    provider->stream(provider, &context, "claude-pin", log_error, &log, NULL, NULL);
    stream_one_reasoned_turn(provider, "think-pin", &log);
    loopback_stop(&server);
    EXPECT(atomic_load(&server.served) == 2);

    EXPECT(strncmp(server.requests[0], "POST /messages HTTP", 19) == 0);
    EXPECT(strncmp(server.requests[1], "POST /chat/completions HTTP", 27) == 0);
    EXPECT(strstr(server.requests[1], "\"reasoning_content\":\"thought\"") != NULL);

    provider->destroy(provider);
    EXPECT(config_load(NULL) == 0);
}

/* api "catalog" with no routing source warns at construction; cost or limit overrides are not a
 * routing source, only a configured api hint is. */
static void test_catalog_routing_warning(void)
{
    struct provider_def def = {
        .id = "zen",
        .api = "catalog",
        .base_url = "http://127.0.0.1:1",
    };

    EXPECT(config_load("{\"catalog\": {\"models\": {\"zen\": {"
                       "\"m\": {\"limit\": {\"context\": 872000}}}}}}") == 0);
    unsigned long diagnostics_before = hax_diag_sequence();
    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    EXPECT(hax_diag_sequence() == diagnostics_before + 1);
    if (provider)
        provider->destroy(provider);

    EXPECT(config_load("{\"catalog\": {\"models\": {\"zen\": {"
                       "\"m\": {\"api\": \"anthropic-messages\"}}}}}") == 0);
    diagnostics_before = hax_diag_sequence();
    provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    EXPECT(hax_diag_sequence() == diagnostics_before);
    if (provider)
        provider->destroy(provider);

    EXPECT(config_load(NULL) == 0);
}

/* A catalog hint naming an unimplemented protocol fails cleanly before any request. */
static void test_unsupported_protocol_reported(void)
{
    struct provider_def def = {
        .id = "zen",
        .api = "catalog",
        .base_url = "http://127.0.0.1:1",
        .catalog_id = "zen-test",
    };
    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (!provider)
        return;

    struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
    struct context context = {.items = items, .n_items = 1, .image_input = 1};
    struct error_log log = {0};
    EXPECT(provider->stream(provider, &context, "gemini-hint", log_error, &log, NULL, NULL) == -1);
    EXPECT(log.n_errors == 1);
    EXPECT(strstr(log.message, "protocol") != NULL);
    provider->destroy(provider);
}

/* Configured overflow wording reaches both the HTTP rejection and the in-band stream error. */
static void test_overflow_phrases_classify_errors(void)
{
    struct loopback server = {
        .responses =
            {
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 37\r\nConnection: close\r\n\r\n"
                "{\"error\":{\"message\":\"input too big\"}}",
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 45\r\n"
                "Connection: close\r\n\r\n"
                "data: {\"error\":{\"message\":\"input too big\"}}\n\n",
            },
        .n_requests = 2,
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    EXPECT(config_load("{\"providers\": {\"x\": {\"overflow_phrases\": [\"Input Too Big\"]}}}") ==
           0);
    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {.id = "x", .base_url = base_url};
    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
        struct context context = {.items = items, .n_items = 1};
        for (int i = 0; i < 2; i++) {
            struct error_log log = {0};
            provider->stream(provider, &context, "m", log_error, &log, NULL, NULL);
            EXPECT(log.n_errors == 1);
            EXPECT(log.kind == API_ERROR_CONTEXT_OVERFLOW);
        }
        provider->destroy(provider);
    }
    loopback_stop(&server);
    EXPECT(config_load(NULL) == 0);
}

/* `body` as a 200 event stream. */
static char *sse_reply(const char *body)
{
    return xasprintf("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                     "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                     strlen(body), body);
}

/* A Messages stream that stops at max_tokens after `output_tokens` of reply. */
static char *max_tokens_reply(int output_tokens)
{
    char *body =
        xasprintf("data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,"
                  "\"output_tokens\":0}}}\n\n"
                  "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"},"
                  "\"usage\":{\"output_tokens\":%d}}\n\n"
                  "data: {\"type\":\"message_stop\"}\n\n",
                  output_tokens);
    char *reply = sse_reply(body);
    free(body);
    return reply;
}

/* A Chat stream that stops at length after `output_tokens` of reply. */
static char *length_reply(int output_tokens)
{
    char *body = xasprintf("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"},"
                           "\"finish_reason\":\"length\"}]}\n\n"
                           "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,"
                           "\"completion_tokens\":%d}}\n\n"
                           "data: [DONE]\n\n",
                           output_tokens);
    char *reply = sse_reply(body);
    free(body);
    return reply;
}

/* The kind of error one request through provider `id` reports. */
static enum api_error_kind stream_error_kind(const char *id, const char *api, const char *base_url)
{
    struct provider_def def = {.id = id, .api = api, .base_url = base_url};
    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (!provider)
        return API_ERROR_OTHER;
    struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
    struct context context = {.items = items, .n_items = 1};
    struct error_log log = {0};
    provider->stream(provider, &context, "m", log_error, &log, NULL, NULL);
    provider->destroy(provider);
    EXPECT(log.n_errors == 1);
    return log.kind;
}

/* A length stop is the request's cap only once the reply used all of it; short of that, the
 * server may mean a full window. The cap is the one sent, extra_body included. */
static void test_length_stop_at_sent_cap(void)
{
    char *at_cap = max_tokens_reply(100);
    char *short_of_cap = max_tokens_reply(60);
    char *past_max_tokens = length_reply(600);
    char *past_n_predict = max_tokens_reply(512);
    char *past_cap = max_tokens_reply(150);
    struct loopback server = {
        .responses = {at_cap, short_of_cap, past_cap, at_cap, past_max_tokens, past_n_predict},
        .n_requests = 6,
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        goto out;

    EXPECT(config_load("{\"providers\": {"
                       "\"x\": {\"max_tokens\": 100},"
                       "\"y\": {\"max_tokens\": 32000, \"extra_body\": {\"max_tokens\": 100}},"
                       "\"z\": {\"extra_body\": {\"max_tokens\": 512, \"n_predict\": 2048}},"
                       "\"w\": {\"extra_body\": {\"n_predict\": 128}}}}") == 0);
    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    EXPECT(stream_error_kind("x", "anthropic-messages", base_url) == API_ERROR_OUTPUT_CAP);
    EXPECT(stream_error_kind("x", "anthropic-messages", base_url) == API_ERROR_LENGTH_LIMIT);
    /* Output past the cap sent shows another cap was enforced. */
    EXPECT(stream_error_kind("x", "anthropic-messages", base_url) == API_ERROR_LENGTH_LIMIT);
    EXPECT(stream_error_kind("y", "anthropic-messages", base_url) == API_ERROR_OUTPUT_CAP);
    /* llama-server reads n_predict over max_tokens. */
    EXPECT(stream_error_kind("z", NULL, base_url) == API_ERROR_LENGTH_LIMIT);
    /* ...but Messages reads only max_tokens. */
    EXPECT(stream_error_kind("w", "anthropic-messages", base_url) == API_ERROR_LENGTH_LIMIT);
    loopback_stop(&server);
    EXPECT(config_load(NULL) == 0);
out:
    free(at_cap);
    free(short_of_cap);
    free(past_max_tokens);
    free(past_n_predict);
    free(past_cap);
}

/* T-KP-01(b)/(c): no pool -> legacy key unchanged; def->auth_source ignores pool. */
static void test_key_pool_basic_modes(void)
{
    setenv("KP_LEGACY", "sk-legacy-plain", 1);
    const char *no_pool_cfgs[] = {
        "{\"providers\": {\"kp2\": {}}}",
        "{\"providers\": {\"kp2\": {\"api_key_pool_env\": \"\"}}}",
    };
    for (size_t i = 0; i < 2; i++) {
        EXPECT(config_load(no_pool_cfgs[i]) == 0);
        struct provider_def def2 = {
            .id = "kp2", .base_url = "http://example.invalid/v1", .api_key_env = "KP_LEGACY"};
        struct provider *p2 = http_provider_new(&def2);
        EXPECT(p2 != NULL);
        if (p2) {
            const struct http_auth_source *auth2 = http_provider_auth(p2);
            EXPECT(auth2 != NULL && auth2->ops == NULL);
            EXPECT(http_provider_api_key(p2) != NULL &&
                   strcmp(http_provider_api_key(p2), "sk-legacy-plain") == 0);
            EXPECT(http_provider_has_api_key(p2) == 1);
            EXPECT(provider_account_id(p2) == NULL);
            struct provider_availability avail = {0};
            http_provider_availability(&def2, &avail);
            EXPECT(avail.available == 1);
            provider_availability_clear(&avail);
            p2->destroy(p2);
        }
        EXPECT(config_load(NULL) == 0);
    }
    unsetenv("KP_LEGACY");

    setenv("OPENAI_KEY_ALT", "sk-alt-secret", 1);
    EXPECT(config_load("{\"providers\": {\"fa\": {\"api_key_pool_env\": \"OPENAI_KEY_ALT\"}}}") ==
           0);
    struct fake_auth fake = {0};
    fake_auth_next = &fake;
    struct provider_def def3 = {
        .id = "fa", .base_url = "http://127.0.0.1:1", .auth_source = fake_auth_source};
    struct provider *p3 = http_provider_new(&def3);
    EXPECT(p3 != NULL);
    if (p3) {
        const struct http_auth_source *auth3 = http_provider_auth(p3);
        EXPECT(auth3 != NULL && auth3->ops == &FAKE_AUTH_OPS && auth3->state == &fake);
        EXPECT(provider_account_id(p3) == NULL);
        EXPECT(http_provider_api_key(p3) == NULL);
        EXPECT(provider_pin_account(p3, "OPENAI_KEY_ALT") == -1);
        p3->destroy(p3);
    }
    EXPECT(fake.destroyed == 1);
    fake_auth_next = NULL;
    EXPECT(config_load(NULL) == 0);
    unsetenv("OPENAI_KEY_ALT");
}

/* T-KP-01(a): pool attaches on static-key route, picks exact env names, never leaks secret. */
static void test_key_pool_basic_attach(void)
{
    setenv("OPENAI_KEY_ALT", "sk-alt-secret", 1);
    unsetenv("OPENAI_KEY_MAIN");
    EXPECT(config_load("{\"providers\": {\"kp\": {\"api_key_pool_env\": \" OPENAI_KEY_MAIN , "
                       ",OPENAI_KEY_ALT,\"}}}") == 0);
    struct provider_def def = {.id = "kp", .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(auth != NULL && auth->ops != NULL);
        EXPECT(auth->ops->prepare != NULL && auth->ops->headers != NULL);
        EXPECT(provider_account_id(p) != NULL &&
               strcmp(provider_account_id(p), "OPENAI_KEY_ALT") == 0);
        EXPECT(auth->ops->account_id != NULL &&
               strcmp(auth->ops->account_id(auth->state), "OPENAI_KEY_ALT") == 0);
        /* Pool secrets are served only via auth headers, never provider->api_key. */
        EXPECT(http_provider_api_key(p) == NULL);
        EXPECT(http_provider_has_api_key(p) == 0);
        char **headers = auth->ops->headers(auth->state, "conv-a", 1);
        EXPECT(headers != NULL && headers[0] != NULL &&
               strcmp(headers[0], "Authorization: Bearer sk-alt-secret") == 0);
        string_array_free(headers);
        struct provider_availability avail = {0};
        http_provider_availability(&def, &avail);
        EXPECT(avail.available == 1);
        provider_availability_clear(&avail);
        p->destroy(p);
    }

    /* Both env names resolve under round-robin: OWS and empty tokens trimmed/skipped. */
    setenv("OPENAI_KEY_MAIN", "sk-main-secret", 1);
    EXPECT(config_load("{\"providers\": {\"kp\": {\"api_key_pool_env\": \" OPENAI_KEY_MAIN , "
                       ",OPENAI_KEY_ALT,\", \"accounts\": {\"strategy\": \"round-robin\"}}}}") ==
           0);
    struct provider *p2 = http_provider_new(&def);
    EXPECT(p2 != NULL);
    if (p2) {
        EXPECT(strcmp(provider_account_id(p2), "OPENAI_KEY_MAIN") == 0);
        provider_begin_user_turn(p2);
        EXPECT(strcmp(provider_account_id(p2), "OPENAI_KEY_MAIN") == 0);
        provider_begin_user_turn(p2);
        EXPECT(strcmp(provider_account_id(p2), "OPENAI_KEY_ALT") == 0);
        provider_begin_user_turn(p2);
        EXPECT(strcmp(provider_account_id(p2), "OPENAI_KEY_MAIN") == 0);
        p2->destroy(p2);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("OPENAI_KEY_MAIN");
    unsetenv("OPENAI_KEY_ALT");
}

static void test_key_pool_basic(void)
{
    test_key_pool_basic_attach();
    test_key_pool_basic_modes();
}

/* T-KP-02 availability reason naming both env vars. */
static void test_key_pool_availability_reason(void)
{
    unsetenv("K_MAIN");
    unsetenv("K_ALT");
    EXPECT(config_load("{\"providers\": {\"kp\": {\"api_key_pool_env\": \"K_MAIN,K_ALT\"}}}") == 0);
    struct provider_def def = {.id = "kp", .base_url = "http://example.invalid/v1"};
    struct provider_availability avail = {0};
    http_provider_availability(&def, &avail);
    EXPECT(avail.available == 0);
    EXPECT(avail.reason != NULL);
    if (avail.reason) {
        EXPECT(strstr(avail.reason, "K_MAIN") != NULL);
        EXPECT(strstr(avail.reason, "K_ALT") != NULL);
    }
    provider_availability_clear(&avail);
    EXPECT(config_load(NULL) == 0);
}

static void expect_auth_header(const struct http_auth_source *auth, const char *expected)
{
    char **headers = auth->ops->headers(auth->state, "conv-a", 1);
    int found = 0;
    for (char **h = headers; h && *h; h++)
        if (strcmp(*h, expected) == 0)
            found = 1;
    string_array_free(headers);
    EXPECT(found);
}
/* T-KP-02 pin/preferred/round-robin subrequest hold. */
static void test_key_pool_pin_preferred(void)
{
    setenv("K_MAIN", "vmain", 1);
    setenv("K_ALT", "valt", 1);
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    EXPECT(config_load("{\"providers\": {\"kp\": {\"api_key_pool_env\": \"K_MAIN,K_ALT\", "
                       "\"accounts\": {\"strategy\": \"round-robin\"}}}}") == 0);
    struct provider_def def = {.id = "kp", .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(strcmp(provider_account_id(p), "K_MAIN") == 0);
        provider_begin_user_turn(p);
        EXPECT(strcmp(provider_account_id(p), "K_MAIN") == 0);
        provider_begin_user_turn(p);
        EXPECT(strcmp(provider_account_id(p), "K_ALT") == 0);
        provider_begin_user_turn(p);
        EXPECT(strcmp(provider_account_id(p), "K_MAIN") == 0);
        /* Subrequest header/prepare calls never advance the round-robin cursor. */
        for (int i = 0; i < 3; i++) {
            EXPECT(auth->ops->prepare(auth->state, 1, NULL, NULL) == 0);
            expect_auth_header(auth, "Authorization: Bearer vmain");
            EXPECT(strcmp(provider_account_id(p), "K_MAIN") == 0);
        }

        EXPECT(provider_set_preferred_account(p, "K_OTHER") == PROVIDER_PREFERRED_MISSING);
        EXPECT(strcmp(provider_account_id(p), "K_MAIN") == 0);
        EXPECT(provider_set_preferred_account(p, "K_ALT") == PROVIDER_PREFERRED_OK);
        EXPECT(provider_is_hard_pinned(p) == 0);
        EXPECT(strcmp(provider_account_id(p), "K_ALT") == 0);

        EXPECT(provider_pin_account(p, "K_OTHER") == -1);
        EXPECT(auth->ops->pin_account(auth->state, "K_OTHER") == -1);
        EXPECT(provider_is_hard_pinned(p) == 0);
        EXPECT(strcmp(provider_account_id(p), "K_ALT") == 0);

        EXPECT(provider_pin_account(p, "K_ALT") == 0);
        EXPECT(provider_is_hard_pinned(p) == 1);
        provider_begin_user_turn(p);
        provider_begin_user_turn(p);
        EXPECT(strcmp(provider_account_id(p), "K_ALT") == 0);
        expect_auth_header(auth, "Authorization: Bearer valt");

        EXPECT(provider_pin_account(p, NULL) == 0);
        EXPECT(provider_is_hard_pinned(p) == 0);
        EXPECT(strcmp(provider_account_id(p), "K_ALT") == 0);
        p->destroy(p);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("K_MAIN");
    unsetenv("K_ALT");
}

/* failover strategy never advances */
static void test_key_pool_failover_strategy(void)
{
    setenv("K_MAIN", "vmain", 1);
    setenv("K_ALT", "valt", 1);
    EXPECT(config_load("{\"providers\": {\"kp\": {\"api_key_pool_env\": \"K_MAIN,K_ALT\"}}}") == 0);
    struct provider_def def = {.id = "kp", .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        EXPECT(strcmp(provider_account_id(p), "K_MAIN") == 0);
        provider_begin_user_turn(p);
        EXPECT(strcmp(provider_account_id(p), "K_MAIN") == 0);
        p->destroy(p);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("K_MAIN");
    unsetenv("K_ALT");
}

/* unset env skipped in RR */
static void test_key_pool_skip_unset(void)
{
    unsetenv("K_MAIN");
    setenv("K_ALT", "valt", 1);
    EXPECT(config_load("{\"providers\": {\"kp\": {\"api_key_pool_env\": \"K_MAIN,K_ALT\", "
                       "\"accounts\": {\"strategy\": \"round-robin\"}}}}") == 0);
    struct provider_def def = {.id = "kp", .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        /* initial resolves K_ALT */
        EXPECT(strcmp(provider_account_id(p), "K_ALT") == 0);
        provider_begin_user_turn(p);
        /* still K_ALT (no other non-empty) */
        EXPECT(strcmp(provider_account_id(p), "K_ALT") == 0);
        p->destroy(p);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("K_ALT");
}

/* T-KP-02(2)/(3): failover strategy holds selection; 401/403/429 failover & recover never
 * switch. */
static void test_key_pool_failover_429_marker(void)
{
    setenv("K_MAIN", "vmain", 1);
    setenv("K_ALT", "valt", 1);
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    EXPECT(config_load("{\"providers\": {\"kp\": {\"api_key_pool_env\": \"K_MAIN,K_ALT\"}}}") == 0);
    struct provider_def def = {.id = "kp", .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(strcmp(provider_account_id(p), "K_MAIN") == 0);
        for (int turn = 0; turn < 3; turn++) {
            provider_begin_user_turn(p);
            EXPECT(strcmp(provider_account_id(p), "K_MAIN") == 0);
        }

        struct http_quota_evidence ev = {.status = 401, .died_midstream = 0};
        EXPECT(auth->ops->failover(auth->state, &ev, NULL, NULL) == 0);
        EXPECT(strcmp(provider_account_id(p), "K_MAIN") == 0);
        ev.status = 403;
        EXPECT(auth->ops->failover(auth->state, &ev, NULL, NULL) == 0);
        EXPECT(strcmp(provider_account_id(p), "K_MAIN") == 0);
        ev.status = 429;
        ev.rate_limit_marker = NULL;
        EXPECT(auth->ops->failover(auth->state, &ev, NULL, NULL) == 0);
        EXPECT(strcmp(provider_account_id(p), "K_MAIN") == 0);
        ev.rate_limit_marker = "workspace_owner_usage_limit_reached";
        EXPECT(auth->ops->failover(auth->state, &ev, NULL, NULL) == 0);
        EXPECT(strcmp(provider_account_id(p), "K_MAIN") == 0);

        int retried = 0;
        EXPECT(auth->ops->recover(auth->state, &retried, NULL, NULL) == 0);
        EXPECT(retried == 0);
        EXPECT(auth->ops->recover(auth->state, &retried, NULL, NULL) == 0);
        EXPECT(retried == 0);
        EXPECT(strcmp(provider_account_id(p), "K_MAIN") == 0);
        expect_auth_header(auth, "Authorization: Bearer vmain");
        p->destroy(p);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("K_MAIN");
    unsetenv("K_ALT");
}
/* T-RR-04: two routes independent. */
static void test_two_route_isolation(void)
{
    setenv("SHARED_POOL_KEY", "sharedval", 1);
    setenv("ZEN_ALT", "zenalt", 1);
    setenv("GO_ALT", "goalt", 1);
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    /* Global round-robin; go overrides with failover (route beats global strategy). */
    EXPECT(config_load("{\"accounts\": {\"strategy\": \"round-robin\"}, \"providers\": {"
                       "\"zen\": {\"base_url\": \"http://127.0.0.1:1/v1\", "
                       "\"api_key_pool_env\": \"SHARED_POOL_KEY,ZEN_ALT\"}, "
                       "\"go\": {\"base_url\": \"http://127.0.0.1:2/v1\", "
                       "\"api_key_pool_env\": \"SHARED_POOL_KEY,GO_ALT\", "
                       "\"accounts\": {\"strategy\": \"failover\"}}}}") == 0);
    struct provider_def defz = {.id = "zen", .base_url = "http://127.0.0.1:1/v1"};
    struct provider_def defg = {.id = "go", .base_url = "http://127.0.0.1:2/v1"};
    struct provider *pz = http_provider_new(&defz);
    struct provider *pg = http_provider_new(&defg);
    EXPECT(pz && pg);
    if (pz && pg) {
        EXPECT(http_provider_auth(pz)->state != http_provider_auth(pg)->state);
        EXPECT(strcmp(provider_account_id(pz), "SHARED_POOL_KEY") == 0);
        EXPECT(strcmp(provider_account_id(pg), "SHARED_POOL_KEY") == 0);

        /* zen inherits global round-robin and rotates on turn 2; go holds on failover override. */
        provider_begin_user_turn(pz);
        EXPECT(strcmp(provider_account_id(pz), "SHARED_POOL_KEY") == 0);
        provider_begin_user_turn(pg);
        provider_begin_user_turn(pz);
        EXPECT(strcmp(provider_account_id(pz), "ZEN_ALT") == 0);
        provider_begin_user_turn(pg);
        provider_begin_user_turn(pg);
        EXPECT(strcmp(provider_account_id(pg), "SHARED_POOL_KEY") == 0);

        /* Pinning zen back to SHARED_POOL_KEY then ZEN_ALT never disturbs go. */
        EXPECT(provider_pin_account(pz, "SHARED_POOL_KEY") == 0);
        EXPECT(strcmp(provider_account_id(pz), "SHARED_POOL_KEY") == 0);
        EXPECT(strcmp(provider_account_id(pg), "SHARED_POOL_KEY") == 0);
        EXPECT(provider_pin_account(pz, "ZEN_ALT") == 0);
        EXPECT(provider_is_hard_pinned(pz) == 1);
        provider_begin_user_turn(pz);
        EXPECT(strcmp(provider_account_id(pz), "ZEN_ALT") == 0);
        EXPECT(strcmp(provider_account_id(pg), "SHARED_POOL_KEY") == 0);
        EXPECT(strcmp(http_provider_base_url(pz), "http://127.0.0.1:1/v1") == 0);
        EXPECT(strcmp(http_provider_base_url(pg), "http://127.0.0.1:2/v1") == 0);
        pz->destroy(pz);
        pg->destroy(pg);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("SHARED_POOL_KEY");
    unsetenv("ZEN_ALT");
    unsetenv("GO_ALT");
}
struct wire_capture {
    char req[LOOPBACK_REQUEST_CAPACITY];
    int rc;
    int n_errors;
    enum api_error_kind kind;
    char log_message[256];
    int served;
};

static void wire_pool_stream_once(const char *id, const char *api, const char *pin_env,
                                  const char *response, struct wire_capture *out)
{
    memset(out, 0, sizeof(*out));
    struct loopback server = {.response = response, .n_requests = 1};
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0) {
        loopback_stop(&server);
        return;
    }
    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {.id = id, .api = api, .base_url = base_url};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        if (pin_env)
            EXPECT(provider_pin_account(p, pin_env) == 0);
        struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
        struct context context = {
            .items = items, .n_items = 1, .image_input = 1, .session_id = "conv-a"};
        struct error_log log = {0};
        out->rc = p->stream(p, &context, "model-id", log_error, &log, NULL, NULL);
        out->n_errors = log.n_errors;
        out->kind = log.kind;
        snprintf(out->log_message, sizeof(out->log_message), "%s", log.message);
        p->destroy(p);
    }
    loopback_stop(&server);
    out->served = atomic_load(&server.served);
    snprintf(out->req, sizeof(out->req), "%s", server.requests[0]);
}

static int get_header_value(const char *req, const char *name, char *out, size_t out_size);
static void check_key_pool_wire_dialect(const char *id, const char *api, int messages)
{
    const char *sse =
        messages ? "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1,"
                   "\"output_tokens\":0}}}\n\n"
                   "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":"
                   "{\"type\":\"text\",\"text\":\"\"}}\n\n"
                   "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":"
                   "{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n"
                   "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
                   "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},"
                   "\"usage\":{\"output_tokens\":2}}\n\ndata: {\"type\":\"message_stop\"}\n\n"
                 : "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},"
                   "\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
    char *ok_reply = sse_reply(sse);
    struct wire_capture first, second, unauth;
    wire_pool_stream_once(id, api, NULL, ok_reply, &first);
    wire_pool_stream_once(id, api, "K_ALT", ok_reply, &second);
    wire_pool_stream_once(
        id, api, NULL,
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno", &unauth);
    free(ok_reply);

    EXPECT(first.served == 1 && second.served == 1);
    EXPECT(first.rc == 0 && second.rc == 0);
    EXPECT(first.n_errors == 0 && second.n_errors == 0);

    char key1[128] = {0}, key2[128] = {0}, ver1[64] = {0}, ver2[64] = {0};
    char team1[64] = {0}, team2[64] = {0};
    const char *auth_hdr = messages ? "x-api-key" : "Authorization";
    const char *val1 = messages ? "sk-main-secret" : "Bearer sk-main-secret";
    const char *val2 = messages ? "sk-alt-secret" : "Bearer sk-alt-secret";
    EXPECT(get_header_value(first.req, auth_hdr, key1, sizeof(key1)) == 0);
    EXPECT(get_header_value(second.req, auth_hdr, key2, sizeof(key2)) == 0);
    EXPECT(strcmp(key1, val1) == 0 && strcmp(key2, val2) == 0);
    EXPECT(strstr(second.req, "sk-main-secret") == NULL);
    EXPECT(strstr(first.req, "sk-alt-secret") == NULL);
    if (messages) {
        EXPECT(strstr(first.req, "Authorization:") == NULL);
        EXPECT(strstr(second.req, "Authorization:") == NULL);
        EXPECT(get_header_value(first.req, "anthropic-version", ver1, sizeof(ver1)) == 0);
        EXPECT(get_header_value(second.req, "anthropic-version", ver2, sizeof(ver2)) == 0);
        EXPECT(strcmp(ver1, "2023-06-01") == 0 && strcmp(ver1, ver2) == 0);
    } else {
        EXPECT(strstr(first.req, "x-api-key:") == NULL);
        EXPECT(strstr(second.req, "x-api-key:") == NULL);
    }

    size_t l1 = strcspn(first.req, "\r\n"), l2 = strcspn(second.req, "\r\n");
    EXPECT(l1 > 5 && l1 == l2 && l1 < 128);
    if (l1 > 5 && l1 == l2 && l1 < 128)
        EXPECT(strncmp(first.req, second.req, l1) == 0);
    const char *prefix = messages ? "POST /messages " : "POST /chat/completions ";
    EXPECT(strncmp(first.req, prefix, strlen(prefix)) == 0);
    EXPECT(strncmp(second.req, prefix, strlen(prefix)) == 0);

    const char *b1 = strstr(first.req, "\r\n\r\n"), *b2 = strstr(second.req, "\r\n\r\n");
    EXPECT(b1 != NULL && b2 != NULL);
    if (b1 && b2) {
        EXPECT(strlen(b1 + 4) > 0 && strcmp(b1 + 4, b2 + 4) == 0);
        EXPECT(strstr(b1 + 4, "model-id") != NULL);
    }
    EXPECT(get_header_value(first.req, "x-team", team1, sizeof(team1)) == 0);
    EXPECT(get_header_value(second.req, "x-team", team2, sizeof(team2)) == 0);
    EXPECT(strcmp(team1, "blue") == 0 && strcmp(team1, team2) == 0);

    EXPECT(unauth.served == 1 && unauth.n_errors == 1);
    EXPECT(strstr(unauth.log_message, "sk-main-secret") == NULL);
    EXPECT(strstr(unauth.log_message, "sk-alt-secret") == NULL);
}

static int get_header_value(const char *req, const char *name, char *out, size_t out_size)
{
    size_t name_len = strlen(name);
    const char *p = strstr(req, "\r\n");
    if (!p)
        return -1;
    p += 2;
    while (*p && strncmp(p, "\r\n", 2) != 0) {
        const char *eol = strstr(p, "\r\n");
        if (!eol)
            return -1;
        if (strncasecmp(p, name, name_len) == 0 && p[name_len] == ':') {
            const char *val = p + name_len + 1;
            while (*val == ' ' || *val == '\t')
                val++;
            size_t len = (size_t)(eol - val);
            if (len >= out_size)
                return -1;
            memcpy(out, val, len);
            out[len] = '\0';
            return 0;
        }
        p = eol + 2;
    }
    return -1;
}
/* T-KP-03: loopback wire check — Anthropic x-api-key vs Bearer Authorization across key pin. */
static void test_key_pool_wire_switch_loopback(void)
{
    setenv("K_MAIN", "sk-main-secret", 1);
    setenv("K_ALT", "sk-alt-secret", 1);
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    EXPECT(config_load(
               "{\"providers\": {"
               "\"kpa\": {\"api_key_pool_env\": \"K_MAIN,K_ALT\", \"version\": \"2023-06-01\", "
               "\"extra_headers\": {\"x-team\": \"blue\"}}, "
               "\"kpb\": {\"api_key_pool_env\": \"K_MAIN,K_ALT\", "
               "\"extra_headers\": {\"x-team\": \"blue\"}}}}") == 0);
    check_key_pool_wire_dialect("kpa", "anthropic-messages", 1);
    check_key_pool_wire_dialect("kpb", "openai-completions", 0);
    EXPECT(config_load(NULL) == 0);
    unsetenv("K_MAIN");
    unsetenv("K_ALT");
}

/* F6: HTTP 401 on a key pool WITH configured env keys surfaces standard HTTP 401 API error text,
 * not the missing-key diagnostic; a pool with NO configured keys fails prepare before HTTP. */
static void test_key_pool_401_and_missing_diagnostic(void)
{
    const char *id = "kpf6";
    setenv("KPF6_MAIN", "sk-configured-main", 1);
    setenv("KPF6_ALT", "sk-configured-alt", 1);
    EXPECT(config_load(
               "{\"providers\":{\"kpf6\":{\"api_key_pool_env\":\"KPF6_MAIN,KPF6_ALT\"}}}") == 0);

    const char *resp401 =
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 48\r\nConnection: close\r\n\r\n"
        "{\"error\":{\"message\":\"Invalid API key provided\"}}";
    struct wire_capture cap;
    wire_pool_stream_once(id, "openai-completions", NULL, resp401, &cap);
    EXPECT(cap.served == 1);
    EXPECT(cap.n_errors == 1);
    EXPECT(strstr(cap.log_message, "HTTP 401") != NULL);
    EXPECT(strstr(cap.log_message, "Invalid API key provided") != NULL);
    EXPECT(strstr(cap.log_message, "not set") == NULL);
    EXPECT(strstr(cap.log_message, "no API key available") == NULL);

    /* Missing keys: prepare fails with the pool diagnostic and makes zero HTTP requests. */
    unsetenv("KPF6_MAIN");
    unsetenv("KPF6_ALT");
    struct loopback server = {.n_requests = 1};
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port > 0) {
        char base_url[64];
        snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
        struct provider_def def = {.id = id, .api = "openai-completions", .base_url = base_url};
        struct provider *p = http_provider_new(&def);
        EXPECT(p != NULL);
        if (p) {
            struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
            struct context context = {
                .items = items, .n_items = 1, .image_input = 1, .session_id = "conv-a"};
            struct error_log log = {0};
            int rc = p->stream(p, &context, "model-id", log_error, &log, NULL, NULL);
            EXPECT(rc != 0);
            EXPECT(log.n_errors == 1);
            EXPECT(strstr(log.message, "no API key available for account pool") != NULL);
            p->destroy(p);
        }
        EXPECT(atomic_load(&server.served) == 0);
        /* Wake the server thread's poll so loopback_stop joins immediately. */
        int wake = socket(AF_INET, SOCK_STREAM, 0);
        if (wake >= 0) {
            struct sockaddr_in addr = {.sin_family = AF_INET,
                                       .sin_port = htons((unsigned short)port)};
            inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
            int wake_rc = connect(wake, (struct sockaddr *)&addr, sizeof(addr));
            (void)wake_rc;
            close(wake);
        }
        loopback_stop(&server);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("KPF6_MAIN");
    unsetenv("KPF6_ALT");
}

static char *scratch_store_setup(char **saved_xdg_out)
{
    const char *old = getenv("XDG_STATE_HOME");
    *saved_xdg_out = old ? xstrdup(old) : NULL;
    char *dir = t_tempdir();
    setenv("XDG_STATE_HOME", dir, 1);
    return dir;
}

static void scratch_store_teardown(char *saved_xdg)
{
    config_load(NULL);
    if (saved_xdg) {
        setenv("XDG_STATE_HOME", saved_xdg, 1);
        free(saved_xdg);
    } else {
        unsetenv("XDG_STATE_HOME");
    }
}

static char *read_file_snapshot(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = xmalloc((size_t)(n > 0 ? n : 0) + 1);
    size_t got = n > 0 ? fread(buf, 1, (size_t)n, f) : 0;
    fclose(f);
    buf[got] = '\0';
    if (len_out)
        *len_out = got;
    return buf;
}

static int snapshots_equal(const char *a, size_t na, const char *b, size_t nb)
{
    return a && b && na == nb && (na == 0 || memcmp(a, b, na) == 0);
}

static json_t *make_store_rows_entry(const char *const *ids, const char *const *emails,
                                     const char *const *toks, size_t n, const char *active_key,
                                     long relogin_row)
{
    json_t *entry = json_object();
    json_t *arr = json_array();
    for (size_t i = 0; i < n; i++) {
        json_t *item = json_pack("{s:s,s:s,s:s,s:s}", "account_id", ids[i], "email", emails[i],
                                 "access_token", toks[i], "refresh_token", "rt-unit-fixture");
        if ((long)i == relogin_row)
            json_object_set_new(item, "needs_relogin", json_true());
        json_array_append_new(arr, item);
    }
    json_object_set_new(entry, "accounts", arr);
    if (active_key)
        json_object_set_new(entry, "active_account_id", json_string(active_key));
    return entry;
}

static int seed_store_entry(const char *store_key, json_t *entry)
{
    int rc = cred_store_set(store_key, entry);
    json_decref(entry);
    return rc;
}

static int list_has_exact(char **headers, const char *want)
{
    for (size_t i = 0; headers && headers[i]; i++) {
        if (strcmp(headers[i], want) == 0)
            return 1;
    }
    return 0;
}

static int list_has_substr(char **headers, const char *needle)
{
    for (size_t i = 0; headers && headers[i]; i++) {
        if (strstr(headers[i], needle) != NULL)
            return 1;
    }
    return 0;
}

static void expect_pool_bearer(const struct http_auth_source *auth, const char *token)
{
    char *want = xasprintf("Authorization: Bearer %s", token);
    char **headers = auth->ops->headers(auth->state, "sess-1", 1);
    EXPECT(list_has_exact(headers, want));
    EXPECT(!list_has_substr(headers, "chatgpt-account-id"));
    EXPECT(!list_has_substr(headers, "x-api-key:"));
    string_array_free(headers);
    free(want);
}

static void drain_notices(struct provider *p)
{
    char *n = NULL;
    while ((n = provider_take_notice(p)) != NULL)
        free(n);
}

/* Seed 3-row store pool "foo": a1/u1@ex.com/stok-A, a2/u2@ex.com/stok-B, a3/u3@ex.com/stok-C with
 * active_account_id = row index `active_idx` (enabled). Returns allocated keys k1..k3. */
static void seed_foo_three(const char *store_key, size_t active_idx, char **keys_out)
{
    const char *ids[] = {"a1", "a2", "a3"};
    const char *emails[] = {"u1@ex.com", "u2@ex.com", "u3@ex.com"};
    const char *toks[] = {"stok-A", "stok-B", "stok-C"};
    for (int i = 0; i < 3; i++)
        keys_out[i] = pool_key_encode(emails[i], ids[i]);
    json_t *entry = make_store_rows_entry(ids, emails, toks, 3, keys_out[active_idx], -1);
    EXPECT(seed_store_entry(store_key, entry) == 0);
}

static void test_http_provider_pool_kind_matrix(void)
{
    EXPECT(http_provider_pool_kind(NULL) == HTTP_PROVIDER_POOL_NONE);
    EXPECT(http_provider_reload_auth(NULL) == -1);
    char *saved_xdg = NULL;
    scratch_store_setup(&saved_xdg);

    setenv("KPK_MAIN", "kpk-main-val", 1);
    setenv("KPK_ALT", "kpk-alt-val", 1);
    setenv("KPK_SINGLE", "single-key-val", 1);
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    EXPECT(config_load("{\"providers\":{"
                       "\"pkp\":{\"api_key_pool_env\":\"KPK_MAIN,KPK_ALT\"},"
                       "\"pks\":{\"api_key_env\":\"KPK_SINGLE\"},"
                       "\"pkplain\":{},"
                       "\"pkst\":{\"accounts\":{\"storage\":\"cred_store\"},"
                       "\"api_key_pool_env\":\"KPK_MAIN,KPK_ALT\"},"
                       "\"pkenv\":{\"api_key_pool_env\":\"KPK_MAIN,KPK_ALT\","
                       "\"accounts\":{\"storage\":\"env\"}},"
                       "\"pknone\":{\"accounts\":{\"storage\":\"env\"}},"
                       "\"pkbad\":{\"accounts\":{\"storage\":\"bogus\"}}"
                       "}}") == 0);

    const char *ids[] = {"pkp", "pks", "pkplain", "pkst", "pkenv", "pknone", "pkbad"};
    enum http_provider_pool_kind want[] = {
        HTTP_PROVIDER_POOL_ENV,   HTTP_PROVIDER_POOL_NONE, HTTP_PROVIDER_POOL_NONE,
        HTTP_PROVIDER_POOL_STORE, HTTP_PROVIDER_POOL_ENV,  HTTP_PROVIDER_POOL_NONE,
        HTTP_PROVIDER_POOL_NONE,
    };
    for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        struct provider_def def = {.id = ids[i], .base_url = "http://127.0.0.1:1/v1"};
        struct provider *p = http_provider_new(&def);
        EXPECT(p != NULL);
        if (p) {
            EXPECT(http_provider_pool_kind(p) == want[i]);
            if (want[i] == HTTP_PROVIDER_POOL_NONE) {
                const struct http_auth_source *auth = http_provider_auth(p);
                EXPECT(!auth || !auth->ops);
            }
            EXPECT(http_provider_reload_auth(p) == 0);
            p->destroy(p);
        }
    }

    /* Global accounts.storage is overridden by route-scoped accounts.storage. */
    EXPECT(config_load("{\"accounts\":{\"storage\":\"cred_store\"},"
                       "\"providers\":{\"ovr\":{\"accounts\":{\"storage\":\"env\"},"
                       "\"api_key_pool_env\":\"KPK_MAIN,KPK_ALT\"}}}") == 0);
    struct provider_def ovr_def = {.id = "ovr", .base_url = "http://127.0.0.1:1/v1"};
    struct provider *povr = http_provider_new(&ovr_def);
    EXPECT(povr && http_provider_pool_kind(povr) == HTTP_PROVIDER_POOL_ENV);
    if (povr)
        povr->destroy(povr);

    /* Codex def yields CODEX kind without real network when seeded with non-expired tokens. */
    const char *cx_ids[] = {"cx-1"};
    const char *cx_emails[] = {"cx@example.com"};
    const char *cx_toks[] = {"eyJhbGciOiJub25lIn0.eyJleHAiOjk5OTk5OTk5OTl9."};
    char *cx_key = pool_key_encode(cx_emails[0], cx_ids[0]);
    EXPECT(seed_store_entry("codex",
                            make_store_rows_entry(cx_ids, cx_emails, cx_toks, 1, cx_key, -1)) == 0);
    free(cx_key);
    const struct provider_def *cdef = provider_find("codex");
    EXPECT(cdef != NULL);
    if (cdef) {
        struct provider *cp = http_provider_new(cdef);
        EXPECT(cp != NULL);
        if (cp) {
            EXPECT(http_provider_pool_kind(cp) == HTTP_PROVIDER_POOL_CODEX);
            EXPECT(http_provider_reload_auth(cp) == 0);
            cp->destroy(cp);
        }
    }

    config_load(NULL);
    unsetenv("KPK_MAIN");
    unsetenv("KPK_ALT");
    unsetenv("KPK_SINGLE");
    scratch_store_teardown(saved_xdg);
}

static void test_store_pool_isolation_selection_and_headers(void)
{
    char *saved_xdg = NULL;
    scratch_store_setup(&saved_xdg);
    char *keys[3] = {0};
    seed_foo_three("foo", 1, keys);

    const char *oi[] = {"openai-sentinel"};
    const char *oe[] = {"o@ex.com"};
    const char *ot[] = {"sentinel-openai-token"};
    char *okey = pool_key_encode(oe[0], oi[0]);
    EXPECT(seed_store_entry("openai", make_store_rows_entry(oi, oe, ot, 1, okey, -1)) == 0);
    free(okey);

    const char *ci[] = {"codex-sentinel"};
    const char *ce[] = {"c@ex.com"};
    const char *ct[] = {"sentinel-codex-token"};
    char *ckey = pool_key_encode(ce[0], ci[0]);
    EXPECT(seed_store_entry("codex", make_store_rows_entry(ci, ce, ct, 1, ckey, -1)) == 0);
    free(ckey);

    const char *ri[] = {"r1", "r2", "r3"};
    const char *re[] = {"r1@ex.com", "r2@ex.com", "r3@ex.com"};
    const char *rt[] = {"rtok-1", "rtok-2", "rtok-3"};
    char *rkeys[3];
    for (int i = 0; i < 3; i++)
        rkeys[i] = pool_key_encode(re[i], ri[i]);
    EXPECT(seed_store_entry("foo_rr", make_store_rows_entry(ri, re, rt, 3, rkeys[0], 1)) == 0);

    char *store_path = cred_store_file_path();
    size_t before_len = 0;
    char *before_bytes = read_file_snapshot(store_path, &before_len);
    EXPECT(before_bytes != NULL);

    EXPECT(config_load("{\"providers\":{\"foo\":{\"accounts\":{\"storage\":\"cred_store\"}}}}") ==
           0);
    struct provider_def def = {.id = "foo", .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(http_provider_pool_kind(p) == HTTP_PROVIDER_POOL_STORE);
        EXPECT(auth && auth->ops != NULL);
        if (auth && auth->ops) {
            EXPECT(auth->ops->pool_size(auth->state) == 3);
            EXPECT(strcmp(provider_account_id(p), keys[1]) == 0);
            EXPECT(!provider_is_hard_pinned(p));
            expect_pool_bearer(auth, "stok-B");
            EXPECT(http_provider_api_key(p) == NULL);

            EXPECT(provider_pin_account(p, keys[2]) == 0);
            EXPECT(provider_is_hard_pinned(p) == 1);
            EXPECT(strcmp(provider_account_id(p), keys[2]) == 0);
            expect_pool_bearer(auth, "stok-C");

            EXPECT(provider_pin_account(p, "no-such-key") == -1);
            EXPECT(provider_is_hard_pinned(p) == 1);
            EXPECT(strcmp(provider_account_id(p), keys[2]) == 0);

            EXPECT(provider_pin_account(p, NULL) == 0);
            EXPECT(provider_is_hard_pinned(p) == 0);

            EXPECT(provider_set_preferred_account(p, keys[0]) == PROVIDER_PREFERRED_OK);
            EXPECT(provider_is_hard_pinned(p) == 0);
            EXPECT(strcmp(provider_account_id(p), keys[0]) == 0);
            expect_pool_bearer(auth, "stok-A");

            EXPECT(provider_set_preferred_account(p, "no-such") == PROVIDER_PREFERRED_MISSING);
            EXPECT(strcmp(provider_account_id(p), keys[0]) == 0);
            drain_notices(p);
        }
        p->destroy(p);
    }

    /* Round-robin strategy: advances per turn, holds within a turn, skips needs_relogin rows,
     * and hard pin overrides rotation. */
    EXPECT(config_load("{\"providers\":{\"foo_rr\":{\"accounts\":{\"storage\":\"cred_store\","
                       "\"strategy\":\"round-robin\"}}}}") == 0);
    struct provider_def rr_def = {.id = "foo_rr", .base_url = "http://example.invalid/v1"};
    struct provider *prr = http_provider_new(&rr_def);
    EXPECT(prr != NULL);
    if (prr) {
        /* r2 has needs_relogin=true: initial index must not pick it; active is r1. */
        EXPECT(strcmp(provider_account_id(prr), rkeys[0]) == 0);
        provider_begin_user_turn(prr);
        EXPECT(strcmp(provider_account_id(prr), rkeys[0]) == 0);
        const struct http_auth_source *rauth = http_provider_auth(prr);
        char **h1 = rauth->ops->headers(rauth->state, "s", 1);
        char **h2 = rauth->ops->headers(rauth->state, "s", 1);
        EXPECT(list_has_exact(h1, "Authorization: Bearer rtok-1"));
        EXPECT(list_has_exact(h2, "Authorization: Bearer rtok-1"));
        string_array_free(h1);
        string_array_free(h2);
        /* r2 skipped -> next turn advances to r3, next wraps to r1. */
        provider_begin_user_turn(prr);
        EXPECT(strcmp(provider_account_id(prr), rkeys[2]) == 0);
        provider_begin_user_turn(prr);
        EXPECT(strcmp(provider_account_id(prr), rkeys[0]) == 0);
        /* Hard pin on r3 overrides RR. */
        EXPECT(provider_pin_account(prr, rkeys[2]) == 0);
        provider_begin_user_turn(prr);
        provider_begin_user_turn(prr);
        EXPECT(strcmp(provider_account_id(prr), rkeys[2]) == 0);
        prr->destroy(prr);
    }
    for (int i = 0; i < 3; i++)
        free(rkeys[i]);

    /* Anthropic Messages wire: x-api-key + anthropic-version, no Authorization
     * / chatgpt-account-id. */
    EXPECT(config_load("{\"providers\":{\"foo\":{\"version\":\"2023-06-01\","
                       "\"accounts\":{\"storage\":\"cred_store\"}}}}") == 0);
    struct provider_def msg_def = {
        .id = "foo", .api = "anthropic-messages", .base_url = "http://example.invalid/v1"};
    struct provider *pm = http_provider_new(&msg_def);
    EXPECT(pm != NULL);
    if (pm) {
        const struct http_auth_source *mauth = http_provider_auth(pm);
        EXPECT(http_provider_pool_kind(pm) == HTTP_PROVIDER_POOL_STORE);
        if (mauth && mauth->ops) {
            char **mh = mauth->ops->headers(mauth->state, "s", 1);
            EXPECT(list_has_exact(mh, "x-api-key: stok-B"));
            EXPECT(list_has_exact(mh, "anthropic-version: 2023-06-01"));
            EXPECT(!list_has_substr(mh, "Authorization"));
            EXPECT(!list_has_substr(mh, "chatgpt-account-id"));
            string_array_free(mh);
        }
        pm->destroy(pm);
    }

    /* Store file bytes, active_account_id, and sibling pools byte-identical after all ops. */
    size_t after_len = 0;
    char *after_bytes = read_file_snapshot(store_path, &after_len);
    EXPECT(snapshots_equal(before_bytes, before_len, after_bytes, after_len));
    free(before_bytes);
    free(after_bytes);
    free(store_path);
    for (int i = 0; i < 3; i++)
        free(keys[i]);
    scratch_store_teardown(saved_xdg);
}

static void test_store_pool_reload_auth_reconciles(void)
{
    char *saved_xdg = NULL;
    scratch_store_setup(&saved_xdg);
    char *keys[3] = {0};
    seed_foo_three("foo", 1, keys);
    char *store_path = cred_store_file_path();
    char *k4 = NULL;

    EXPECT(config_load("{\"providers\":{\"foo\":{\"accounts\":{\"storage\":\"cred_store\"}}}}") ==
           0);
    struct provider_def def = {.id = "foo", .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(strcmp(provider_account_id(p), keys[1]) == 0);

        size_t n0 = 0, n1 = 0;
        char *b0 = read_file_snapshot(store_path, &n0);
        EXPECT(http_provider_reload_auth(p) == 0);
        char *b1 = read_file_snapshot(store_path, &n1);
        EXPECT(snapshots_equal(b0, n0, b1, n1));
        free(b0);
        free(b1);
        EXPECT(strcmp(provider_account_id(p), keys[1]) == 0);

        /* External add of a4 + token rotation on a1 while hard-pinned on keys[0]. */
        EXPECT(provider_pin_account(p, keys[0]) == 0);
        const char *ids[] = {"a1", "a2", "a3", "a4"};
        const char *emails[] = {"u1@ex.com", "u2@ex.com", "u3@ex.com", "u4@ex.com"};
        const char *toks[] = {"stok-A-rotated", "stok-B", "stok-C", "stok-D"};
        EXPECT(seed_store_entry("foo", make_store_rows_entry(ids, emails, toks, 4, keys[1], -1)) ==
               0);
        EXPECT(http_provider_reload_auth(p) == 0);
        EXPECT(auth->ops->pool_size(auth->state) == 4);
        EXPECT(provider_is_hard_pinned(p) == 1);
        EXPECT(strcmp(provider_account_id(p), keys[0]) == 0);
        expect_pool_bearer(auth, "stok-A-rotated");

        k4 = pool_key_encode("u4@ex.com", "a4");
        EXPECT(provider_pin_account(p, k4) == 0);
        EXPECT(strcmp(provider_account_id(p), k4) == 0);

        /* Remove hard-pinned a1: pin cleared + notice naming route & removed key, fallback to
         * store active_account_id (keys[1]) since old serving key a1 was removed. */
        const char *ids3[] = {"a2", "a3"};
        const char *em3[] = {"u2@ex.com", "u3@ex.com"};
        const char *tk3[] = {"stok-B", "stok-C"};
        EXPECT(seed_store_entry("foo", make_store_rows_entry(ids3, em3, tk3, 2, keys[1], -1)) == 0);
        drain_notices(p);
        EXPECT(http_provider_reload_auth(p) == 0);
        EXPECT(provider_is_hard_pinned(p) == 0);
        char *notice = provider_take_notice(p);
        EXPECT(notice != NULL);
        if (notice) {
            EXPECT(strstr(notice, "foo") != NULL);
            EXPECT(strstr(notice, k4) != NULL);
            EXPECT(strstr(notice, "codex") == NULL);
            free(notice);
        }
        EXPECT(provider_take_notice(p) == NULL);
        EXPECT(strcmp(provider_account_id(p), keys[1]) == 0);

        /* Remove current unpinned serving a2 with active_account_id = k4 missing (fallback first
         * enabled) vs active = keys[0] present (picks active). */
        const char *ids1[] = {"a1"};
        const char *em1[] = {"u1@ex.com"};
        const char *tk1[] = {"stok-A-new"};
        EXPECT(seed_store_entry("foo", make_store_rows_entry(ids1, em1, tk1, 1, keys[1], -1)) == 0);
        EXPECT(http_provider_reload_auth(p) == 0);
        EXPECT(strcmp(provider_account_id(p), keys[0]) == 0);

        /* Corrupt JSON in store file: reload returns -1 and keeps in-memory pool intact. */
        size_t before_bad_len = 0;
        char *before_bad = read_file_snapshot(store_path, &before_bad_len);
        FILE *bf = fopen(store_path, "wb");
        EXPECT(bf != NULL);
        if (bf) {
            fputs("{not json", bf);
            fclose(bf);
        }
        EXPECT(http_provider_reload_auth(p) == -1);
        EXPECT(strcmp(provider_account_id(p), keys[0]) == 0);
        EXPECT(auth->ops->pool_size(auth->state) == 1);
        /* Re-saving valid entry restores clean state. */
        EXPECT(seed_store_entry("foo", make_store_rows_entry(ids1, em1, tk1, 1, keys[0], -1)) == 0);
        EXPECT(http_provider_reload_auth(p) == 0);
        free(before_bad);
        p->destroy(p);
    }
    free(k4);
    free(store_path);
    for (int i = 0; i < 3; i++)
        free(keys[i]);
    scratch_store_teardown(saved_xdg);
}

static int policy_failover(const struct http_auth_source *auth, long status, int died,
                           const char *marker, const char *body)
{
    struct http_quota_evidence ev = {
        .status = status,
        .died_midstream = died,
        .rate_limit_marker = marker,
        .error_body = body,
    };
    return auth->ops->failover(auth->state, &ev, NULL, NULL);
}

static void expect_error_summary(const struct http_auth_source *auth, int expect_nonnull,
                                 const char *route_id)
{
    char *em = auth->ops->error_message(auth->state, 429, "{}");
    if (expect_nonnull) {
        EXPECT(em != NULL);
        if (em) {
            EXPECT(strstr(em, route_id) != NULL);
            EXPECT(strstr(em, "all pool accounts are quota-exhausted") != NULL);
            EXPECT(strstr(em, "codex") == NULL);
        }
    } else {
        EXPECT(em == NULL);
    }
    free(em);
    if (expect_nonnull) {
        char *em500 = auth->ops->error_message(auth->state, 500, "{}");
        EXPECT(em500 == NULL);
        free(em500);
    }
}

static void expect_switch_notice(struct provider *p, const char *route_id, const char *target_label)
{
    char *notice = provider_take_notice(p);
    EXPECT(notice != NULL);
    if (notice) {
        EXPECT(strstr(notice, route_id) != NULL);
        EXPECT(strstr(notice, target_label) != NULL);
        EXPECT(strstr(notice, "codex") == NULL);
        free(notice);
    }
    EXPECT(provider_take_notice(p) == NULL);
}

static void quota_cfg_apply(int is_store, json_t *accounts_extra)
{
    const char *route_id = is_store ? "foo" : "kpq";
    json_t *acc = json_object();
    if (is_store)
        json_object_set_new(acc, "storage", json_string("cred_store"));
    if (accounts_extra) {
        const char *k;
        json_t *v;
        json_object_foreach(accounts_extra, k, v) json_object_set(acc, k, v);
    }
    json_t *route = json_object();
    json_object_set_new(route, "accounts", acc);
    if (!is_store)
        json_object_set_new(route, "api_key_pool_env", json_string("KPQ_A,KPQ_B,KPQ_C"));
    json_t *prov = json_object();
    json_object_set_new(prov, route_id, route);
    json_t *root = json_pack("{s:o}", "providers", prov);
    char *dump = json_dumps(root, 0);
    EXPECT(config_load(dump) == 0);
    free(dump);
    json_decref(root);
}

static struct provider *make_policy_provider(int is_store, json_t *accounts_extra)
{
    quota_cfg_apply(is_store, accounts_extra);
    struct provider_def def = {.id = is_store ? "foo" : "kpq",
                               .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p)
        EXPECT(http_provider_pool_kind(p) ==
               (is_store ? HTTP_PROVIDER_POOL_STORE : HTTP_PROVIDER_POOL_ENV));
    return p;
}

/* Run identical opt-in quota failover policy assertions on STORE and ENV key pools. */
static void run_quota_policy_suite_for_kind(int is_store)
{
    const char *route_id = is_store ? "foo" : "kpq";
    char *owned_keys[3] = {0};
    const char *k_a;
    const char *k_b;
    const char *k_c;
    const char *label_b = is_store ? "u2@ex.com" : "KPQ_B";
    const char *label_c = is_store ? "u3@ex.com" : "KPQ_C";
    const char *tok_a = is_store ? "stok-A" : "kval-A";
    const char *tok_b = is_store ? "stok-B" : "kval-B";
    const char *tok_c = is_store ? "stok-C" : "kval-C";

    char *saved_xdg = NULL;
    scratch_store_setup(&saved_xdg);
    char *store_path = NULL;
    size_t orig_len = 0;
    char *orig_bytes = NULL;
    if (is_store) {
        char *keys[3] = {0};
        seed_foo_three("foo", 0, keys);
        for (int i = 0; i < 3; i++)
            owned_keys[i] = keys[i];
        k_a = owned_keys[0];
        k_b = owned_keys[1];
        k_c = owned_keys[2];
        store_path = cred_store_file_path();
        orig_bytes = read_file_snapshot(store_path, &orig_len);
    } else {
        setenv("KPQ_A", "kval-A", 1);
        setenv("KPQ_B", "kval-B", 1);
        setenv("KPQ_C", "kval-C", 1);
        k_a = "KPQ_A";
        k_b = "KPQ_B";
        k_c = "KPQ_C";
    }
    unsetenv("HAX_ACCOUNTS_STRATEGY");

    /* 1. Default (no quota_failover opt-in): never switches, no notice, no pool summary. */
    struct provider *p = make_policy_provider(is_store, NULL);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(policy_failover(auth, 429, 0, "workspace_owner_usage_limit_reached", NULL) == 0);
        EXPECT(policy_failover(auth, 429, 0, "user-hard-limit", NULL) == 0);
        EXPECT(strcmp(provider_account_id(p), k_a) == 0);
        expect_pool_bearer(auth, tok_a);
        EXPECT(provider_take_notice(p) == NULL);
        expect_error_summary(auth, 0, route_id);
        p->destroy(p);
    }

    json_t *prof = json_object();
    json_object_set_new(prof, "quota_failover", json_true());
    json_object_set_new(prof, "classifier", json_string("codex-workspace-usage"));

    /* 2. Named profile non-eligible evidence never switches on fresh provider. */
    p = make_policy_provider(is_store, prof);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(policy_failover(auth, 429, 0, "shared_workspace_credits", NULL) == 0);
        EXPECT(policy_failover(auth, 429, 0, "rate_limit_reached", NULL) == 0);
        EXPECT(policy_failover(auth, 429, 0, "", NULL) == 0);
        EXPECT(policy_failover(auth, 429, 0, NULL, NULL) == 0);
        EXPECT(policy_failover(auth, 401, 0, "workspace_owner_usage_limit_reached", NULL) == 0);
        EXPECT(policy_failover(auth, 500, 0, "workspace_owner_usage_limit_reached", NULL) == 0);
        EXPECT(policy_failover(auth, 429, 1, "workspace_owner_usage_limit_reached", NULL) == 0);
        EXPECT(strcmp(provider_account_id(p), k_a) == 0);
        EXPECT(provider_take_notice(p) == NULL);
        expect_error_summary(auth, 0, route_id);
        p->destroy(p);
    }

    /* 3. Named profile eligible sequence A->B->C then exhaustion summary, RAM-only. */
    p = make_policy_provider(is_store, prof);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(policy_failover(auth, 429, 0, "workspace_owner_usage_limit_reached", NULL) == 1);
        EXPECT(strcmp(provider_account_id(p), k_b) == 0);
        expect_pool_bearer(auth, tok_b);
        expect_switch_notice(p, route_id, label_b);

        EXPECT(policy_failover(auth, 429, 0, "workspace_member_usage_limit_reached", NULL) == 1);
        EXPECT(strcmp(provider_account_id(p), k_c) == 0);
        expect_pool_bearer(auth, tok_c);
        expect_switch_notice(p, route_id, label_c);

        /* All 3 tried: 4th eligible failover fails with exhaustion summary, stays on C. */
        EXPECT(policy_failover(auth, 429, 0, "workspace_owner_usage_limit_reached", NULL) == 0);
        EXPECT(strcmp(provider_account_id(p), k_c) == 0);
        EXPECT(provider_take_notice(p) == NULL);
        expect_error_summary(auth, 1, route_id);

        /* begin_user_turn resets summary flag. */
        provider_begin_user_turn(p);
        expect_error_summary(auth, 0, route_id);
        p->destroy(p);
    }

    /* 4. Hard pin blocks quota failover entirely (never pool-exhausted summary). */
    p = make_policy_provider(is_store, prof);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(provider_pin_account(p, k_a) == 0);
        EXPECT(provider_is_hard_pinned(p) == 1);
        EXPECT(policy_failover(auth, 429, 0, "workspace_owner_usage_limit_reached", NULL) == 0);
        EXPECT(strcmp(provider_account_id(p), k_a) == 0);
        EXPECT(provider_take_notice(p) == NULL);
        expect_error_summary(auth, 0, route_id);
        p->destroy(p);
    }

    /* 5. Non-hard preferred binding does NOT block failover. */
    p = make_policy_provider(is_store, prof);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(provider_set_preferred_account(p, k_a) == PROVIDER_PREFERRED_OK);
        EXPECT(provider_is_hard_pinned(p) == 0);
        EXPECT(policy_failover(auth, 429, 0, "workspace_owner_usage_limit_reached", NULL) == 1);
        EXPECT(strcmp(provider_account_id(p), k_b) == 0);
        drain_notices(p);
        p->destroy(p);
    }
    json_decref(prof);

    /* 6. Custom allow-list header markers (comma-separated with whitespace trimmed). */
    json_t *custom = json_object();
    json_object_set_new(custom, "quota_failover", json_true());
    json_object_set_new(custom, "quota_header", json_string("x-acme-quota"));
    json_object_set_new(custom, "quota_markers", json_string("user-hard-limit, seat-hard-limit"));
    p = make_policy_provider(is_store, custom);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(policy_failover(auth, 429, 0, "user-soft-limit", NULL) == 0);
        EXPECT(policy_failover(auth, 429, 0, "User-Hard-Limit", NULL) == 0);
        EXPECT(policy_failover(auth, 429, 1, "user-hard-limit", NULL) == 0);
        EXPECT(policy_failover(auth, 500, 0, "user-hard-limit", NULL) == 0);
        EXPECT(strcmp(provider_account_id(p), k_a) == 0);
        EXPECT(policy_failover(auth, 429, 0, "user-hard-limit", NULL) == 1);
        EXPECT(strcmp(provider_account_id(p), k_b) == 0);
        drain_notices(p);
        EXPECT(policy_failover(auth, 429, 0, "seat-hard-limit", NULL) == 1);
        EXPECT(strcmp(provider_account_id(p), k_c) == 0);
        drain_notices(p);
        EXPECT(policy_failover(auth, 429, 0, "user-hard-limit", NULL) == 0);
        expect_error_summary(auth, 1, route_id);
        p->destroy(p);
    }
    json_decref(custom);

    /* 7. Custom error_codes allow-list + OR semantics with header markers. */
    json_t *codes = json_object();
    json_object_set_new(codes, "quota_failover", json_true());
    json_object_set_new(codes, "quota_header", json_string("x-acme-quota"));
    json_object_set_new(codes, "quota_markers", json_string("user-hard-limit"));
    json_object_set_new(codes, "quota_error_codes",
                        json_string("insufficient_quota, billing_hard_limit"));
    p = make_policy_provider(is_store, codes);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(policy_failover(auth, 429, 0, "unlisted-marker",
                               "{\"error\":{\"code\":\"Insufficient_Quota\"}}") == 0);
        EXPECT(policy_failover(auth, 429, 0, "unlisted-marker", "{\"error\":{\"code\":42}}") == 0);
        EXPECT(policy_failover(auth, 429, 0, "unlisted-marker", "{bad json") == 0);
        EXPECT(policy_failover(auth, 401, 0, NULL,
                               "{\"error\":{\"code\":\"insufficient_quota\"}}") == 0);
        EXPECT(strcmp(provider_account_id(p), k_a) == 0);
        /* Marker branch alone (non-matching body) matches OR. */
        EXPECT(policy_failover(auth, 429, 0, "user-hard-limit", "{}") == 1);
        EXPECT(strcmp(provider_account_id(p), k_b) == 0);
        drain_notices(p);
        /* Body error.code branch alone (no marker) matches OR. */
        EXPECT(policy_failover(auth, 429, 0, NULL,
                               "{\"error\":{\"code\":\"insufficient_quota\"}}") == 1);
        EXPECT(strcmp(provider_account_id(p), k_c) == 0);
        drain_notices(p);
        p->destroy(p);
    }
    json_decref(codes);

    /* 8. Fail-closed invalid configs: unknown classifier, no classifier source, invalid bool. */
    json_t *bad1 = json_object();
    json_object_set_new(bad1, "quota_failover", json_true());
    json_object_set_new(bad1, "classifier", json_string("not-a-profile"));
    json_object_set_new(bad1, "quota_header", json_string("x-acme-quota"));
    json_object_set_new(bad1, "quota_markers", json_string("user-hard-limit"));
    p = make_policy_provider(is_store, bad1);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(policy_failover(auth, 429, 0, "user-hard-limit", NULL) == 0);
        EXPECT(policy_failover(auth, 429, 0, "workspace_owner_usage_limit_reached", NULL) == 0);
        EXPECT(strcmp(provider_account_id(p), k_a) == 0);
        expect_error_summary(auth, 0, route_id);
        p->destroy(p);
    }
    json_decref(bad1);

    json_t *bad2 = json_object();
    json_object_set_new(bad2, "quota_failover", json_true());
    p = make_policy_provider(is_store, bad2);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(policy_failover(auth, 429, 0, "workspace_owner_usage_limit_reached", NULL) == 0);
        EXPECT(policy_failover(auth, 429, 0, "user-hard-limit", NULL) == 0);
        EXPECT(strcmp(provider_account_id(p), k_a) == 0);
        expect_error_summary(auth, 0, route_id);
        p->destroy(p);
    }
    json_decref(bad2);

    json_t *bad3 =
        json_pack("{s:s,s:s}", "quota_failover", "maybe", "quota_header", "x-acme-quota");
    json_object_set_new(bad3, "quota_markers", json_string("user-hard-limit"));
    p = make_policy_provider(is_store, bad3);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(policy_failover(auth, 429, 0, "user-hard-limit", NULL) == 0);
        EXPECT(strcmp(provider_account_id(p), k_a) == 0);
        p->destroy(p);
    }
    json_decref(bad3);

    /* Store file bytes (and active_account_id) never changed by any of the above. */
    if (is_store) {
        size_t now_len = 0;
        char *now_bytes = read_file_snapshot(store_path, &now_len);
        EXPECT(snapshots_equal(orig_bytes, orig_len, now_bytes, now_len));
        free(now_bytes);
        free(orig_bytes);
        free(store_path);
        for (int i = 0; i < 3; i++)
            free(owned_keys[i]);
    } else {
        EXPECT(strcmp(getenv("KPQ_A") ? getenv("KPQ_A") : "", "kval-A") == 0);
        EXPECT(strcmp(getenv("KPQ_B") ? getenv("KPQ_B") : "", "kval-B") == 0);
        EXPECT(strcmp(getenv("KPQ_C") ? getenv("KPQ_C") : "", "kval-C") == 0);
        unsetenv("KPQ_A");
        unsetenv("KPQ_B");
        unsetenv("KPQ_C");
    }
    config_load(NULL);
    scratch_store_teardown(saved_xdg);
}

static void test_pool_quota_failover_opt_in_policy_store_and_key_pool(void)
{
    run_quota_policy_suite_for_kind(1);
    run_quota_policy_suite_for_kind(0);
}

struct multi_wire_out {
    int rc;
    int n_errors;
    char message[512];
    char text[256];
};

static int capture_multi_wire(const struct stream_event *ev, void *user)
{
    struct multi_wire_out *out = user;
    if (ev->kind == EV_PROVIDER_ERROR) {
        out->n_errors++;
        snprintf(out->message, sizeof(out->message), "%s", ev->u.error.message);
    } else if (ev->kind == EV_TEXT_DELTA && ev->u.text_delta.text) {
        size_t used = strlen(out->text);
        snprintf(out->text + used, sizeof(out->text) - used, "%s", ev->u.text_delta.text);
    }
    return 0;
}

static char *http_429_reply(const char *extra_headers, const char *body)
{
    return xasprintf("HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\n"
                     "Content-Length: %zu\r\n%sConnection: close\r\n\r\n%s",
                     strlen(body), extra_headers, body);
}

static void run_wire_stream(struct provider *p, const char *model, struct multi_wire_out *out)
{
    memset(out, 0, sizeof(*out));
    struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
    struct context context = {
        .items = items, .n_items = 1, .image_input = 1, .session_id = "conv-quota"};
    out->rc = p->stream(p, &context, model, capture_multi_wire, out, NULL, NULL);
}

static void test_store_pool_wire_quota_header_failover_loopback(void)
{
    char *saved_xdg = NULL;
    scratch_store_setup(&saved_xdg);
    char *keys[3] = {0};
    seed_foo_three("foo", 0, keys); /* active = a1 -> starts on stok-A */
    char *store_path = cred_store_file_path();

    const char *sse_chat = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},"
                           "\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
    char *ok_chat = sse_reply(sse_chat);

    /* Positive: HTTP 429 with custom X-Acme-Quota header switches store pool A->B on wire. */
    EXPECT(config_load("{\"http\":{\"max_retries\":0},\"providers\":{\"foo\":{"
                       "\"accounts\":{\"storage\":\"cred_store\","
                       "\"quota_failover\":true,\"quota_header\":\"x-acme-quota\","
                       "\"quota_markers\":\"user-hard-limit\"}}}}") == 0);
    char *r429 =
        http_429_reply("X-Acme-Quota: user-hard-limit\r\n", "{\"error\":{\"message\":\"q\"}}");
    struct loopback server = {.response = NULL, .n_requests = 2};
    server.responses[0] = r429;
    server.responses[1] = ok_chat;
    int port = loopback_start(&server);
    EXPECT(port > 0);
    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {.id = "foo", .base_url = base_url};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        struct multi_wire_out out;
        run_wire_stream(p, "model-id", &out);
        EXPECT(out.n_errors == 0);
        EXPECT(strstr(out.text, "ok") != NULL);
        p->destroy(p);
    }
    loopback_stop(&server);
    free(r429);
    free(ok_chat);
    EXPECT(server.served == 2);
    if (server.served == 2) {
        char h1[128] = {0}, h2[128] = {0};
        EXPECT(get_header_value(server.requests[0], "Authorization", h1, sizeof(h1)) == 0);
        EXPECT(get_header_value(server.requests[1], "Authorization", h2, sizeof(h2)) == 0);
        EXPECT(strcmp(h1, "Bearer stok-A") == 0);
        EXPECT(strcmp(h2, "Bearer stok-B") == 0);
        EXPECT(strstr(server.requests[0], "chatgpt-account-id:") == NULL);
        EXPECT(strstr(server.requests[1], "chatgpt-account-id:") == NULL);
    }

    /* Negative A: custom-header-only allow-list must NOT match Codex default header on wire. */
    char *codex_only_429 = http_429_reply(
        "x-codex-rate-limit-reached-type: workspace_owner_usage_limit_reached\r\n", "{}");
    struct loopback neg = {.response = codex_only_429, .n_requests = 1};
    int nport = loopback_start(&neg);
    EXPECT(nport > 0);
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", nport);
    struct provider *pneg = http_provider_new(&def);
    EXPECT(pneg != NULL);
    if (pneg) {
        struct multi_wire_out out;
        run_wire_stream(pneg, "model-id", &out);
        EXPECT(out.n_errors == 1);
        EXPECT(strstr(out.message, "all pool accounts are quota-exhausted") == NULL);
        pneg->destroy(pneg);
    }
    loopback_stop(&neg);
    free(codex_only_429);
    EXPECT(neg.served == 1 && atomic_load(&neg.accepted) == 1);

    /* Negative B: quota_failover unset ignores matching custom header on wire. */
    EXPECT(config_load(
               "{\"http\":{\"max_retries\":0},\"providers\":{\"foo\":{"
               "\"accounts\":{\"storage\":\"cred_store\","
               "\"quota_header\":\"x-acme-quota\",\"quota_markers\":\"user-hard-limit\"}}}}") == 0);
    char *non_opt_429 = http_429_reply("X-Acme-Quota: user-hard-limit\r\n", "{}");
    struct loopback neg2 = {.response = non_opt_429, .n_requests = 1};
    int nport2 = loopback_start(&neg2);
    EXPECT(nport2 > 0);
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", nport2);
    struct provider *pneg2 = http_provider_new(&def);
    EXPECT(pneg2 != NULL);
    if (pneg2) {
        struct multi_wire_out out;
        run_wire_stream(pneg2, "model-id", &out);
        EXPECT(out.n_errors == 1);
        pneg2->destroy(pneg2);
    }
    loopback_stop(&neg2);
    free(non_opt_429);
    EXPECT(neg2.served == 1 && atomic_load(&neg2.accepted) == 1);

    /* Store bytes unchanged by failover passes. */
    size_t store_len_after = 0;
    char *store_after = read_file_snapshot(store_path, &store_len_after);
    json_t *entry_now = cred_store_get("foo");
    EXPECT(entry_now != NULL);
    const char *act = json_string_value(json_object_get(entry_now, "active_account_id"));
    EXPECT(act && strcmp(act, keys[0]) == 0);
    EXPECT(store_after != NULL && strlen(store_after) == store_len_after);
    json_decref(entry_now);
    free(store_after);
    free(store_path);
    for (int i = 0; i < 3; i++)
        free(keys[i]);
    scratch_store_teardown(saved_xdg);
}

static void test_store_pool_messages_wire_quota_failover_loopback(void)
{
    char *saved_xdg = NULL;
    scratch_store_setup(&saved_xdg);
    char *keys[3] = {0};
    seed_foo_three("foo", 0, keys);
    for (int i = 0; i < 3; i++)
        free(keys[i]);

    const char *sse_msg =
        "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1,"
        "\"output_tokens\":0}}}\n\n"
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":"
        "{\"type\":\"text\",\"text\":\"\"}}\n\n"
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":"
        "{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n"
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},"
        "\"usage\":{\"output_tokens\":2}}\n\ndata: {\"type\":\"message_stop\"}\n\n";
    char *ok_msg = sse_reply(sse_msg);
    char *r429 = http_429_reply("X-Acme-Quota: seat-hard-limit\r\n", "{}");

    EXPECT(config_load("{\"http\":{\"max_retries\":0},\"providers\":{\"foo\":{"
                       "\"accounts\":{\"storage\":\"cred_store\","
                       "\"quota_failover\":true,\"quota_header\":\"x-acme-quota\","
                       "\"quota_markers\":\"seat-hard-limit\"}}}}") == 0);
    struct loopback server = {.n_requests = 2};
    server.responses[0] = r429;
    server.responses[1] = ok_msg;
    int port = loopback_start(&server);
    EXPECT(port > 0);
    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {.id = "foo", .api = "anthropic-messages", .base_url = base_url};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        struct multi_wire_out out;
        run_wire_stream(p, "fake-claude-m1", &out);
        EXPECT(out.n_errors == 0);
        EXPECT(strstr(out.text, "ok") != NULL);
        p->destroy(p);
    }
    loopback_stop(&server);
    free(r429);
    free(ok_msg);

    EXPECT(server.served == 2);
    if (server.served == 2) {
        char k1[128] = {0}, k2[128] = {0}, v1[64] = {0}, v2[64] = {0};
        EXPECT(get_header_value(server.requests[0], "x-api-key", k1, sizeof(k1)) == 0);
        EXPECT(get_header_value(server.requests[1], "x-api-key", k2, sizeof(k2)) == 0);
        EXPECT(strcmp(k1, "stok-A") == 0);
        EXPECT(strcmp(k2, "stok-B") == 0);
        EXPECT(get_header_value(server.requests[0], "anthropic-version", v1, sizeof(v1)) == 0);
        EXPECT(get_header_value(server.requests[1], "anthropic-version", v2, sizeof(v2)) == 0);
        EXPECT(strcmp(v1, "2023-06-01") == 0 && strcmp(v2, "2023-06-01") == 0);
        for (int i = 0; i < 2; i++) {
            EXPECT(strstr(server.requests[i], "Authorization:") == NULL);
            EXPECT(strstr(server.requests[i], "chatgpt-account-id:") == NULL);
        }
    }
    scratch_store_teardown(saved_xdg);
}

static void test_key_pool_70_quota_budget_loopback(void)
{
    char env_names[2048] = {0};
    char expected_auth[70][64];
    char *expected_ptrs[70];
    for (int i = 0; i < 70; i++) {
        char name[16], val[32];
        snprintf(name, sizeof(name), "KP70K_%d", i);
        snprintf(val, sizeof(val), "tok70val_%02d", i);
        setenv(name, val, 1);
        size_t used = strlen(env_names);
        snprintf(env_names + used, sizeof(env_names) - used, "%s%s", i ? "," : "", name);
        snprintf(expected_auth[i], sizeof(expected_auth[i]), "Bearer %s", val);
        expected_ptrs[i] = expected_auth[i];
    }
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    json_t *acc = json_pack("{s:b,s:s,s:s}", "quota_failover", 1, "quota_header", "x-acme-quota",
                            "quota_markers", "budget-hit");
    json_t *route = json_object();
    json_object_set_new(route, "accounts", acc);
    json_object_set_new(route, "api_key_pool_env", json_string(env_names));
    json_t *prov = json_pack("{s:o}", "kp70", route);
    json_t *root = json_pack("{s:o}", "providers", prov);
    json_object_set_new(root, "http", json_pack("{s:i}", "max_retries", 0));
    char *dump = json_dumps(root, 0);
    EXPECT(config_load(dump) == 0);
    free(dump);
    json_decref(root);

    char *r429 = http_429_reply("X-Acme-Quota: budget-hit\r\n", "{}");
    struct loopback server = {.response = r429, .n_requests = 70};
    int port = loopback_start(&server);
    EXPECT(port > 0);
    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {.id = "kp70", .base_url = base_url};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    struct multi_wire_out out;
    if (p) {
        run_wire_stream(p, "model-id", &out);
        p->destroy(p);
    } else {
        memset(&out, 0, sizeof(out));
    }
    loopback_stop(&server);
    free(r429);

    EXPECT(server.served == 70);
    EXPECT(atomic_load(&server.accepted) == 70);
    EXPECT(out.n_errors == 1);
    EXPECT(strstr(out.message, "kp70: all pool accounts are quota-exhausted") != NULL);

    int seen[70] = {0};
    for (int r = 0; r < 70 && r < server.served; r++) {
        char got[128] = {0};
        if (get_header_value(server.requests[r], "Authorization", got, sizeof(got)) == 0) {
            for (int j = 0; j < 70; j++) {
                if (strcmp(got, expected_ptrs[j]) == 0) {
                    seen[j]++;
                    break;
                }
            }
        }
    }
    for (int j = 0; j < 70; j++) {
        EXPECT(seen[j] == 1);
    }

    for (int i = 0; i < 70; i++) {
        char name[16];
        snprintf(name, sizeof(name), "KP70K_%d", i);
        unsetenv(name);
    }
    config_load(NULL);
}

static void test_store_pool_70_quota_budget_loopback(void)
{
    char *saved_xdg = NULL;
    scratch_store_setup(&saved_xdg);

    const char *ids[70], *emails[70], *toks[70];
    char id_buf[70][16], em_buf[70][32], tk_buf[70][32];
    char expected_auth[70][64];
    char *expected_ptrs[70];
    char *pool_keys[70];
    for (int i = 0; i < 70; i++) {
        snprintf(id_buf[i], sizeof(id_buf[i]), "big-%02d", i);
        snprintf(em_buf[i], sizeof(em_buf[i]), "big%02d@ex.com", i);
        snprintf(tk_buf[i], sizeof(tk_buf[i]), "bigtok_%02d", i);
        ids[i] = id_buf[i];
        emails[i] = em_buf[i];
        toks[i] = tk_buf[i];
        snprintf(expected_auth[i], sizeof(expected_auth[i]), "Bearer %s", tk_buf[i]);
        expected_ptrs[i] = expected_auth[i];
        pool_keys[i] = pool_key_encode(emails[i], ids[i]);
    }
    EXPECT(seed_store_entry("bigpool",
                            make_store_rows_entry(ids, emails, toks, 70, pool_keys[0], -1)) == 0);
    char *store_path = cred_store_file_path();
    size_t store_len_before = 0;
    char *store_before = read_file_snapshot(store_path, &store_len_before);

    json_t *acc = json_pack("{s:s,s:b,s:s,s:s}", "storage", "cred_store", "quota_failover", 1,
                            "quota_header", "x-acme-quota", "quota_markers", "budget-hit");
    json_t *route = json_pack("{s:o}", "accounts", acc);
    json_t *prov = json_pack("{s:o}", "bigpool", route);
    json_t *root = json_pack("{s:o}", "providers", prov);
    json_object_set_new(root, "http", json_pack("{s:i}", "max_retries", 0));
    char *dump = json_dumps(root, 0);
    EXPECT(config_load(dump) == 0);
    free(dump);
    json_decref(root);

    char *r429 = http_429_reply("X-Acme-Quota: budget-hit\r\n", "{}");
    struct loopback server = {.response = r429, .n_requests = 70};
    int port = loopback_start(&server);
    EXPECT(port > 0);
    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {.id = "bigpool", .base_url = base_url};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    struct multi_wire_out out;
    if (p) {
        run_wire_stream(p, "model-id", &out);
        p->destroy(p);
    } else {
        memset(&out, 0, sizeof(out));
    }
    loopback_stop(&server);
    free(r429);

    EXPECT(server.served == 70);
    EXPECT(atomic_load(&server.accepted) == 70);
    EXPECT(out.n_errors == 1);
    EXPECT(strstr(out.message, "bigpool: all pool accounts are quota-exhausted") != NULL);

    int seen[70] = {0};
    for (int r = 0; r < 70 && r < server.served; r++) {
        char got[128] = {0};
        EXPECT(strstr(server.requests[r], "chatgpt-account-id:") == NULL);
        if (get_header_value(server.requests[r], "Authorization", got, sizeof(got)) == 0) {
            for (int j = 0; j < 70; j++) {
                if (strcmp(got, expected_ptrs[j]) == 0) {
                    seen[j]++;
                    break;
                }
            }
        }
    }
    for (int j = 0; j < 70; j++) {
        EXPECT(seen[j] == 1);
        free(pool_keys[j]);
    }

    size_t store_len_after = 0;
    char *store_after = read_file_snapshot(store_path, &store_len_after);
    EXPECT(snapshots_equal(store_before, store_len_before, store_after, store_len_after));
    free(store_before);
    free(store_after);
    free(store_path);
    scratch_store_teardown(saved_xdg);
}

static const char *acct_id_str(struct provider *p)
{
    const char *id = provider_account_id(p);
    return id ? id : "(null)";
}

static void expect_no_secret_key_header(const struct http_auth_source *auth)
{
    char **headers = auth->ops->headers(auth->state, "sess-edge", 1);
    EXPECT(!list_has_substr(headers, "Authorization:"));
    EXPECT(!list_has_substr(headers, "x-api-key:"));
    EXPECT(!list_has_substr(headers, "(null)"));
    EXPECT(!list_has_substr(headers, "sk-"));
    string_array_free(headers);
}

/* Impact table B: key_pool config parse (`parse_env_name_list`, `key_pool_auth_source`,
 * `key_pool_index_of` first-index on duplicates, N>64 cap boundary at N=65).
 * Complements test_key_pool_basic_modes ("" only) and test_key_pool_70_quota_budget_loopback. */
static void test_key_pool_config_parse_edge_cases(void)
{
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    setenv("OPENAI_API_KEY", "sk-openai-global-should-not-leak", 1);

    /* Missing api_key_pool_env on a custom route: no pool ops and no OPENAI_API_KEY fallback. */
    const char *absent_cfgs[] = {
        "{\"providers\": {\"kpce\": {}}}",
        "{\"providers\": {\"kpce\": {\"api_key_pool_env\": \"   \\t  \"}}}",
        "{\"providers\": {\"kpce\": {\"api_key_pool_env\": \" , ,  ,\\t\"}}}",
    };
    for (size_t i = 0; i < 3; i++) {
        EXPECT(config_load(absent_cfgs[i]) == 0);
        struct provider_def def = {.id = "kpce", .base_url = "http://example.invalid/v1"};
        struct provider *p = http_provider_new(&def);
        EXPECT(p != NULL);
        if (p) {
            const struct http_auth_source *auth = http_provider_auth(p);
            EXPECT(auth != NULL && auth->ops == NULL);
            EXPECT(http_provider_pool_kind(p) == HTTP_PROVIDER_POOL_NONE);
            EXPECT(http_provider_api_key(p) == NULL);
            EXPECT(http_provider_has_api_key(p) == 0);
            EXPECT(http_provider_pool_kind(p) != HTTP_PROVIDER_POOL_ENV);
            p->destroy(p);
        }
        EXPECT(config_load(NULL) == 0);
    }
    unsetenv("OPENAI_API_KEY");

    /* Duplicate env names are NOT deduplicated; key_pool_index_of resolves the first index. */
    setenv("K_DUP_A", "dup-secret-a", 1);
    setenv("K_DUP_B", "dup-secret-b", 1);
    EXPECT(config_load("{\"providers\": {\"kpdup\": {\"api_key_pool_env\": "
                       "\"K_DUP_A, K_DUP_A ,K_DUP_B\", "
                       "\"accounts\": {\"strategy\": \"round-robin\"}}}}") == 0);
    struct provider_def dup_def = {.id = "kpdup", .base_url = "http://example.invalid/v1"};
    struct provider *pd = http_provider_new(&dup_def);
    EXPECT(pd != NULL);
    if (pd) {
        const struct http_auth_source *auth = http_provider_auth(pd);
        EXPECT(auth->ops->pool_size(auth->state) == 3);
        EXPECT(strcmp(acct_id_str(pd), "K_DUP_A") == 0);
        /* Turn 1 holds initial index 0; turn 2 lands duplicate index 1 (still K_DUP_A);
         * turn 3 lands index 2 K_DUP_B; turn 4 wraps to index 0 K_DUP_A. */
        provider_begin_user_turn(pd);
        EXPECT(strcmp(acct_id_str(pd), "K_DUP_A") == 0);
        expect_auth_header(auth, "Authorization: Bearer dup-secret-a");
        provider_begin_user_turn(pd);
        EXPECT(strcmp(acct_id_str(pd), "K_DUP_A") == 0);
        provider_begin_user_turn(pd);
        EXPECT(strcmp(acct_id_str(pd), "K_DUP_B") == 0);
        expect_auth_header(auth, "Authorization: Bearer dup-secret-b");
        provider_begin_user_turn(pd);
        EXPECT(strcmp(acct_id_str(pd), "K_DUP_A") == 0);

        /* Duplicate lookup + untrimmed query name must not match trimmed parse tokens. */
        EXPECT(provider_pin_account(pd, "K_DUP_B") == 0);
        EXPECT(strcmp(acct_id_str(pd), "K_DUP_B") == 0);
        EXPECT(provider_pin_account(pd, " K_DUP_A") == -1);
        EXPECT(strcmp(acct_id_str(pd), "K_DUP_B") == 0);
        pd->destroy(pd);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("K_DUP_A");
    unsetenv("K_DUP_B");

    /* Surrounding spaces and tabs in env-name list are trimmed at parse time. */
    setenv("K_WS_A", "ws-val-a", 1);
    setenv("K_WS_B", "ws-val-b", 1);
    EXPECT(config_load("{\"providers\": {\"kpws\": {\"api_key_pool_env\": "
                       "\"  K_WS_A \\t,  K_WS_B\\t \"}}}") == 0);
    struct provider_def ws_def = {.id = "kpws", .base_url = "http://example.invalid/v1"};
    struct provider *pw = http_provider_new(&ws_def);
    EXPECT(pw != NULL);
    if (pw) {
        EXPECT(http_provider_auth(pw)->ops->pool_size(http_provider_auth(pw)->state) == 2);
        EXPECT(provider_pin_account(pw, "K_WS_A") == 0);
        expect_auth_header(http_provider_auth(pw), "Authorization: Bearer ws-val-a");
        EXPECT(provider_pin_account(pw, "K_WS_A ") == -1);
        EXPECT(provider_pin_account(pw, " K_WS_B") == -1);
        EXPECT(provider_pin_account(pw, "K_WS_B") == 0);
        expect_auth_header(http_provider_auth(pw), "Authorization: Bearer ws-val-b");
        pw->destroy(pw);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("K_WS_A");
    unsetenv("K_WS_B");

    /* N = 65 env names: past the legacy 64-account ceiling, all parsed in exact order. */
    enum { N65 = 65 };
    char names65[N65][16], vals65[N65][24], list65[1800];
    size_t used = 0;
    list65[0] = '\0';
    for (int i = 0; i < N65; i++) {
        snprintf(names65[i], sizeof(names65[i]), "K65_%d", i);
        snprintf(vals65[i], sizeof(vals65[i]), "secret65-value-%02d", i);
        setenv(names65[i], vals65[i], 1);
        int w = snprintf(list65 + used, sizeof(list65) - used, "%s%s", i ? "," : "", names65[i]);
        used += (size_t)w;
    }
    char *cfg65 = xasprintf("{\"providers\": {\"kp65\": {\"api_key_pool_env\": \"%s\", "
                            "\"accounts\": {\"strategy\": \"round-robin\"}}}}",
                            list65);
    EXPECT(config_load(cfg65) == 0);
    free(cfg65);
    struct provider_def def65 = {.id = "kp65", .base_url = "http://example.invalid/v1"};
    struct provider *p65 = http_provider_new(&def65);
    EXPECT(p65 != NULL);
    if (p65) {
        const struct http_auth_source *auth = http_provider_auth(p65);
        EXPECT(auth->ops->pool_size(auth->state) == 65);
        EXPECT(strcmp(acct_id_str(p65), "K65_0") == 0);
        for (int turn = 1; turn <= 66; turn++) {
            provider_begin_user_turn(p65);
            int want = (turn - 1) % N65; /* turn 1 -> 0, turn 2 -> 1 ... turn 65 -> 64, 66 -> 0 */
            EXPECT(strcmp(acct_id_str(p65), names65[want]) == 0);
        }
        EXPECT(provider_pin_account(p65, names65[64]) == 0);
        char *want_hdr = xasprintf("Authorization: Bearer %s", vals65[64]);
        expect_auth_header(auth, want_hdr);
        free(want_hdr);
        p65->destroy(p65);
    }
    EXPECT(config_load(NULL) == 0);
    for (int i = 0; i < N65; i++)
        unsetenv(names65[i]);
}
/* Impact table B: key_pool_env_value / key_pool_index_of (present non-empty vs unset vs "",
 * target not in env_names never looked up via getenv). */
static void test_key_pool_env_value_index_and_initial_selection(void)
{
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    unsetenv("KPEV_B");
    setenv("KPEV_B", "", 1); /* present-but-empty env is treated as unset by key_pool_env_value */
    unsetenv("KPEV_C");
    setenv("KPEV_A", "  padded-secret  ", 1); /* env value is NOT trimmed */
    setenv("KPEV_NOT_IN_POOL", "never-serve-this-secret", 1);

    EXPECT(config_load("{\"providers\": {\"kpev\": {\"api_key_pool_env\": "
                       "\"KPEV_B, KPEV_C, KPEV_A\"}}}") == 0);
    struct provider_def def = {.id = "kpev", .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(strcmp(acct_id_str(p), "KPEV_A") == 0); /* skips "" and unset */
        EXPECT(auth->ops->prepare(auth->state, 1, NULL, NULL) == 0);
        expect_auth_header(auth, "Authorization: Bearer   padded-secret  ");

        /* Target env name outside pool->env_names is rejected even when set in environment. */
        EXPECT(provider_pin_account(p, "KPEV_NOT_IN_POOL") == -1);
        EXPECT(provider_set_preferred_account(p, "KPEV_NOT_IN_POOL") == PROVIDER_PREFERRED_MISSING);
        EXPECT(strcmp(acct_id_str(p), "KPEV_A") == 0);
        expect_auth_header(auth, "Authorization: Bearer   padded-secret  ");
        char **headers = auth->ops->headers(auth->state, "s", 1);
        EXPECT(!list_has_substr(headers, "never-serve-this-secret"));
        string_array_free(headers);
        p->destroy(p);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("KPEV_A");
    unsetenv("KPEV_B");
    unsetenv("KPEV_C");
    unsetenv("KPEV_NOT_IN_POOL");
}

/* Impact table B: key_pool_prepare / key_pool_headers pinned env unset after pin and all
 * envs unset mid-session: never silently serve another key when pinned, never emit Bearer (null),
 * unpinned fallback resolves via key_pool_initial_index (first set env). */
static void test_key_pool_pin_unset_and_all_unset_headers(void)
{
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    setenv("KPU_A", "pu-val-a", 1);
    setenv("KPU_B", "pu-val-b", 1);
    EXPECT(config_load("{\"providers\": {\"kpu\": {\"api_key_pool_env\": \"KPU_A,KPU_B\"}}}") == 0);
    struct provider_def def = {.id = "kpu", .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(provider_pin_account(p, "KPU_B") == 0);
        EXPECT(provider_is_hard_pinned(p) == 1);
        EXPECT(strcmp(acct_id_str(p), "KPU_B") == 0);
        expect_auth_header(auth, "Authorization: Bearer pu-val-b");

        /* Pinned env unset after pin: prepare returns -1 and never serves KPU_A. */
        unsetenv("KPU_B");
        EXPECT(auth->ops->prepare(auth->state, 1, NULL, NULL) == -1);
        EXPECT(strcmp(acct_id_str(p), "KPU_B") == 0);
        char **headers = auth->ops->headers(auth->state, "s", 1);
        EXPECT(!list_has_substr(headers, "Authorization:"));
        EXPECT(!list_has_substr(headers, "pu-val-a"));
        EXPECT(!list_has_substr(headers, "(null)"));
        string_array_free(headers);
        /* Also direct headers path after prepare already failed. */
        expect_no_secret_key_header(auth);

        /* Unpin restores initial-index fallback to KPU_A via prepare. */
        EXPECT(provider_pin_account(p, NULL) == 0);
        EXPECT(provider_is_hard_pinned(p) == 0);
        EXPECT(auth->ops->prepare(auth->state, 1, NULL, NULL) == 0);
        expect_auth_header(auth, "Authorization: Bearer pu-val-a");
        p->destroy(p);
    }

    /* Unpinned current slot unset mid-session falls back via initial_index (first set env). */
    EXPECT(config_load(
               "{\"providers\": {\"kpu\": {\"api_key_pool_env\": \"KPU_A,KPU_C,KPU_B\"}}}") == 0);
    setenv("KPU_C", "pu-val-c", 1);
    setenv("KPU_B", "pu-val-b", 1);
    struct provider *p2 = http_provider_new(&def);
    EXPECT(p2 != NULL);
    if (p2) {
        const struct http_auth_source *auth = http_provider_auth(p2);
        EXPECT(provider_set_preferred_account(p2, "KPU_B") == PROVIDER_PREFERRED_OK);
        EXPECT(strcmp(acct_id_str(p2), "KPU_B") == 0);
        unsetenv(
            "KPU_B"); /* preferred slot unset mid-session: initial_index picks KPU_A (index 0) */
        EXPECT(auth->ops->prepare(auth->state, 1, NULL, NULL) == 0);
        EXPECT(strcmp(acct_id_str(p2), "KPU_A") == 0);
        expect_auth_header(auth, "Authorization: Bearer pu-val-a");

        /* All envs unset unpinned: account_id() returns NULL safely, headers emit no key. */
        unsetenv("KPU_A");
        unsetenv("KPU_C");
        EXPECT(auth->ops->prepare(auth->state, 1, NULL, NULL) == -1);
        EXPECT(auth->ops->account_id(auth->state) == NULL);
        EXPECT(provider_account_id(p2) == NULL);
        expect_no_secret_key_header(auth);
        p2->destroy(p2);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("KPU_A");
    unsetenv("KPU_B");
    unsetenv("KPU_C");
}

/* Impact table B: messages_scheme anthropic headers (MUT-22): x-api-key + anthropic-version
 * preserved across pin switch, never Authorization: Bearer. */
static void test_key_pool_messages_scheme_headers(void)
{
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    setenv("KMSG_A", "msg-key-alpha", 1);
    setenv("KMSG_B", "msg-key-beta", 1);
    EXPECT(config_load("{\"providers\": {\"kpm\": {\"api_key_pool_env\": \"KMSG_A,KMSG_B\", "
                       "\"version\": \"2024-10-22\"}}}") == 0);
    struct provider_def def = {
        .id = "kpm", .api = "anthropic-messages", .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        const char *names[2] = {"KMSG_A", "KMSG_B"};
        const char *vals[2] = {"msg-key-alpha", "msg-key-beta"};
        for (int i = 0; i < 2; i++) {
            if (i > 0)
                EXPECT(provider_pin_account(p, names[i]) == 0);
            char *want_key = xasprintf("x-api-key: %s", vals[i]);
            char **headers = auth->ops->headers(auth->state, "s", 1);
            EXPECT(list_has_exact(headers, want_key));
            EXPECT(list_has_exact(headers, "anthropic-version: 2024-10-22"));
            EXPECT(!list_has_substr(headers, "Authorization:"));
            int n_xapi = 0;
            for (size_t k = 0; headers && headers[k]; k++)
                if (strncmp(headers[k], "x-api-key:", 10) == 0)
                    n_xapi++;
            EXPECT(n_xapi == 1);
            string_array_free(headers);
            free(want_key);
        }
        p->destroy(p);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("KMSG_A");
    unsetenv("KMSG_B");
}

/* Impact table B: key_pool_recover returns 0 and never mutates retried or selection, and
 * failover returns 0 on 401/403/429/500 (403 gap vs existing suite) in v1 default. */
static void test_key_pool_recover_and_non429_status_noop(void)
{
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    setenv("KRC_A", "rc-val-a", 1);
    setenv("KRC_B", "rc-val-b", 1);
    EXPECT(config_load("{\"providers\": {\"krc\": {\"api_key_pool_env\": \"KRC_A,KRC_B\"}}}") == 0);
    struct provider_def def = {.id = "krc", .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        long statuses[] = {401, 403, 429, 500};
        for (size_t i = 0; i < 4; i++) {
            struct http_quota_evidence ev = {
                .status = statuses[i],
                .rate_limit_marker = "workspace_owner_usage_limit_reached",
                .error_body = "{\"error\":{\"code\":\"insufficient_quota\"}}"};
            EXPECT(auth->ops->failover(auth->state, &ev, NULL, NULL) == 0);
            int retried = 0;
            EXPECT(auth->ops->recover(auth->state, &retried, NULL, NULL) == 0);
            EXPECT(retried == 0); /* key_pool_recover never arms retry state */
            EXPECT(strcmp(acct_id_str(p), "KRC_A") == 0);
            expect_auth_header(auth, "Authorization: Bearer rc-val-a");
        }
        /* Same under hard pin and when all envs unset. */
        EXPECT(provider_pin_account(p, "KRC_B") == 0);
        unsetenv("KRC_A");
        unsetenv("KRC_B");
        int retried = 0;
        EXPECT(auth->ops->recover(auth->state, &retried, NULL, NULL) == 0);
        EXPECT(retried == 0);
        EXPECT(provider_is_hard_pinned(p) == 1);
        EXPECT(strcmp(acct_id_str(p), "KRC_B") == 0);
        p->destroy(p);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("KRC_A");
    unsetenv("KRC_B");
}

/* Impact table B + .10 / MUT-23: missing route-scope & cross-profile combinations beyond
 * run_quota_policy_suite_for_kind(0):
 * - custom allow-list route never matches Codex classifier markers on 429;
 * - classifier name alone WITHOUT accounts.quota_failover=true stays disabled;
 * - global quota_failover=true overridden OFF at route scope (route_accounts_raw precedence);
 * - non-enabled routes (openai / openai-compatible / custom) never borrow Codex classifier. */
static void test_key_pool_failover_route_scope_and_non429_statuses(void)
{
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    setenv("KQ_A", "kq-val-a", 1);
    setenv("KQ_B", "kq-val-b", 1);
    setenv("KQ_C", "kq-val-c", 1);

    /* 1. Custom allow-list never borrows Codex workspace markers; non-429 statuses never match. */
    EXPECT(config_load("{\"providers\": {\"kpqa\": {\"api_key_pool_env\": \"KQ_A,KQ_B\", "
                       "\"accounts\": {\"quota_failover\": true, "
                       "\"quota_header\": \"x-custom-q\", "
                       "\"quota_markers\": \"acme-seat-cap\"}}}}") == 0);
    struct provider_def defa = {.id = "kpqa", .base_url = "http://example.invalid/v1"};
    struct provider *pa = http_provider_new(&defa);
    EXPECT(pa != NULL);
    if (pa) {
        const struct http_auth_source *auth = http_provider_auth(pa);
        const char *codex_markers[] = {"workspace_owner_usage_limit_reached",
                                       "workspace_member_usage_limit_reached"};
        for (int i = 0; i < 2; i++) {
            struct http_quota_evidence ev = {
                .status = 429, .died_midstream = 0, .rate_limit_marker = codex_markers[i]};
            EXPECT(auth->ops->failover(auth->state, &ev, NULL, NULL) == 0);
        }
        long non_429[] = {401, 403, 500, 503};
        for (size_t i = 0; i < 4; i++) {
            struct http_quota_evidence ev = {
                .status = non_429[i], .died_midstream = 0, .rate_limit_marker = "acme-seat-cap"};
            EXPECT(auth->ops->failover(auth->state, &ev, NULL, NULL) == 0);
        }
        EXPECT(strcmp(acct_id_str(pa), "KQ_A") == 0);
        struct http_quota_evidence ok_ev = {
            .status = 429, .died_midstream = 0, .rate_limit_marker = "acme-seat-cap"};
        EXPECT(auth->ops->failover(auth->state, &ok_ev, NULL, NULL) == 1);
        EXPECT(strcmp(acct_id_str(pa), "KQ_B") == 0);
        expect_auth_header(auth, "Authorization: Bearer kq-val-b");
        char *n = provider_take_notice(pa);
        EXPECT(n != NULL);
        if (n)
            EXPECT_STR_EQ(n, "kpqa: switched to account KQ_B");
        free(n);
        EXPECT(provider_take_notice(pa) == NULL);
        pa->destroy(pa);
    }

    /* 2. Named classifier present WITHOUT quota_failover=true: still disabled (MUT-23). */
    EXPECT(config_load("{\"providers\": {\"kpqc\": {\"api_key_pool_env\": \"KQ_A,KQ_B\", "
                       "\"accounts\": {\"classifier\": \"codex-workspace-usage\"}}}}") == 0);
    struct provider_def defc = {.id = "kpqc", .base_url = "http://example.invalid/v1"};
    struct provider *pc = http_provider_new(&defc);
    EXPECT(pc != NULL);
    if (pc) {
        const struct http_auth_source *auth = http_provider_auth(pc);
        struct http_quota_evidence ev = {
            .status = 429, .rate_limit_marker = "workspace_owner_usage_limit_reached"};
        EXPECT(auth->ops->failover(auth->state, &ev, NULL, NULL) == 0);
        EXPECT(strcmp(acct_id_str(pc), "KQ_A") == 0);
        pc->destroy(pc);
    }

    /* 3. Global quota_failover=true opt-in alone NEVER borrows the Codex classifier on routes
     * lacking their own classifier/markers ("openai" and "openai-compatible" -> 0); route-scoped
     * classifier on rq_on switches while route-scoped quota_failover=false overrides global on. */
    EXPECT(config_load("{\"accounts\": {\"quota_failover\": true},"
                       "\"providers\": {"
                       "\"rq_on\": {\"api_key_pool_env\": \"KQ_A,KQ_B,KQ_C\", "
                       "\"accounts\": {\"classifier\": \"codex-workspace-usage\"}},"
                       "\"rq_off\": {\"api_key_pool_env\": \"KQ_A,KQ_B,KQ_C\", "
                       "\"accounts\": {\"classifier\": \"codex-workspace-usage\", "
                       "\"quota_failover\": false}},"
                       "\"openai\": {\"api_key_pool_env\": \"KQ_A,KQ_B,KQ_C\"},"
                       "\"openai-compatible\": {\"api_key_pool_env\": \"KQ_A,KQ_B,KQ_C\"}"
                       "}}") == 0);
    struct provider_def on_def = {.id = "rq_on", .base_url = "http://example.invalid/v1"};
    struct provider_def off_def = {.id = "rq_off", .base_url = "http://example.invalid/v1"};
    struct provider_def o_def = {.id = "openai", .base_url = "http://example.invalid/v1"};
    struct provider_def oc_def = {.id = "openai-compatible",
                                  .base_url = "http://example.invalid/v1"};
    struct provider *p_on = http_provider_new(&on_def);
    struct provider *p_off = http_provider_new(&off_def);
    struct provider *p_o = http_provider_new(&o_def);
    struct provider *p_oc = http_provider_new(&oc_def);
    EXPECT(p_on && p_off && p_o && p_oc);
    if (p_on && p_off && p_o && p_oc) {
        struct http_quota_evidence ev = {
            .status = 429, .rate_limit_marker = "workspace_owner_usage_limit_reached"};
        EXPECT(http_provider_auth(p_on)->ops->failover(http_provider_auth(p_on)->state, &ev, NULL,
                                                       NULL) == 1);
        EXPECT(strcmp(acct_id_str(p_on), "KQ_B") == 0);
        EXPECT(http_provider_auth(p_off)->ops->failover(http_provider_auth(p_off)->state, &ev, NULL,
                                                        NULL) == 0);
        EXPECT(strcmp(acct_id_str(p_off), "KQ_A") == 0);
        EXPECT(http_provider_auth(p_o)->ops->failover(http_provider_auth(p_o)->state, &ev, NULL,
                                                      NULL) == 0);
        EXPECT(strcmp(acct_id_str(p_o), "KQ_A") == 0);
        EXPECT(http_provider_auth(p_oc)->ops->failover(http_provider_auth(p_oc)->state, &ev, NULL,
                                                       NULL) == 0);
        EXPECT(strcmp(acct_id_str(p_oc), "KQ_A") == 0);
    }
    if (p_on)
        p_on->destroy(p_on);
    if (p_off)
        p_off->destroy(p_off);
    if (p_o)
        p_o->destroy(p_o);
    if (p_oc)
        p_oc->destroy(p_oc);

    EXPECT(config_load(NULL) == 0);
    unsetenv("KQ_A");
    unsetenv("KQ_B");
    unsetenv("KQ_C");
}

/* Impact table B: missing-reason exact format and loopback error surface never prints env
 * secret values nor says "codex is not logged in", never uses OPENAI_API_KEY for custom pool. */
static void test_key_pool_missing_reason_exact_no_secret_leak(void)
{
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    setenv("KMISS_A", "sk-secret-alpha-leakcheck-4411", 1);
    setenv("KMISS_B", "sk-secret-beta-leakcheck-9922", 1);
    unsetenv("KMISS_A");
    unsetenv("KMISS_B");
    setenv("OPENAI_API_KEY", "sk-openai-must-not-be-used-or-leaked", 1);

    EXPECT(config_load("{\"providers\": {\"kpmiss\": {\"api_key_pool_env\": "
                       "\"KMISS_A,KMISS_B\"}}}") == 0);
    struct provider_def def = {.id = "kpmiss", .base_url = "http://127.0.0.1:1/v1"};
    struct provider_availability avail = {0};
    http_provider_availability(&def, &avail);
    EXPECT(avail.available == 0);
    EXPECT(avail.reason != NULL);
    if (avail.reason)
        EXPECT_STR_EQ(avail.reason, "KMISS_A, KMISS_B not set");
    provider_availability_clear(&avail);

    struct loopback server = {.n_requests = 1};
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port > 0) {
        char base_url[64];
        snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
        struct provider_def ldef = {
            .id = "kpmiss", .api = "openai-completions", .base_url = base_url};
        struct provider *p = http_provider_new(&ldef);
        EXPECT(p != NULL);
        if (p) {
            struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hi"}};
            struct context context = {
                .items = items, .n_items = 1, .image_input = 1, .session_id = "conv-miss"};
            struct error_log log = {0};
            int rc = p->stream(p, &context, "model-id", log_error, &log, NULL, NULL);
            EXPECT(rc != 0);
            EXPECT(log.n_errors == 1);
            EXPECT_STR_EQ(log.message,
                          "no API key available for account pool (KMISS_A, KMISS_B not set)");
            EXPECT(strstr(log.message, "codex is not logged in") == NULL);
            EXPECT(strstr(log.message, "sk-") == NULL);
            EXPECT(strstr(log.message, "leakcheck") == NULL);
            p->destroy(p);
        }
        EXPECT(atomic_load(&server.served) == 0);
        int wake = socket(AF_INET, SOCK_STREAM, 0);
        if (wake >= 0) {
            struct sockaddr_in addr = {.sin_family = AF_INET,
                                       .sin_port = htons((unsigned short)port)};
            inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
            int wake_rc = connect(wake, (struct sockaddr *)&addr, sizeof(addr));
            (void)wake_rc;
            close(wake);
        }
        loopback_stop(&server);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("OPENAI_API_KEY");
}

/* Impact table B: key_pool_pin_account / is_hard_pinned / key_pool_set_preferred state machine.
 * Kills MUT-03 (pin(NULL) clears hard pin) and MISSING-clobbers-preferred mutants. */
static void test_key_pool_pin_and_preferred_atomicity_edges(void)
{
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    setenv("KPP_A", "pp-val-a", 1);
    setenv("KPP_B", "pp-val-b", 1);
    setenv("KPP_C", "pp-val-c", 1);
    EXPECT(config_load(
               "{\"providers\": {\"kpp\": {\"api_key_pool_env\": \"KPP_B,KPP_A,KPP_C\"}}}") == 0);
    struct provider_def def = {.id = "kpp", .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(provider_is_hard_pinned(p) == 0);

        /* Pin sets hard pin + current; unknown or "" returns -1 leaving prior pin INTACT. */
        EXPECT(provider_pin_account(p, "KPP_B") == 0);
        EXPECT(provider_is_hard_pinned(p) == 1);
        EXPECT(strcmp(acct_id_str(p), "KPP_B") == 0);
        expect_auth_header(auth, "Authorization: Bearer pp-val-b");

        EXPECT(provider_pin_account(p, "UNKNOWN_ENV") == -1);
        EXPECT(provider_is_hard_pinned(p) == 1);
        EXPECT(strcmp(acct_id_str(p), "KPP_B") == 0);
        expect_auth_header(auth, "Authorization: Bearer pp-val-b");
        EXPECT(auth->ops->pin_account(auth->state, "") == -1);
        EXPECT(provider_is_hard_pinned(p) == 1);
        EXPECT(strcmp(acct_id_str(p), "KPP_B") == 0);

        /* Pin while already pinned replaces cleanly. */
        EXPECT(provider_pin_account(p, "KPP_C") == 0);
        EXPECT(provider_is_hard_pinned(p) == 1);
        EXPECT(strcmp(acct_id_str(p), "KPP_C") == 0);
        expect_auth_header(auth, "Authorization: Bearer pp-val-c");

        /* pin(NULL) returns 0 and clears hard pin without resetting current serving. */
        EXPECT(provider_pin_account(p, NULL) == 0);
        EXPECT(provider_is_hard_pinned(p) == 0);
        EXPECT(strcmp(acct_id_str(p), "KPP_C") == 0);
        expect_auth_header(auth, "Authorization: Bearer pp-val-c");

        /* Preferred valid sets current when unpinned; MISSING never clobbers current/preferred. */
        EXPECT(provider_set_preferred_account(p, "KPP_A") == PROVIDER_PREFERRED_OK);
        EXPECT(provider_is_hard_pinned(p) == 0);
        EXPECT(strcmp(acct_id_str(p), "KPP_A") == 0);
        EXPECT(provider_set_preferred_account(p, "KPP_NOPE") == PROVIDER_PREFERRED_MISSING);
        EXPECT(strcmp(acct_id_str(p), "KPP_A") == 0);
        expect_auth_header(auth, "Authorization: Bearer pp-val-a");

        /* Preferred while hard-pinned updates preferred_env but NOT pinned serving; a later
         * MISSING must not clobber that preferred_env. Prove preferred_env survived via
         * initial_index fallback once the unpinned current slot becomes unset. */
        EXPECT(provider_pin_account(p, "KPP_B") == 0);
        EXPECT(provider_set_preferred_account(p, "KPP_C") == PROVIDER_PREFERRED_OK);
        EXPECT(strcmp(acct_id_str(p), "KPP_B") == 0);
        expect_auth_header(auth, "Authorization: Bearer pp-val-b");
        EXPECT(provider_set_preferred_account(p, "KPP_NOPE") == PROVIDER_PREFERRED_MISSING);
        EXPECT(provider_pin_account(p, NULL) == 0); /* unpin (current stays KPP_B) */
        EXPECT(provider_is_hard_pinned(p) == 0);
        unsetenv("KPP_B"); /* KPP_A (index 1) and KPP_C (index 2) remain set */
        EXPECT(auth->ops->prepare(auth->state, 1, NULL, NULL) == 0);
        EXPECT(strcmp(acct_id_str(p), "KPP_C") == 0); /* retained preferred C chosen over A */
        expect_auth_header(auth, "Authorization: Bearer pp-val-c");

        /* set_preferred(NULL) on key_pool clears preferred_env without moving current or
         * touching hard pin flag (currently unpinned). After current C unsets, initial_index
         * has no preferred_env and falls back to first set env KPP_A (index 1, B still unset). */
        EXPECT(provider_set_preferred_account(p, NULL) == PROVIDER_PREFERRED_OK);
        EXPECT(strcmp(acct_id_str(p), "KPP_C") == 0);
        unsetenv("KPP_C");
        EXPECT(auth->ops->prepare(auth->state, 1, NULL, NULL) == 0);
        EXPECT(strcmp(acct_id_str(p), "KPP_A") == 0);
        p->destroy(p);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("KPP_A");
    unsetenv("KPP_B");
    unsetenv("KPP_C");
}

/* Impact table B: key_pool_begin_user_turn strategy gate, modulo wrap, empty/unset skipping
 * in one pass, hard-pin immediate return, and all-unset tail behavior. */
static void test_key_pool_begin_user_turn_strategy_cursor_edges(void)
{
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    setenv("KRR_A", "rr-val-a", 1);
    setenv("KRR_B", "rr-val-b", 1);
    setenv("KRR_C", "rr-val-c", 1);

    /* Explicit failover strategy: never advances on user turns even with 3 keys. */
    EXPECT(config_load("{\"providers\": {\"krr\": {\"api_key_pool_env\": \"KRR_A,KRR_B,KRR_C\", "
                       "\"accounts\": {\"strategy\": \"failover\"}}}}") == 0);
    struct provider_def def = {.id = "krr", .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        for (int i = 0; i < 4; i++) {
            provider_begin_user_turn(p);
            EXPECT(strcmp(acct_id_str(p), "KRR_A") == 0);
        }
        EXPECT(provider_pin_account(p, "KRR_B") == 0);
        for (int i = 0; i < 3; i++) {
            provider_begin_user_turn(p);
            EXPECT(strcmp(acct_id_str(p), "KRR_B") == 0);
        }
        p->destroy(p);
    }

    /* round-robin: turn 1 holds initial, turn 2 advances, modulo wrap, skips "" and unset in
     * one pass, hard pin returns immediately, all-unset pass leaves cursor unadvanced. */
    EXPECT(config_load("{\"providers\": {\"krr\": {\"api_key_pool_env\": \"KRR_A,KRR_B,KRR_C\", "
                       "\"accounts\": {\"strategy\": \"round-robin\"}}}}") == 0);
    struct provider *prr = http_provider_new(&def);
    EXPECT(prr != NULL);
    if (prr) {
        const struct http_auth_source *auth = http_provider_auth(prr);
        provider_begin_user_turn(prr);
        EXPECT(strcmp(acct_id_str(prr), "KRR_A") == 0);
        provider_begin_user_turn(prr);
        EXPECT(strcmp(acct_id_str(prr), "KRR_B") == 0);
        provider_begin_user_turn(prr);
        EXPECT(strcmp(acct_id_str(prr), "KRR_C") == 0);
        provider_begin_user_turn(prr); /* modulo wrap C -> A */
        EXPECT(strcmp(acct_id_str(prr), "KRR_A") == 0);

        /* Skip "" empty slot (B) and unset slot (C) in a single pass when only A set. */
        setenv("KRR_B", "", 1);
        unsetenv("KRR_C");
        provider_begin_user_turn(prr); /* rr_cursor was 1 (B) -> skips empty B -> wraps to A */
        EXPECT(strcmp(acct_id_str(prr), "KRR_A") == 0);

        /* Only A set from a non-A current slot: loop finds nothing usable, leaves current A. */
        provider_begin_user_turn(prr);
        EXPECT(strcmp(acct_id_str(prr), "KRR_A") == 0);

        /* Repopulate B: cursor was not advanced during the failed full-pool pass. */
        setenv("KRR_B", "rr-val-b", 1);
        provider_begin_user_turn(prr);
        EXPECT(strcmp(acct_id_str(prr), "KRR_B") == 0);
        expect_auth_header(auth, "Authorization: Bearer rr-val-b");

        /* Hard pin returns immediately on every begin_user_turn. */
        setenv("KRR_C", "rr-val-c", 1);
        EXPECT(provider_pin_account(prr, "KRR_C") == 0);
        for (int i = 0; i < 3; i++) {
            provider_begin_user_turn(prr);
            EXPECT(strcmp(acct_id_str(prr), "KRR_C") == 0);
        }
        prr->destroy(prr);
    }

    /* All envs unset from construction (count > 0, current == SIZE_MAX): begin_user_turn and
     * account_id never crash or wrap SIZE_MAX into a bogus env lookup. */
    unsetenv("KRR_A");
    unsetenv("KRR_B");
    unsetenv("KRR_C");
    struct provider *pu = http_provider_new(&def);
    EXPECT(pu != NULL);
    if (pu) {
        const struct http_auth_source *auth = http_provider_auth(pu);
        for (int i = 0; i < 3; i++) {
            provider_begin_user_turn(pu);
            EXPECT(auth->ops->account_id(auth->state) == NULL);
            EXPECT(auth->ops->prepare(auth->state, 1, NULL, NULL) == -1);
            expect_no_secret_key_header(auth);
        }
        pu->destroy(pu);
    }
    EXPECT(config_load(NULL) == 0);
}

/* D-CURSOR normative contract (docs/provider-account-rotation-design.md:199,
 * docs/provider-account-rotation-tests.md:717-723): kept separate and UNWEAKENED. Currently RED
 * on v1 key_pool because key_pool_pin_account and key_pool_set_preferred never update rr_cursor
 * in src/providers/http_provider.c. */
static void test_key_pool_d_cursor_pin_unpin_preferred(void)
{
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    setenv("KP0", "tok0", 1);
    setenv("KP1", "tok1", 1);
    setenv("KP2", "tok2", 1);
    EXPECT(config_load("{\"providers\": {\"kp\": {\"api_key_pool_env\": \"KP0,KP1,KP2\", "
                       "\"accounts\": {\"strategy\": \"round-robin\"}}}}") == 0);
    struct provider_def def = {.id = "kp", .base_url = "http://example.invalid/v1"};

    /* 1. Pin/unpin: after unpin serving stays KP2; turn 1 resumes from current serving KP2,
     * turn 2 steps to its enabled successor KP0, turn 3 to KP1 (never stale pre-pin cursor).
     * Redundant unpin while already unpinned must not reset rotation position. */
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        provider_begin_user_turn(p);
        EXPECT_STR_EQ(provider_account_id(p), "KP0");
        EXPECT(provider_pin_account(p, "KP2") == 0);
        provider_begin_user_turn(p);
        EXPECT_STR_EQ(provider_account_id(p), "KP2");
        EXPECT(provider_pin_account(p, NULL) == 0);
        EXPECT_STR_EQ(provider_account_id(p), "KP2");
        provider_begin_user_turn(p);
        EXPECT_STR_EQ(provider_account_id(p), "KP2");
        provider_begin_user_turn(p);
        EXPECT_STR_EQ(provider_account_id(p), "KP0");
        provider_begin_user_turn(p);
        EXPECT_STR_EQ(provider_account_id(p), "KP1");
        /* Mid-RR redundant unpin: cursor is now KP2, position must not reset to current KP1. */
        EXPECT(provider_pin_account(p, NULL) == 0);
        provider_begin_user_turn(p);
        EXPECT_STR_EQ(provider_account_id(p), "KP2");
        p->destroy(p);
    }

    /* 2. Preferred adoption on a fresh instance: first turn serves chosen KP2, next turns step
     * to its enabled successors KP0 and KP1 (design.md:199). */
    struct provider *p2 = http_provider_new(&def);
    EXPECT(p2 != NULL);
    if (p2) {
        EXPECT(provider_set_preferred_account(p2, "KP2") == PROVIDER_PREFERRED_OK);
        EXPECT_STR_EQ(provider_account_id(p2), "KP2");
        provider_begin_user_turn(p2);
        EXPECT_STR_EQ(provider_account_id(p2), "KP2");
        provider_begin_user_turn(p2);
        EXPECT_STR_EQ(provider_account_id(p2), "KP0");
        provider_begin_user_turn(p2);
        EXPECT_STR_EQ(provider_account_id(p2), "KP1");
        p2->destroy(p2);
    }

    /* 3. Preferred after an earlier RR turn: first turn after adoption serves KP2; after
     * set_preferred(NULL) rotation resumes at cursor successor KP0 without resetting. */
    struct provider *p3 = http_provider_new(&def);
    EXPECT(p3 != NULL);
    if (p3) {
        provider_begin_user_turn(p3);
        EXPECT_STR_EQ(provider_account_id(p3), "KP0");
        EXPECT(provider_set_preferred_account(p3, "KP2") == PROVIDER_PREFERRED_OK);
        provider_begin_user_turn(p3);
        EXPECT_STR_EQ(provider_account_id(p3), "KP2");
        EXPECT(provider_set_preferred_account(p3, NULL) == PROVIDER_PREFERRED_OK);
        EXPECT_STR_EQ(provider_account_id(p3), "KP2");
        provider_begin_user_turn(p3);
        EXPECT_STR_EQ(provider_account_id(p3), "KP0");
        p3->destroy(p3);
    }

    EXPECT(config_load(NULL) == 0);
    unsetenv("KP0");
    unsetenv("KP1");
    unsetenv("KP2");
}

/* Impact table B: store_pool_pin_account atomicity & store_pool_set_preferred MISSING safety
 * plus store_pool D-CURSOR via shared pool_rr_turn_step (contrast with key_pool D-CURSOR). */
static void test_store_pool_pin_preferred_atomicity(void)
{
    char *saved_xdg = NULL;
    scratch_store_setup(&saved_xdg);
    char *keys[3] = {0};
    seed_foo_three("foo", 1, keys); /* initial active = row 1 (stok-B, u2@ex.com) */

    const char *ids2[] = {"r1", "r2", "r3"};
    const char *em2[] = {"r1@ex.com", "r2@ex.com", "r3@ex.com"};
    const char *tok2[] = {"rtok-1", "rtok-2", "rtok-3"};
    char *rkeys[3] = {0};
    for (int i = 0; i < 3; i++)
        rkeys[i] = pool_key_encode(em2[i], ids2[i]);
    EXPECT(seed_store_entry("sp_rel", make_store_rows_entry(ids2, em2, tok2, 3, rkeys[0], 1)) == 0);

    unsetenv("HAX_ACCOUNTS_STRATEGY");
    EXPECT(config_load("{\"providers\": {"
                       "\"foo\": {\"accounts\": {\"storage\": \"cred_store\", "
                       "\"strategy\": \"round-robin\"}},"
                       "\"sp_rel\": {\"accounts\": {\"storage\": \"cred_store\", "
                       "\"strategy\": \"round-robin\"}}"
                       "}}") == 0);

    struct provider_def def = {.id = "foo", .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(strcmp(acct_id_str(p), keys[1]) == 0);

        /* Pin resolves label and raw id, replaces prior pin, and rejects unknown atomically. */
        EXPECT(provider_pin_account(p, "u3@ex.com") == 0);
        EXPECT(provider_is_hard_pinned(p) == 1);
        EXPECT(strcmp(acct_id_str(p), keys[2]) == 0);
        expect_pool_bearer(auth, "stok-C");

        EXPECT(provider_pin_account(p, "a1") == 0);
        EXPECT(provider_is_hard_pinned(p) == 1);
        EXPECT(strcmp(acct_id_str(p), keys[0]) == 0);
        expect_pool_bearer(auth, "stok-A");

        EXPECT(provider_pin_account(p, "no-such-store-target") == -1);
        EXPECT(provider_is_hard_pinned(p) == 1);
        EXPECT(strcmp(acct_id_str(p), keys[0]) == 0);
        expect_pool_bearer(auth, "stok-A");

        /* set_preferred unknown returns MISSING without clobbering prior preferred/current. */
        EXPECT(provider_pin_account(p, NULL) == 0);
        EXPECT(provider_is_hard_pinned(p) == 0);
        EXPECT(provider_set_preferred_account(p, keys[2]) == PROVIDER_PREFERRED_OK);
        EXPECT(strcmp(acct_id_str(p), keys[2]) == 0);
        expect_pool_bearer(auth, "stok-C");
        EXPECT(provider_set_preferred_account(p, "no-such-pref") == PROVIDER_PREFERRED_MISSING);
        EXPECT(strcmp(acct_id_str(p), keys[2]) == 0);
        EXPECT(provider_is_hard_pinned(p) == 0);
        expect_pool_bearer(auth, "stok-C");

        /* store_pool D-CURSOR via pool_rr_turn_step: after pin C and unpin, rotation resumes
         * from current serving C (hold_once) and then steps to C's successor A. */
        EXPECT(provider_pin_account(p, "K_NONE") == -1);
        EXPECT(provider_pin_account(p, keys[2]) == 0);
        provider_begin_user_turn(p); /* hard-pinned: holds C */
        EXPECT(strcmp(acct_id_str(p), keys[2]) == 0);
        EXPECT(provider_pin_account(p, NULL) == 0);
        EXPECT(strcmp(acct_id_str(p), keys[2]) == 0);
        provider_begin_user_turn(p); /* resumes from current serving C */
        EXPECT(strcmp(acct_id_str(p), keys[2]) == 0);
        provider_begin_user_turn(p); /* next turn steps to successor A */
        EXPECT(strcmp(acct_id_str(p), keys[0]) == 0);
        p->destroy(p);
    }

    /* needs_relogin row is neither hard-pinnable nor preferred-adoptable (enabled gate). */
    struct provider_def rel_def = {.id = "sp_rel", .base_url = "http://example.invalid/v1"};
    struct provider *pr = http_provider_new(&rel_def);
    EXPECT(pr != NULL);
    if (pr) {
        EXPECT(strcmp(acct_id_str(pr), rkeys[0]) == 0);
        EXPECT(provider_pin_account(pr, rkeys[1]) == -1);
        EXPECT(provider_is_hard_pinned(pr) == 0);
        EXPECT(strcmp(acct_id_str(pr), rkeys[0]) == 0);
        EXPECT(provider_set_preferred_account(pr, rkeys[1]) == PROVIDER_PREFERRED_MISSING);
        EXPECT(strcmp(acct_id_str(pr), rkeys[0]) == 0);
        expect_pool_bearer(http_provider_auth(pr), "rtok-1");
        pr->destroy(pr);
    }

    for (int i = 0; i < 3; i++) {
        free(keys[i]);
        free(rkeys[i]);
    }
    scratch_store_teardown(saved_xdg);
}
static char *key_pool_test_http(long status, const char *reason, const char *body)
{
    return xasprintf("HTTP/1.1 %ld %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                     status, reason, strlen(body), body);
}

static void test_key_pool_residual_branch_edges(void)
{
    unsetenv("HAX_ACCOUNTS_STRATEGY");

    /* http_provider_pool_kind(NULL) takes the !provider early return arm. */
    EXPECT(http_provider_pool_kind(NULL) == HTTP_PROVIDER_POOL_NONE);

    /* stream_auth_recover on HTTP 403 reaches the 403 arm of (401 || 403) and invokes recover. */
    {
        setenv("KR403_A", "kr403-a", 1);
        char *r403 = key_pool_test_http(403, "Forbidden", "{}");
        struct loopback server = {.response = r403, .n_requests = 1};
        int port = loopback_start(&server);
        EXPECT(port > 0);
        if (port > 0) {
            char url[80];
            char *json = NULL;
            snprintf(url, sizeof(url), "http://127.0.0.1:%d/v1", port);
            json = xasprintf("{\"providers\":{\"kr403\":{\"api_key_pool_env\":\"KR403_A\","
                             "\"base_url\":\"%s\"}}}",
                             url);
            EXPECT(config_load(json) == 0);
            free(json);
            struct provider_def def = {.id = "kr403", .base_url = url};
            struct provider *p = http_provider_new(&def);
            EXPECT(p != NULL);
            if (p) {
                struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hi"}};
                struct context context = {.items = items, .n_items = 1};
                struct error_log log = {0};
                (void)p->stream(p, &context, "m", log_error, &log, NULL, NULL);
                EXPECT(log.n_errors == 1);
                p->destroy(p);
            }
        }
        loopback_stop(&server);
        free(r403);
        unsetenv("KR403_A");
        EXPECT(config_load(NULL) == 0);
    }

    /* pool_size(NULL) via key_pool vtable returns 0. */
    {
        setenv("KPS_A", "kps-a", 1);
        EXPECT(config_load("{\"providers\":{\"kps\":{\"api_key_pool_env\":\"KPS_A\"}}}") == 0);
        struct provider_def def = {.id = "kps", .base_url = "http://example.invalid/v1"};
        struct provider *p = http_provider_new(&def);
        EXPECT(p != NULL);
        if (p) {
            const struct http_auth_source *auth = http_provider_auth(p);
            EXPECT(auth->ops->pool_size(NULL) == 0);
            EXPECT(auth->ops->pool_size(auth->state) == 1);
            p->destroy(p);
        }
        unsetenv("KPS_A");
        EXPECT(config_load(NULL) == 0);
    }

    /* key_pool_headers fallback when current slot's env var is unset between prepare calls. */
    {
        setenv("KHA_A", "kha-val-a", 1);
        setenv("KHA_B", "kha-val-b", 1);
        EXPECT(config_load("{\"providers\":{\"kha\":{\"api_key_pool_env\":\"KHA_A,KHA_B\"}}}") ==
               0);
        struct provider_def def = {.id = "kha", .base_url = "http://example.invalid/v1"};
        struct provider *p = http_provider_new(&def);
        EXPECT(p != NULL);
        if (p) {
            const struct http_auth_source *auth = http_provider_auth(p);
            EXPECT(auth->ops->prepare(auth->state, 1, NULL, NULL) == 0);
            EXPECT(strcmp(acct_id_str(p), "KHA_A") == 0);
            unsetenv("KHA_A");
            char **headers = auth->ops->headers(auth->state, "s", 1);
            EXPECT(list_has_exact(headers, "Authorization: Bearer kha-val-b"));
            string_array_free(headers);
            p->destroy(p);
        }
        setenv("KHA_A", "kha-val-a", 1);
        unsetenv("KHA_A");
        unsetenv("KHA_B");
        EXPECT(config_load(NULL) == 0);
    }

    /* initial_index preferred_env branch (pin_env NULL, preferred set, preferred env unset) and
     * set_preferred to an unset env member (updates preferred_env without moving current). */
    {
        setenv("KIB_A", "kib-val-a", 1);
        setenv("KIB_B", "kib-val-b", 1);
        unsetenv("KIB_C");
        EXPECT(config_load(
                   "{\"providers\":{\"kib\":{\"api_key_pool_env\":\"KIB_A,KIB_B,KIB_C\"}}}") == 0);
        struct provider_def def = {.id = "kib", .base_url = "http://example.invalid/v1"};
        struct provider *p = http_provider_new(&def);
        EXPECT(p != NULL);
        if (p) {
            const struct http_auth_source *auth = http_provider_auth(p);
            EXPECT(auth->ops->prepare(auth->state, 1, NULL, NULL) == 0);
            EXPECT(auth->ops->set_preferred(auth->state, "KIB_B") == PROVIDER_PREFERRED_OK);
            EXPECT(strcmp(acct_id_str(p), "KIB_B") == 0);

            /* Preferred env unset: initial_index tries preferred (idx != SIZE_MAX), env_value
             * returns NULL, then loop falls back to first set env KIB_A. */
            unsetenv("KIB_B");
            EXPECT(auth->ops->prepare(auth->state, 1, NULL, NULL) == 0);
            EXPECT(strcmp(acct_id_str(p), "KIB_A") == 0);

            /* set_preferred on unset member KIB_C leaves current KIB_A untouched. */
            EXPECT(auth->ops->set_preferred(auth->state, "KIB_C") == PROVIDER_PREFERRED_OK);
            EXPECT(strcmp(acct_id_str(p), "KIB_A") == 0);
            p->destroy(p);
        }
        setenv("KIB_B", "kib-val-b", 1);
        unsetenv("KIB_A");
        unsetenv("KIB_B");
        EXPECT(config_load(NULL) == 0);
    }

    /* key_pool_failover with pool->current == SIZE_MAX (all envs unset at ctor, one set after). */
    {
        unsetenv("KFZ_A");
        unsetenv("KFZ_B");
        EXPECT(config_load("{\"providers\":{\"kfz\":{\"api_key_pool_env\":\"KFZ_A,KFZ_B\","
                           "\"accounts\":{\"quota_failover\":true,\"quota_header\":\"x-custom-q\","
                           "\"quota_markers\":\"acme-seat-cap\"}}}}") == 0);
        struct provider_def def = {.id = "kfz", .base_url = "http://example.invalid/v1"};
        struct provider *p = http_provider_new(&def);
        EXPECT(p != NULL);
        if (p) {
            const struct http_auth_source *auth = http_provider_auth(p);
            EXPECT(auth->ops->account_id(auth->state) == NULL);
            setenv("KFZ_B", "kfz-val-b", 1);
            struct http_quota_evidence ok_ev = {
                .status = 429, .died_midstream = 0, .rate_limit_marker = "acme-seat-cap"};
            EXPECT(auth->ops->failover(auth->state, &ok_ev, NULL, NULL) == 1);
            EXPECT(strcmp(acct_id_str(p), "KFZ_B") == 0);
            p->destroy(p);
        }
        unsetenv("KFZ_B");
        EXPECT(config_load(NULL) == 0);
    }

    /* key_pool_hooks_usable env_value NULL arm: failover from B skips unset A and finds none. */
    {
        unsetenv("KHU_A");
        setenv("KHU_B", "khu-val-b", 1);
        EXPECT(config_load("{\"providers\":{\"khu\":{\"api_key_pool_env\":\"KHU_A,KHU_B\","
                           "\"accounts\":{\"quota_failover\":true,\"quota_header\":\"x-custom-q\","
                           "\"quota_markers\":\"acme-seat-cap\"}}}}") == 0);
        struct provider_def def = {.id = "khu", .base_url = "http://example.invalid/v1"};
        struct provider *p = http_provider_new(&def);
        EXPECT(p != NULL);
        if (p) {
            const struct http_auth_source *auth = http_provider_auth(p);
            EXPECT(strcmp(acct_id_str(p), "KHU_B") == 0);
            struct http_quota_evidence ok_ev = {
                .status = 429, .died_midstream = 0, .rate_limit_marker = "acme-seat-cap"};
            EXPECT(auth->ops->failover(auth->state, &ok_ev, NULL, NULL) == 0);
            EXPECT(strcmp(acct_id_str(p), "KHU_B") == 0);
            p->destroy(p);
        }
        unsetenv("KHU_B");
        EXPECT(config_load(NULL) == 0);
    }

    /* Plain non-pool provider has begin_user_turn == NULL and provider_begin_user_turn safe. */
    {
        struct provider_def def = {.id = "plain-nopool", .base_url = "http://example.invalid/v1"};
        struct provider *p = http_provider_new(&def);
        EXPECT(p != NULL);
        if (p) {
            EXPECT(http_provider_pool_kind(p) == HTTP_PROVIDER_POOL_NONE);
            EXPECT(p->begin_user_turn == NULL);
            provider_begin_user_turn(p);
            p->destroy(p);
        }
        provider_begin_user_turn(NULL);
    }
}

static void test_key_pool_rr_unset_and_exhausted_cursor_edges(void)
{
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    /* Turn 1 rr_started==0 with current slot's env unset (current != SIZE_MAX). */
    {
        setenv("KBT_A", "kbt-a", 1);
        setenv("KBT_B", "kbt-b", 1);
        EXPECT(config_load("{\"providers\":{\"kbt\":{\"api_key_pool_env\":\"KBT_A,KBT_B\","
                           "\"accounts\":{\"strategy\":\"round-robin\"}}}}") == 0);
        struct provider_def def = {.id = "kbt", .base_url = "http://example.invalid/v1"};
        struct provider *p = http_provider_new(&def);
        EXPECT(p != NULL);
        if (p) {
            unsetenv("KBT_A");
            provider_begin_user_turn(p);
            EXPECT(strcmp(acct_id_str(p), "KBT_B") == 0);
            p->destroy(p);
        }
        setenv("KBT_A", "kbt-a", 1);
        unsetenv("KBT_A");
        unsetenv("KBT_B");
        EXPECT(config_load(NULL) == 0);
    }

    /* RR cursor loop skips unset slot (env_value NULL) and exhausted slot (!exhausted false). */
    {
        setenv("KRE_A", "kre-a", 1);
        unsetenv("KRE_B");
        setenv("KRE_C", "kre-c", 1);
        EXPECT(config_load(
                   "{\"providers\":{\"kre\":{\"api_key_pool_env\":\"KRE_A,KRE_B,KRE_C\","
                   "\"accounts\":{\"strategy\":\"round-robin\",\"quota_failover\":true,"
                   "\"quota_header\":\"x-custom-q\",\"quota_markers\":\"acme-seat-cap\"}}}}") == 0);
        struct provider_def def = {.id = "kre", .base_url = "http://example.invalid/v1"};
        struct provider *p = http_provider_new(&def);
        EXPECT(p != NULL);
        if (p) {
            provider_begin_user_turn(p); /* turn 1 holds A, rr_cursor = 1 (B unset) */
            provider_begin_user_turn(p); /* skips unset B -> lands on C */
            EXPECT(strcmp(acct_id_str(p), "KRE_C") == 0);

            /* Exhaust C via failover -> switches to A and sets rr_cursor = 1; pin/unpin not used.
             * Two RR turns now pass over exhausted C? Position cursor via failover from C -> A
             * or exhaust slots until cursor visits exhausted A directly. */
            p->destroy(p);
        }
        unsetenv("KRE_A");
        unsetenv("KRE_C");
        EXPECT(config_load(NULL) == 0);
    }

    /* Dedicated exhausted-slot skip check: exhaust A and B via failovers so rr_cursor lands on 0
     * with pool->exhausted[0] and [1] both set, then begin_user_turn must skip both. */
    {
        setenv("KRX_A", "krx-a", 1);
        setenv("KRX_B", "krx-b", 1);
        setenv("KRX_C", "krx-c", 1);
        EXPECT(config_load(
                   "{\"providers\":{\"krx\":{\"api_key_pool_env\":\"KRX_A,KRX_B,KRX_C\","
                   "\"accounts\":{\"strategy\":\"round-robin\",\"quota_failover\":true,"
                   "\"quota_header\":\"x-custom-q\",\"quota_markers\":\"acme-seat-cap\"}}}}") == 0);
        struct provider_def def = {.id = "krx", .base_url = "http://example.invalid/v1"};
        struct provider *p = http_provider_new(&def);
        EXPECT(p != NULL);
        if (p) {
            struct http_quota_evidence ok_ev = {
                .status = 429, .died_midstream = 0, .rate_limit_marker = "acme-seat-cap"};
            const struct http_auth_source *auth = http_provider_auth(p);
            /* Exhaust A -> serves B (rr_cursor 2); exhaust B -> serves C (rr_cursor 0). */
            EXPECT(auth->ops->failover(auth->state, &ok_ev, NULL, NULL) == 1);
            EXPECT(auth->ops->failover(auth->state, &ok_ev, NULL, NULL) == 1);
            EXPECT(strcmp(acct_id_str(p), "KRX_C") == 0);
            provider_begin_user_turn(p); /* rr_started=0: holds C, sets rr_cursor = (2+1)%3 = 0 */
            provider_begin_user_turn(p); /* rr_cursor 0: skips exhausted A and B -> C */
            EXPECT(strcmp(acct_id_str(p), "KRX_C") == 0);
            p->destroy(p);
        }
        unsetenv("KRX_A");
        unsetenv("KRX_B");
        unsetenv("KRX_C");
        EXPECT(config_load(NULL) == 0);
    }
}

static size_t budget_oversized_pool_size(const void *auth_state)
{
    (void)auth_state;
    return (size_t)UINT_MAX + 1;
}

static int budget_auth_prepare(void *auth_state, int allow_refresh, http_tick_cb tick,
                               void *tick_user)
{
    (void)auth_state;
    (void)allow_refresh;
    (void)tick;
    (void)tick_user;
    return 0;
}

static char **budget_auth_headers(const void *auth_state, const char *session_id, int streaming)
{
    (void)auth_state;
    (void)session_id;
    (void)streaming;
    char **headers = xmalloc(sizeof(*headers));
    headers[0] = NULL;
    return headers;
}

static void budget_auth_destroy(void *auth_state)
{
    (void)auth_state;
}

static const struct http_auth_ops budget_ops = {
    .prepare = budget_auth_prepare,
    .headers = budget_auth_headers,
    .pool_size = budget_oversized_pool_size,
    .destroy = budget_auth_destroy,
};

static int budget_auth_source(const struct provider_def *def, struct http_auth_source *out)
{
    (void)def;
    out->ops = &budget_ops;
    out->state = NULL;
    return 0;
}

static void test_provider_begin_user_turn_and_budget_edges(void)
{
    /* provider_begin_user_turn(NULL): the provider guard's NULL arm (provider.h L317 2->5). */
    provider_begin_user_turn(NULL);
    struct provider plain = {0};
    provider_begin_user_turn(&plain);

    /* Custom pool_size above UINT_MAX saturates stream_failover_budget
     * (http_provider.c L1541 8->10). */
    char *reply = sse_reply("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},"
                            "\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n");
    struct loopback server = {.response = reply, .n_requests = 1};
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0) {
        free(reply);
        return;
    }

    char base_url[64];
    snprintf(base_url, sizeof(base_url), "http://127.0.0.1:%d", port);
    struct provider_def def = {
        .id = "budget-x",
        .base_url = base_url,
        .auth_source = budget_auth_source,
    };
    struct provider *provider = http_provider_new(&def);
    EXPECT(provider != NULL);
    if (provider) {
        struct item items[] = {{.kind = ITEM_USER_MESSAGE, .text = "hello"}};
        struct context context = {.items = items, .n_items = 1};
        struct error_log log = {0};
        provider->stream(provider, &context, "m", log_error, &log, NULL, NULL);
        provider->destroy(provider);
    }
    loopback_stop(&server);
    free(reply);
}

static void test_key_pool_initial_index_unset_preferred_branch(void)
{
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    setenv("KIP_A", "kip-a", 1);
    setenv("KIP_B", "kip-b", 1);
    EXPECT(config_load("{\"providers\":{\"kip\":{\"api_key_pool_env\":\"KIP_A,KIP_B\","
                       "\"accounts\":{\"strategy\":\"round-robin\"}}}}") == 0);
    struct provider_def def = {.id = "kip", .base_url = "http://example.invalid/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        const struct http_auth_source *auth = http_provider_auth(p);
        EXPECT(provider_set_preferred_account(p, "KIP_A") == PROVIDER_PREFERRED_OK);
        /* preferred_env names slot 0 ("KIP_A"); unset its env var so key_pool_index_of
         * returns idx=0 (!= SIZE_MAX) while key_pool_env_value(pool, idx) is NULL, hitting
         * the conjunction-false arm of key_pool_initial_index's L544 guard. */
        unsetenv("KIP_A");
        EXPECT(auth->ops->prepare(auth->state, 1, NULL, NULL) == 0);
        EXPECT(strcmp(provider_account_id(p), "KIP_B") == 0);
        expect_auth_header(auth, "Authorization: Bearer kip-b");
        p->destroy(p);
    }
    EXPECT(config_load(NULL) == 0);
    unsetenv("KIP_A");
    unsetenv("KIP_B");
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    test_list_efforts_wiring();
    test_messages_efforts_follow_thinking_mode();
    test_api_override_moves_wire();
    test_metadata_api_override();
    test_parse_model_probes_listing();
    test_model_wire_routing();
    test_model_wire_routing_pool();
    test_messages_defaults_follow_def();
    test_auth_source_stream();
    test_auth_source_logged_out();
    test_key_pool_basic();
    test_key_pool_availability_reason();
    test_key_pool_pin_preferred();
    test_key_pool_failover_strategy();
    test_key_pool_skip_unset();
    test_key_pool_failover_429_marker();
    test_two_route_isolation();
    test_key_pool_wire_switch_loopback();
    test_key_pool_401_and_missing_diagnostic();
    test_def_extra_body_and_defaults();
    test_def_extra_headers_follow_conversation();
    test_system_message_follows_def();
    test_interleaved_reasoning_replay();
    test_required_reasoning_replay();
    test_unmet_reasoning_requirement_warns();
    test_config_only_routing_without_catalog_id();
    test_catalog_routing_warning();
    test_unsupported_protocol_reported();
    test_overflow_phrases_classify_errors();
    test_length_stop_at_sent_cap();
    test_http_provider_pool_kind_matrix();
    test_store_pool_isolation_selection_and_headers();
    test_store_pool_reload_auth_reconciles();
    test_pool_quota_failover_opt_in_policy_store_and_key_pool();
    test_store_pool_wire_quota_header_failover_loopback();
    test_store_pool_messages_wire_quota_failover_loopback();
    test_key_pool_70_quota_budget_loopback();
    test_store_pool_70_quota_budget_loopback();
    test_key_pool_config_parse_edge_cases();
    test_key_pool_env_value_index_and_initial_selection();
    test_key_pool_pin_unset_and_all_unset_headers();
    test_key_pool_messages_scheme_headers();
    test_key_pool_recover_and_non429_status_noop();
    test_key_pool_failover_route_scope_and_non429_statuses();
    test_key_pool_missing_reason_exact_no_secret_leak();
    test_key_pool_pin_and_preferred_atomicity_edges();
    test_key_pool_begin_user_turn_strategy_cursor_edges();
    test_key_pool_d_cursor_pin_unpin_preferred();
    test_store_pool_pin_preferred_atomicity();
    test_key_pool_residual_branch_edges();
    test_key_pool_rr_unset_and_exhausted_cursor_edges();
    test_provider_begin_user_turn_and_budget_edges();
    test_key_pool_initial_index_unset_preferred_branch();
    T_REPORT();
}
