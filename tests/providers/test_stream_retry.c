/* SPDX-License-Identifier: MIT */
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "config.h"
#include "harness.h"
#include "item.h"
#include "loopback.h"
#include "provider.h"
#include "xalloc.h"
#include "providers/stream_retry.h"
#include "transport/http.h"

#define REQUEST_BODY "{\"model\":\"m\"}"

#define SSE_OK                                                                                     \
    "HTTP/1.1 200 OK\r\nContent-Length: 28\r\nConnection: close\r\n\r\n"                           \
    "event: message\ndata: hello\n\n"

/* Like SSE_OK plus the payload a completion-tracking fake accepts as terminal. */
#define SSE_TERMINAL                                                                               \
    "HTTP/1.1 200 OK\r\nContent-Length: 40\r\nConnection: close\r\n\r\n"                           \
    "event: message\ndata: hello\n\ndata: done\n\n"

/* The body falls short of its declared length: a 2xx stream cut by a transport error. */
#define SSE_TRUNCATED                                                                              \
    "HTTP/1.1 200 OK\r\nContent-Length: 999\r\nConnection: close\r\n\r\n"                          \
    "event: message\ndata: hello\n\n"

/* The terminal payload arrives, then the framing falls short of the declared length. */
#define SSE_TERMINAL_TRUNCATED                                                                     \
    "HTTP/1.1 200 OK\r\nContent-Length: 999\r\nConnection: close\r\n\r\n"                          \
    "event: message\ndata: hello\n\ndata: done\n\n"

/* Fake protocol: parser lifecycle counters plus one text event per SSE data payload. With
 * track_completion set, only a "done" payload marks the stream terminal, and captured usage
 * is exposed for EV_RETRY. */
struct fake_stream {
    stream_cb callback;
    void *callback_user;
    int inits;
    int frees;
    int finalizes;
    int live;
    int headers_built;
    int recover_grants; /* remaining 401 recoveries the hook reports as handled */
    int recover_calls;
    const char *custom_error; /* non-NULL: error_message answers 401 with a copy */
    int track_completion;
    int complete;
    struct stream_usage usage;
};

static char **fake_build_headers(void *ctx)
{
    struct fake_stream *fake = ctx;
    fake->headers_built++;
    char *attempt_header = xasprintf("X-Attempt: %d", fake->headers_built);
    const char *fixed[] = {attempt_header, NULL};
    char **headers = string_array_concat(fixed, NULL);
    free(attempt_header);
    return headers;
}

static void fake_parser_init(void *ctx, stream_cb callback, void *callback_user)
{
    struct fake_stream *fake = ctx;
    fake->callback = callback;
    fake->callback_user = callback_user;
    fake->inits++;
    fake->live = 1;
    fake->complete = 0;
}

static int fake_parser_feed(const char *event_name, const char *data, void *user)
{
    (void)event_name;
    struct fake_stream *fake = user;
    if (strcmp(data, "done") == 0) {
        fake->complete = 1;
        return 0;
    }
    struct stream_event event = {.kind = EV_TEXT_DELTA, .u.text_delta = {.text = data}};
    fake->callback(&event, fake->callback_user);
    return 0;
}

static int fake_parser_complete(void *ctx)
{
    struct fake_stream *fake = ctx;
    return !fake->track_completion || fake->complete;
}

static const struct stream_usage *fake_parser_usage(void *ctx)
{
    struct fake_stream *fake = ctx;
    return fake->track_completion ? &fake->usage : NULL;
}

static void fake_parser_finalize(void *ctx)
{
    struct fake_stream *fake = ctx;
    fake->finalizes++;
    struct stream_event event = {.kind = EV_DONE};
    fake->callback(&event, fake->callback_user);
}

static void fake_parser_free(void *ctx)
{
    struct fake_stream *fake = ctx;
    fake->frees++;
    fake->live = 0;
}

static int fake_recover(void *ctx, long http_status, http_tick_cb tick, void *tick_user)
{
    (void)tick;
    (void)tick_user;
    struct fake_stream *fake = ctx;
    if (http_status != 401)
        return 0;
    fake->recover_calls++;
    if (fake->recover_grants <= 0)
        return 0;
    fake->recover_grants--;
    return 1;
}

static char *fake_error_message(void *ctx, long http_status, const char *error_body)
{
    (void)error_body;
    struct fake_stream *fake = ctx;
    if (http_status != 401 || !fake->custom_error)
        return NULL;
    return xstrdup(fake->custom_error);
}

struct event_log {
    int n_text;
    int n_retry;
    int n_error;
    int n_done;
    int retry_status;
    long retry_usage_input;
    long error_usage_input;
    int error_status;
    char error_code[64];
    char error_detail[128];
    char text[128];
    char error_message[256];
};

static int log_event(const struct stream_event *event, void *user)
{
    struct event_log *log = user;
    switch (event->kind) {
    case EV_TEXT_DELTA:
        log->n_text++;
        snprintf(log->text, sizeof(log->text), "%s", event->u.text_delta.text);
        break;
    case EV_RETRY:
        log->n_retry++;
        log->retry_status = event->u.retry.http_status;
        if (event->u.retry.usage && event->u.retry.usage->input_tokens > 0)
            log->retry_usage_input += event->u.retry.usage->input_tokens;
        break;
    case EV_PROVIDER_ERROR:
        log->n_error++;
        log->error_status = event->u.error.http_status;
        snprintf(log->error_code, sizeof(log->error_code), "%s",
                 event->u.error.code ? event->u.error.code : "");
        snprintf(log->error_detail, sizeof(log->error_detail), "%s",
                 event->u.error.detail ? event->u.error.detail : "");
        if (event->u.error.usage)
            log->error_usage_input = event->u.error.usage->input_tokens;
        snprintf(log->error_message, sizeof(log->error_message), "%s", event->u.error.message);
        break;
    case EV_DONE:
        log->n_done++;
        break;
    default:
        break;
    }
    return 0;
}

struct stream_overrides {
    int recover_null;
    int complete_null;
    int usage_null;
    int error_null;
    int failover_always;
    const char *quota_header;
    int use_tick_abort;     /* tick aborts immediately during the HTTP transfer */
    int abort_after_parser; /* tick stays clear until parser_complete arms the sleep abort */
    int check_served;       /* assert server.served == n_responses when non-zero */
};

static int custom_failover_always(void *ctx, const struct http_quota_evidence *evidence,
                                  http_tick_cb tick, void *tick_user)
{
    (void)ctx;
    (void)evidence;
    (void)tick;
    (void)tick_user;
    return 1;
}

static int tick_abort_after_headers(void *user)
{
    struct loopback *server = user;
    if (!atomic_load(&server->request_read))
        return 0;
    return server->requests[0][0] && strstr(server->requests[0], "\r\n\r\n") != NULL;
}

static int armed_sleep_abort;
static int tick_abort_when_armed(void *user)
{
    (void)user;
    return armed_sleep_abort;
}

static int complete_arming_sleep_abort(void *ctx)
{
    armed_sleep_abort = 1;
    return fake_parser_complete(ctx);
}

static int run_scripted_ovr(const char *const *responses, size_t n_responses,
                            struct fake_stream *fake, struct event_log *log,
                            const struct stream_overrides *ovr)
{
    EXPECT(n_responses <= LOOPBACK_MAX_REQUESTS);
    struct loopback server = {.n_requests = (int)n_responses};
    for (size_t i = 0; i < n_responses && i < LOOPBACK_MAX_REQUESTS; i++)
        server.responses[i] = responses[i];
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return -1;

    char endpoint[64];
    snprintf(endpoint, sizeof(endpoint), "http://127.0.0.1:%d/stream", port);
    struct stream_retry request = {
        .endpoint = endpoint,
        .body = REQUEST_BODY,
        .body_len = sizeof(REQUEST_BODY) - 1,
        .ctx = fake,
        .build_headers = fake_build_headers,
        .parser_init = fake_parser_init,
        .parser_feed = fake_parser_feed,
        .parser_finalize = fake_parser_finalize,
        .parser_free = fake_parser_free,
        .parser_complete = fake_parser_complete,
        .parser_usage = fake_parser_usage,
        .recover = fake_recover,
        .error_message = fake_error_message,
    };
    http_tick_cb tick = NULL;
    void *tick_user = NULL;
    int check_served = 1;
    if (ovr) {
        if (ovr->recover_null)
            request.recover = NULL;
        if (ovr->complete_null)
            request.parser_complete = NULL;
        if (ovr->usage_null)
            request.parser_usage = NULL;
        if (ovr->error_null)
            request.error_message = NULL;
        if (ovr->failover_always)
            request.failover = custom_failover_always;
        if (ovr->quota_header)
            request.quota_marker_header = ovr->quota_header;
        if (ovr->use_tick_abort) {
            server.delay_ms = 150;
            tick = tick_abort_after_headers;
            tick_user = &server;
            check_served = 0;
        }
        if (ovr->abort_after_parser) {
            armed_sleep_abort = 0;
            request.parser_complete = complete_arming_sleep_abort;
            tick = tick_abort_when_armed;
        }
    }
    int result = stream_retry_run(&request, log_event, log, tick, tick_user);
    loopback_stop(&server);
    if (check_served)
        EXPECT(atomic_load(&server.served) == (int)n_responses);
    return result;
}

static int run_scripted(const char *const *responses, size_t n_responses, struct fake_stream *fake,
                        struct event_log *log)
{
    return run_scripted_ovr(responses, n_responses, fake, log, NULL);
}

static void test_success_first_attempt(void)
{
    const char *responses[] = {SSE_OK};
    struct fake_stream fake = {0};
    struct event_log log = {0};
    int result = run_scripted(responses, 1, &fake, &log);

    EXPECT(result == 0);
    EXPECT(log.n_retry == 0);
    EXPECT(log.n_error == 0);
    EXPECT(log.n_done == 1);
    EXPECT_STR_EQ(log.text, "hello");
    EXPECT(fake.inits == 1);
    EXPECT(fake.finalizes == 1);
    EXPECT(fake.frees == 1);
    EXPECT(fake.headers_built == 1);
}

static void test_retry_then_success(void)
{
    const char *responses[] = {
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
        SSE_OK,
    };
    struct fake_stream fake = {0};
    struct event_log log = {0};
    int result = run_scripted(responses, 2, &fake, &log);

    EXPECT(result == 0);
    EXPECT(log.n_retry == 1);
    EXPECT(log.retry_status == 503);
    EXPECT(log.n_error == 0);
    EXPECT(log.n_done == 1);
    EXPECT_STR_EQ(log.text, "hello");
    /* Fresh headers and parser state per attempt; the failed attempt's parser is freed. */
    EXPECT(fake.headers_built == 2);
    EXPECT(fake.inits == 2);
    EXPECT(fake.finalizes == 1);
    EXPECT(fake.frees == 2);
}

static void test_non_retryable_error(void)
{
    const char *responses[] = {
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 35\r\nConnection: close\r\n\r\n"
        "{\"error\":{\"message\":\"bad request\"}}",
    };
    struct fake_stream fake = {0};
    struct event_log log = {0};
    int result = run_scripted(responses, 1, &fake, &log);

    EXPECT(result == 0);
    EXPECT(log.n_retry == 0);
    EXPECT(log.n_error == 1);
    EXPECT(log.error_status == 400);
    EXPECT(strstr(log.error_message, "bad request") != NULL);
    EXPECT(fake.finalizes == 0);
    EXPECT(fake.inits == 1);
    EXPECT(fake.frees == 1);
}

/* The final rejection reports what the server said, for the adapter to classify. */
static void test_rejection_reports_server_error(void)
{
    const char *responses[] = {
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 70\r\nConnection: close\r\n\r\n"
        "{\"error\":{\"message\":\"input too big\",\"code\":\"context_length_exceeded\"}}",
    };
    struct fake_stream fake = {0};
    struct event_log log = {0};
    run_scripted(responses, 1, &fake, &log);

    EXPECT(log.n_error == 1);
    EXPECT_STR_EQ(log.error_code, "context_length_exceeded");
    EXPECT_STR_EQ(log.error_detail, "input too big");
}

static void test_retry_budget_exhausted(void)
{
    const char *responses[] = {
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\nConnection: close\r\n\r\noops1",
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\nConnection: close\r\n\r\noops2",
    };
    setenv("HAX_HTTP_MAX_RETRIES", "1", 1);
    struct fake_stream fake = {0};
    struct event_log log = {0};
    int result = run_scripted(responses, 2, &fake, &log);
    unsetenv("HAX_HTTP_MAX_RETRIES");

    EXPECT(result == 0);
    EXPECT(log.n_retry == 1);
    EXPECT(log.n_error == 1);
    EXPECT(log.error_status == 500);
    EXPECT(strstr(log.error_message, "oops2") != NULL);
    EXPECT(fake.finalizes == 0);
    EXPECT(fake.inits == 2);
    EXPECT(fake.frees == 2);
}

/* A granted recovery redoes the attempt immediately: no EV_RETRY, no retry consumed. */
static void test_recover_redoes_attempt(void)
{
    const char *responses[] = {
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 5\r\nConnection: close\r\n\r\nstale",
        SSE_OK,
    };
    setenv("HAX_HTTP_MAX_RETRIES", "0", 1);
    struct fake_stream fake = {.recover_grants = 1};
    struct event_log log = {0};
    int result = run_scripted(responses, 2, &fake, &log);
    unsetenv("HAX_HTTP_MAX_RETRIES");

    EXPECT(result == 0);
    EXPECT(fake.recover_calls == 1);
    EXPECT(log.n_retry == 0);
    EXPECT(log.n_error == 0);
    EXPECT(log.n_done == 1);
    EXPECT(fake.headers_built == 2);
    EXPECT(fake.inits == 2);
    EXPECT(fake.frees == 2);
}

/* A completion-tracking fake whose parser reports `input_tokens` (nothing when negative). */
static struct fake_stream fake_tracking(long input_tokens)
{
    struct fake_stream fake = {.track_completion = 1};
    fake.usage = (struct stream_usage){
        .input_tokens = input_tokens,
        .output_tokens = -1,
        .cached_tokens = -1,
        .cache_write_tokens = -1,
        .cache_write_1h_tokens = -1,
        .cost = -1,
    };
    return fake;
}

/* A 2xx stream that closes without a terminal state died mid-generation: retried like a
 * transient failure, with the dead attempt's usage carried on EV_RETRY. */
static void test_midstream_death_retried(void)
{
    const char *responses[] = {SSE_OK, SSE_TERMINAL};
    struct fake_stream fake = fake_tracking(7);
    struct event_log log = {0};
    int result = run_scripted(responses, 2, &fake, &log);

    EXPECT(result == 0);
    EXPECT(log.n_retry == 1);
    EXPECT(log.retry_status == 200);
    EXPECT(log.retry_usage_input == 7);
    EXPECT(log.n_error == 0);
    EXPECT(log.n_done == 1);
    EXPECT(fake.inits == 2);
    EXPECT(fake.finalizes == 1);
    EXPECT(fake.frees == 2);
}

static void test_midstream_death_budget_exhausted(void)
{
    const char *responses[] = {SSE_OK, SSE_OK};
    setenv("HAX_HTTP_MAX_RETRIES", "1", 1);
    struct fake_stream fake = fake_tracking(-1);
    struct event_log log = {0};
    int result = run_scripted(responses, 2, &fake, &log);
    unsetenv("HAX_HTTP_MAX_RETRIES");

    /* The exhausted attempt still finalizes — the path where real parsers emit
     * the terminal "stream ended before completion" error. */
    EXPECT(result == 0);
    EXPECT(log.n_retry == 1);
    EXPECT(log.retry_usage_input == 0);
    EXPECT(fake.finalizes == 1);
    EXPECT(fake.inits == 2);
    EXPECT(fake.frees == 2);
}

/* A transport error on the final 2xx attempt still delivers the parser's captured usage. */
static void test_transport_error_keeps_captured_usage(void)
{
    const char *responses[] = {SSE_TRUNCATED};
    setenv("HAX_HTTP_MAX_RETRIES", "0", 1);
    struct fake_stream fake = fake_tracking(7);
    struct event_log log = {0};
    int result = run_scripted(responses, 1, &fake, &log);
    unsetenv("HAX_HTTP_MAX_RETRIES");

    EXPECT(result != 0);
    EXPECT(log.n_retry == 0);
    EXPECT(log.n_error == 1);
    EXPECT(log.error_status == 200);
    EXPECT(log.error_usage_input == 7);
    EXPECT(fake.finalizes == 0);
    EXPECT(fake.frees == 1);
}

/* A transport error after the terminal state does not fail the response: it finalizes like
 * a clean close, so its terminal event (and usage) is delivered exactly once. */
static void test_transport_error_after_terminal_finalizes(void)
{
    const char *responses[] = {SSE_TERMINAL_TRUNCATED};
    setenv("HAX_HTTP_MAX_RETRIES", "0", 1);
    struct fake_stream fake = fake_tracking(7);
    struct event_log log = {0};
    int result = run_scripted(responses, 1, &fake, &log);
    unsetenv("HAX_HTTP_MAX_RETRIES");

    EXPECT(result != 0);
    EXPECT(log.n_retry == 0);
    EXPECT(log.n_error == 0);
    EXPECT(log.n_done == 1);
    EXPECT(fake.finalizes == 1);
    EXPECT(fake.frees == 1);
}

static void test_error_message_hook(void)
{
    const char *responses[] = {
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 5\r\nConnection: close\r\n\r\nstale",
    };
    struct fake_stream fake = {.custom_error = "token expired — run /login"};
    struct event_log log = {0};
    int result = run_scripted(responses, 1, &fake, &log);

    EXPECT(result == 0);
    EXPECT(fake.recover_calls == 1);
    EXPECT(log.n_error == 1);
    EXPECT(log.error_status == 401);
    EXPECT_STR_EQ(log.error_message, "token expired — run /login");
}

/* Quota-bounded fake pool: each credential sends a distinct Bearer token and is marked
 * exhausted in memory on an eligible 429, so each pool member is attempted at most once. */
#define POOL_TEST_N 70

struct pool_fake {
    stream_cb callback;
    void *callback_user;
    size_t pool_size;
    size_t current;
    int exhausted[POOL_TEST_N];
    int all_exhausted;
    int failover_calls;
    int complete;
};

static char **pool_build_headers(void *ctx)
{
    struct pool_fake *pool = ctx;
    char *auth = xasprintf("Authorization: Bearer pool-cred-%02zu", pool->current + 1);
    const char *fixed[] = {auth, NULL};
    char **headers = string_array_concat(fixed, NULL);
    free(auth);
    return headers;
}

static void pool_parser_init(void *ctx, stream_cb callback, void *callback_user)
{
    struct pool_fake *pool = ctx;
    pool->callback = callback;
    pool->callback_user = callback_user;
    pool->complete = 0;
}

static int pool_parser_feed(const char *event_name, const char *data, void *user)
{
    (void)event_name;
    struct pool_fake *pool = user;
    if (strcmp(data, "done") == 0) {
        pool->complete = 1;
        return 0;
    }
    struct stream_event event = {.kind = EV_TEXT_DELTA, .u.text_delta = {.text = data}};
    pool->callback(&event, pool->callback_user);
    return 0;
}

static int pool_parser_complete(void *ctx)
{
    return ((struct pool_fake *)ctx)->complete;
}

static void pool_parser_finalize(void *ctx)
{
    struct pool_fake *pool = ctx;
    struct stream_event event = {.kind = EV_DONE};
    pool->callback(&event, pool->callback_user);
}

static void pool_parser_free(void *ctx)
{
    (void)ctx;
}

static int pool_failover(void *ctx, const struct http_quota_evidence *evidence, http_tick_cb tick,
                         void *tick_user)
{
    (void)tick;
    (void)tick_user;
    struct pool_fake *pool = ctx;
    if (!evidence || evidence->status != 429 || !evidence->error_body ||
        !strstr(evidence->error_body, "insufficient_quota"))
        return 0;
    pool->failover_calls++;
    pool->exhausted[pool->current] = 1;
    for (size_t step = 1; step <= pool->pool_size; step++) {
        size_t next = (pool->current + step) % pool->pool_size;
        if (!pool->exhausted[next]) {
            pool->current = next;
            return 1;
        }
    }
    pool->all_exhausted = 1;
    return 0;
}

static char *pool_error_message(void *ctx, long http_status, const char *error_body)
{
    (void)error_body;
    struct pool_fake *pool = ctx;
    if (http_status != 429)
        return NULL;
    if (pool->all_exhausted)
        return xstrdup("fakepool: all 70 pool credentials are quota-exhausted");
    return xstrdup("transport stopped before pool reported exhaustion");
}

static int runaway_failover(void *ctx, const struct http_quota_evidence *evidence,
                            http_tick_cb tick, void *tick_user)
{
    (void)ctx;
    (void)evidence;
    (void)tick;
    (void)tick_user;
    return 1;
}

#define HTTP_429_QUOTA                                                                             \
    "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 57\r\nConnection: close\r\n\r\n"            \
    "{\"error\":{\"code\":\"insufficient_quota\",\"message\":\"limit\"}}"

static int run_pool_scripted(const char *const *responses, size_t n_responses,
                             unsigned max_failovers, int runaway, struct pool_fake *pool,
                             struct event_log *log, struct loopback *server)
{
    EXPECT(n_responses <= LOOPBACK_MAX_REQUESTS);
    server->n_requests = (int)n_responses;
    for (size_t i = 0; i < n_responses; i++)
        server->responses[i] = responses[i];
    int port = loopback_start(server);
    EXPECT(port > 0);
    if (port <= 0)
        return -1;

    char endpoint[64];
    snprintf(endpoint, sizeof(endpoint), "http://127.0.0.1:%d/stream", port);
    struct stream_retry request = {
        .endpoint = endpoint,
        .body = REQUEST_BODY,
        .body_len = sizeof(REQUEST_BODY) - 1,
        .ctx = pool,
        .build_headers = pool_build_headers,
        .parser_init = pool_parser_init,
        .parser_feed = pool_parser_feed,
        .parser_finalize = pool_parser_finalize,
        .parser_free = pool_parser_free,
        .parser_complete = pool_parser_complete,
        .failover = runaway ? runaway_failover : pool_failover,
        .error_message = pool_error_message,
        .max_failovers = max_failovers,
    };
    int result = stream_retry_run(&request, log_event, log, NULL, NULL);
    loopback_stop(server);
    return result;
}

/* Count how many times each pool-cred-NN Bearer token appeared in the loopback request log. */
static void count_pool_credentials(const struct loopback *server, size_t pool_n, int *counts)
{
    for (size_t i = 0; i < pool_n; i++)
        counts[i] = 0;
    for (int r = 0; r < server->served && r < LOOPBACK_MAX_REQUESTS; r++) {
        const char *bearer = strstr(server->requests[r], "Bearer pool-cred-");
        if (!bearer) {
            FAIL("request %d had no pool Bearer credential", r);
            continue;
        }
        int idx = atoi(bearer + strlen("Bearer pool-cred-")) - 1;
        if (idx >= 0 && (size_t)idx < pool_n)
            counts[idx]++;
        else
            FAIL("request %d had out-of-range credential index %d", r, idx);
    }
}

static void test_pool_70_healthy_on_70th_reached(void)
{
    const char *responses[POOL_TEST_N];
    for (size_t i = 0; i < POOL_TEST_N - 1; i++)
        responses[i] = HTTP_429_QUOTA;
    responses[POOL_TEST_N - 1] = SSE_TERMINAL;

    struct pool_fake pool = {.pool_size = POOL_TEST_N};
    struct event_log log = {0};
    struct loopback server = {0};
    int result = run_pool_scripted(responses, POOL_TEST_N, POOL_TEST_N, 0, &pool, &log, &server);
    int counts[POOL_TEST_N];
    count_pool_credentials(&server, POOL_TEST_N, counts);

    EXPECT(result == 0);
    EXPECT(server.served == POOL_TEST_N);
    EXPECT(pool.failover_calls == POOL_TEST_N - 1);
    for (size_t i = 0; i < POOL_TEST_N; i++) {
        if (counts[i] != 1)
            FAIL("credential %zu attempted %d times (expected exactly 1)", i + 1, counts[i]);
    }
    EXPECT(pool.all_exhausted == 0);
    EXPECT(log.n_retry == 0);
    EXPECT(log.n_error == 0);
    EXPECT(log.n_done == 1);
    EXPECT_STR_EQ(log.text, "hello");
}

static void test_pool_70_all_exhausted_single_summary(void)
{
    const char *responses[POOL_TEST_N];
    for (size_t i = 0; i < POOL_TEST_N; i++)
        responses[i] = HTTP_429_QUOTA;

    struct pool_fake pool = {.pool_size = POOL_TEST_N};
    struct event_log log = {0};
    struct loopback server = {0};
    (void)run_pool_scripted(responses, POOL_TEST_N, POOL_TEST_N, 0, &pool, &log, &server);
    int counts[POOL_TEST_N];
    count_pool_credentials(&server, POOL_TEST_N, counts);

    EXPECT(server.served == POOL_TEST_N);
    EXPECT(pool.failover_calls == POOL_TEST_N);
    for (size_t i = 0; i < POOL_TEST_N; i++) {
        if (counts[i] != 1)
            FAIL("credential %zu attempted %d times (expected exactly 1)", i + 1, counts[i]);
    }
    EXPECT(pool.all_exhausted == 1);
    EXPECT(log.n_retry == 0);
    EXPECT(log.n_error == 1);
    EXPECT(log.n_done == 0);
    EXPECT(log.error_status == 429);
    EXPECT_STR_EQ(log.error_message, "fakepool: all 70 pool credentials are quota-exhausted");
}

static void test_non_pool_failover_keeps_default_ceiling_64(void)
{
    const char *responses[65];
    for (size_t i = 0; i < 65; i++)
        responses[i] = HTTP_429_QUOTA;

    for (unsigned budget = 0; budget <= 10; budget += 10) {
        struct pool_fake pool = {.pool_size = 1};
        struct event_log log = {0};
        struct loopback server = {0};
        (void)run_pool_scripted(responses, 65, budget, 1, &pool, &log, &server);

        EXPECT(server.served == 65);
        EXPECT(log.n_retry == 0);
        EXPECT(log.n_error == 1);
        EXPECT(log.n_done == 0);
        EXPECT_STR_EQ(log.error_message, "transport stopped before pool reported exhaustion");
    }
}

static char *http_response_text(long status, const char *reason, const char *extra_headers,
                                const char *body)
{
    return xasprintf("HTTP/1.1 %ld %s\r\nContent-Length: %zu\r\n%sConnection: close\r\n\r\n%s",
                     status, reason, strlen(body), extra_headers ? extra_headers : "", body);
}

static void test_stream_retry_cancelled_and_null_hook_edges(void)
{
    /* Immediate tick abort cancels during HTTP: post-loop cancelled guards and parser_free. */
    {
        const char *responses[] = {SSE_OK};
        struct fake_stream fake = {0};
        struct event_log log = {0};
        struct stream_overrides ovr = {.use_tick_abort = 1, .check_served = 0};
        run_scripted_ovr(responses, 1, &fake, &log, &ovr);
        EXPECT(log.n_done == 0);
        EXPECT(log.n_error == 0);
        EXPECT(fake.frees == 1);
    }

    /* NULL recover on 401 skips recovery and surfaces 401 error. */
    {
        char *r401 = http_response_text(401, "Unauthorized", NULL, "{}");
        const char *responses[] = {r401};
        struct fake_stream fake = {0};
        struct event_log log = {0};
        struct stream_overrides ovr = {.recover_null = 1};
        run_scripted_ovr(responses, 1, &fake, &log, &ovr);
        EXPECT(log.n_error == 1);
        EXPECT(log.n_retry == 0);
        EXPECT(log.error_status == 401);
        free(r401);
    }

    /* NULL parser_complete / parser_usage / error_message on non-2xx 400. */
    {
        char *r400 = http_response_text(400, "Bad Request", NULL, "bad");
        const char *responses[] = {r400};
        struct fake_stream fake = {0};
        struct event_log log = {0};
        struct stream_overrides ovr = {.complete_null = 1, .usage_null = 1, .error_null = 1};
        run_scripted_ovr(responses, 1, &fake, &log, &ovr);
        EXPECT(log.n_error == 1);
        EXPECT(log.n_done == 0);
        EXPECT(fake.frees == 1);
        free(r400);
    }
}

static void test_stream_retry_quota_marker_and_error_null_edges(void)
{
    /* Custom quota marker header present on first response -> custom marker string used. */
    {
        char *r429 = http_response_text(429, "Too Many Requests", "x-custom-q: seat-cap\r\n",
                                        "quota limited");
        const char *responses[] = {r429, SSE_OK};
        struct fake_stream fake = {0};
        struct event_log log = {0};
        struct stream_overrides ovr = {.recover_null = 1, .quota_header = "x-custom-q"};
        run_scripted_ovr(responses, 2, &fake, &log, &ovr);
        EXPECT(log.n_retry == 1);
        EXPECT(log.n_done == 1);
        free(r429);
    }

    /* Custom quota marker header configured but absent on response -> custom marker "". */
    {
        char *r400 = http_response_text(400, "Bad Request", NULL, "bad");
        const char *responses[] = {r400};
        struct fake_stream fake = {0};
        struct event_log log = {0};
        struct stream_overrides ovr = {.quota_header = "x-custom-q"};
        run_scripted_ovr(responses, 1, &fake, &log, &ovr);
        EXPECT(log.n_error == 1);
        free(r400);
    }

    /* Empty quota_marker_header and default codex header name branches. */
    for (size_t i = 0; i < 2; i++) {
        const char *qh = i == 0 ? "" : "x-codex-rate-limit-reached-type";
        char *r400 = http_response_text(400, "Bad Request", NULL, "bad");
        const char *responses[] = {r400};
        struct fake_stream fake = {0};
        struct event_log log = {0};
        struct stream_overrides ovr = {.quota_header = qh};
        run_scripted_ovr(responses, 1, &fake, &log, &ovr);
        EXPECT(log.n_error == 1);
        free(r400);
    }

    /* Non-terminal 429 with NULL request->error_message skips terminal error_message hook. */
    {
        char *r429 = http_response_text(429, "Too Many Requests", NULL,
                                        "{\"error\":{\"type\":\"rate_limit\"}}");
        const char *responses[] = {r429, SSE_OK};
        struct fake_stream fake = {0};
        struct event_log log = {0};
        struct stream_overrides ovr = {.error_null = 1};
        run_scripted_ovr(responses, 2, &fake, &log, &ovr);
        EXPECT(log.n_retry == 1);
        EXPECT(log.n_done == 1);
        free(r429);
    }
}

static void test_stream_retry_failover_cap_and_stranded_usage_edges(void)
{
    /* 64 failovers then max_attempts=5 retries -> failovers < max_failovers false branch. */
    {
        config_set_override("http.max_retries", "4");
        char *r503 = http_response_text(503, "Service Unavailable", NULL, "busy");
        const char *responses[69];
        for (size_t i = 0; i < 69; i++)
            responses[i] = r503;
        struct fake_stream fake = {0};
        struct event_log log = {0};
        struct stream_overrides ovr = {.failover_always = 1};
        run_scripted_ovr(responses, 69, &fake, &log, &ovr);
        EXPECT(log.n_error == 1);
        EXPECT(log.n_retry == 4); /* attempts 1..4 emit retries; attempt 5 stops */
        free(r503);
        config_set_override("http.max_retries", NULL);
    }

    /* Truncated 2xx body (Content-Length > bytes) -> curl result!=0 with status_2xx && incomplete:
     * covers post-loop else branch and stranded usage both with and without parser_usage. */
    {
        const char *partial = "HTTP/1.1 200 OK\r\n"
                              "Content-Type: text/event-stream\r\n"
                              "Content-Length: 999\r\n"
                              "Connection: close\r\n\r\n"
                              "data: partial\n\n";
        const char *responses[] = {partial};

        struct fake_stream f1 = {.track_completion = 1};
        f1.usage.input_tokens = 7;
        struct event_log l1 = {0};
        config_set_override("http.max_retries", "0");
        run_scripted_ovr(responses, 1, &f1, &l1, NULL);
        EXPECT(l1.n_error == 1);
        EXPECT(l1.error_status == 200);
        EXPECT(l1.error_usage_input == 7);

        struct fake_stream f2 = {.track_completion = 1};
        f2.usage.input_tokens = 7;
        struct event_log l2 = {0};
        struct stream_overrides ovr2 = {.usage_null = 1};
        run_scripted_ovr(responses, 1, &f2, &l2, &ovr2);
        config_set_override("http.max_retries", NULL);
        EXPECT(l2.n_error == 1);
        EXPECT(l2.error_usage_input == 0);
    }

    /* Complete 2xx without terminal state + Retry-After: 1 -> parser_complete arms tick, sleep
     * aborts before sleeping -> retry_after_ms > 0 branch, parser_live == 0 at cleanup. */
    {
        char *r200 = http_response_text(200, "OK", "Retry-After: 1\r\n", "data: notdone\n\n");
        const char *responses[] = {r200};
        struct fake_stream fake = {.track_completion = 1};
        fake.usage.input_tokens = 5;
        struct event_log log = {0};
        struct stream_overrides ovr = {.abort_after_parser = 1};
        int rc = run_scripted_ovr(responses, 1, &fake, &log, &ovr);
        EXPECT(rc == 0);
        EXPECT(log.n_retry == 1);
        EXPECT(log.retry_usage_input == 5);
        EXPECT(log.n_error == 0);
        EXPECT(log.n_done == 0);
        EXPECT(fake.frees == 1);
        free(r200);
    }

    /* Same aborted-retry path with parser_usage == NULL covers EV_RETRY usage ternary else-arm. */
    {
        char *r200 = http_response_text(200, "OK", NULL, "data: notdone\n\n");
        const char *responses[] = {r200};
        struct fake_stream fake = {.track_completion = 1};
        fake.usage.input_tokens = 5;
        struct event_log log = {0};
        struct stream_overrides ovr = {.abort_after_parser = 1, .usage_null = 1};
        int rc = run_scripted_ovr(responses, 1, &fake, &log, &ovr);
        EXPECT(rc == 0);
        EXPECT(log.n_retry == 1);
        EXPECT(log.retry_usage_input == 0);
        EXPECT(log.n_error == 0);
        EXPECT(fake.frees == 1);
        free(r200);
    }
}

static void test_stream_retry_2xx_without_parser_complete(void)
{
    const char *responses[] = {SSE_OK};
    struct fake_stream fake = {0};
    struct event_log log = {0};
    struct stream_overrides ovr = {.complete_null = 1};
    int result = run_scripted_ovr(responses, 1, &fake, &log, &ovr);
    EXPECT(result == 0);
    EXPECT(log.n_retry == 0);
    EXPECT(log.n_error == 0);
    EXPECT(fake.finalizes == 1);
    EXPECT(fake.frees == 1);
}

/* Bind then close a loopback socket to obtain a port that refuses connections immediately. */
static int closed_loopback_port(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    EXPECT(fd >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    EXPECT(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    EXPECT(getsockname(fd, (struct sockaddr *)&addr, &len) == 0);
    int port = (int)ntohs(addr.sin_port);
    close(fd);
    return port;
}

static void test_stream_retry_conn_refused_status_zero_non_cancelled(void)
{
    int port = closed_loopback_port();
    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/v1/stream", port);

    struct fake_stream fake = {0};
    struct event_log log = {0};
    struct stream_retry request = {
        .endpoint = url,
        .body = REQUEST_BODY,
        .body_len = sizeof(REQUEST_BODY) - 1,
        .ctx = &fake,
        .build_headers = fake_build_headers,
        .parser_init = fake_parser_init,
        .parser_feed = fake_parser_feed,
        .parser_finalize = fake_parser_finalize,
        .parser_free = fake_parser_free,
        .parser_complete = fake_parser_complete,
        .parser_usage = fake_parser_usage,
        .recover = NULL,
        .error_message = NULL,
    };
    int result = stream_retry_run(&request, log_event, &log, NULL, NULL);
    EXPECT(result == -1);
    EXPECT(log.n_retry >= 1);
    EXPECT(log.n_error == 1);
    EXPECT(log.n_done == 0);
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    setenv("HAX_HTTP_RETRY_BASE", "1ms", 1);
    test_success_first_attempt();
    test_retry_then_success();
    test_non_retryable_error();
    test_rejection_reports_server_error();
    test_retry_budget_exhausted();
    test_recover_redoes_attempt();
    test_midstream_death_retried();
    test_midstream_death_budget_exhausted();
    test_transport_error_keeps_captured_usage();
    test_transport_error_after_terminal_finalizes();
    test_error_message_hook();
    test_pool_70_healthy_on_70th_reached();
    test_pool_70_all_exhausted_single_summary();
    test_non_pool_failover_keeps_default_ceiling_64();
    test_stream_retry_cancelled_and_null_hook_edges();
    test_stream_retry_quota_marker_and_error_null_edges();
    test_stream_retry_failover_cap_and_stranded_usage_edges();
    test_stream_retry_2xx_without_parser_complete();
    test_stream_retry_conn_refused_status_zero_non_cancelled();
    unsetenv("HAX_HTTP_RETRY_BASE");
    T_REPORT();
}
