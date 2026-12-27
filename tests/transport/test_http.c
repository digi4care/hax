/* SPDX-License-Identifier: MIT */
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <curl/curl.h>

#include "harness.h"
#include "loopback.h"
#include "system/clock.h"
#include "transport/http.h"

static void make_url(char *url, size_t size, int port)
{
    snprintf(url, size, "http://127.0.0.1:%d/test", port);
}

static void test_get_response(void)
{
    struct loopback server = {
        .response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char url[64];
    make_url(url, sizeof(url), port);
    const char *headers[] = {"X-Test: transport", NULL};
    char *body = NULL;
    long status = 0;
    int result = http_get(url, headers, 2, 0, NULL, NULL, &body, &status);
    loopback_stop(&server);

    EXPECT(result == 0);
    EXPECT(status == 200);
    EXPECT_STR_EQ(body, "hello");
    EXPECT(strstr(server.requests[0], "GET /test HTTP/") != NULL);
    EXPECT(strstr(server.requests[0], "X-Test: transport\r\n") != NULL);
    free(body);
}

static void test_get_offers_compression(void)
{
    if (!(curl_version_info(CURLVERSION_NOW)->features & CURL_VERSION_LIBZ))
        T_SKIP("libcurl lacks zlib");
    struct loopback server = {
        .response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char url[64];
    make_url(url, sizeof(url), port);
    char *body = NULL;
    int result = http_get(url, NULL, 2, 0, NULL, NULL, &body, NULL);
    loopback_stop(&server);

    EXPECT(result == 0);
    char accepted[128] = "";
    const char *header = strstr(server.requests[0], "Accept-Encoding: ");
    if (header)
        sscanf(header, "Accept-Encoding: %127[^\r]", accepted);
    EXPECT(strstr(accepted, "gzip") != NULL);
    free(body);
}

static void test_json_post(void)
{
    static const char request_body[] = "{\"model\":\"x\"}";
    struct loopback server = {
        .response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char url[64];
    make_url(url, sizeof(url), port);
    char *body = NULL;
    int result =
        http_post_json(url, NULL, request_body, sizeof(request_body) - 1, 2, 0, NULL, NULL, &body);
    loopback_stop(&server);

    EXPECT(result == 0);
    EXPECT_STR_EQ(body, "{}");
    EXPECT(strstr(server.requests[0], "POST /test HTTP/") != NULL);
    EXPECT(strstr(server.requests[0], "Content-Type: application/json\r\n") != NULL);
    EXPECT(strstr(server.requests[0], "\r\n\r\n{\"model\":\"x\"}") != NULL);
    free(body);
}

static void test_response_size_limit(void)
{
    struct loopback server = {
        .response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char url[64];
    make_url(url, sizeof(url), port);
    char *body = NULL;
    long status = 0;
    int result = http_get(url, NULL, 2, 4, NULL, NULL, &body, &status);
    loopback_stop(&server);

    EXPECT(result == -1);
    EXPECT(status == 200);
    EXPECT(body == NULL);
}

struct event_capture {
    int count;
    char event_name[32];
    char data[128];
};

static int capture_event(const char *event_name, const char *data, void *user)
{
    struct event_capture *capture = user;
    capture->count++;
    snprintf(capture->event_name, sizeof(capture->event_name), "%s", event_name);
    snprintf(capture->data, sizeof(capture->data), "%s", data);
    return 0;
}

static void test_sse_success(void)
{
    struct loopback server = {
        .response = "HTTP/1.1 200 OK\r\nContent-Length: 28\r\nConnection: close\r\n\r\n"
                    "event: message\ndata: hello\n\n",
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char url[64];
    make_url(url, sizeof(url), port);
    struct event_capture capture = {0};
    struct http_response response;
    int result =
        http_sse_post(url, NULL, "{}", 2, 2, capture_event, &capture, NULL, NULL, &response);
    loopback_stop(&server);

    EXPECT(result == 0);
    EXPECT(response.status == 200);
    EXPECT(response.error_body == NULL);
    EXPECT(capture.count == 1);
    EXPECT_STR_EQ(capture.event_name, "message");
    EXPECT_STR_EQ(capture.data, "hello");
    free(response.error_body);
}

static void test_sse_error_response(void)
{
    static const char error_body[] = "data: {\"error\":\"busy\"}\n\n";
    struct loopback server = {
        .response = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 2\r\nContent-Length: 24\r\n"
                    "Connection: close\r\n\r\ndata: {\"error\":\"busy\"}\n\n",
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char url[64];
    make_url(url, sizeof(url), port);
    struct event_capture capture = {0};
    struct http_response response;
    int result =
        http_sse_post(url, NULL, "{}", 2, 2, capture_event, &capture, NULL, NULL, &response);
    loopback_stop(&server);

    EXPECT(result == 0);
    EXPECT(response.status == 503);
    EXPECT(response.retry_after_ms == 2000);
    EXPECT_STR_EQ(response.error_body, error_body);
    EXPECT(capture.count == 0);
    free(response.error_body);
}

struct cancel_state {
    struct loopback *server;
    int calls;
};

static int cancel_after_connect(void *user)
{
    struct cancel_state *cancel = user;
    cancel->calls++;
    return atomic_load(&cancel->server->accepted);
}

static void test_sse_cancellation(void)
{
    struct loopback server = {
        .response = "HTTP/1.1 200 OK\r\nContent-Length: 28\r\nConnection: close\r\n\r\n"
                    "event: message\ndata: hello\n\n",
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char url[64];
    make_url(url, sizeof(url), port);
    struct event_capture capture = {0};
    struct cancel_state cancel = {.server = &server};
    struct http_response response;
    int result = http_sse_post(url, NULL, "{}", 2, 2, capture_event, &capture, cancel_after_connect,
                               &cancel, &response);
    loopback_stop(&server);

    EXPECT(result == -1);
    EXPECT(response.cancelled == 1);
    EXPECT(response.error_body == NULL);
    EXPECT(cancel.calls > 0);
    EXPECT(capture.count == 0);
    free(response.error_body);
}

static long cancel_at_ms;
static int cancel_fired;

/* Cancel 100ms after the server accepted the connection, while the response is still held. */
static int cancel_while_idle(void *user)
{
    struct loopback *server = user;
    if (!atomic_load(&server->accepted))
        return 0;
    if (!cancel_at_ms)
        cancel_at_ms = monotonic_ms() + 100;
    if (monotonic_ms() < cancel_at_ms)
        return 0;
    cancel_fired = 1;
    return 1;
}

/* A cancel requested while the server sends nothing lands within a fraction of a second, though
 * libcurl runs its progress callback on an idle connection only about once a second. */
static void test_idle_transfer_cancels_quickly(void)
{
    struct loopback server = {.hold = 1};
    loopback_reply_ok(&server, 0, "late");
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char url[64];
    make_url(url, sizeof(url), port);
    char *body = NULL;
    cancel_at_ms = 0;
    cancel_fired = 0;
    int result = http_get(url, NULL, 10, 0, cancel_while_idle, &server, &body, NULL);
    long late_ms = monotonic_ms() - cancel_at_ms;
    loopback_release(&server);
    loopback_stop(&server);

    EXPECT(result == -1);
    EXPECT(body == NULL);
    EXPECT(cancel_fired);
    EXPECT(late_ms < 300);
    free(body);
}

static int always_cancel(void *user)
{
    (void)user;
    return 1;
}

/* A cancel latched before the transfer starts never even connects, wherever libcurl would yield:
 * the transfer checks it before each step. */
static void test_cancel_before_start_never_connects(void)
{
    struct loopback idle = {0};
    int port = loopback_listen(&idle);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char url[64];
    make_url(url, sizeof(url), port);
    struct event_capture capture = {0};
    struct http_response response;
    int result = http_sse_post(url, NULL, "{}", 2, 2, capture_event, &capture, always_cancel, NULL,
                               &response);
    struct pollfd poll_fd = {.fd = idle.listener_fd, .events = POLLIN};
    EXPECT(poll(&poll_fd, 1, 0) == 0);
    loopback_stop(&idle);

    EXPECT(result == -1);
    EXPECT(response.cancelled == 1);
    free(response.error_body);
}

/* An event handler that requests a stop, as the agent's does on Esc. */
static int cancel_on_event(const char *event_name, const char *data, void *user)
{
    (void)event_name;
    (void)data;
    *(int *)user = 1;
    return 0;
}

static int cancel_requested(void *user)
{
    return *(int *)user;
}

/* A cancel requested while the final chunk is handled still cancels, though the transfer has
 * completed by the time it is polled. */
static void test_sse_cancel_on_final_chunk(void)
{
    struct loopback server = {
        .response = "HTTP/1.1 200 OK\r\nContent-Length: 28\r\nConnection: close\r\n\r\n"
                    "event: message\ndata: hello\n\n",
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char url[64];
    make_url(url, sizeof(url), port);
    int cancel = 0;
    struct http_response response;
    int result = http_sse_post(url, NULL, "{}", 2, 2, cancel_on_event, &cancel, cancel_requested,
                               &cancel, &response);
    loopback_stop(&server);

    EXPECT(cancel == 1);
    EXPECT(result == -1);
    EXPECT(response.cancelled == 1);
    free(response.error_body);
}

/* OAuth endpoints report state through non-2xx JSON, so http_post must surface the status and
 * body instead of collapsing them into -1 like the other buffered helpers. */
static void test_post_exposes_error_status(void)
{
    static const char request_body[] = "grant_type=authorization_code&code=abc";
    struct loopback server = {
        .response = "HTTP/1.1 403 Forbidden\r\nContent-Length: 18\r\nConnection: close\r\n\r\n"
                    "{\"error\":\"denied\"}",
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char url[64];
    make_url(url, sizeof(url), port);
    char *body = NULL;
    long status = 0;
    int result = http_post(url, NULL, "application/x-www-form-urlencoded", request_body,
                           sizeof(request_body) - 1, 2, 0, NULL, NULL, &body, &status);
    loopback_stop(&server);

    EXPECT(result == 0);
    EXPECT(status == 403);
    EXPECT(body != NULL);
    if (body)
        EXPECT(strstr(body, "denied") != NULL);
    EXPECT(strstr(server.requests[0], "Content-Type: application/x-www-form-urlencoded\r\n") !=
           NULL);
    EXPECT(strstr(server.requests[0], "\r\n\r\ngrant_type=authorization_code&code=abc") != NULL);
    free(body);
}

static void test_get_any_status_exposes_error_body(void)
{
    struct loopback server = {
        .response = "HTTP/1.1 403 Forbidden\r\nContent-Length: 18\r\nConnection: close\r\n\r\n"
                    "{\"error\":\"denied\"}",
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char url[64];
    make_url(url, sizeof(url), port);
    char *body = NULL;
    long status = 0;
    int result = http_get_any_status(url, NULL, 2, 0, NULL, NULL, &body, &status);
    loopback_stop(&server);

    EXPECT(result == 0);
    EXPECT(status == 403);
    EXPECT(body != NULL);
    if (body)
        EXPECT_STR_EQ(body, "{\"error\":\"denied\"}");
    free(body);
}

static void test_post_empty_body_is_null(void)
{
    struct loopback server = {
        .response = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char url[64];
    make_url(url, sizeof(url), port);
    char *body = NULL;
    long status = 0;
    int result = http_post(url, NULL, NULL, NULL, 0, 2, 0, NULL, NULL, &body, &status);
    loopback_stop(&server);

    EXPECT(result == 0);
    EXPECT(status == 204);
    EXPECT(body == NULL);
    free(body);
}

static void test_sse_header_capture(void)
{
    /* exact marker + error_body + retry-after */
    {
        struct loopback server = {
            .response = "HTTP/1.1 429 Too Many Requests\r\n"
                        "x-codex-rate-limit-reached-type: workspace_owner_usage_limit_reached\r\n"
                        "Retry-After: 2\r\nContent-Length: 39\r\nConnection: close\r\n\r\n"
                        "{\"error\":{\"code\":\"insufficient_quota\"}}",
        };
        int port = loopback_start(&server);
        EXPECT(port > 0);
        if (port <= 0)
            return;
        char url[64];
        make_url(url, sizeof(url), port);
        struct http_response response;
        int result = http_sse_post(url, NULL, "{}", 2, 2, NULL, NULL, NULL, NULL, &response);
        loopback_stop(&server);
        EXPECT(result == 0);
        EXPECT(response.status == 429);
        EXPECT_STR_EQ(response.rate_limit_reached_type, "workspace_owner_usage_limit_reached");
        EXPECT(response.retry_after_ms == 2000);
        EXPECT_STR_EQ(response.error_body, "{\"error\":{\"code\":\"insufficient_quota\"}}");
        free(response.error_body);
    }
    /* 64-byte marker starting with valid marker not truncated */
    {
        char resp[512];
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 429 Too Many Requests\r\n"
                 "x-codex-rate-limit-reached-type: workspace_owner_usage_limit_reached%s\r\n"
                 "Content-Length: 0\r\nConnection: close\r\n\r\n",
                 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        struct loopback server = {.response = resp};
        int port = loopback_start(&server);
        EXPECT(port > 0);
        if (port <= 0)
            return;
        char url[64];
        make_url(url, sizeof(url), port);
        struct http_response response;
        int result = http_sse_post(url, NULL, "{}", 2, 2, NULL, NULL, NULL, NULL, &response);
        loopback_stop(&server);
        EXPECT(result == 0);
        /* >63 bytes => empty, not truncated into valid marker */
        EXPECT_STR_EQ(response.rate_limit_reached_type, "");
        free(response.error_body);
    }
    /* mixed-case header name + OWS trim */
    {
        struct loopback server = {
            .response =
                "HTTP/1.1 429 Too Many Requests\r\n"
                "X-Codex-Rate-Limit-Reached-Type:   workspace_member_usage_limit_reached   \r\n"
                "Content-Length: 0\r\nConnection: close\r\n\r\n",
        };
        int port = loopback_start(&server);
        EXPECT(port > 0);
        if (port <= 0)
            return;
        char url[64];
        make_url(url, sizeof(url), port);
        struct http_response response;
        int result = http_sse_post(url, NULL, "{}", 2, 2, NULL, NULL, NULL, NULL, &response);
        loopback_stop(&server);
        EXPECT(result == 0);
        EXPECT_STR_EQ(response.rate_limit_reached_type, "workspace_member_usage_limit_reached");
        free(response.error_body);
    }
    /* missing header -> empty string */
    {
        struct loopback server = {
            .response =
                "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        };
        int port = loopback_start(&server);
        EXPECT(port > 0);
        if (port <= 0)
            return;
        char url[64];
        make_url(url, sizeof(url), port);
        struct http_response response;
        int result = http_sse_post(url, NULL, "{}", 2, 2, NULL, NULL, NULL, NULL, &response);
        loopback_stop(&server);
        EXPECT(result == 0);
        EXPECT_STR_EQ(response.rate_limit_reached_type, "");
        free(response.error_body);
    }
    /* >63 byte marker -> empty string */
    {
        char marker[80];
        memset(marker, 'a', 70);
        marker[70] = '\0';
        char resp[256];
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 429 Too Many Requests\r\n"
                 "x-codex-rate-limit-reached-type: %s\r\n"
                 "Content-Length: 0\r\nConnection: close\r\n\r\n",
                 marker);
        struct loopback server = {.response = resp};
        int port = loopback_start(&server);
        EXPECT(port > 0);
        if (port <= 0)
            return;
        char url[64];
        make_url(url, sizeof(url), port);
        struct http_response response;
        int result = http_sse_post(url, NULL, "{}", 2, 2, NULL, NULL, NULL, NULL, &response);
        loopback_stop(&server);
        EXPECT(result == 0);
        EXPECT_STR_EQ(response.rate_limit_reached_type, "");
        free(response.error_body);
    }
}

static int run_custom_quota_exchange(const char *response_text, const char *quota_marker_header,
                                     int use_ex, struct http_response *response)
{
    struct loopback server = {.response = response_text};
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return -1;

    char url[64];
    make_url(url, sizeof(url), port);
    struct event_capture capture = {0};
    int result;
    if (use_ex) {
        result = http_sse_post_ex(url, NULL, "{}", 2, 2, capture_event, &capture, NULL, NULL,
                                  quota_marker_header, response);
    } else {
        result =
            http_sse_post(url, NULL, "{}", 2, 2, capture_event, &capture, NULL, NULL, response);
    }
    loopback_stop(&server);
    return result;
}

static void make_custom_quota_429(char *buf, size_t size, const char *quota_value)
{
    static const char error_body[] = "{\"error\":{\"code\":\"x\"}}";
    snprintf(buf, size,
             "HTTP/1.1 429 Too Many Requests\r\n"
             "X-Acme-Quota: %s\r\n"
             "x-codex-rate-limit-reached-type: shared_workspace_credits\r\n"
             "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
             quota_value, sizeof(error_body) - 1, error_body);
}

static void test_http_sse_post_custom_quota_marker_capture(void)
{
    char response_429[512];
    make_custom_quota_429(response_429, sizeof(response_429), "seat-hard-limit");

    /* Custom marker and Codex marker captured simultaneously on 429. */
    {
        struct http_response response;
        int result = run_custom_quota_exchange(response_429, "X-Acme-Quota", 1, &response);
        EXPECT(result == 0);
        EXPECT(response.status == 429);
        EXPECT(strcmp(response.custom_quota_marker, "seat-hard-limit") == 0);
        EXPECT_STR_EQ(response.rate_limit_reached_type, "shared_workspace_credits");
        free(response.error_body);
    }
    /* quota_marker_header name match is case-insensitive. */
    {
        struct http_response response;
        int result = run_custom_quota_exchange(response_429, "x-acme-quota", 1, &response);
        EXPECT(result == 0);
        EXPECT_STR_EQ(response.custom_quota_marker, "seat-hard-limit");
        EXPECT_STR_EQ(response.rate_limit_reached_type, "shared_workspace_credits");
        free(response.error_body);
    }
    /* Legacy http_sse_post leaves custom_quota_marker empty without losing Codex marker. */
    {
        struct http_response response;
        int result = run_custom_quota_exchange(response_429, NULL, 0, &response);
        EXPECT(result == 0);
        EXPECT(response.custom_quota_marker[0] == '\0');
        EXPECT_STR_EQ(response.custom_quota_marker, "");
        EXPECT_STR_EQ(response.rate_limit_reached_type, "shared_workspace_credits");
        free(response.error_body);
    }
    /* Capture happens on response headers for non-429 statuses too. */
    {
        static const char response_200[] = "HTTP/1.1 200 OK\r\n"
                                           "X-Acme-Quota: seat-hard-limit\r\n"
                                           "Content-Length: 2\r\nConnection: close\r\n\r\n{}";
        struct http_response response;
        int result = run_custom_quota_exchange(response_200, "x-acme-quota", 1, &response);
        EXPECT(result == 0);
        EXPECT(response.status == 200);
        EXPECT_STR_EQ(response.custom_quota_marker, "seat-hard-limit");
        EXPECT_STR_EQ(response.rate_limit_reached_type, "");
        free(response.error_body);
    }
    /* Oversized 80-byte value is dropped whole, never truncated. */
    {
        char value_80[81];
        memset(value_80, 'a', 80);
        value_80[80] = '\0';
        char response_text[512];
        make_custom_quota_429(response_text, sizeof(response_text), value_80);
        struct http_response response;
        int result = run_custom_quota_exchange(response_text, "X-Acme-Quota", 1, &response);
        EXPECT(result == 0);
        EXPECT_STR_EQ(response.custom_quota_marker, "");
        free(response.error_body);
    }
    /* Boundary from capture_rate_limit_marker: max is sizeof(field) - 1 == 63, 64 dropped. */
    {
        char value_63[64];
        memset(value_63, 'b', 63);
        value_63[63] = '\0';
        char response_text[512];
        make_custom_quota_429(response_text, sizeof(response_text), value_63);
        struct http_response response;
        int result = run_custom_quota_exchange(response_text, "X-Acme-Quota", 1, &response);
        EXPECT(result == 0);
        EXPECT_STR_EQ(response.custom_quota_marker, value_63);
        free(response.error_body);
    }
    {
        char value_64[65];
        memset(value_64, 'b', 64);
        value_64[64] = '\0';
        char response_text[512];
        make_custom_quota_429(response_text, sizeof(response_text), value_64);
        struct http_response response;
        int result = run_custom_quota_exchange(response_text, "X-Acme-Quota", 1, &response);
        EXPECT(result == 0);
        EXPECT_STR_EQ(response.custom_quota_marker, "");
        free(response.error_body);
    }
    /* Leading and trailing OWS around the value is trimmed. */
    {
        char response_text[512];
        make_custom_quota_429(response_text, sizeof(response_text), "   seat-hard-limit  ");
        struct http_response response;
        int result = run_custom_quota_exchange(response_text, "X-Acme-Quota", 1, &response);
        EXPECT(result == 0);
        EXPECT_STR_EQ(response.custom_quota_marker, "seat-hard-limit");
        free(response.error_body);
    }
    /* Invalid quota_marker_header names (colon, CR/LF, empty, NULL) never capture. */
    static const char *const invalid_names[] = {
        "X-Acme:Inject",
        "X-Acme\r\nInject",
        "",
        NULL,
    };
    for (size_t i = 0; i < sizeof(invalid_names) / sizeof(invalid_names[0]); i++) {
        struct http_response response;
        int result = run_custom_quota_exchange(response_429, invalid_names[i], 1, &response);
        EXPECT(result == 0);
        EXPECT(response.custom_quota_marker[0] == '\0');
        EXPECT_STR_EQ(response.custom_quota_marker, "");
        EXPECT_STR_EQ(response.rate_limit_reached_type, "shared_workspace_credits");
        free(response.error_body);
    }
}

static void expect_sse_marker(const char *response_text, const char *expected_marker)
{
    struct loopback server = {.response = response_text};
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;
    char url[64];
    make_url(url, sizeof(url), port);
    struct http_response response;
    int result = http_sse_post(url, NULL, "{}", 2, 2, NULL, NULL, NULL, NULL, &response);
    loopback_stop(&server);
    EXPECT(result == 0);
    EXPECT_STR_EQ(response.rate_limit_reached_type, expected_marker);
    EXPECT(response.rate_limit_reached_type[63] == '\0');
    EXPECT(strlen(response.rate_limit_reached_type) <= 63);
    free(response.error_body);
}

static void test_sse_header_capture_edges(void)
{
    static const char owner_marker[] = "workspace_owner_usage_limit_reached";
    static const char member_marker[] = "workspace_member_usage_limit_reached";

    /* Exact member marker and OWS containing tabs. */
    expect_sse_marker("HTTP/1.1 429 Too Many Requests\r\n"
                      "x-codex-rate-limit-reached-type: workspace_member_usage_limit_reached\r\n"
                      "Content-Length: 0\r\nConnection: close\r\n\r\n",
                      member_marker);
    expect_sse_marker("HTTP/1.1 429 Too Many Requests\r\n"
                      "X-CODEX-RATE-LIMIT-REACHED-TYPE:\t \tworkspace_member_usage_limit_reached"
                      "\t\t \r\n"
                      "Content-Length: 0\r\nConnection: close\r\n\r\n",
                      member_marker);

    /* Exact 63-byte boundary value is accepted verbatim and NUL-terminated. */
    {
        char value_63[64];
        size_t owner_len = strlen(owner_marker);
        memcpy(value_63, owner_marker, owner_len);
        memset(value_63 + owner_len, 'b', 63 - owner_len);
        value_63[63] = '\0';
        char resp[512];
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 429 Too Many Requests\r\n"
                 "x-codex-rate-limit-reached-type: %s\r\n"
                 "Content-Length: 0\r\nConnection: close\r\n\r\n",
                 value_63);
        expect_sse_marker(resp, value_63);
    }

    /* Exactly 64 bytes with first 34 bytes equal to a valid marker -> rejected whole. */
    {
        char value_64[65];
        size_t owner_len = strlen(owner_marker);
        memcpy(value_64, owner_marker, owner_len);
        memset(value_64 + owner_len, 'b', 64 - owner_len);
        value_64[64] = '\0';
        char resp[512];
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 429 Too Many Requests\r\n"
                 "x-codex-rate-limit-reached-type: %s\r\n"
                 "Content-Length: 0\r\nConnection: close\r\n\r\n",
                 value_64);
        expect_sse_marker(resp, "");
    }

    /* 200-byte value with first 63 bytes = valid marker + padding -> rejected, never truncated. */
    {
        char value_200[201];
        size_t member_len = strlen(member_marker);
        memcpy(value_200, member_marker, member_len);
        memset(value_200 + member_len, 'x', 200 - member_len);
        value_200[200] = '\0';
        char resp[512];
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 429 Too Many Requests\r\n"
                 "x-codex-rate-limit-reached-type: %s\r\n"
                 "Content-Length: 0\r\nConnection: close\r\n\r\n",
                 value_200);
        expect_sse_marker(resp, "");
    }

    /* Empty and whitespace-only header values capture as "". */
    expect_sse_marker("HTTP/1.1 429 Too Many Requests\r\n"
                      "x-codex-rate-limit-reached-type:\r\n"
                      "Content-Length: 0\r\nConnection: close\r\n\r\n",
                      "");
    expect_sse_marker("HTTP/1.1 429 Too Many Requests\r\n"
                      "x-codex-rate-limit-reached-type: \t \r\n"
                      "Content-Length: 0\r\nConnection: close\r\n\r\n",
                      "");

    /* Repeated headers: deterministic last-occurrence wins; a trailing empty or oversized
     * header clears an earlier valid marker because the capture buffer is reset per header. */
    expect_sse_marker("HTTP/1.1 429 Too Many Requests\r\n"
                      "x-codex-rate-limit-reached-type: workspace_owner_usage_limit_reached\r\n"
                      "x-codex-rate-limit-reached-type: workspace_member_usage_limit_reached\r\n"
                      "Content-Length: 0\r\nConnection: close\r\n\r\n",
                      member_marker);
    expect_sse_marker("HTTP/1.1 429 Too Many Requests\r\n"
                      "x-codex-rate-limit-reached-type: workspace_member_usage_limit_reached\r\n"
                      "X-Codex-Rate-Limit-Reached-Type: workspace_owner_usage_limit_reached\r\n"
                      "Content-Length: 0\r\nConnection: close\r\n\r\n",
                      owner_marker);
    expect_sse_marker("HTTP/1.1 429 Too Many Requests\r\n"
                      "x-codex-rate-limit-reached-type: workspace_owner_usage_limit_reached\r\n"
                      "x-codex-rate-limit-reached-type:\r\n"
                      "Content-Length: 0\r\nConnection: close\r\n\r\n",
                      "");
    {
        char resp[512];
        char value_64[65];
        memset(value_64, 'z', 64);
        value_64[64] = '\0';
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 429 Too Many Requests\r\n"
                 "x-codex-rate-limit-reached-type: workspace_owner_usage_limit_reached\r\n"
                 "x-codex-rate-limit-reached-type: %s\r\n"
                 "Content-Length: 0\r\nConnection: close\r\n\r\n",
                 value_64);
        expect_sse_marker(resp, "");
    }

    /* Non-429 statuses also run header capture before status dispatch. */
    expect_sse_marker("HTTP/1.1 200 OK\r\n"
                      "x-codex-rate-limit-reached-type: workspace_member_usage_limit_reached\r\n"
                      "Content-Length: 2\r\nConnection: close\r\n\r\n{}",
                      member_marker);
}

static void expect_retry_after_ms(const char *raw_response, long expected_ms)
{
    struct loopback server = {.response = raw_response};
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;
    char url[64];
    make_url(url, sizeof(url), port);
    struct http_response response;
    int rc = http_sse_post(url, NULL, "{}", 2, 2, NULL, NULL, NULL, NULL, &response);
    loopback_stop(&server);
    EXPECT(rc == 0);
    EXPECT(response.retry_after_ms == expected_ms);
    free(response.error_body);
}

static void expect_custom_marker(const char *marker_header, const char *raw_response,
                                 const char *expected_marker)
{
    struct loopback server = {.response = raw_response};
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;
    char url[64];
    make_url(url, sizeof(url), port);
    struct http_response response;
    int rc =
        http_sse_post_ex(url, NULL, "{}", 2, 2, NULL, NULL, NULL, NULL, marker_header, &response);
    loopback_stop(&server);
    EXPECT(rc == 0);
    EXPECT_STR_EQ(response.custom_quota_marker, expected_marker);
    free(response.error_body);
}

static void test_retry_after_and_custom_marker_edges(void)
{
    expect_retry_after_ms("HTTP/1.1 503 Service Unavailable\r\n"
                          "Retry-After: 1\r\n"
                          "Content-Length: 0\r\nConnection: close\r\n\r\n",
                          1000);
    expect_retry_after_ms("HTTP/1.1 503 Service Unavailable\r\n"
                          "Retry-After: 0\r\n"
                          "Content-Length: 0\r\nConnection: close\r\n\r\n",
                          0);

    /* Invalid custom marker header names are ignored by marker_header_name_valid. */
    expect_custom_marker("",
                         "HTTP/1.1 429 Too Many Requests\r\n"
                         "X-Custom-Quota: seat-cap\r\n"
                         "Content-Length: 0\r\nConnection: close\r\n\r\n",
                         "");
    expect_custom_marker("bad:name",
                         "HTTP/1.1 429 Too Many Requests\r\n"
                         "X-Custom-Quota: seat-cap\r\n"
                         "Content-Length: 0\r\nConnection: close\r\n\r\n",
                         "");
    expect_custom_marker("bad\nname",
                         "HTTP/1.1 429 Too Many Requests\r\n"
                         "X-Custom-Quota: seat-cap\r\n"
                         "Content-Length: 0\r\nConnection: close\r\n\r\n",
                         "");
    expect_custom_marker("bad\rname",
                         "HTTP/1.1 429 Too Many Requests\r\n"
                         "X-Custom-Quota: seat-cap\r\n"
                         "Content-Length: 0\r\nConnection: close\r\n\r\n",
                         "");
    expect_custom_marker("bad\tname",
                         "HTTP/1.1 429 Too Many Requests\r\n"
                         "X-Custom-Quota: seat-cap\r\n"
                         "Content-Length: 0\r\nConnection: close\r\n\r\n",
                         "");

    /* Whitespace-only custom marker value trims to empty (capture_rate_limit_marker len==0). */
    expect_custom_marker("X-Custom-Quota",
                         "HTTP/1.1 429 Too Many Requests\r\n"
                         "X-Custom-Quota:   \r\n"
                         "Content-Length: 0\r\nConnection: close\r\n\r\n",
                         "");
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    test_get_response();
    test_get_offers_compression();
    test_json_post();
    test_post_exposes_error_status();
    test_get_any_status_exposes_error_body();
    test_post_empty_body_is_null();
    test_response_size_limit();
    test_sse_success();
    test_sse_error_response();
    test_sse_cancellation();
    test_idle_transfer_cancels_quickly();
    test_sse_cancel_on_final_chunk();
    test_cancel_before_start_never_connects();
    test_sse_header_capture();
    test_sse_header_capture_edges();
    test_retry_after_and_custom_marker_edges();
    test_http_sse_post_custom_quota_marker_capture();
    T_REPORT();
}
