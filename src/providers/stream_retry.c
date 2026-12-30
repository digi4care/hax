/* SPDX-License-Identifier: MIT */
#include "providers/stream_retry.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "item.h"
#include "provider.h"
#include "xalloc.h"
#include "transport/api_error.h"
#include "transport/http.h"
#include "transport/retry.h"

int stream_retry_run(const struct stream_retry *request, stream_cb callback, void *callback_user,
                     http_tick_cb tick, void *tick_user)
{
    /* Pool sources mark each exhausted credential in memory so a pass never revisits one; this
     * cap also bounds a misbehaving source that switches forever without consuming retries.
     * Pool callers pass pool size so pools above 64 are never truncated mid-pass. */
    const unsigned max_failovers = request->max_failovers > 64u ? request->max_failovers : 64u;
    unsigned failovers = 0;
    struct retry_policy policy = retry_policy_default();
    struct http_response response = {0};
    int parser_live = 0;
    int result = -1;
    int attempt = 0;

    for (;;) {
        memset(&response, 0, sizeof(response));
        request->parser_init(request->ctx, callback, callback_user);
        parser_live = 1;

        char **headers = request->build_headers(request->ctx);
        result = http_sse_post_ex(request->endpoint, (const char *const *)headers, request->body,
                                  request->body_len, policy.idle_timeout_s, request->parser_feed,
                                  request->ctx, tick, tick_user, request->quota_marker_header,
                                  &response);
        string_array_free(headers);

        if (!response.cancelled && request->recover &&
            request->recover(request->ctx, response.status, tick, tick_user)) {
            free(response.error_body);
            response.error_body = NULL;
            request->parser_free(request->ctx);
            parser_live = 0;
            continue;
        }

        /* A 2xx stream that ends without a terminal state died mid-generation. Nothing
         * irreversible happened — tools only run after a completed turn — so the request
         * is retried like any transient failure. */
        int died_midstream = response.status >= 200 && response.status < 300 &&
                             request->parser_complete && !request->parser_complete(request->ctx);
        const char *marker =
            response.rate_limit_reached_type[0] ? response.rate_limit_reached_type : NULL;
        if (request->quota_marker_header && *request->quota_marker_header &&
            strcasecmp(request->quota_marker_header, "x-codex-rate-limit-reached-type") != 0)
            marker = response.custom_quota_marker[0] ? response.custom_quota_marker : NULL;
        struct http_quota_evidence evidence = {
            .status = response.status,
            .died_midstream = died_midstream,
            .rate_limit_marker = marker,
            .error_body = response.error_body,
        };
        /* A 429 quota failover requires a completed HTTP transfer; a transport-aborted
         * response never proves the account's quota was exhausted. */
        int completed_429 = response.status != 429 || result == 0;
        if (!response.cancelled && completed_429 && request->failover &&
            failovers < max_failovers &&
            request->failover(request->ctx, &evidence, tick, tick_user)) {
            failovers++;
            free(response.error_body);
            response.error_body = NULL;
            request->parser_free(request->ctx);
            parser_live = 0;
            continue;
        }
        /* A pool whose credentials are all quota-exhausted has nothing left to retry on this
         * account either — surface its terminal summary without spending transport retries. */
        if (!response.cancelled && !died_midstream && response.status == 429 &&
            request->error_message) {
            char *terminal =
                request->error_message(request->ctx, response.status, response.error_body);
            if (terminal) {
                free(terminal);
                break;
            }
        }
        if (response.cancelled ||
            (!died_midstream &&
             !retry_should_attempt(result, response.status, response.error_body)) ||
            attempt + 1 >= policy.max_attempts) {
            break;
        }

        long delay_ms = response.retry_after_ms > 0 ? response.retry_after_ms
                                                    : retry_delay_ms(&policy, attempt);
        struct stream_event retry = {
            .kind = EV_RETRY,
            .u.retry =
                {
                    .attempt = attempt + 1,
                    .max_attempts = policy.max_attempts,
                    .delay_ms = delay_ms,
                    .http_status = (int)response.status,
                    .usage = request->parser_usage ? request->parser_usage(request->ctx) : NULL,
                },
        };
        callback(&retry, callback_user);

        free(response.error_body);
        response.error_body = NULL;
        request->parser_free(request->ctx);
        parser_live = 0;
        attempt++;

        if (retry_sleep_with_tick(delay_ms, tick, tick_user)) {
            response.cancelled = 1;
            break;
        }
    }

    if (!response.cancelled) {
        int status_2xx = response.status >= 200 && response.status < 300;
        int incomplete = request->parser_complete && !request->parser_complete(request->ctx);
        if (status_2xx && (result == 0 || !incomplete)) {
            /* A terminal-state response is complete even when the transport fails during
             * close (a reset between the finish chunk and [DONE], say): finalize emits
             * the pending terminal event, or nothing when one was already emitted. An
             * incomplete clean close finalizes into the parser's own terminal error. */
            request->parser_finalize(request->ctx);
        } else {
            char *message =
                request->error_message
                    ? request->error_message(request->ctx, response.status, response.error_body)
                    : NULL;
            if (!message)
                message = format_api_error(response.status, response.error_body);
            /* A transport failure mid-stream can strand usage the parser captured; attach
             * it like the parsers' own terminal errors do. A non-2xx response never fed
             * the parser, so there is nothing to strand. */
            const struct stream_usage *stranded_usage = NULL;
            if (status_2xx && incomplete && request->parser_usage)
                stranded_usage = request->parser_usage(request->ctx);
            struct api_error_body said = api_error_parse_body(response.error_body);
            struct stream_event error = {
                .kind = EV_PROVIDER_ERROR,
                .u.error = {.message = message,
                            .http_status = (int)response.status,
                            .code = said.code,
                            .detail = said.detail,
                            .usage = stranded_usage,
                            .retry_after_ms = response.retry_after_ms},
            };
            callback(&error, callback_user);
            api_error_body_free(&said);
            free(message);
        }
    }

    free(response.error_body);
    if (parser_live)
        request->parser_free(request->ctx);
    return result;
}
