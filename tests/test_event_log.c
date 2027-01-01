/* SPDX-License-Identifier: MIT */
#include <errno.h>
#include <fcntl.h>
#include <jansson.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "compact.h"
#include "event_log.h"
#include "harness.h"
#include "transport/api_error.h"

#define EXPECT_ERRNO_PRESERVED(...)                                                                \
    do {                                                                                           \
        errno = EDOM;                                                                              \
        __VA_ARGS__;                                                                               \
        EXPECT(errno == EDOM);                                                                     \
    } while (0)

struct string_pair {
    const char *first;
    const char *second;
};

static const char *const envelope_keys[] = {"v",     "run",   "seq",  "ts_ms", "mono_ms",
                                            "level", "event", "turn", "data",  NULL};
static const char *const app_start_keys[] = {"trace_on", "transcript_on", "no_session", "pid",
                                             NULL};
static const char *const app_exit_keys[] = {"exit_code", NULL};
static const char *const session_init_keys[] = {"provider",          "model",   "pool_kind",
                                                "session_recording", "resumed", NULL};
static const char *const turn_begin_keys[] = {"continued", "provider",    "model",
                                              "serving",   "chain_index", NULL};
static const char *const compact_start_keys[] = {"reason", NULL};
static const char *const compact_end_keys[] = {"reason", "outcome", "attempts", "auto_suspended",
                                               NULL};
static const char *const request_start_keys[] = {"req", "provider", "model", NULL};
static const char *const request_retry_keys[] = {
    "req", "provider", "attempt", "max_attempts", "http_status", "delay_ms", "has_usage", NULL};
static const char *const request_error_keys[] = {
    "req", "provider", "http_status", "kind", "retry_after_ms", "has_usage", NULL};
static const char *const request_end_keys[] = {
    "req", "provider", "outcome", "kind", "rc", "retry_after_ms", "in_tokens", "out_tokens", NULL};
static const char *const fallback_gate_keys[] = {"outcome", NULL};
static const char *const fallback_reset_keys[] = {
    "action", "chain_index_before", "chain_index_after", "unpinned", "provider", "model", NULL};
static const char *const fallback_preflight_keys[] = {
    "reason", "chain_count", "to_chain_index", "to_provider", "to_model", "skipped_unavailable",
    NULL};
static const char *const fallback_advance_keys[] = {
    "reason",         "chain_count",         "start_index", "from_chain_index",
    "to_chain_index", "to_provider",         "to_model",    "cooldown_set",
    "cooldown_ms",    "skipped_unavailable", NULL};
static const char *const pool_rotate_keys[] = {"pool_kind", "strategy",  "outcome",
                                               "reason",    "from_slot", "to_slot",
                                               "pool_size", "pinned",    NULL};
static const char *const pool_failover_keys[] = {"pool_kind",      "outcome", "reason",
                                                 "from_slot",      "to_slot", "pool_size",
                                                 "pool_exhausted", "req",     NULL};
static const char *const pool_auth_keys[] = {"stage",     "outcome", "from_slot", "to_slot",
                                             "pool_size", "pinned",  "req",       NULL};
static const char *const pool_pin_keys[] = {"pool_kind", "op",     "result", "slot",
                                            "pool_size", "pinned", NULL};

static const char *const *data_keys_for_event(const char *event)
{
    if (strcmp(event, "app.start") == 0)
        return app_start_keys;
    if (strcmp(event, "app.exit") == 0)
        return app_exit_keys;
    if (strcmp(event, "session.init") == 0)
        return session_init_keys;
    if (strcmp(event, "turn.begin") == 0)
        return turn_begin_keys;
    if (strcmp(event, "compact.start") == 0)
        return compact_start_keys;
    if (strcmp(event, "compact.end") == 0)
        return compact_end_keys;
    if (strcmp(event, "request.start") == 0)
        return request_start_keys;
    if (strcmp(event, "request.retry") == 0)
        return request_retry_keys;
    if (strcmp(event, "request.error") == 0)
        return request_error_keys;
    if (strcmp(event, "request.end") == 0)
        return request_end_keys;
    if (strcmp(event, "turn.fallback_gate") == 0)
        return fallback_gate_keys;
    if (strcmp(event, "fallback.turn_reset") == 0)
        return fallback_reset_keys;
    if (strcmp(event, "fallback.preflight") == 0)
        return fallback_preflight_keys;
    if (strcmp(event, "fallback.advance") == 0)
        return fallback_advance_keys;
    if (strcmp(event, "pool.rotate") == 0)
        return pool_rotate_keys;
    if (strcmp(event, "pool.failover") == 0)
        return pool_failover_keys;
    if (strcmp(event, "pool.auth_recover") == 0)
        return pool_auth_keys;
    if (strcmp(event, "pool.pin") == 0)
        return pool_pin_keys;
    return NULL;
}

static int object_has_exact_keys(const json_t *object, const char *const *keys)
{
    size_t count = 0;
    for (size_t i = 0; keys[i]; i++) {
        count++;
        if (!json_object_get((json_t *)object, keys[i])) {
            return 0;
        }
    }
    return json_object_size((json_t *)object) == count;
}

static int integer_between(const json_t *data, const char *key, int64_t minimum, int64_t maximum)
{
    json_t *value = json_object_get((json_t *)data, key);
    return json_is_integer(value) && json_integer_value(value) >= minimum &&
           json_integer_value(value) <= maximum;
}

static int valid_slot(json_t *data, const char *key, int64_t pool_size)
{
    json_t *value = json_object_get(data, key);
    if (!json_is_integer(value)) {
        return 0;
    }
    int64_t slot = json_integer_value(value);
    return slot == -1 || (slot >= 0 && slot < pool_size);
}

static int numeric_contract_holds(json_t *record)
{
    json_t *event_value = json_object_get(record, "event");
    json_t *data = json_object_get(record, "data");
    if (!json_is_string(event_value) || !json_is_object(data)) {
        return 0;
    }
    const char *event = json_string_value(event_value);
    if (strcmp(event, "app.start") == 0) {
        return integer_between(data, "pid", 1, INT64_MAX);
    }
    if (strcmp(event, "app.exit") == 0) {
        return integer_between(data, "exit_code", -255, 255);
    }
    if (strcmp(event, "turn.begin") == 0) {
        return integer_between(data, "chain_index", -1, 1000000);
    }
    if (strcmp(event, "compact.end") == 0) {
        return integer_between(data, "attempts", 0, INT64_MAX);
    }
    if (strcmp(event, "request.start") == 0) {
        return integer_between(data, "req", 1, INT64_MAX);
    }
    if (strcmp(event, "request.retry") == 0) {
        return integer_between(data, "req", 1, INT64_MAX) &&
               integer_between(data, "attempt", 1, INT64_MAX) &&
               integer_between(data, "max_attempts", 1, INT64_MAX) &&
               integer_between(data, "http_status", 0, 999) &&
               integer_between(data, "delay_ms", 0, INT64_MAX);
    }
    if (strcmp(event, "request.error") == 0) {
        return integer_between(data, "req", 1, INT64_MAX) &&
               integer_between(data, "http_status", 0, 999) &&
               integer_between(data, "retry_after_ms", 0, INT64_MAX);
    }
    if (strcmp(event, "request.end") == 0) {
        return integer_between(data, "req", 1, INT64_MAX) &&
               integer_between(data, "rc", INT32_MIN, INT32_MAX) &&
               integer_between(data, "retry_after_ms", 0, INT64_MAX) &&
               integer_between(data, "in_tokens", -1, INT64_MAX) &&
               integer_between(data, "out_tokens", -1, INT64_MAX);
    }
    if (strcmp(event, "fallback.turn_reset") == 0) {
        return integer_between(data, "chain_index_before", 0, 999999) &&
               integer_between(data, "chain_index_after", -1, 1000000);
    }
    if (strcmp(event, "fallback.preflight") == 0) {
        return integer_between(data, "chain_count", -1, 1000000) &&
               integer_between(data, "to_chain_index", -1, 1000000) &&
               integer_between(data, "skipped_unavailable", 0, 1000000);
    }
    if (strcmp(event, "fallback.advance") == 0) {
        return integer_between(data, "chain_count", -1, 1000000) &&
               integer_between(data, "start_index", 0, 1000001) &&
               integer_between(data, "from_chain_index", -1, 1000000) &&
               integer_between(data, "to_chain_index", -1, 1000000) &&
               integer_between(data, "cooldown_ms", 0, INT64_MAX) &&
               integer_between(data, "skipped_unavailable", 0, 1000000);
    }

    json_t *size_value = json_object_get(data, "pool_size");
    if (strcmp(event, "pool.rotate") == 0 || strcmp(event, "pool.failover") == 0 ||
        strcmp(event, "pool.auth_recover") == 0 || strcmp(event, "pool.pin") == 0) {
        if (!json_is_integer(size_value)) {
            return 0;
        }
        int64_t size = json_integer_value(size_value);
        if (size < 0 || size > 1000000) {
            return 0;
        }
        if (strcmp(event, "pool.rotate") == 0) {
            return valid_slot(data, "from_slot", size) && valid_slot(data, "to_slot", size);
        }
        if (strcmp(event, "pool.failover") == 0) {
            json_t *outcome = json_object_get(data, "outcome");
            json_t *to_slot = json_object_get(data, "to_slot");
            if (!valid_slot(data, "from_slot", size) || !json_is_integer(to_slot) ||
                json_integer_value(to_slot) < -1 ||
                json_integer_value(to_slot) >= (size > 0 ? size : 1) ||
                !integer_between(data, "req", 0, INT64_MAX)) {
                return 0;
            }
            if (json_is_string(outcome) && strcmp(json_string_value(outcome), "exhausted") == 0) {
                return json_integer_value(to_slot) == -1;
            }
            return 1;
        }
        if (strcmp(event, "pool.auth_recover") == 0) {
            return integer_between(data, "req", 0, INT64_MAX) &&
                   valid_slot(data, "from_slot", size) && valid_slot(data, "to_slot", size);
        }
        return integer_between(data, "pool_size", 0, 1000000) && valid_slot(data, "slot", size);
    }
    return 1;
}

static int string_field_is(json_t *data, const char *key, const char *value)
{
    json_t *field = json_object_get(data, key);
    return json_is_string(field) && strcmp(json_string_value(field), value) == 0;
}

static int level_contract_holds(json_t *record)
{
    json_t *event_value = json_object_get(record, "event");
    json_t *data = json_object_get(record, "data");
    json_t *level = json_object_get(record, "level");
    if (!json_is_string(event_value) || !json_is_object(data) || !json_is_string(level)) {
        return 0;
    }
    const char *event = json_string_value(event_value);
    const char *actual = json_string_value(level);
    const char *expected = "info";
    if (strcmp(event, "request.retry") == 0 || strcmp(event, "turn.fallback_gate") == 0) {
        expected = "warn";
    } else if (strcmp(event, "request.error") == 0) {
        expected = "error";
    } else if (strcmp(event, "compact.end") == 0) {
        expected = string_field_is(data, "outcome", "complete") ? "info" : "warn";
    } else if (strcmp(event, "request.end") == 0) {
        expected = string_field_is(data, "outcome", "done")
                       ? "info"
                       : (string_field_is(data, "outcome", "failed") ? "error" : "warn");
    } else if (strcmp(event, "fallback.preflight") == 0) {
        expected = string_field_is(data, "reason", "primary_available") ? "info" : "warn";
    } else if (strcmp(event, "fallback.advance") == 0) {
        expected = string_field_is(data, "reason", "selected") ? "info" : "warn";
    } else if (strcmp(event, "pool.failover") == 0) {
        expected = string_field_is(data, "outcome", "exhausted") ? "warn" : "info";
    } else if (strcmp(event, "pool.auth_recover") == 0) {
        expected = string_field_is(data, "outcome", "transient_failed") ||
                           string_field_is(data, "outcome", "relogin_required")
                       ? "warn"
                       : "info";
    } else if (strcmp(event, "pool.pin") == 0) {
        expected =
            string_field_is(data, "result", "ok") || string_field_is(data, "result", "cleared")
                ? "info"
                : "warn";
    }
    return strcmp(actual, expected) == 0;
}

static off_t log_size(const char *path)
{
    struct stat st;
    EXPECT(stat(path, &st) == 0);
    return st.st_size;
}

static json_t *read_records(const char *path)
{
    FILE *fp = fopen(path, "r");
    EXPECT(fp != NULL);
    if (!fp) {
        return json_array();
    }

    json_t *records = json_array();
    char *line = NULL;
    size_t capacity = 0;
    ssize_t len;
    while ((len = getline(&line, &capacity, fp)) >= 0) {
        EXPECT(len > 0 && line[len - 1] == '\n');
        EXPECT(len > 0 && (size_t)len <= 2048);
        json_error_t error;
        json_t *record = json_loadb(line, (size_t)len, JSON_REJECT_DUPLICATES, &error);
        EXPECT(record != NULL);
        if (record) {
            json_t *event = json_object_get(record, "event");
            json_t *data = json_object_get(record, "data");
            EXPECT(json_is_object(record));
            EXPECT(object_has_exact_keys(record, envelope_keys));
            EXPECT(json_is_string(event));
            EXPECT(json_is_object(data));
            if (json_is_string(event) && json_is_object(data)) {
                const char *const *keys = data_keys_for_event(json_string_value(event));
                EXPECT(keys != NULL);
                if (keys) {
                    EXPECT(object_has_exact_keys(data, keys));
                }
            }
            EXPECT(numeric_contract_holds(record));
            EXPECT(level_contract_holds(record));
            json_t *version = json_object_get(record, "v");
            json_t *seq = json_object_get(record, "seq");
            json_t *ts = json_object_get(record, "ts_ms");
            json_t *mono = json_object_get(record, "mono_ms");
            json_t *turn = json_object_get(record, "turn");
            EXPECT(json_is_integer(version) && json_integer_value(version) == 1);
            EXPECT(json_is_integer(seq) && json_integer_value(seq) > 0);
            EXPECT(json_is_integer(ts) && json_integer_value(ts) > 0);
            EXPECT(json_is_integer(mono) && json_integer_value(mono) >= 0);
            EXPECT(json_is_integer(turn) && json_integer_value(turn) >= 0);
            json_array_append_new(records, record);
        }
    }
    EXPECT(ferror(fp) == 0);
    free(line);
    EXPECT(fclose(fp) == 0);
    int64_t previous_mono = 0;
    size_t index;
    json_t *record;
    json_array_foreach(records, index, record)
    {
        json_t *seq = json_object_get(record, "seq");
        json_t *mono = json_object_get(record, "mono_ms");
        EXPECT(json_integer_value(seq) == (json_int_t)(index + 1));
        EXPECT(json_integer_value(mono) >= previous_mono);
        previous_mono = json_integer_value(mono);
    }
    return records;
}

static size_t count_event(const json_t *records, const char *event)
{
    size_t count = 0;
    size_t index;
    json_t *record;
    json_array_foreach((json_t *)records, index, record)
    {
        json_t *name = json_object_get(record, "event");
        if (json_is_string(name) && strcmp(json_string_value(name), event) == 0) {
            count++;
        }
    }
    return count;
}

static json_t *find_string_record(const json_t *records, const char *event, const char *key,
                                  const char *value)
{
    size_t index;
    json_t *record;
    json_array_foreach((json_t *)records, index, record)
    {
        json_t *name = json_object_get(record, "event");
        json_t *data = json_object_get(record, "data");
        json_t *field = json_is_object(data) ? json_object_get(data, key) : NULL;
        if (json_is_string(name) && strcmp(json_string_value(name), event) == 0 &&
            json_is_string(field) && strcmp(json_string_value(field), value) == 0) {
            return record;
        }
    }
    return NULL;
}

static int has_pair(const json_t *records, const char *event, const char *first_key,
                    const char *first, const char *second_key, const char *second)
{
    size_t index;
    json_t *record;
    json_array_foreach((json_t *)records, index, record)
    {
        json_t *name = json_object_get(record, "event");
        json_t *data = json_object_get(record, "data");
        json_t *a = json_is_object(data) ? json_object_get(data, first_key) : NULL;
        json_t *b = json_is_object(data) ? json_object_get(data, second_key) : NULL;
        if (json_is_string(name) && strcmp(json_string_value(name), event) == 0 &&
            json_is_string(a) && strcmp(json_string_value(a), first) == 0 && json_is_string(b) &&
            strcmp(json_string_value(b), second) == 0) {
            return 1;
        }
    }
    return 0;
}

static int has_event_level(const json_t *records, const char *event, const char *data_key,
                           const char *data_value, const char *level)
{
    json_t *record = find_string_record(records, event, data_key, data_value);
    json_t *actual = record ? json_object_get(record, "level") : NULL;
    return json_is_string(actual) && strcmp(json_string_value(actual), level) == 0;
}

static void test_open_failure_preserves_errno(char *dir)
{
    char missing[PATH_MAX];
    int n = snprintf(missing, sizeof(missing), "%s/missing/events.jsonl", dir);
    EXPECT(n > 0 && (size_t)n < sizeof(missing));
    if (n <= 0 || (size_t)n >= sizeof(missing)) {
        return;
    }

    pid_t child = fork();
    EXPECT(child >= 0);
    if (child == 0) {
        int nullfd = open("/dev/null", O_WRONLY);
        if (nullfd >= 0) {
            (void)dup2(nullfd, STDERR_FILENO);
            if (nullfd != STDERR_FILENO) {
                close(nullfd);
            }
        }
        errno = EDOM;
        event_log_init(missing);
        _exit(errno == EDOM ? 0 : 1);
    }
    if (child < 0) {
        return;
    }
    int status = 0;
    EXPECT(waitpid(child, &status, 0) == child);
    EXPECT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void test_event_log_api(void)
{
    char *dir = t_tempdir();
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/events.jsonl", dir);
    EXPECT(n > 0 && (size_t)n < sizeof(path));
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        return;
    }

    test_open_failure_preserves_errno(dir);

    errno = EDOM;
    event_log_init(path);
    EXPECT(errno == EDOM);
    struct stat st;
    EXPECT(stat(path, &st) == 0);
    EXPECT((st.st_mode & 07777) == 0600);

    /* Calls without a current request must not manufacture request records. */
    off_t before = log_size(path);
    EXPECT_ERRNO_PRESERVED(event_log_request_retry(1, 1, 200, 0, 0));
    EXPECT_ERRNO_PRESERVED(event_log_request_error(200, API_ERROR_OTHER, 0, 0));
    EXPECT_ERRNO_PRESERVED(event_log_request_end(0, EL_REQ_DONE, API_ERROR_OTHER, 0, 0, 0));
    EXPECT(log_size(path) == before);

    char pid64[65];
    char pid65_bad[66];
    memset(pid64, 'P', 64);
    pid64[64] = '\0';
    memset(pid65_bad, 'P', 65);
    pid65_bad[65] = '\0';
    char mid128[129];
    char mid129_bad[130];
    memset(mid128, 'M', 128);
    mid128[128] = '\0';
    memset(mid129_bad, 'M', 129);
    mid129_bad[129] = '\0';

    EXPECT_ERRNO_PRESERVED(event_log_session_init(pid64, mid128, EL_POOL_NONE, 1, 0));
    EXPECT_ERRNO_PRESERVED(event_log_session_init(pid65_bad, mid128, EL_POOL_CODEX, 0, 1));
    EXPECT_ERRNO_PRESERVED(event_log_session_init("bad/provider", "good-model", EL_POOL_ENV, 0, 0));
    EXPECT_ERRNO_PRESERVED(
        event_log_session_init("valid-provider", mid129_bad, EL_POOL_STORE, 0, 0));
    const char *invalid_models[] = {"https://host/path", "/leading",   "name@host",
                                    "name?query",        "name=value", "two//slashes",
                                    "model://host",      "m\xc3\xa9",  "bad\nmodel"};
    for (size_t i = 0; i < sizeof(invalid_models) / sizeof(invalid_models[0]); i++) {
        EXPECT_ERRNO_PRESERVED(
            event_log_session_init("valid-provider", invalid_models[i], EL_POOL_NONE, 0, 0));
    }

    EXPECT_ERRNO_PRESERVED(event_log_turn_begin(0, "p", "m", 1, -1));
    EXPECT_ERRNO_PRESERVED(event_log_turn_begin(1, "p", "m", 0, 1000000));

    const enum compact_reason compact_reasons[] = {COMPACT_MANUAL, COMPACT_THRESHOLD,
                                                   COMPACT_OVERFLOW};
    const char *compact_reason_values[] = {"manual", "threshold", "overflow"};
    const enum compact_outcome compact_outcomes[] = {
        COMPACT_COMPLETE,  COMPACT_NO_PROVIDER,    COMPACT_NO_MODEL,  COMPACT_EMPTY,
        COMPACT_CANCELLED, COMPACT_PROVIDER_ERROR, COMPACT_NO_SUMMARY};
    const char *compact_outcome_values[] = {"complete",  "no_provider",    "no_model",  "empty",
                                            "cancelled", "provider_error", "no_summary"};
    for (size_t i = 0; i < sizeof(compact_reasons) / sizeof(compact_reasons[0]); i++) {
        EXPECT_ERRNO_PRESERVED(event_log_compact_start(compact_reasons[i]));
        for (size_t j = 0; j < sizeof(compact_outcomes) / sizeof(compact_outcomes[0]); j++) {
            EXPECT_ERRNO_PRESERVED(
                event_log_compact_end(compact_reasons[i], compact_outcomes[j], -1, j == 0));
        }
    }

    const enum api_error_kind api_kinds[] = {API_ERROR_OTHER, API_ERROR_CONTEXT_OVERFLOW,
                                             API_ERROR_PAYLOAD_TOO_LARGE, API_ERROR_LENGTH_LIMIT,
                                             API_ERROR_OUTPUT_CAP};
    const char *api_kind_values[] = {"other", "context_overflow", "payload_too_large",
                                     "length_limit", "output_cap"};
    const enum event_log_request_outcome request_outcomes[] = {EL_REQ_DONE, EL_REQ_FAILED,
                                                               EL_REQ_INCOMPLETE};
    const char *request_outcome_values[] = {"done", "failed", "incomplete"};
    for (size_t i = 0; i < sizeof(request_outcomes) / sizeof(request_outcomes[0]); i++) {
        EXPECT_ERRNO_PRESERVED(event_log_request_start("provider", "model"));
        before = log_size(path);
        EXPECT_ERRNO_PRESERVED(event_log_request_error(429, (enum api_error_kind)999, 5, 1));
        EXPECT(log_size(path) == before);
        for (size_t j = 0; j < sizeof(api_kinds) / sizeof(api_kinds[0]); j++) {
            EXPECT_ERRNO_PRESERVED(event_log_request_error(429, api_kinds[j], -3, 1));
        }
        EXPECT_ERRNO_PRESERVED(event_log_request_retry(1, 0, 429, -4, 1));
        EXPECT_ERRNO_PRESERVED(
            event_log_request_end(-7, request_outcomes[i], API_ERROR_OTHER, -2, -8, -9));
    }
    before = log_size(path);
    EXPECT_ERRNO_PRESERVED(event_log_request_error(429, API_ERROR_OTHER, 0, 0));
    EXPECT(log_size(path) == before);

    EXPECT_ERRNO_PRESERVED(event_log_request_start("provider", "model"));
    before = log_size(path);
    EXPECT_ERRNO_PRESERVED(
        event_log_request_end(0, EL_REQ_DONE, (enum api_error_kind)999, 0, 0, 0));
    EXPECT(log_size(path) == before);
    EXPECT_ERRNO_PRESERVED(event_log_request_retry(1, 1, 200, 0, 0));
    EXPECT_ERRNO_PRESERVED(event_log_request_error(200, API_ERROR_OTHER, 0, 0));
    EXPECT_ERRNO_PRESERVED(event_log_request_end(0, EL_REQ_DONE, API_ERROR_OTHER, 0, 0, 0));
    EXPECT(log_size(path) == before);

    const enum event_log_gate_outcome gates[] = {EL_GATE_ADVANCE_TRIED,     EL_GATE_SIZE_TERMINAL,
                                                 EL_GATE_SIZE_COMPACT,      EL_GATE_CANCELLED,
                                                 EL_GATE_NO_REPLAY_VISIBLE, EL_GATE_TERMINAL_ERROR};
    const char *gate_values[] = {"advance_tried", "size_terminal",     "size_compact",
                                 "cancelled",     "no_replay_visible", "terminal_error"};
    for (size_t i = 0; i < sizeof(gates) / sizeof(gates[0]); i++) {
        EXPECT_ERRNO_PRESERVED(event_log_turn_fallback_gate(gates[i]));
    }

    EXPECT_ERRNO_PRESERVED(event_log_fallback_turn_reset(EL_RESET_STAYED, 1, 0, "p", "m"));
    EXPECT_ERRNO_PRESERVED(event_log_fallback_turn_reset(EL_RESET_RETURNED, 4, 1, "p", "m"));

    const enum event_log_preflight_reason preflight[] = {
        EL_PF_PRIMARY_AVAILABLE,      EL_PF_ACTIVE_SERVING,  EL_PF_NO_MODEL,
        EL_PF_EMPTY_OR_INVALID_CHAIN, EL_PF_SELECTED_TARGET, EL_PF_NO_AVAILABLE_TARGET};
    const char *preflight_values[] = {"primary_available", "active_serving",
                                      "no_model",          "empty_or_invalid_chain",
                                      "selected_target",   "no_available_target"};
    for (size_t i = 0; i < sizeof(preflight) / sizeof(preflight[0]); i++) {
        EXPECT_ERRNO_PRESERVED(event_log_fallback_preflight(preflight[i], -1, -1, NULL, NULL, 0));
    }

    const enum event_log_advance_reason advances[] = {
        EL_ADV_SELECTED, EL_ADV_EMPTY_CHAIN, EL_ADV_INVALID_CHAIN, EL_ADV_EXHAUSTED_TARGETS};
    const char *advance_values[] = {"selected", "empty_chain", "invalid_chain",
                                    "exhausted_targets"};
    for (size_t i = 0; i < sizeof(advances) / sizeof(advances[0]); i++) {
        EXPECT_ERRNO_PRESERVED(
            event_log_fallback_advance(advances[i], 2, 0, -1, 1, "backup", "m2", 1, -5, 0));
    }

    const enum event_log_rotate_pair rotations[] = {
        EL_ROT_ADVANCED,        EL_ROT_INITIAL_HELD,   EL_ROT_INITIAL_ROTATED,
        EL_ROT_HOLD_ONCE,       EL_ROT_NO_USABLE_NEXT, EL_ROT_HARD_PIN,
        EL_ROT_NOT_ROUND_ROBIN, EL_ROT_EMPTY_POOL,     EL_ROT_EXTERNAL_AUTH};
    const struct string_pair rotation_values[] = {{"rotated", "advanced"},
                                                  {"held", "initial_hold"},
                                                  {"rotated", "initial_hold"},
                                                  {"held", "hold_once"},
                                                  {"held", "no_usable_next"},
                                                  {"skipped", "hard_pin"},
                                                  {"skipped", "not_round_robin"},
                                                  {"skipped", "empty_pool"},
                                                  {"skipped", "external_auth_source"}};
    for (size_t i = 0; i < sizeof(rotations) / sizeof(rotations[0]); i++) {
        int empty = rotations[i] == EL_ROT_EMPTY_POOL;
        int skipped = rotations[i] >= EL_ROT_HARD_PIN;
        int held = rotations[i] == EL_ROT_INITIAL_HELD || rotations[i] == EL_ROT_HOLD_ONCE ||
                   rotations[i] == EL_ROT_NO_USABLE_NEXT;
        EXPECT_ERRNO_PRESERVED(event_log_pool_rotate(EL_POOL_STORE, 1, rotations[i], empty ? -1 : 0,
                                                     empty ? -1 : ((skipped || held) ? 0 : 1),
                                                     empty ? 0 : 2, 0));
    }

    const enum event_log_failover_pair failovers[] = {
        EL_FO_SWITCHED,       EL_FO_EXHAUSTED,     EL_FO_NOT_MARKER, EL_FO_HARD_PIN,
        EL_FO_QUOTA_DISABLED, EL_FO_EXTERNAL_AUTH, EL_FO_EMPTY_POOL};
    const struct string_pair failover_values[] = {{"switched", "advanced"},
                                                  {"exhausted", "exhausted_pass"},
                                                  {"not_eligible", "not_quota_marker"},
                                                  {"not_eligible", "hard_pin"},
                                                  {"not_eligible", "quota_failover_disabled"},
                                                  {"not_eligible", "external_auth_source"},
                                                  {"not_eligible", "empty_pool"}};
    for (size_t i = 0; i < sizeof(failovers) / sizeof(failovers[0]); i++) {
        int empty = failovers[i] == EL_FO_EMPTY_POOL;
        int from_slot = empty ? -1 : 0;
        int to_slot = empty || failovers[i] == EL_FO_EXHAUSTED
                          ? -1
                          : (failovers[i] == EL_FO_SWITCHED ? 1 : 0);
        EXPECT_ERRNO_PRESERVED(event_log_pool_failover(EL_POOL_ENV, failovers[i], from_slot,
                                                       to_slot, empty ? 0 : 2, i == 1));
    }

    const enum event_log_auth_outcome auth_outcomes[] = {
        EL_AUTH_REFRESHED,       EL_AUTH_SWITCHED, EL_AUTH_TRANSIENT,    EL_AUTH_ALREADY_RETRIED,
        EL_AUTH_EXTERNAL_SOURCE, EL_AUTH_RELOGIN,  EL_AUTH_DEAD_RELOADED};
    const char *auth_values[] = {
        "refreshed_same_account", "switched_sibling", "transient_failed",  "already_retried",
        "external_auth_source",   "relogin_required", "dead_auth_reloaded"};
    for (size_t i = 0; i < sizeof(auth_outcomes) / sizeof(auth_outcomes[0]); i++) {
        EXPECT_ERRNO_PRESERVED(
            event_log_pool_auth_recover((int)(i & 1), auth_outcomes[i], 0, 1, 2, 0));
    }

    const enum event_log_pin_op pin_ops[] = {
        EL_PIN_OP_UNPIN,     EL_PIN_OP_PIN,       EL_PIN_OP_PIN,       EL_PIN_OP_PREFERRED,
        EL_PIN_OP_PREFERRED, EL_PIN_OP_PREFERRED, EL_PIN_OP_PREFERRED, EL_PIN_OP_PREFERRED};
    const enum event_log_pin_result pin_results[] = {
        EL_PIN_REJECTED, EL_PIN_OK,      EL_PIN_REJECTED,    EL_PIN_OK,
        EL_PIN_CLEARED,  EL_PIN_MISSING, EL_PIN_UNAVAILABLE, EL_PIN_REJECTED};
    const struct string_pair pin_values[] = {{"unpin", "ok"},
                                             {"pin", "ok"},
                                             {"pin", "rejected"},
                                             {"preferred", "ok"},
                                             {"preferred", "cleared"},
                                             {"preferred", "missing"},
                                             {"preferred", "unavailable"},
                                             {"preferred", "rejected"}};
    for (size_t i = 0; i < sizeof(pin_ops) / sizeof(pin_ops[0]); i++) {
        EXPECT_ERRNO_PRESERVED(
            event_log_pool_pin(EL_POOL_CODEX, pin_ops[i], pin_results[i], 1, 2, i == 0));
    }

    /* Invalid typed enum values never manufacture an in-contract fallback key. */
    before = log_size(path);
    EXPECT_ERRNO_PRESERVED(event_log_compact_start((enum compact_reason)999));
    EXPECT_ERRNO_PRESERVED(event_log_compact_end(COMPACT_MANUAL, (enum compact_outcome)999, 0, 0));
    EXPECT_ERRNO_PRESERVED(event_log_turn_fallback_gate((enum event_log_gate_outcome)999));
    EXPECT_ERRNO_PRESERVED(
        event_log_fallback_turn_reset((enum event_log_turn_reset_action)999, 0, 0, NULL, NULL));
    EXPECT_ERRNO_PRESERVED(
        event_log_fallback_preflight((enum event_log_preflight_reason)999, 0, -1, NULL, NULL, 0));
    EXPECT_ERRNO_PRESERVED(event_log_fallback_advance((enum event_log_advance_reason)999, 0, 0, -1,
                                                      -1, NULL, NULL, 0, 0, 0));
    EXPECT_ERRNO_PRESERVED(
        event_log_session_init("provider", "model", (enum event_log_pool_kind)999, 0, 0));
    EXPECT_ERRNO_PRESERVED(
        event_log_pool_rotate((enum event_log_pool_kind)999, 1, EL_ROT_ADVANCED, 0, 1, 2, 0));
    EXPECT_ERRNO_PRESERVED(
        event_log_pool_failover((enum event_log_pool_kind)999, EL_FO_SWITCHED, 0, 1, 2, 0));
    EXPECT_ERRNO_PRESERVED(
        event_log_pool_pin((enum event_log_pool_kind)999, EL_PIN_OP_PIN, EL_PIN_OK, 0, 1, 0));
    EXPECT_ERRNO_PRESERVED(
        event_log_pool_rotate(EL_POOL_ENV, 1, (enum event_log_rotate_pair)999, -1, -1, 0, 0));
    EXPECT_ERRNO_PRESERVED(
        event_log_pool_failover(EL_POOL_ENV, (enum event_log_failover_pair)999, -1, -1, 0, 0));
    EXPECT_ERRNO_PRESERVED(
        event_log_pool_auth_recover(0, (enum event_log_auth_outcome)999, -1, -1, 0, 0));
    EXPECT_ERRNO_PRESERVED(
        event_log_pool_pin(EL_POOL_ENV, (enum event_log_pin_op)999, EL_PIN_OK, -1, 0, 0));
    EXPECT_ERRNO_PRESERVED(
        event_log_pool_pin(EL_POOL_ENV, EL_PIN_OP_PIN, (enum event_log_pin_result)999, -1, 0, 0));
    EXPECT(log_size(path) == before);

    EXPECT_ERRNO_PRESERVED(event_log_request_start("provider", "model"));
    before = log_size(path);
    EXPECT_ERRNO_PRESERVED(
        event_log_request_end(0, (enum event_log_request_outcome)999, API_ERROR_OTHER, 0, 0, 0));
    EXPECT(log_size(path) == before);

    EXPECT_ERRNO_PRESERVED(event_log_shutdown(999));
    EXPECT_ERRNO_PRESERVED(event_log_turn_begin(0, "after-shutdown", "model", 0, -1));
    json_t *records = read_records(path);
    EXPECT(json_array_size(records) > 0);
    const char *event_names[] = {"app.start",          "app.exit",           "session.init",
                                 "turn.begin",         "compact.start",      "compact.end",
                                 "request.start",      "request.retry",      "request.error",
                                 "request.end",        "turn.fallback_gate", "fallback.turn_reset",
                                 "fallback.preflight", "fallback.advance",   "pool.rotate",
                                 "pool.failover",      "pool.auth_recover",  "pool.pin"};
    for (size_t i = 0; i < sizeof(event_names) / sizeof(event_names[0]); i++) {
        EXPECT(count_event(records, event_names[i]) > 0);
    }
    EXPECT(count_event(records, "request.start") == 5);
    EXPECT(count_event(records, "request.end") == 3);
    EXPECT(count_event(records, "request.error") == 15);
    EXPECT(count_event(records, "pool.rotate") == 9);
    EXPECT(count_event(records, "pool.failover") == 7);
    EXPECT(count_event(records, "pool.auth_recover") == 7);
    EXPECT(count_event(records, "pool.pin") == 8);

    json_t *boundary = find_string_record(records, "session.init", "provider", pid64);
    EXPECT(boundary != NULL);
    EXPECT(boundary &&
           json_is_string(json_object_get(json_object_get(boundary, "data"), "model")) &&
           strcmp(json_string_value(json_object_get(json_object_get(boundary, "data"), "model")),
                  mid128) == 0);
    json_t *bad_provider = find_string_record(records, "session.init", "model", "good-model");
    EXPECT(bad_provider != NULL);
    EXPECT(bad_provider &&
           json_is_null(json_object_get(json_object_get(bad_provider, "data"), "provider")));
    json_t *bad_model = find_string_record(records, "session.init", "provider", "valid-provider");
    EXPECT(bad_model != NULL);
    EXPECT(bad_model && json_is_null(json_object_get(json_object_get(bad_model, "data"), "model")));

    for (size_t i = 0; i < sizeof(compact_reason_values) / sizeof(compact_reason_values[0]); i++) {
        EXPECT(find_string_record(records, "compact.start", "reason", compact_reason_values[i]) !=
               NULL);
    }
    for (size_t i = 0; i < sizeof(compact_outcome_values) / sizeof(compact_outcome_values[0]);
         i++) {
        EXPECT(find_string_record(records, "compact.end", "outcome", compact_outcome_values[i]) !=
               NULL);
    }
    for (size_t i = 0; i < sizeof(api_kind_values) / sizeof(api_kind_values[0]); i++) {
        EXPECT(find_string_record(records, "request.error", "kind", api_kind_values[i]) != NULL);
    }
    for (size_t i = 0; i < sizeof(request_outcome_values) / sizeof(request_outcome_values[0]);
         i++) {
        EXPECT(find_string_record(records, "request.end", "outcome", request_outcome_values[i]) !=
               NULL);
    }
    for (size_t i = 0; i < sizeof(gate_values) / sizeof(gate_values[0]); i++) {
        EXPECT(find_string_record(records, "turn.fallback_gate", "outcome", gate_values[i]) !=
               NULL);
    }
    for (size_t i = 0; i < sizeof(preflight_values) / sizeof(preflight_values[0]); i++) {
        EXPECT(find_string_record(records, "fallback.preflight", "reason", preflight_values[i]) !=
               NULL);
        EXPECT(has_event_level(records, "fallback.preflight", "reason", preflight_values[i],
                               i == 0 ? "info" : "warn"));
    }
    for (size_t i = 0; i < sizeof(advance_values) / sizeof(advance_values[0]); i++) {
        EXPECT(has_event_level(records, "fallback.advance", "reason", advance_values[i],
                               i == 0 ? "info" : "warn"));
    }
    for (size_t i = 0; i < sizeof(rotation_values) / sizeof(rotation_values[0]); i++) {
        EXPECT(has_pair(records, "pool.rotate", "outcome", rotation_values[i].first, "reason",
                        rotation_values[i].second));
    }
    for (size_t i = 0; i < sizeof(failover_values) / sizeof(failover_values[0]); i++) {
        EXPECT(has_pair(records, "pool.failover", "outcome", failover_values[i].first, "reason",
                        failover_values[i].second));
    }
    for (size_t i = 0; i < sizeof(auth_values) / sizeof(auth_values[0]); i++) {
        EXPECT(find_string_record(records, "pool.auth_recover", "outcome", auth_values[i]) != NULL);
    }
    for (size_t i = 0; i < sizeof(pin_values) / sizeof(pin_values[0]); i++) {
        EXPECT(has_pair(records, "pool.pin", "op", pin_values[i].first, "result",
                        pin_values[i].second));
    }

    size_t index;
    json_t *record;
    json_array_foreach(records, index, record)
    {
        json_t *name = json_object_get(record, "event");
        if (json_is_string(name) && strcmp(json_string_value(name), "app.exit") == 0) {
            json_t *data = json_object_get(record, "data");
            json_t *code = json_is_object(data) ? json_object_get(data, "exit_code") : NULL;
            EXPECT(json_is_integer(code) && json_integer_value(code) == 255);
        }
    }
    json_decref(records);
}

int main(void)
{
    test_event_log_api();
    T_REPORT();
}
