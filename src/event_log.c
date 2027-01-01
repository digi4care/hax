/* SPDX-License-Identifier: MIT */
#include "event_log.h"

#include <errno.h>
#include <fcntl.h>
#include <jansson.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#if defined(__linux__)
#include <sys/random.h>
#endif

#include "compact.h"
#include "config.h"
#include "diag.h"
#include "system/fd.h"
#include "transport/api_error.h"

#define EL_MAX_LINE 2048

struct el_state {
    int fd;
    int broken;
    int shutdown_done;
    int atexit_registered;
    char run_id[33];
    uint64_t seq;
    uint64_t turn;
    uint64_t next_req;
    uint64_t cur_req;
    char cur_provider[65];
    int64_t start_mono_ms;
    int64_t last_mono_ms;
};

static struct el_state el = {.fd = -1};
static pthread_mutex_t el_mu = PTHREAD_MUTEX_INITIALIZER;

static int64_t mono_ms_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int64_t wall_ms_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    int64_t ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    return ms > 0 ? ms : 1;
}

static uint64_t splitmix64(uint64_t *state)
{
    uint64_t z = (*state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

static void fill_run_id(char out[33])
{
    static const char hex[] = "0123456789abcdef";
    unsigned char raw[16];
    size_t got = 0;
#if defined(__linux__)
    while (got < sizeof(raw)) {
        ssize_t n = getrandom(raw + got, sizeof(raw) - got, 0);
        if (n > 0) {
            got += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
#endif
    if (got < sizeof(raw)) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t seed = (uint64_t)ts.tv_sec ^ ((uint64_t)ts.tv_nsec << 21) ^
                        ((uint64_t)getpid() << 43) ^ (uint64_t)(uintptr_t)&el;
        for (size_t i = got; i < sizeof(raw); i++) {
            raw[i] = (unsigned char)(splitmix64(&seed) >> 56);
        }
    }
    for (size_t i = 0; i < sizeof(raw); i++) {
        out[i * 2] = hex[raw[i] >> 4];
        out[i * 2 + 1] = hex[raw[i] & 0x0f];
    }
    out[32] = '\0';
}

static int ascii_alnum(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

static int valid_pid(const char *s)
{
    if (!s) {
        return 0;
    }
    size_t n = strlen(s);
    if (n < 1 || n > 64 || !ascii_alnum((unsigned char)s[0])) {
        return 0;
    }
    for (size_t i = 1; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!ascii_alnum(c) && c != '.' && c != '_' && c != '-') {
            return 0;
        }
    }
    return strstr(s, "//") == NULL;
}

static int valid_mid(const char *s)
{
    if (!s) {
        return 0;
    }
    size_t n = strlen(s);
    if (n < 1 || n > 128 || !ascii_alnum((unsigned char)s[0])) {
        return 0;
    }
    for (size_t i = 1; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!ascii_alnum(c) && c != '.' && c != '_' && c != ':' && c != '/' && c != '+' &&
            c != '-') {
            return 0;
        }
    }
    return strstr(s, "//") == NULL && strstr(s, "://") == NULL;
}

static json_t *jpid(const char *s)
{
    return valid_pid(s) ? json_string(s) : json_null();
}

static json_t *jmid(const char *s)
{
    return valid_mid(s) ? json_string(s) : json_null();
}

static json_t *jbool(int v)
{
    return json_boolean(v != 0);
}

static json_t *jint(int64_t v)
{
    return json_integer((json_int_t)v);
}

static int64_t clamp_min_i64(int64_t v, int64_t lo)
{
    return v < lo ? lo : v;
}

/* jansson's json_object_set_new consumes val's reference even on failure. */
static int put_kv(json_t *obj, const char *key, json_t *val)
{
    if (!val) {
        return -1;
    }
    return json_object_set_new(obj, key, val) == 0 ? 0 : -1;
}

/* Takes ownership of data; caller holds el_mu and guarantees el.fd >= 0 && !el.broken. */
static void emit_locked(const char *event, const char *level, uint64_t turn, json_t *data)
{
    if (!data) {
        return;
    }

    int64_t mono = mono_ms_now() - el.start_mono_ms;
    if (mono < 0) {
        mono = 0;
    }
    if (mono < el.last_mono_ms) {
        mono = el.last_mono_ms;
    }
    el.last_mono_ms = mono;

    json_t *root = json_object();
    if (!root) {
        json_decref(data);
        return;
    }
    el.seq += 1;
    if (put_kv(root, "v", jint(1)) != 0 || put_kv(root, "run", json_string(el.run_id)) != 0 ||
        put_kv(root, "seq", json_integer((json_int_t)el.seq)) != 0 ||
        put_kv(root, "ts_ms", jint(wall_ms_now())) != 0 ||
        put_kv(root, "mono_ms", jint(mono)) != 0 ||
        put_kv(root, "level", json_string(level)) != 0 ||
        put_kv(root, "event", json_string(event)) != 0 ||
        put_kv(root, "turn", json_integer((json_int_t)turn)) != 0) {
        json_decref(root);
        json_decref(data);
        return;
    }
    if (json_object_set_new(root, "data", data) != 0) {
        json_decref(root);
        return;
    }

    char *dump = json_dumps(root, JSON_COMPACT | JSON_ENSURE_ASCII);
    json_decref(root);
    if (!dump) {
        return;
    }

    size_t len = strlen(dump);
    if (len + 1 > EL_MAX_LINE) {
        free(dump);
        return;
    }
    char line[2049];
    memcpy(line, dump, len);
    free(dump);
    line[len] = '\n';

    if (fd_write_all(el.fd, line, len + 1) != 0) {
        el.broken = 1;
        close(el.fd);
        el.fd = -1;
        hax_warn("event log write failed; logging disabled");
    }
}

/* Exclusive create for new inodes; pre-existing inodes are never chmodded or recreated. */
static int check_open_fd(int fd, int newly_created)
{
    struct stat st;
    if (newly_created && fchmod(fd, 0600) != 0) {
        return -1;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 1 ||
        (st.st_mode & 07777) != 0600) {
        return -1;
    }
    if (fcntl(fd, F_SETFL, O_APPEND) != 0) {
        return -1;
    }
    return 0;
}

static int open_event_log_file(const char *path)
{
    if (!path || path[0] == '\0') {
        return -1;
    }
    const int base = O_WRONLY | O_APPEND | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW;
    int fd = open(path, base | O_CREAT | O_EXCL, 0600);
    if (fd >= 0) {
        if (check_open_fd(fd, 1) != 0) {
            close(fd);
            return -1;
        }
        return fd;
    }
    if (errno != EEXIST) {
        return -1;
    }

    fd = open(path, base);
    if (fd < 0) {
        return -1;
    }
    if (check_open_fd(fd, 0) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void el_atexit_close(void)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd >= 0) {
        close(el.fd);
        el.fd = -1;
    }
    el.broken = 1;
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

static const char *pool_kind_str(enum event_log_pool_kind k)
{
    switch (k) {
    case EL_POOL_NONE:
        return "none";
    case EL_POOL_CODEX:
        return "codex";
    case EL_POOL_ENV:
        return "env";
    case EL_POOL_STORE:
        return "store";
    }
    return NULL;
}

static const char *api_kind_str(enum api_error_kind k)
{
    switch (k) {
    case API_ERROR_OTHER:
        return "other";
    case API_ERROR_CONTEXT_OVERFLOW:
        return "context_overflow";
    case API_ERROR_PAYLOAD_TOO_LARGE:
        return "payload_too_large";
    case API_ERROR_LENGTH_LIMIT:
        return "length_limit";
    case API_ERROR_OUTPUT_CAP:
        return "output_cap";
    }
    return NULL;
}

static const char *compact_reason_str(enum compact_reason r)
{
    switch (r) {
    case COMPACT_MANUAL:
        return "manual";
    case COMPACT_THRESHOLD:
        return "threshold";
    case COMPACT_OVERFLOW:
        return "overflow";
    }
    return NULL;
}

static const char *compact_outcome_str(enum compact_outcome o)
{
    switch (o) {
    case COMPACT_COMPLETE:
        return "complete";
    case COMPACT_NO_PROVIDER:
        return "no_provider";
    case COMPACT_NO_MODEL:
        return "no_model";
    case COMPACT_EMPTY:
        return "empty";
    case COMPACT_CANCELLED:
        return "cancelled";
    case COMPACT_PROVIDER_ERROR:
        return "provider_error";
    case COMPACT_NO_SUMMARY:
        return "no_summary";
    }
    return NULL;
}

static const char *request_outcome_str(enum event_log_request_outcome o, const char **level)
{
    switch (o) {
    case EL_REQ_DONE:
        *level = "info";
        return "done";
    case EL_REQ_FAILED:
        *level = "error";
        return "failed";
    case EL_REQ_INCOMPLETE:
        *level = "warn";
        return "incomplete";
    }
    return NULL;
}

static const char *gate_outcome_str(enum event_log_gate_outcome o)
{
    switch (o) {
    case EL_GATE_ADVANCE_TRIED:
        return "advance_tried";
    case EL_GATE_SIZE_TERMINAL:
        return "size_terminal";
    case EL_GATE_SIZE_COMPACT:
        return "size_compact";
    case EL_GATE_CANCELLED:
        return "cancelled";
    case EL_GATE_NO_REPLAY_VISIBLE:
        return "no_replay_visible";
    case EL_GATE_TERMINAL_ERROR:
        return "terminal_error";
    }
    return NULL;
}

static const char *reset_action_str(enum event_log_turn_reset_action a)
{
    switch (a) {
    case EL_RESET_STAYED:
        return "stayed_on_fallback";
    case EL_RESET_RETURNED:
        return "returned_to_primary";
    }
    return NULL;
}

static const char *preflight_reason_str(enum event_log_preflight_reason r, const char **level)
{
    switch (r) {
    case EL_PF_PRIMARY_AVAILABLE:
        *level = "info";
        return "primary_available";
    case EL_PF_ACTIVE_SERVING:
        *level = "warn";
        return "active_serving";
    case EL_PF_NO_MODEL:
        *level = "warn";
        return "no_model";
    case EL_PF_EMPTY_OR_INVALID_CHAIN:
        *level = "warn";
        return "empty_or_invalid_chain";
    case EL_PF_SELECTED_TARGET:
        *level = "warn";
        return "selected_target";
    case EL_PF_NO_AVAILABLE_TARGET:
        *level = "warn";
        return "no_available_target";
    }
    return NULL;
}

static const char *advance_reason_str(enum event_log_advance_reason r, const char **level)
{
    switch (r) {
    case EL_ADV_SELECTED:
        *level = "info";
        return "selected";
    case EL_ADV_EMPTY_CHAIN:
        *level = "warn";
        return "empty_chain";
    case EL_ADV_INVALID_CHAIN:
        *level = "warn";
        return "invalid_chain";
    case EL_ADV_EXHAUSTED_TARGETS:
        *level = "warn";
        return "exhausted_targets";
    }
    return NULL;
}

static int rotate_pair_strs(enum event_log_rotate_pair p, const char **outcome, const char **reason)
{
    switch (p) {
    case EL_ROT_ADVANCED:
        *outcome = "rotated";
        *reason = "advanced";
        return 0;
    case EL_ROT_INITIAL_HELD:
        *outcome = "held";
        *reason = "initial_hold";
        return 0;
    case EL_ROT_INITIAL_ROTATED:
        *outcome = "rotated";
        *reason = "initial_hold";
        return 0;
    case EL_ROT_HOLD_ONCE:
        *outcome = "held";
        *reason = "hold_once";
        return 0;
    case EL_ROT_NO_USABLE_NEXT:
        *outcome = "held";
        *reason = "no_usable_next";
        return 0;
    case EL_ROT_HARD_PIN:
        *outcome = "skipped";
        *reason = "hard_pin";
        return 0;
    case EL_ROT_NOT_ROUND_ROBIN:
        *outcome = "skipped";
        *reason = "not_round_robin";
        return 0;
    case EL_ROT_EMPTY_POOL:
        *outcome = "skipped";
        *reason = "empty_pool";
        return 0;
    case EL_ROT_EXTERNAL_AUTH:
        *outcome = "skipped";
        *reason = "external_auth_source";
        return 0;
    }
    return -1;
}

static int failover_pair_info(enum event_log_failover_pair p, const char **outcome,
                              const char **reason, const char **level)
{
    *level = "info";
    switch (p) {
    case EL_FO_SWITCHED:
        *outcome = "switched";
        *reason = "advanced";
        return 0;
    case EL_FO_EXHAUSTED:
        *outcome = "exhausted";
        *reason = "exhausted_pass";
        *level = "warn";
        return 0;
    case EL_FO_NOT_MARKER:
        *outcome = "not_eligible";
        *reason = "not_quota_marker";
        return 0;
    case EL_FO_HARD_PIN:
        *outcome = "not_eligible";
        *reason = "hard_pin";
        return 0;
    case EL_FO_QUOTA_DISABLED:
        *outcome = "not_eligible";
        *reason = "quota_failover_disabled";
        return 0;
    case EL_FO_EXTERNAL_AUTH:
        *outcome = "not_eligible";
        *reason = "external_auth_source";
        return 0;
    case EL_FO_EMPTY_POOL:
        *outcome = "not_eligible";
        *reason = "empty_pool";
        return 0;
    }
    return -1;
}

static const char *auth_outcome_str(enum event_log_auth_outcome o, const char **level)
{
    *level = "info";
    switch (o) {
    case EL_AUTH_REFRESHED:
        return "refreshed_same_account";
    case EL_AUTH_SWITCHED:
        return "switched_sibling";
    case EL_AUTH_TRANSIENT:
        *level = "warn";
        return "transient_failed";
    case EL_AUTH_ALREADY_RETRIED:
        return "already_retried";
    case EL_AUTH_EXTERNAL_SOURCE:
        return "external_auth_source";
    case EL_AUTH_RELOGIN:
        *level = "warn";
        return "relogin_required";
    case EL_AUTH_DEAD_RELOADED:
        return "dead_auth_reloaded";
    }
    return NULL;
}

static const char *pin_op_str(enum event_log_pin_op op)
{
    switch (op) {
    case EL_PIN_OP_PIN:
        return "pin";
    case EL_PIN_OP_UNPIN:
        return "unpin";
    case EL_PIN_OP_PREFERRED:
        return "preferred";
    }
    return NULL;
}

static const char *pin_result_str(enum event_log_pin_result r, const char **level)
{
    switch (r) {
    case EL_PIN_OK:
        *level = "info";
        return "ok";
    case EL_PIN_MISSING:
        *level = "warn";
        return "missing";
    case EL_PIN_UNAVAILABLE:
        *level = "warn";
        return "unavailable";
    case EL_PIN_REJECTED:
        *level = "warn";
        return "rejected";
    case EL_PIN_CLEARED:
        *level = "info";
        return "cleared";
    }
    return NULL;
}

int event_log_is_enabled(void)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    int enabled = el.fd >= 0 && !el.broken;
    pthread_mutex_unlock(&el_mu);
    errno = saved;
    return enabled;
}

void event_log_init(const char *path)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd >= 0 || el.shutdown_done || !path || path[0] == '\0') {
        goto out;
    }

    int fd = open_event_log_file(path);
    if (fd < 0) {
        el.fd = -1;
        el.broken = 1;
        hax_warn("cannot open event log; logging disabled");
        goto out;
    }

    el.fd = fd;
    fill_run_id(el.run_id);
    el.seq = 0;
    el.turn = 0;
    el.next_req = 0;
    el.cur_req = 0;
    el.cur_provider[0] = '\0';
    el.broken = 0;
    el.start_mono_ms = mono_ms_now();
    el.last_mono_ms = 0;

    if (!el.atexit_registered && atexit(el_atexit_close) == 0) {
        el.atexit_registered = 1;
    }

    const char *trace = config_str("trace");
    const char *transcript = config_str("transcript");
    int no_session = config_tristate("no_session");
    const char *ns_str = no_session > 0 ? "on" : (no_session == 0 ? "off" : "auto");

    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "trace_on", jbool(trace && trace[0] != '\0')) != 0 ||
        put_kv(data, "transcript_on", jbool(transcript && transcript[0] != '\0')) != 0 ||
        put_kv(data, "no_session", json_string(ns_str)) != 0 ||
        put_kv(data, "pid", jint((int64_t)getpid())) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("app.start", "info", 0, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_shutdown(int exit_code)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd >= 0 && !el.broken && !el.shutdown_done) {
        if (exit_code < -255) {
            exit_code = -255;
        } else if (exit_code > 255) {
            exit_code = 255;
        }
        el.shutdown_done = 1;

        json_t *data = json_object();
        if (data && put_kv(data, "exit_code", jint(exit_code)) == 0) {
            emit_locked("app.exit", "info", 0, data);
        } else {
            json_decref(data);
        }

        if (el.fd >= 0) {
            close(el.fd);
        }
        el.fd = -1;
        el.broken = 1;
    }
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_session_init(const char *provider, const char *model,
                            enum event_log_pool_kind pool_kind, int session_record, int resumed)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd < 0 || el.broken) {
        goto out;
    }
    const char *pk = pool_kind_str(pool_kind);
    if (!pk) {
        goto out;
    }
    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "provider", jpid(provider)) != 0 || put_kv(data, "model", jmid(model)) != 0 ||
        put_kv(data, "pool_kind", json_string(pk)) != 0 ||
        put_kv(data, "session_recording", jbool(session_record)) != 0 ||
        put_kv(data, "resumed", jbool(resumed)) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("session.init", "info", el.turn, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_turn_begin(int continued, const char *provider, const char *model, int serving,
                          int chain_index)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd < 0 || el.broken) {
        goto out;
    }
    if (!continued || el.turn == 0) {
        el.turn += 1;
    }
    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "continued", jbool(continued)) != 0 ||
        put_kv(data, "provider", jpid(provider)) != 0 || put_kv(data, "model", jmid(model)) != 0 ||
        put_kv(data, "serving", jbool(serving)) != 0 ||
        put_kv(data, "chain_index", jint(chain_index)) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("turn.begin", "info", el.turn, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_compact_start(enum compact_reason reason)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd < 0 || el.broken) {
        goto out;
    }
    const char *rs = compact_reason_str(reason);
    if (!rs) {
        goto out;
    }
    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "reason", json_string(rs)) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("compact.start", "info", el.turn, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_compact_end(enum compact_reason reason, enum compact_outcome outcome, int attempts,
                           int auto_suspended)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd < 0 || el.broken) {
        goto out;
    }
    const char *rs = compact_reason_str(reason);
    const char *os = compact_outcome_str(outcome);
    if (!rs || !os) {
        goto out;
    }
    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "reason", json_string(rs)) != 0 ||
        put_kv(data, "outcome", json_string(os)) != 0 ||
        put_kv(data, "attempts", jint(attempts < 0 ? 0 : attempts)) != 0 ||
        put_kv(data, "auto_suspended", jbool(auto_suspended)) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("compact.end", outcome == COMPACT_COMPLETE ? "info" : "warn", el.turn, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_request_start(const char *provider, const char *model)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd < 0 || el.broken) {
        goto out;
    }
    el.next_req += 1;
    el.cur_req = el.next_req;
    if (valid_pid(provider)) {
        size_t n = strlen(provider);
        memcpy(el.cur_provider, provider, n + 1);
    } else {
        el.cur_provider[0] = '\0';
    }

    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "req", json_integer((json_int_t)el.cur_req)) != 0 ||
        put_kv(data, "provider", jpid(el.cur_provider)) != 0 ||
        put_kv(data, "model", jmid(model)) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("request.start", "info", el.turn, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_request_retry(int attempt, int max_attempts, int http_status, long long delay_ms,
                             int has_usage)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd < 0 || el.broken || el.cur_req == 0) {
        goto out;
    }
    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "req", json_integer((json_int_t)el.cur_req)) != 0 ||
        put_kv(data, "provider", jpid(el.cur_provider)) != 0 ||
        put_kv(data, "attempt", jint(attempt)) != 0 ||
        put_kv(data, "max_attempts", jint(max_attempts < 1 ? 1 : max_attempts)) != 0 ||
        put_kv(data, "http_status", jint(http_status)) != 0 ||
        put_kv(data, "delay_ms", jint(clamp_min_i64(delay_ms, 0))) != 0 ||
        put_kv(data, "has_usage", jbool(has_usage)) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("request.retry", "warn", el.turn, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_request_error(int http_status, enum api_error_kind kind, long long retry_after_ms,
                             int has_usage)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    const char *ks = api_kind_str(kind);
    if (el.fd < 0 || el.broken || el.cur_req == 0 || !ks) {
        goto out;
    }
    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "req", json_integer((json_int_t)el.cur_req)) != 0 ||
        put_kv(data, "provider", jpid(el.cur_provider)) != 0 ||
        put_kv(data, "http_status", jint(http_status)) != 0 ||
        put_kv(data, "kind", json_string(ks)) != 0 ||
        put_kv(data, "retry_after_ms", jint(clamp_min_i64(retry_after_ms, 0))) != 0 ||
        put_kv(data, "has_usage", jbool(has_usage)) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("request.error", "error", el.turn, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_request_end(int rc, enum event_log_request_outcome outcome, enum api_error_kind kind,
                           long long retry_after_ms, long long in_tokens, long long out_tokens)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd < 0 || el.broken || el.cur_req == 0) {
        goto out;
    }
    const char *level = NULL;
    const char *os = request_outcome_str(outcome, &level);
    const char *ks = api_kind_str(kind);
    if (!os || !ks) {
        el.cur_req = 0;
        goto out;
    }
    json_t *data = json_object();
    if (!data) {
        el.cur_req = 0;
        goto out;
    }
    if (put_kv(data, "req", json_integer((json_int_t)el.cur_req)) != 0 ||
        put_kv(data, "provider", jpid(el.cur_provider)) != 0 ||
        put_kv(data, "outcome", json_string(os)) != 0 ||
        put_kv(data, "kind", json_string(ks)) != 0 || put_kv(data, "rc", jint(rc)) != 0 ||
        put_kv(data, "retry_after_ms", jint(clamp_min_i64(retry_after_ms, 0))) != 0 ||
        put_kv(data, "in_tokens", jint(clamp_min_i64(in_tokens, -1))) != 0 ||
        put_kv(data, "out_tokens", jint(clamp_min_i64(out_tokens, -1))) != 0) {
        json_decref(data);
        el.cur_req = 0;
        goto out;
    }
    emit_locked("request.end", level, el.turn, data);
    el.cur_req = 0;

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_turn_fallback_gate(enum event_log_gate_outcome outcome)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd < 0 || el.broken) {
        goto out;
    }
    const char *os = gate_outcome_str(outcome);
    if (!os) {
        goto out;
    }
    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "outcome", json_string(os)) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("turn.fallback_gate", "warn", el.turn, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_fallback_turn_reset(enum event_log_turn_reset_action action, int chain_index_before,
                                   int unpinned, const char *provider, const char *model)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd < 0 || el.broken) {
        goto out;
    }
    const char *as = reset_action_str(action);
    if (!as) {
        goto out;
    }
    int before = chain_index_before < 0 ? 0 : chain_index_before;
    int after = action == EL_RESET_RETURNED ? -1 : before;

    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "action", json_string(as)) != 0 ||
        put_kv(data, "chain_index_before", jint(before)) != 0 ||
        put_kv(data, "chain_index_after", jint(after)) != 0 ||
        put_kv(data, "unpinned", jbool(unpinned)) != 0 ||
        put_kv(data, "provider", jpid(provider)) != 0 || put_kv(data, "model", jmid(model)) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("fallback.turn_reset", "info", el.turn, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_fallback_preflight(enum event_log_preflight_reason reason, int chain_count,
                                  int to_chain_index, const char *to_provider, const char *to_model,
                                  int skipped_unavailable)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd < 0 || el.broken) {
        goto out;
    }
    const char *level = NULL;
    const char *rs = preflight_reason_str(reason, &level);
    if (!rs) {
        goto out;
    }
    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "reason", json_string(rs)) != 0 ||
        put_kv(data, "chain_count", jint(chain_count)) != 0 ||
        put_kv(data, "to_chain_index", jint(to_chain_index)) != 0 ||
        put_kv(data, "to_provider", jpid(to_provider)) != 0 ||
        put_kv(data, "to_model", jmid(to_model)) != 0 ||
        put_kv(data, "skipped_unavailable",
               jint(skipped_unavailable < 0 ? 0 : skipped_unavailable)) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("fallback.preflight", level, el.turn, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_fallback_advance(enum event_log_advance_reason reason, int chain_count,
                                int start_index, int from_chain_index, int to_chain_index,
                                const char *to_provider, const char *to_model, int cooldown_set,
                                long long cooldown_ms, int skipped_unavailable)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd < 0 || el.broken) {
        goto out;
    }
    const char *level = NULL;
    const char *rs = advance_reason_str(reason, &level);
    if (!rs) {
        goto out;
    }
    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "reason", json_string(rs)) != 0 ||
        put_kv(data, "chain_count", jint(chain_count)) != 0 ||
        put_kv(data, "start_index", jint(start_index)) != 0 ||
        put_kv(data, "from_chain_index", jint(from_chain_index)) != 0 ||
        put_kv(data, "to_chain_index", jint(to_chain_index)) != 0 ||
        put_kv(data, "to_provider", jpid(to_provider)) != 0 ||
        put_kv(data, "to_model", jmid(to_model)) != 0 ||
        put_kv(data, "cooldown_set", jbool(cooldown_set)) != 0 ||
        put_kv(data, "cooldown_ms", jint(clamp_min_i64(cooldown_ms, 0))) != 0 ||
        put_kv(data, "skipped_unavailable",
               jint(skipped_unavailable < 0 ? 0 : skipped_unavailable)) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("fallback.advance", level, el.turn, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_pool_rotate(enum event_log_pool_kind pool_kind, int strategy_rr,
                           enum event_log_rotate_pair pair, int from_slot, int to_slot,
                           int pool_size, int pinned)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd < 0 || el.broken) {
        goto out;
    }
    const char *pk = pool_kind_str(pool_kind);
    const char *outcome = NULL;
    const char *reason = NULL;
    if (!pk || rotate_pair_strs(pair, &outcome, &reason) != 0) {
        goto out;
    }
    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "pool_kind", json_string(pk)) != 0 ||
        put_kv(data, "strategy", json_string(strategy_rr ? "round_robin" : "failover")) != 0 ||
        put_kv(data, "outcome", json_string(outcome)) != 0 ||
        put_kv(data, "reason", json_string(reason)) != 0 ||
        put_kv(data, "from_slot", jint(from_slot)) != 0 ||
        put_kv(data, "to_slot", jint(to_slot)) != 0 ||
        put_kv(data, "pool_size", jint(pool_size)) != 0 ||
        put_kv(data, "pinned", jbool(pinned)) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("pool.rotate", "info", el.turn, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_pool_failover(enum event_log_pool_kind pool_kind, enum event_log_failover_pair pair,
                             int from_slot, int to_slot, int pool_size, int pool_exhausted)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd < 0 || el.broken) {
        goto out;
    }
    const char *pk = pool_kind_str(pool_kind);
    const char *outcome = NULL;
    const char *reason = NULL;
    const char *level = NULL;
    if (!pk || failover_pair_info(pair, &outcome, &reason, &level) != 0) {
        goto out;
    }
    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "pool_kind", json_string(pk)) != 0 ||
        put_kv(data, "outcome", json_string(outcome)) != 0 ||
        put_kv(data, "reason", json_string(reason)) != 0 ||
        put_kv(data, "from_slot", jint(from_slot)) != 0 ||
        put_kv(data, "to_slot", jint(to_slot)) != 0 ||
        put_kv(data, "pool_size", jint(pool_size)) != 0 ||
        put_kv(data, "pool_exhausted", jbool(pool_exhausted)) != 0 ||
        put_kv(data, "req", json_integer((json_int_t)el.cur_req)) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("pool.failover", level, el.turn, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_pool_auth_recover(int prepare_stage, enum event_log_auth_outcome outcome,
                                 int from_slot, int to_slot, int pool_size, int pinned)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd < 0 || el.broken) {
        goto out;
    }
    const char *level = NULL;
    const char *os = auth_outcome_str(outcome, &level);
    if (!os) {
        goto out;
    }
    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "stage", json_string(prepare_stage ? "prepare_refresh" : "stream_recover")) !=
            0 ||
        put_kv(data, "outcome", json_string(os)) != 0 ||
        put_kv(data, "from_slot", jint(from_slot)) != 0 ||
        put_kv(data, "to_slot", jint(to_slot)) != 0 ||
        put_kv(data, "pool_size", jint(pool_size)) != 0 ||
        put_kv(data, "pinned", jbool(pinned)) != 0 ||
        put_kv(data, "req", json_integer((json_int_t)el.cur_req)) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("pool.auth_recover", level, el.turn, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}

void event_log_pool_pin(enum event_log_pool_kind pool_kind, enum event_log_pin_op op,
                        enum event_log_pin_result result, int slot, int pool_size, int pinned)
{
    int saved = errno;
    pthread_mutex_lock(&el_mu);
    if (el.fd < 0 || el.broken) {
        goto out;
    }
    const char *pk = pool_kind_str(pool_kind);
    const char *os = pin_op_str(op);
    if (!pk || !os) {
        goto out;
    }
    if (op == EL_PIN_OP_UNPIN) {
        result = EL_PIN_OK;
    }
    const char *level = NULL;
    const char *rs = pin_result_str(result, &level);
    if (!rs) {
        goto out;
    }
    json_t *data = json_object();
    if (!data) {
        goto out;
    }
    if (put_kv(data, "pool_kind", json_string(pk)) != 0 ||
        put_kv(data, "op", json_string(os)) != 0 || put_kv(data, "result", json_string(rs)) != 0 ||
        put_kv(data, "slot", jint(slot)) != 0 || put_kv(data, "pool_size", jint(pool_size)) != 0 ||
        put_kv(data, "pinned", jbool(pinned)) != 0) {
        json_decref(data);
        goto out;
    }
    emit_locked("pool.pin", level, el.turn, data);

out:
    pthread_mutex_unlock(&el_mu);
    errno = saved;
}
