/* SPDX-License-Identifier: MIT */
#include <errno.h>
#include <fcntl.h>
#include <jansson.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "config.h"
#include "cred_store.h"
#include "harness.h"
#include "loopback.h"
#include "store_fixtures.h"
#include "xalloc.h"
#include "providers/account_pool.h"
#include "providers/codex_accounts.h"
#include "system/fs.h"
#include "text/base64.h"
#include "transport/http.h"

static char *replace_env(const char *name, const char *value)
{
    const char *cur = getenv(name);
    char *old = cur ? xstrdup(cur) : NULL;
    if (value)
        setenv(name, value, 1);
    else
        unsetenv(name);
    return old;
}

static void restore_env(const char *name, char *old)
{
    if (old) {
        setenv(name, old, 1);
        free(old);
    } else {
        unsetenv(name);
    }
}

static int write_file_bytes(const char *path, const char *bytes, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0)
        return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, bytes + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    return close(fd);
}

static int write_text_file(const char *path, const char *text)
{
    return write_file_bytes(path, text, strlen(text), 0600);
}

static char *make_email_jwt(const char *email)
{
    char *claims = xasprintf("{\"email\":\"%s\"}", email);
    char *payload = base64url_encode(claims, strlen(claims), NULL);
    char *jwt = xasprintf("aGVhZGVy.%s.c2ln", payload);
    free(claims);
    free(payload);
    return jwt;
}

static void free_headers(char **headers)
{
    if (!headers)
        return;
    for (size_t i = 0; headers[i]; i++)
        free(headers[i]);
    free(headers);
}

/* ---------- account_pool.c ---------- */

static void test_pool_key_decode_edges(void)
{
    char *email = NULL;
    char *acct = NULL;

    EXPECT(pool_key_decode(NULL, &email, &acct) == -1);
    EXPECT(email == NULL && acct == NULL);
    EXPECT(pool_key_decode("", &email, &acct) == -1);
    EXPECT(email == NULL && acct == NULL);

    /* Bare keys with NULL account_id_out cover both `if (account_id_out)` false branches. */
    EXPECT(pool_key_decode("bare-id", &email, NULL) == 1);
    EXPECT(email == NULL);
    EXPECT(pool_key_decode("123abc", &email, NULL) == 1);
    EXPECT(email == NULL);
    EXPECT(pool_key_decode("bare-id", NULL, NULL) == 1);
    EXPECT(pool_key_decode("123abc", NULL, NULL) == 1);

    EXPECT(pool_key_decode("123abc", &email, &acct) == 1);
    EXPECT(email == NULL && acct != NULL);
    if (acct)
        EXPECT_STR_EQ(acct, "123abc");
    free(acct);
    acct = NULL;

    EXPECT(pool_key_decode("3:abc|id-1", NULL, &acct) == 0);
    EXPECT(acct != NULL);
    if (acct)
        EXPECT_STR_EQ(acct, "id-1");
    free(acct);
    acct = NULL;

    EXPECT(pool_key_decode("3:abc|id-1", &email, NULL) == 0);
    EXPECT(email != NULL);
    if (email)
        EXPECT_STR_EQ(email, "abc");
    free(email);
    email = NULL;

    EXPECT(pool_key_decode(":abc|id", &email, &acct) == 1); /* non-digit first char -> bare key */
    EXPECT(acct && strcmp(acct, ":abc|id") == 0);
    free(acct);
    acct = NULL;

    const char *const bad[] = {"03:abc|id", "0:x|y",   "4:abc|id",
                               "4:abcd",    "4:abcd|", "999999999999999999999:abc|id",
                               "01:x|y",    NULL};
    for (size_t i = 0; bad[i]; i++) {
        email = NULL;
        acct = NULL;
        EXPECT(pool_key_decode(bad[i], &email, &acct) == -1);
        EXPECT(email == NULL && acct == NULL);
    }
}

struct target_fixture {
    const char *const *keys;
    const char *const *labels;
    const char *const *ids;
    int enabled_bias;
};

static char *tf_key_of(void *ctx, size_t i)
{
    const char *const *keys = ((const struct target_fixture *)ctx)->keys;
    return keys && keys[i] ? xstrdup(keys[i]) : NULL;
}

static const char *tf_label_of(void *ctx, size_t i)
{
    const char *const *labels = ((const struct target_fixture *)ctx)->labels;
    return labels ? labels[i] : NULL;
}

static const char *tf_id_of(void *ctx, size_t i)
{
    const char *const *ids = ((const struct target_fixture *)ctx)->ids;
    return ids ? ids[i] : NULL;
}

static int tf_is_enabled(void *ctx, size_t i)
{
    const struct target_fixture *f = ctx;
    return f->enabled_bias ? 0 : (int)(i % 2 == 0);
}

static void test_pool_target_resolve_edges(void)
{
    struct pool_target_result res = {0};
    EXPECT(pool_target_resolve(NULL, "x", &res) == POOL_TARGET_NOT_FOUND);
    EXPECT(res.index == SIZE_MAX && res.nmatches == 0 && res.matches == NULL);
    pool_target_result_free(&res);

    static const char *const keys[] = {"k0", NULL, "k2"};
    static const char *const labels[] = {"same", NULL, "unique-l"};
    static const char *const ids[] = {NULL, "raw-id", "id2"};
    struct target_fixture fix = {.keys = keys, .labels = labels, .ids = ids, .enabled_bias = 0};
    struct pool_target_source src = {
        .count = 3,
        .ctx = &fix,
        .key_of = tf_key_of,
        .label_of = tf_label_of,
        .id_of = tf_id_of,
        .is_enabled = tf_is_enabled,
    };

    EXPECT(pool_target_resolve(&src, NULL, &res) == POOL_TARGET_NOT_FOUND);
    EXPECT(res.nmatches == 0);
    pool_target_result_free(&res);
    EXPECT(pool_target_resolve(&src, "", &res) == POOL_TARGET_NOT_FOUND);
    pool_target_result_free(&res);

    /* count == 0 exercises the `count ? count : 1` zero branch. */
    struct pool_target_source empty_src = src;
    empty_src.count = 0;
    EXPECT(pool_target_resolve(&empty_src, "k0", &res) == POOL_TARGET_NOT_FOUND);
    EXPECT(res.status == POOL_TARGET_NOT_FOUND && res.matches == NULL);
    pool_target_result_free(&res);

    /* key_of present with a NULL key from callback, then NULL label_of skipping label pass. */
    src.label_of = NULL;
    EXPECT(pool_target_resolve(&src, "raw-id", &res) == POOL_TARGET_OK);
    EXPECT(res.index == 1 && res.nmatches == 1 && res.matches != NULL);
    EXPECT(res.target_enabled == 0); /* tf_is_enabled(1) returns 0 */
    pool_target_result_free(&res);

    /* NULL label inside non-NULL label_of pass + unique label hit. */
    src.label_of = tf_label_of;
    EXPECT(pool_target_resolve(&src, "unique-l", &res) == POOL_TARGET_OK);
    EXPECT(res.index == 2 && res.target_enabled == 1);
    pool_target_result_free(&res);

    /* Ambiguous label match lists every candidate index. */
    static const char *const amb_labels[] = {"dup", "dup", "other"};
    struct target_fixture fix2 = {
        .keys = keys, .labels = amb_labels, .ids = ids, .enabled_bias = 0};
    struct pool_target_source src2 = src;
    src2.ctx = &fix2;
    src2.label_of = tf_label_of;
    src2.key_of = NULL; /* key_of NULL branch */
    EXPECT(pool_target_resolve(&src2, "dup", &res) == POOL_TARGET_AMBIGUOUS);
    EXPECT(res.nmatches == 2 && res.matches != NULL);
    if (res.matches)
        EXPECT(res.matches[0] == 0 && res.matches[1] == 1);
    pool_target_result_free(&res);

    /* Exact key match takes priority and ignores enabled state for resolution. */
    src2.key_of = tf_key_of;
    fix2.enabled_bias = 1;
    src2.is_enabled = NULL; /* NULL is_enabled defaults to enabled */
    EXPECT(pool_target_resolve(&src2, "k2", &res) == POOL_TARGET_OK);
    EXPECT(res.index == 2 && res.target_enabled == 1);
    pool_target_result_free(&res);
    src2.is_enabled = tf_is_enabled;
    EXPECT(pool_target_resolve(&src2, "k2", &res) == POOL_TARGET_OK);
    EXPECT(res.target_enabled == 0);
    pool_target_result_free(&res);

    /* out == NULL with a real match executes the free + NOT_FOUND return path. */
    EXPECT(pool_target_resolve(&src2, "unique-l", NULL) == POOL_TARGET_NOT_FOUND);
    EXPECT(pool_target_resolve(&src2, "missing", NULL) == POOL_TARGET_NOT_FOUND);

    pool_target_result_free(NULL);
}

static void test_pool_json_and_headers_edges(void)
{
    EXPECT(pool_account_id_json(NULL) == NULL);
    json_t *num = json_integer(7);
    EXPECT(pool_account_id_json(num) == NULL);
    EXPECT(pool_account_email_json(num) == NULL);
    EXPECT(pool_account_is_enabled_json(num) == 0);
    json_decref(num);

    json_t *obj = json_pack("{s:s, s:s}", "account_id", "", "id", "fb");
    const char *id = pool_account_id_json(obj);
    EXPECT(id && strcmp(id, "fb") == 0);
    json_object_set_new(obj, "id", json_string(""));
    EXPECT(pool_account_id_json(obj) == NULL);
    json_object_del(obj, "account_id");
    json_object_del(obj, "id");
    EXPECT(pool_account_id_json(obj) == NULL);
    json_object_set_new(obj, "account_id", json_string("acc"));
    json_object_set_new(obj, "id", json_string("other"));
    id = pool_account_id_json(obj);
    EXPECT(id && strcmp(id, "acc") == 0);
    json_decref(obj);

    EXPECT(pool_account_email_json(NULL) == NULL);
    json_t *no_email_obj = json_object();
    EXPECT(pool_account_email_json(no_email_obj) == NULL); /* email key missing -> email NULL */
    json_decref(no_email_obj);

    obj = json_pack("{s:s}", "email", "");
    EXPECT(pool_account_email_json(obj) == NULL);
    json_object_set_new(obj, "email", json_string("a@b"));
    char *mail = pool_account_email_json(obj);
    EXPECT(mail != NULL);
    if (mail)
        EXPECT_STR_EQ(mail, "a@b");
    free(mail);
    json_decref(obj);

    obj = json_object();
    EXPECT(pool_account_is_enabled_json(obj) == 1);
    EXPECT(pool_account_is_enabled_json(NULL) == 0);
    json_object_set_new(obj, "disabled", json_true());
    EXPECT(pool_account_is_enabled_json(obj) == 0);
    json_object_set_new(obj, "disabled", json_false());
    json_object_set_new(obj, "needs_relogin", json_true());
    EXPECT(pool_account_is_enabled_json(obj) == 0);
    json_object_set_new(obj, "needs_relogin", json_false());
    EXPECT(pool_account_is_enabled_json(obj) == 1);
    json_decref(obj);

    EXPECT(pool_headers_for_token(NULL, "a", POOL_AUTH_BEARER) == NULL);
    EXPECT(pool_headers_for_token("", "a", POOL_AUTH_BEARER) == NULL);
    EXPECT(pool_headers_for_token("", "a", POOL_AUTH_X_API_KEY) == NULL);

    char **h = pool_headers_for_token("tok", "acct-1", POOL_AUTH_BEARER);
    EXPECT(h != NULL);
    if (h) {
        EXPECT_STR_EQ(h[0], "Authorization: Bearer tok");
        EXPECT_STR_EQ(h[1], "chatgpt-account-id: acct-1");
        EXPECT(h[2] == NULL);
    }
    free_headers(h);

    h = pool_headers_for_token("tok", "", POOL_AUTH_BEARER);
    EXPECT(h != NULL);
    if (h) {
        EXPECT_STR_EQ(h[0], "Authorization: Bearer tok");
        EXPECT(h[1] == NULL);
    }
    free_headers(h);

    h = pool_headers_for_token("tok", NULL, POOL_AUTH_BEARER);
    EXPECT(h != NULL);
    if (h) {
        EXPECT_STR_EQ(h[0], "Authorization: Bearer tok");
        EXPECT(h[1] == NULL);
    }
    free_headers(h);

    h = pool_headers_for_token("tok", "acct-1", POOL_AUTH_X_API_KEY);
    EXPECT(h != NULL);
    if (h) {
        EXPECT_STR_EQ(h[0], "x-api-key: tok");
        EXPECT(h[1] == NULL);
    }
    free_headers(h);
}

static void test_pool_classifier_edges(void)
{
    static const struct pool_header_marker markers[] = {
        {NULL, "orphan"},
        {"x-unpaired", NULL},
        {"x-match", "expected"},
    };
    static const char *const codes[] = {"insufficient_quota", NULL};
    struct pool_classifier_profile prof = {
        .name = "custom",
        .http_status = 429,
        .require_not_midstream = 0,
        .headers = markers,
        .nheaders = 3,
        .error_codes = codes,
        .require_header_match = 0,
    };
    struct http_quota_evidence ev = {
        .status = 429,
        .died_midstream = 0,
        .rate_limit_marker = "expected",
        .error_body = NULL,
    };

    EXPECT(pool_classifier_match(&prof, "x-match", &ev) == 1);

    ev.rate_limit_marker = "other-value";
    EXPECT(pool_classifier_match(&prof, "x-match", &ev) == 0);
    ev.error_body = "{\"error\":{\"code\":\"insufficient_quota\"}}";
    EXPECT(pool_classifier_match(&prof, "x-match", &ev) == 1);
    ev.error_body = "{\"error\":{\"code\":\"rate_limit_exceeded\"}}";
    EXPECT(pool_classifier_match(&prof, "x-match", &ev) == 0);
    ev.error_body = "";
    EXPECT(pool_classifier_match(&prof, "x-match", &ev) == 0);
    ev.error_body = "not json";
    EXPECT(pool_classifier_match(&prof, "x-match", &ev) == 0);
    ev.error_body = "{\"error\":42}";
    EXPECT(pool_classifier_match(&prof, "x-match", &ev) == 0);
    ev.error_body = "{\"error\":{\"code\":123}}";
    EXPECT(pool_classifier_match(&prof, "x-match", &ev) == 0);

    prof.require_header_match = 1;
    ev.rate_limit_marker = "expected";
    EXPECT(pool_classifier_match(&prof, "x-match", &ev) == 1); /* header matches despite body */
    ev.rate_limit_marker = "other-value";
    EXPECT(pool_classifier_match(&prof, "x-match", &ev) == 0); /* require_header_match blocks */
    prof.require_header_match = 0;
    prof.error_codes = NULL;
    EXPECT(pool_classifier_match(&prof, "x-match", &ev) == 0);
    EXPECT(pool_classifier_match(NULL, "x-match", &ev) == 0);
    EXPECT(pool_classifier_match(&prof, "x-match", NULL) == 0);

    static const struct pool_header_marker amarkers[] = {
        {NULL, "v"},
        {"x-h", NULL},
        {"X-Match", "expected"},
    };
    ev.status = 429;
    ev.died_midstream = 0;
    ev.rate_limit_marker = "expected";
    ev.error_body = NULL;
    EXPECT(pool_allowlist_quota_match("x-match", amarkers, 3, NULL, &ev) == 1);
    EXPECT(pool_allowlist_quota_match("X-MATCH", amarkers, 3, NULL, &ev) == 1); /* strcasecmp */
    EXPECT(pool_allowlist_quota_match("x-other", amarkers, 3, NULL, &ev) == 0);

    /* Empty marker_header name skips header matching and falls back to error codes. */
    ev.rate_limit_marker = NULL;
    ev.error_body = "{\"error\":{\"code\":\"insufficient_quota\"}}";
    EXPECT(pool_allowlist_quota_match("", amarkers, 3, codes, &ev) == 1);
    EXPECT(pool_allowlist_quota_match(NULL, amarkers, 3, codes, &ev) == 1);
    EXPECT(pool_allowlist_quota_match("", amarkers, 3, NULL, &ev) == 0);

    ev.error_body = NULL;
    EXPECT(pool_allowlist_quota_match("", amarkers, 3, codes, &ev) == 0);
    ev.status = 200;
    EXPECT(pool_allowlist_quota_match("x-match", amarkers, 3, NULL, &ev) == 0);
    ev.status = 429;
    ev.died_midstream = 1;
    EXPECT(pool_allowlist_quota_match("x-match", amarkers, 3, NULL, &ev) == 0);

    /* Non-empty marker_header with NULL rate_limit_marker or NULL markers array. */
    ev.died_midstream = 0;
    ev.rate_limit_marker = NULL;
    ev.error_body = NULL;
    EXPECT(pool_allowlist_quota_match("x-match", amarkers, 3, NULL, &ev) == 0);
    ev.rate_limit_marker = "expected";
    EXPECT(pool_allowlist_quota_match("x-match", NULL, 3, NULL, &ev) == 0);
    EXPECT(pool_allowlist_quota_match("x-match", NULL, 3, codes, &ev) == 0);
    ev.error_body = "{\"error\":{\"code\":\"insufficient_quota\"}}";
    EXPECT(pool_allowlist_quota_match("x-match", NULL, 3, codes, &ev) == 1);
}

struct hook_fixture {
    size_t n;
    int usable[4];
    size_t default_idx;
    int mark_calls;
    size_t marked[4];
};

static size_t hf_count(void *ctx)
{
    return ((struct hook_fixture *)ctx)->n;
}

static int hf_usable(void *ctx, size_t i)
{
    return ((struct hook_fixture *)ctx)->usable[i];
}

static void hf_mark(void *ctx, size_t i)
{
    struct hook_fixture *f = ctx;
    if (f->mark_calls < 4)
        f->marked[f->mark_calls] = i;
    f->mark_calls++;
}

static size_t hf_default(void *ctx)
{
    return ((struct hook_fixture *)ctx)->default_idx;
}

static char *hf_key(void *ctx, size_t i)
{
    (void)ctx;
    return xasprintf("k%zu", i);
}

static const char *hf_label(void *ctx, size_t i)
{
    static const char *const names[] = {"l0", "l1", "l2", "l3"};
    (void)ctx;
    return i < 4 ? names[i] : NULL;
}

static void test_pool_state_edges(void)
{
    struct pool_state st;
    pool_state_init(&st, NULL);
    EXPECT(st.route_label != NULL);
    if (st.route_label)
        EXPECT_STR_EQ(st.route_label, "");
    EXPECT(st.current == SIZE_MAX && st.rr_hold_once == 1);
    pool_state_free(&st);
    pool_state_free(NULL);

    struct hook_fixture hf = {.n = 3, .usable = {1, 0, 1}, .default_idx = 1};
    struct pool_hooks hooks = {
        .ctx = &hf,
        .count = hf_count,
        .is_usable = hf_usable,
        .mark_quota_exhausted = hf_mark,
        .default_index = hf_default,
        .key_at = hf_key,
        .label_at = hf_label,
    };

    pool_state_init(&st, "route");
    st.current = 1;
    st.pin_explicit = 1;
    pool_state_unpin(&st, &hooks, "fallback", 0);
    EXPECT(st.pin_key && strcmp(st.pin_key, "k1") == 0);
    EXPECT(st.pin_explicit == 0 && st.rr_hold_once == 0);

    pool_state_unpin(&st, NULL, "fallback", 1);
    EXPECT(st.pin_key && strcmp(st.pin_key, "fallback") == 0);
    EXPECT(st.rr_hold_once == 1);

    struct pool_hooks nocount = hooks;
    nocount.count = NULL;
    pool_state_unpin(&st, &nocount, "fallback", 0);
    EXPECT(st.pin_key && strcmp(st.pin_key, "fallback") == 0);

    struct pool_hooks nokey = hooks;
    nokey.key_at = NULL;
    pool_state_unpin(&st, &nokey, "fallback", 0);
    EXPECT(st.pin_key && strcmp(st.pin_key, "fallback") == 0);

    st.current = 9;
    pool_state_unpin(&st, &hooks, "fallback", 0);
    EXPECT(st.pin_key && strcmp(st.pin_key, "fallback") == 0);
    st.current = 0;
    pool_state_unpin(&st, &hooks, NULL, 0);
    EXPECT(st.pin_key && strcmp(st.pin_key, "k0") == 0);

    pool_state_unpin(&st, NULL, NULL, 0);
    EXPECT(st.pin_key == NULL);
    pool_state_free(&st);

    /* next_usable_ex / first_usable_from NULL-hook and bounds branches. */
    EXPECT(pool_next_usable_ex(NULL, 0, SIZE_MAX) == SIZE_MAX);
    struct pool_hooks no_usable = hooks;
    no_usable.is_usable = NULL;
    EXPECT(pool_next_usable_ex(&no_usable, 0, SIZE_MAX) == SIZE_MAX);
    EXPECT(pool_next_usable_ex(&nocount, 0, SIZE_MAX) == SIZE_MAX);
    EXPECT(pool_next_usable_ex(&hooks, 0, 2) == SIZE_MAX); /* 1 unusable, 2 excluded */
    EXPECT(pool_next_usable_ex(&hooks, 0, SIZE_MAX) == 2);
    EXPECT(pool_next_usable_ex(&hooks, 3, SIZE_MAX) == SIZE_MAX);

    EXPECT(pool_first_usable_from(NULL, 0) == SIZE_MAX);
    EXPECT(pool_first_usable_from(&no_usable, 0) == SIZE_MAX);
    EXPECT(pool_first_usable_from(&nocount, 0) == SIZE_MAX);
    struct hook_fixture empty_hf = {.n = 0};
    struct pool_hooks empty_hooks = hooks;
    empty_hooks.ctx = &empty_hf;
    EXPECT(pool_first_usable_from(&empty_hooks, 0) == SIZE_MAX);

    struct hook_fixture wrap_hf = {.n = 3, .usable = {0, 1, 0}};
    struct pool_hooks wrap_hooks = hooks;
    wrap_hooks.ctx = &wrap_hf;
    EXPECT(pool_first_usable_from(&wrap_hooks, 2) == 1);
    EXPECT(pool_first_usable_from(&wrap_hooks, 7) == 1); /* start >= count resets start = 0 */

    /* Notice FIFO and NULL guards. */
    pool_state_push_notice(NULL, xstrdup("dropped"));
    pool_state_init(&st, NULL);
    pool_state_push_notice(&st, NULL);
    EXPECT(st.notices_head == NULL && st.notices_tail == NULL);
    EXPECT(pool_state_take_notice(NULL) == NULL);
    EXPECT(pool_state_take_notice(&st) == NULL);

    struct pool_state plain = {0};
    pool_state_queue_switch_notice(&plain, NULL);
    char *notice = pool_state_take_notice(&plain);
    EXPECT(notice != NULL);
    if (notice)
        EXPECT_STR_EQ(notice, "pool: switched to account ");
    free(notice);
    pool_state_free(&plain);
    pool_state_queue_switch_notice(NULL, "nobody");

    pool_state_queue_switch_notice(&st, "bob");
    notice = pool_state_take_notice(&st);
    EXPECT(notice != NULL);
    if (notice)
        EXPECT_STR_EQ(notice, ": switched to account bob");
    free(notice);

    free(st.route_label);
    st.route_label = xstrdup("codex");
    pool_state_push_notice(&st, xstrdup("first"));
    pool_state_push_notice(&st, xstrdup("second"));
    notice = pool_state_take_notice(&st);
    EXPECT(notice && strcmp(notice, "first") == 0);
    free(notice);
    notice = pool_state_take_notice(&st);
    EXPECT(notice && strcmp(notice, "second") == 0);
    free(notice);
    EXPECT(st.notices_head == NULL && st.notices_tail == NULL);
    pool_state_free(&st);

    /* Quota failover branches. */
    pool_state_init(&st, "codex");
    EXPECT(pool_quota_failover_step(&st, NULL, 0) == SIZE_MAX && st.pool_exhausted == 1);
    EXPECT(pool_quota_failover_step(&st, &nocount, 0) == SIZE_MAX && st.pool_exhausted == 1);

    hf.mark_calls = 0;
    EXPECT(pool_quota_failover_step(&st, &hooks, 3) == SIZE_MAX && st.pool_exhausted == 1);
    EXPECT(hf.mark_calls == 0); /* from >= count must not mark */

    st.pool_exhausted = 1;
    EXPECT(pool_quota_failover_step(&st, &hooks, 0) == 2);
    EXPECT(hf.mark_calls == 1 && hf.marked[0] == 0 && st.pool_exhausted == 0);
    notice = pool_state_take_notice(&st);
    EXPECT(notice && strcmp(notice, "codex: switched to account l2") == 0);
    free(notice);

    struct pool_hooks nolabel = hooks;
    nolabel.label_at = NULL;
    nolabel.mark_quota_exhausted = NULL;
    struct hook_fixture hf2 = {.n = 3, .usable = {0, 1, 0}};
    nolabel.ctx = &hf2;
    EXPECT(pool_quota_failover_step(&st, &nolabel, 0) == 1);
    notice = pool_state_take_notice(&st);
    EXPECT(notice && strcmp(notice, "codex: switched to account ") == 0);
    free(notice);
    pool_state_free(&st);

    /* Round-robin turn step branches (L451..L463). */
    pool_state_init(&st, "rr");
    EXPECT(pool_rr_turn_step(&st, NULL) == SIZE_MAX);
    EXPECT(pool_rr_turn_step(&st, &nocount) == SIZE_MAX);
    EXPECT(pool_rr_turn_step(&st, &empty_hooks) == SIZE_MAX);

    /* cur >= count, default_index NULL -> cur=0, hold_once holds usable index 0. */
    st.current = SIZE_MAX;
    st.rr_hold_once = 1;
    struct pool_hooks nodefault = hooks;
    nodefault.default_index = NULL;
    nodefault.ctx = &wrap_hf; /* wrap_hf usable = {0,1,0} */
    /* With index 0 unusable and rr_hold_once=1, hold check fails -> pool_next_usable finds 1. */
    EXPECT(pool_rr_turn_step(&st, &nodefault) == 1);
    EXPECT(st.rr_hold_once == 0);

    /* cur >= count, default_index returns in-range default (1) -> L458 false branch. */
    struct hook_fixture hf_def1 = {.n = 3, .usable = {0, 1, 0}, .default_idx = 1};
    struct pool_hooks h_def1 = hooks;
    h_def1.ctx = &hf_def1;
    st.current = 10;
    st.rr_hold_once = 1;
    EXPECT(pool_rr_turn_step(&st, &h_def1) == 1);

    /* default_index returns out-of-range -> cur=0, index 0 usable -> hold returns 0. */
    struct hook_fixture hf_def9 = {.n = 3, .usable = {1, 0, 0}, .default_idx = 99};
    struct pool_hooks h_def9 = hooks;
    h_def9.ctx = &hf_def9;
    st.current = 10;
    st.rr_hold_once = 1;
    EXPECT(pool_rr_turn_step(&st, &h_def9) == 0);

    /* cur < count, rr_hold_once set but is_usable NULL -> L463 is_usable NULL branch. */
    struct pool_hooks hold_no_usable = h_def9;
    hold_no_usable.is_usable = NULL;
    st.current = 0;
    st.rr_hold_once = 1;
    EXPECT(pool_rr_turn_step(&st, &hold_no_usable) == SIZE_MAX);
    EXPECT(st.rr_hold_once == 0);

    /* rr_hold_once == 0 skips hold and advances via pool_next_usable. */
    struct hook_fixture hf_adv = {.n = 3, .usable = {0, 1, 1}};
    struct pool_hooks h_adv = hooks;
    h_adv.ctx = &hf_adv;
    st.current = 0;
    st.rr_hold_once = 0;
    EXPECT(pool_rr_turn_step(&st, &h_adv) == 1);
    pool_state_free(&st);
}

/* ---------- codex_accounts.c ---------- */

static void test_codex_pool_from_entry_edges(void)
{
    char *jwt = make_email_jwt("person@example.com");
    json_t *arr = json_array();
    json_t *row = json_pack("{s:s, s:s, s:s}", "account_id", "a1", "access_token", "at",
                            "refresh_token", "rt");
    json_array_append_new(arr, row);

    row =
        json_pack("{s:s, s:s, s:s}", "account_id", "", "access_token", "at", "refresh_token", "rt");
    json_array_append_new(arr, row); /* !*account_id */

    row = json_pack("{s:i, s:s, s:s}", "account_id", 123, "access_token", "at", "refresh_token",
                    "rt");
    json_array_append_new(arr, row); /* account_id NULL via json_string_value */

    row = json_pack("{s:s, s:s, s:s}", "account_id", "emptyat", "access_token", "", "refresh_token",
                    "rt");
    json_array_append_new(arr, row);

    row = json_pack("{s:s, s:s, s:s}", "account_id", "emptyrt", "access_token", "at",
                    "refresh_token", "");
    json_array_append_new(arr, row);

    row = json_pack("{s:s, s:s, s:s, s:b, s:b}", "account_id", "a5", "access_token", "at",
                    "refresh_token", "rt", "quota_exhausted", 1, "needs_relogin", 1);
    json_array_append_new(arr, row);

    row = json_pack("{s:s, s:s, s:s, s:s}", "account_id", "a6", "access_token", "at",
                    "refresh_token", "rt", "id_token", "");
    json_array_append_new(arr, row); /* id_token non-NULL, empty */

    row = json_pack("{s:s, s:s, s:s, s:s}", "account_id", "a7", "access_token", "at",
                    "refresh_token", "rt", "id_token", jwt);
    json_array_append_new(arr, row); /* id_token non-empty -> email decoded */

    json_array_append_new(arr, json_integer(99)); /* non-object row skipped */
    row = json_pack("{s:s, s:s}", "account_id", "nort", "access_token", "at");
    json_array_append_new(arr, row); /* refresh_token NULL (missing) */

    json_t *entry = json_object();
    json_object_set_new(entry, "accounts", arr);
    json_object_set_new(entry, "active_account_id", json_string("missing-active"));

    struct codex_account_pool pool = {0};
    EXPECT(codex_account_pool_from_entry(NULL, &pool) == -1);
    EXPECT(codex_account_pool_from_entry(entry, &pool) == 0);
    EXPECT(pool.count == 4);
    if (pool.count == 4) {
        EXPECT_STR_EQ(pool.accounts[0].account_id, "a1");
        EXPECT(pool.accounts[0].quota_exhausted == 0 && pool.accounts[0].needs_relogin == 0);
        EXPECT(pool.accounts[1].quota_exhausted == 1 && pool.accounts[1].needs_relogin == 1);
        EXPECT(pool.accounts[2].id_token == NULL && pool.accounts[2].email == NULL);
        EXPECT(pool.accounts[3].email && strcmp(pool.accounts[3].email, "person@example.com") == 0);
        EXPECT(pool.active == 0);
    }
    codex_account_pool_free(&pool);

    /* active_account_id matching a bare account_id sets pool.active. */
    json_object_set_new(entry, "active_account_id", json_string("a6"));
    EXPECT(codex_account_pool_from_entry(entry, &pool) == 0);
    EXPECT(pool.active == 2);
    codex_account_pool_free(&pool);

    /* Legacy non-array shape covers `json_is_array(array)` false side. */
    json_t *legacy = json_pack("{s:s, s:s, s:s}", "account_id", "leg", "access_token", "at",
                               "refresh_token", "rt");
    EXPECT(codex_account_pool_from_entry(legacy, &pool) == 0);
    EXPECT(pool.count == 1 && pool.accounts && strcmp(pool.accounts[0].account_id, "leg") == 0);
    codex_account_pool_free(&pool);

    json_t *bad_legacy = json_pack("{s:s}", "account_id", "");
    EXPECT(codex_account_pool_from_entry(bad_legacy, &pool) == -1);
    EXPECT(pool.accounts == NULL && pool.count == 0);
    json_decref(bad_legacy);
    json_decref(legacy);
    json_decref(entry);

    /* "accounts": 123 (non-array) exercises array-present non-array branch. */
    json_t *non_arr_accts = json_pack("{s:i}", "accounts", 123);
    EXPECT(codex_account_pool_from_entry(non_arr_accts, &pool) == -1);
    EXPECT(pool.count == 0 && pool.accounts == NULL);
    json_decref(non_arr_accts);
    free(jwt);
}

static void test_codex_pool_index_edges(void)
{
    struct codex_account_cred rows[3] = {0};
    rows[0].account_id = xstrdup(""); /* empty account_id -> pool_key_encode returns NULL */
    rows[1].account_id = xstrdup("a1");
    rows[2].account_id = xstrdup("a2");
    rows[2].email = xstrdup("e2@x");
    struct codex_account_pool pool = {.accounts = rows, .count = 3, .active = 0};

    EXPECT(codex_account_pool_index(&pool, NULL) == SIZE_MAX);
    EXPECT(codex_account_pool_index(&pool, "") == SIZE_MAX);
    EXPECT(codex_account_pool_index(&pool, "absent") == SIZE_MAX);
    EXPECT(codex_account_pool_index(&pool, "a1") == 1);

    char *k2 = codex_account_cred_pool_key(&rows[2]);
    EXPECT(k2 != NULL && strcmp(k2, "a2") != 0);
    if (k2)
        EXPECT(codex_account_pool_index(&pool, k2) == 2);
    free(k2);

    for (size_t i = 0; i < 3; i++)
        free(rows[i].account_id);
    free(rows[2].email);
}

static int run_config_load_capture(const char *text, char *buf, size_t bufsz)
{
    int pipefd[2];
    if (pipe(pipefd) != 0)
        return config_load(text);

    fflush(stderr);
    int saved = dup(STDERR_FILENO);
    if (saved < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return config_load(text);
    }
    dup2(pipefd[1], STDERR_FILENO);
    close(pipefd[1]);
    int rc = config_load(text);
    fflush(stderr);
    dup2(saved, STDERR_FILENO);
    close(saved);

    ssize_t n = read(pipefd[0], buf, bufsz - 1);
    if (n < 0)
        n = 0;
    buf[n] = '\0';
    close(pipefd[0]);
    return rc;
}

static enum codex_rotation_strategy strategy_for_capture(const char *prefix, char *buf,
                                                         size_t bufsz)
{
    int pipefd[2];
    if (pipe(pipefd) != 0)
        return codex_rotation_strategy_for(prefix);

    fflush(stderr);
    int saved = dup(STDERR_FILENO);
    if (saved < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return codex_rotation_strategy_for(prefix);
    }
    dup2(pipefd[1], STDERR_FILENO);
    close(pipefd[1]);
    enum codex_rotation_strategy strat = codex_rotation_strategy_for(prefix);
    fflush(stderr);
    dup2(saved, STDERR_FILENO);
    close(saved);

    ssize_t n = read(pipefd[0], buf, bufsz - 1);
    if (n < 0)
        n = 0;
    buf[n] = '\0';
    close(pipefd[0]);
    return strat;
}

static void test_codex_strategy_edges(void)
{
    char errbuf[1024];
    config_free();
    EXPECT(config_load("{\"accounts\":{\"strategy\":\"round-robin\"}}") == 0);
    EXPECT(codex_rotation_strategy_current() == CODEX_ROTATION_ROUND_ROBIN);
    EXPECT(codex_rotation_strategy_for(NULL) == CODEX_ROTATION_ROUND_ROBIN);
    EXPECT(codex_rotation_strategy_for("") == CODEX_ROTATION_ROUND_ROBIN);
    EXPECT(codex_rotation_strategy_for("route-without-override") == CODEX_ROTATION_ROUND_ROBIN);

    EXPECT(config_load("{\"customroute\":{\"accounts\":{\"strategy\":\"round-robin\"}},"
                       "\"other\":{\"accounts\":{\"strategy\":\"failover\"}}}") == 0);
    EXPECT(codex_rotation_strategy_for("customroute") == CODEX_ROTATION_ROUND_ROBIN);
    EXPECT(codex_rotation_strategy_for("other") == CODEX_ROTATION_FAILOVER);

    EXPECT(config_load("{\"badstr\":{\"accounts\":{\"strategy\":\"bogus\"}},"
                       "\"badtype\":{\"accounts\":{\"strategy\":123}}}") == 0);
    EXPECT(strategy_for_capture("badstr", errbuf, sizeof(errbuf)) == CODEX_ROTATION_FAILOVER);
    EXPECT(strstr(errbuf, "invalid value 'bogus'") != NULL);

    /* Non-string strategy node -> json_string_value skipped (value NULL) and warning prints ''. */
    EXPECT(strategy_for_capture("badtype", errbuf, sizeof(errbuf)) == CODEX_ROTATION_FAILOVER);
    EXPECT(strstr(errbuf, "invalid value '' for badtype.accounts.strategy") != NULL);
    config_free();
}

static void test_codex_parse_command_edges(void)
{
    char *target = NULL;
    char *err = NULL;

    EXPECT(codex_accounts_parse_command(NULL, &target, &err) == CODEX_ACCOUNTS_LIST);
    EXPECT(target == NULL && err == NULL);
    EXPECT(codex_accounts_parse_command("   \t ", &target, &err) == CODEX_ACCOUNTS_LIST);
    EXPECT(codex_accounts_parse_command("list", &target, &err) == CODEX_ACCOUNTS_LIST);
    EXPECT(codex_accounts_parse_command(" add ", &target, &err) == CODEX_ACCOUNTS_ADD);
    EXPECT(codex_accounts_parse_command("unpin", &target, &err) == CODEX_ACCOUNTS_UNPIN);

    EXPECT(codex_accounts_parse_command("remove", NULL, NULL) == CODEX_ACCOUNTS_INVALID);
    EXPECT(codex_accounts_parse_command("pin", NULL, NULL) == CODEX_ACCOUNTS_INVALID);
    EXPECT(codex_accounts_parse_command("remove", NULL, &err) == CODEX_ACCOUNTS_INVALID);
    EXPECT(err != NULL);
    free(err);
    err = NULL;
    EXPECT(codex_accounts_parse_command("pin", NULL, &err) == CODEX_ACCOUNTS_INVALID);
    EXPECT(err != NULL);
    if (err)
        EXPECT(strstr(err, "pin needs") != NULL);
    free(err);
    err = NULL;

    EXPECT(codex_accounts_parse_command("remove  target-9  ", &target, &err) ==
           CODEX_ACCOUNTS_REMOVE);
    EXPECT(target != NULL);
    if (target)
        EXPECT_STR_EQ(target, "target-9");
    free(target);
    target = NULL;
    EXPECT(codex_accounts_parse_command("pin acc", NULL, NULL) == CODEX_ACCOUNTS_PIN);

    EXPECT(codex_accounts_parse_command("bogus arg", NULL, NULL) == CODEX_ACCOUNTS_INVALID);
    EXPECT(codex_accounts_parse_command("bogus extra", &target, &err) == CODEX_ACCOUNTS_INVALID);
    EXPECT(target == NULL);
    EXPECT(err != NULL);
    if (err)
        EXPECT(strstr(err, "unknown /accounts action 'bogus'") != NULL);
    free(err);
}

static void test_codex_resolve_target_edges(void)
{
    char *j1 = make_email_jwt("shared@example.com");
    char *j2 = make_email_jwt("unique@example.com");

    json_t *arr = json_array();
    json_array_append_new(arr,
                          json_pack("{s:s, s:s, s:s, s:s}", "account_id", "id0", "access_token",
                                    "at", "refresh_token", "rt", "id_token", j1));
    json_array_append_new(arr,
                          json_pack("{s:s, s:s, s:s, s:s}", "account_id", "id1", "access_token",
                                    "at", "refresh_token", "rt", "id_token", j1));
    json_array_append_new(arr,
                          json_pack("{s:s, s:s, s:s, s:s}", "account_id", "id2", "access_token",
                                    "at", "refresh_token", "rt", "id_token", j2));

    json_t *entry = json_object();
    json_object_set_new(entry, "accounts", arr);

    char *k0 = codex_account_pool_key("shared@example.com", "id0");
    char *k1 = codex_account_pool_key("shared@example.com", "id1");

    char *key = NULL;
    char *err = NULL;
    EXPECT(codex_accounts_resolve_target(NULL, "id0", &key, &err) == -1);
    EXPECT(key == NULL && err != NULL);
    if (err)
        EXPECT_STR_EQ(err, "no codex account 'id0' — see /accounts list");
    free(err);
    err = NULL;

    key = NULL;
    EXPECT(codex_accounts_resolve_target(entry, NULL, NULL, NULL) == -1);
    EXPECT(codex_accounts_resolve_target(entry, "", NULL, NULL) == -1);
    EXPECT(codex_accounts_resolve_target(entry, "", NULL, &err) == -1);
    EXPECT(err != NULL);
    if (err)
        EXPECT_STR_EQ(err, "no codex account '' — see /accounts list");
    free(err);
    err = NULL;

    /* Unresolvable pool entry (legacy entry without tokens): error_out NULL and non-NULL. */
    json_t *bad_entry = json_object();
    EXPECT(codex_accounts_resolve_target(bad_entry, "id0", &key, NULL) == -1);
    EXPECT(key == NULL);
    EXPECT(codex_accounts_resolve_target(bad_entry, "id0", NULL, &err) == -1);
    EXPECT(err != NULL);
    if (err)
        EXPECT(strstr(err, "no codex account 'id0'") != NULL);
    free(err);
    err = NULL;
    json_decref(bad_entry);

    /* Match by canonical pool key, with pool_key_out NULL and non-NULL. */
    char *k2 = codex_account_pool_key("unique@example.com", "id2");
    EXPECT(codex_accounts_resolve_target(entry, k2, NULL, NULL) == 0);
    free(k2);
    EXPECT(codex_accounts_resolve_target(entry, k0, &key, &err) == 0);
    EXPECT(key != NULL && strcmp(key, k0) == 0);
    EXPECT(err == NULL);
    free(key);
    key = NULL;

    /* Match by bare account_id via id_of pass and by unique label via label_of pass. */
    EXPECT(codex_accounts_resolve_target(entry, "id2", NULL, NULL) == 0);
    EXPECT(codex_accounts_resolve_target(entry, "unique@example.com", &key, NULL) == 0);
    EXPECT(key != NULL);
    free(key);
    key = NULL;

    /* Not found with error_out NULL and non-NULL. */
    EXPECT(codex_accounts_resolve_target(entry, "missing", NULL, NULL) == -1);
    EXPECT(codex_accounts_resolve_target(entry, "missing", &key, &err) == -1);
    EXPECT(key == NULL && err != NULL);
    if (err)
        EXPECT_STR_EQ(err, "no codex account 'missing' — see /accounts list");
    free(err);
    err = NULL;

    /* Ambiguous email match: list renders two pool keys separated by ", ". */
    EXPECT(codex_accounts_resolve_target(entry, "shared@example.com", NULL, NULL) == -1);
    EXPECT(codex_accounts_resolve_target(entry, "shared@example.com", NULL, &err) == -1);
    EXPECT(err != NULL);
    if (err) {
        char *want = xasprintf("ambiguous codex account 'shared@example.com' — use one of these "
                               "pool keys: %s, %s",
                               k0, k1);
        EXPECT_STR_EQ(err, want);
        free(want);
    }
    free(err);

    json_decref(entry);
    free(j1);
    free(j2);
    free(k0);
    free(k1);
}

static void test_codex_entry_find_edges(void)
{
    char *jwt = make_email_jwt("bare@example.com");
    json_t *composite_row = json_pack("{s:s, s:s, s:s, s:s}", "account_id", "idB", "access_token",
                                      "at", "refresh_token", "rt", "id_token", jwt);
    json_t *arr = json_array();
    json_array_append_new(arr, json_null());
    json_array_append_new(arr, json_pack("{s:i}", "foo", 1));
    json_array_append_new(arr, json_pack("{s:s}", "account_id", ""));
    json_array_append_new(arr, composite_row);
    json_array_append_new(arr, json_pack("{s:s}", "account_id", "idPlain"));

    json_t *entry = json_pack("{s:o}", "accounts", arr); /* consumes arr */
    json_t *found = codex_accounts_entry_find(entry, "idB");
    EXPECT(found == composite_row); /* bare account_id second-pass match */

    char *comp_key = codex_accounts_object_pool_key(composite_row);
    EXPECT(comp_key != NULL);
    if (comp_key) {
        found = codex_accounts_entry_find(entry, comp_key);
        EXPECT(found == composite_row); /* canonical pool key first-pass match */
    }
    free(comp_key);

    EXPECT(codex_accounts_entry_find(entry, "idPlain") != NULL);
    EXPECT(codex_accounts_entry_find(entry, "absent") == NULL);
    EXPECT(codex_accounts_entry_find(entry, NULL) == NULL);
    EXPECT(codex_accounts_entry_find(entry, "") == NULL);
    EXPECT(codex_accounts_entry_find(NULL, "idB") == NULL);

    json_t *empty_arr = json_pack("{s:[]}", "accounts");
    EXPECT(codex_accounts_entry_find(empty_arr, "x") == NULL);
    json_decref(empty_arr);

    /* Legacy (non-array) shapes. */
    json_t *leg_empty = json_object();
    EXPECT(codex_accounts_entry_find(leg_empty, "anything") == NULL); /* key NULL and id NULL */
    json_decref(leg_empty);

    json_t *leg = json_pack("{s:s, s:s, s:s, s:s}", "account_id", "legid", "access_token", "at",
                            "refresh_token", "rt", "id_token", jwt);
    EXPECT(codex_accounts_entry_find(leg, "legid") == leg); /* key_match false, id match true */
    char *leg_key = codex_accounts_object_pool_key(leg);
    if (leg_key) {
        EXPECT(codex_accounts_entry_find(leg, leg_key) == leg); /* key_match true */
        free(leg_key);
    }
    EXPECT(codex_accounts_entry_find(leg, "nope") == NULL);

    /* `accounts` present but non-array -> legacy branch. */
    json_t *weird = json_pack("{s:s, s:s}", "accounts", "not-array", "account_id", "wa");
    EXPECT(codex_accounts_entry_find(weird, "wa") == weird);
    json_decref(weird);
    json_decref(leg);
    json_decref(entry);
    free(jwt);
}

static void test_codex_entry_migrate_edges(void)
{
    codex_accounts_entry_migrate(NULL);

    json_t *already = json_pack("{s:[{s:s}]}", "accounts", "account_id", "x");
    json_t *accts_ref = json_object_get(already, "accounts");
    codex_accounts_entry_migrate(already);
    EXPECT(json_object_get(already, "accounts") == accts_ref);
    EXPECT(json_array_size(accts_ref) == 1);
    json_decref(already);

    /* Empty legacy account_id removes stale active_account_id and creates empty accounts[]. */
    json_t *empty_id = json_pack("{s:s, s:s}", "account_id", "", "active_account_id", "stale");
    codex_accounts_entry_migrate(empty_id);
    EXPECT(json_object_get(empty_id, "active_account_id") == NULL);
    EXPECT(json_object_get(empty_id, "account_id") == NULL);
    json_t *arr = json_object_get(empty_id, "accounts");
    EXPECT(json_is_array(arr) && json_array_size(arr) == 0);
    json_decref(empty_id);

    /* Valid legacy with id_token sets canonical active_account_id and copies fields. */
    char *jwt = make_email_jwt("mig@example.com");
    json_t *leg = json_pack("{s:s, s:s, s:s, s:s}", "account_id", "m1", "access_token", "at",
                            "refresh_token", "rt", "id_token", jwt);
    codex_accounts_entry_migrate(leg);
    arr = json_object_get(leg, "accounts");
    EXPECT(json_is_array(arr) && json_array_size(arr) == 1);
    const char *active = json_string_value(json_object_get(leg, "active_account_id"));
    char *want_key = codex_account_pool_key("mig@example.com", "m1");
    EXPECT(active != NULL && want_key != NULL && strcmp(active, want_key) == 0);
    EXPECT(json_object_get(leg, "access_token") == NULL);
    json_t *row0 = json_array_get(arr, 0);
    EXPECT(row0 && json_string_value(json_object_get(row0, "refresh_token")) != NULL);
    free(want_key);
    json_decref(leg);
    free(jwt);

    /* Non-array `accounts` value (non-NULL, not array) still migrates as legacy. */
    json_t *non_arr = json_pack("{s:s, s:i}", "account_id", "na7", "accounts", 123);
    codex_accounts_entry_migrate(non_arr);
    json_t *na_arr = json_object_get(non_arr, "accounts");
    EXPECT(json_is_array(na_arr) && json_array_size(na_arr) == 1);
    json_decref(non_arr);
}

static void test_codex_entry_upsert_edges(void)
{
    /* NULL / invalid account inputs -> NULL, input entry untouched. */
    json_t *base = json_pack("{s:[{s:s}]}", "accounts", "account_id", "keep");
    EXPECT(codex_accounts_entry_upsert(base, NULL) == NULL);
    json_t *no_id = json_pack("{s:s}", "access_token", "at");
    EXPECT(codex_accounts_entry_upsert(base, no_id) == NULL);
    json_decref(no_id);
    json_t *empty_id = json_pack("{s:s}", "account_id", "");
    EXPECT(codex_accounts_entry_upsert(base, empty_id) == NULL);
    json_decref(empty_id);
    json_t *int_id = json_pack("{s:i}", "account_id", 5);
    EXPECT(codex_accounts_entry_upsert(base, int_id) == NULL);
    json_decref(int_id);
    EXPECT(json_array_size(json_object_get(base, "accounts")) == 1);
    json_decref(base);
    EXPECT(codex_accounts_entry_upsert(NULL, NULL) == NULL);

    /* Cleanup loop removes bad rows; existing matched by canonical key; empty fields skipped;
     * in_email == cur_email (non-NULL cur_email) updates id_token and deletes needs_relogin. */
    char *jwt_old = make_email_jwt("same@cur.com");
    char *jwt_new = NULL;
    {
        char *claims = xstrdup("{\"email\":\"same@cur.com\",\"tag\":2}");
        char *payload = base64url_encode(claims, strlen(claims), NULL);
        jwt_new = xasprintf("b.%s.c", payload);
        free(claims);
        free(payload);
    }
    json_t *acc = json_pack("{s:o}", "accounts", json_array());
    json_t *arr = json_object_get(acc, "accounts");
    json_array_append_new(arr, json_pack("{s:i}", "foo", 1));
    json_array_append_new(arr, json_pack("{s:s}", "account_id", ""));
    json_array_append_new(arr, json_pack("{s:s, s:s, s:s, s:s, s:b}", "account_id", "accA",
                                         "access_token", "old-at", "refresh_token", "orig-rt",
                                         "id_token", jwt_old, "needs_relogin", 1));

    json_t *in = json_pack("{s:s, s:s, s:s, s:s, s:s}", "account_id", "accA", "access_token",
                           "new-at", "refresh_token", "", "id_token", jwt_new, "email", "");
    json_t *res = codex_accounts_entry_upsert(acc, in);
    EXPECT(res != NULL);
    if (res) {
        json_t *rarr = json_object_get(res, "accounts");
        EXPECT(json_is_array(rarr) && json_array_size(rarr) == 1);
        json_t *r0 = json_array_get(rarr, 0);
        EXPECT(r0 != NULL);
        if (r0) {
            const char *rt = json_string_value(json_object_get(r0, "refresh_token"));
            const char *at = json_string_value(json_object_get(r0, "access_token"));
            const char *it = json_string_value(json_object_get(r0, "id_token"));
            EXPECT(rt && strcmp(rt, "orig-rt") == 0);
            EXPECT(at && strcmp(at, "new-at") == 0);
            EXPECT(it && strcmp(it, jwt_new) == 0);
            EXPECT(json_object_get(r0, "needs_relogin") == NULL);
        }
        const char *act = json_string_value(json_object_get(res, "active_account_id"));
        char *want = codex_account_pool_key("same@cur.com", "accA");
        EXPECT(act && want && strcmp(act, want) == 0);
        free(want);
        json_decref(res);
    }
    json_decref(in);
    json_decref(acc);
    free(jwt_old);
    free(jwt_new);

    /* Email-less upsert merging into one existing bare-id row by account_id; L475 email string
     * non-empty and L475 other fields present; second row different account_id skips strcmp==0. */
    char *ja = make_email_jwt("userA@x");
    json_t *e2 = json_pack("{s:o}", "accounts", json_array());
    arr = json_object_get(e2, "accounts");
    json_array_append_new(arr,
                          json_pack("{s:s, s:s, s:s, s:s}", "account_id", "shared", "access_token",
                                    "old", "refresh_token", "rt0", "id_token", ja));
    json_array_append_new(arr, json_pack("{s:s, s:s, s:s}", "account_id", "other", "access_token",
                                         "x", "refresh_token", "rto"));
    json_t *in2 = json_pack("{s:s, s:s, s:s, s:s}", "account_id", "shared", "access_token", "new",
                            "email", "label@x", "refresh_token", "");
    json_t *r2 = codex_accounts_entry_upsert(e2, in2);
    EXPECT(r2 != NULL);
    if (r2) {
        json_t *ra = json_object_get(r2, "accounts");
        EXPECT(json_array_size(ra) == 2);
        json_t *row0 = json_array_get(ra, 0);
        const char *at = json_string_value(json_object_get(row0, "access_token"));
        const char *it = json_string_value(json_object_get(row0, "id_token"));
        const char *em = json_string_value(json_object_get(row0, "email"));
        EXPECT(at && strcmp(at, "new") == 0);
        EXPECT(it && strcmp(it, ja) == 0); /* email-bearing id_token preserved */
        EXPECT(em && strcmp(em, "label@x") == 0);
        const char *act = json_string_value(json_object_get(r2, "active_account_id"));
        char *want = codex_account_pool_key("userA@x", "shared");
        EXPECT(act && want && strcmp(act, want) == 0);
        free(want);
        json_decref(r2);
    }
    json_decref(in2);
    json_decref(e2);
    free(ja);

    /* Ambiguous bare account_id (2 distinct rows) -> NULL and original untouched. */
    char *j1 = make_email_jwt("u1@x");
    char *j2 = make_email_jwt("u2@x");
    json_t *e3 = json_pack("{s:o}", "accounts", json_array());
    arr = json_object_get(e3, "accounts");
    json_array_append_new(arr,
                          json_pack("{s:s, s:s, s:s, s:s}", "account_id", "amb", "access_token",
                                    "t1", "refresh_token", "r1", "id_token", j1));
    json_array_append_new(arr,
                          json_pack("{s:s, s:s, s:s, s:s}", "account_id", "amb", "access_token",
                                    "t2", "refresh_token", "r2", "id_token", j2));
    json_t *in3 = json_pack("{s:s, s:s}", "account_id", "amb", "access_token", "x");
    EXPECT(codex_accounts_entry_upsert(e3, in3) == NULL);
    EXPECT(json_array_size(json_object_get(e3, "accounts")) == 2);
    json_decref(in3);
    json_decref(e3);
    free(j1);
    free(j2);

    /* Email-bearing upsert (composite pool_key) coexists with an existing bare-id row because
     * bare merge requires pool_key == in_id; appends new row and activates it. */
    json_t *e4 = json_pack("{s:o}", "accounts", json_array());
    arr = json_object_get(e4, "accounts");
    json_array_append_new(arr, json_pack("{s:s, s:s, s:s}", "account_id", "b1", "access_token",
                                         "old", "refresh_token", "rt"));
    char *jb = make_email_jwt("newb@x");
    json_t *in4 = json_pack("{s:s, s:s, s:s, s:s}", "account_id", "b1", "access_token", "new",
                            "id_token", jb, "refresh_token", "rt");
    json_t *r4 = codex_accounts_entry_upsert(e4, in4);
    EXPECT(r4 != NULL);
    if (r4) {
        json_t *ra = json_object_get(r4, "accounts");
        EXPECT(json_array_size(ra) == 2);
        json_t *row1 = json_array_get(ra, 1);
        const char *it = row1 ? json_string_value(json_object_get(row1, "id_token")) : NULL;
        EXPECT(it && strcmp(it, jb) == 0);
        const char *act = json_string_value(json_object_get(r4, "active_account_id"));
        char *want = codex_account_pool_key("newb@x", "b1");
        EXPECT(act && want && strcmp(act, want) == 0);
        free(want);
        json_decref(r4);
    }
    json_decref(in4);
    json_decref(e4);
    free(jb);

    /* Non-JWT in_id_token (in_email NULL) never replaces email-bearing id_token; also
     * empty-string id_token (L482 `*in_id_token` false branch) never touches id_token. */
    char *jkeep = make_email_jwt("keep@x");
    json_t *e5 = json_pack("{s:o}", "accounts", json_array());
    arr = json_object_get(e5, "accounts");
    json_array_append_new(arr, json_pack("{s:s, s:s, s:s, s:s}", "account_id", "k5", "access_token",
                                         "old", "refresh_token", "rt", "id_token", jkeep));
    json_t *in5 = json_pack("{s:s, s:s, s:s, s:s}", "account_id", "k5", "access_token", "new",
                            "id_token", "opaque-token", "refresh_token", "rt");
    json_t *r5 = codex_accounts_entry_upsert(e5, in5);
    EXPECT(r5 != NULL);
    if (r5) {
        json_t *row0 = json_array_get(json_object_get(r5, "accounts"), 0);
        const char *it = row0 ? json_string_value(json_object_get(row0, "id_token")) : NULL;
        EXPECT(it && strcmp(it, jkeep) == 0);
        json_decref(r5);
    }
    json_decref(in5);

    json_t *in6 =
        json_pack("{s:s, s:s, s:s}", "account_id", "k5", "access_token", "newer", "id_token", "");
    r5 = codex_accounts_entry_upsert(e5, in6);
    EXPECT(r5 != NULL);
    if (r5) {
        json_t *row0 = json_array_get(json_object_get(r5, "accounts"), 0);
        const char *it = row0 ? json_string_value(json_object_get(row0, "id_token")) : NULL;
        EXPECT(it && strcmp(it, jkeep) == 0);
        json_decref(r5);
    }
    json_decref(in6);
    json_decref(e5);
    free(jkeep);
}

static json_t *make_remove_fixture(const char *active)
{
    char *j2 = make_email_jwt("c@x");
    char *j3 = make_email_jwt("c2@x");
    json_t *arr = json_array();
    json_array_append_new(arr, json_pack("{s:s, s:s, s:s}", "account_id", "del", "access_token",
                                         "at", "refresh_token", "rt"));
    json_array_append_new(arr, json_pack("{s:i}", "foo", 1));
    json_array_append_new(arr,
                          json_pack("{s:s, s:s, s:s, s:s}", "account_id", "comp", "access_token",
                                    "at", "refresh_token", "rt", "id_token", j2));
    json_array_append_new(arr,
                          json_pack("{s:s, s:s, s:s, s:s}", "account_id", "comp2", "access_token",
                                    "at", "refresh_token", "rt", "id_token", j3));
    json_t *entry = json_pack("{s:o}", "accounts", arr);
    if (active)
        json_object_set_new(entry, "active_account_id", json_string(active));
    free(j2);
    free(j3);
    return entry;
}

static void test_codex_entry_remove_and_set_active_edges(void)
{
    EXPECT(codex_accounts_entry_remove(NULL, "x") == NULL);
    json_t *dummy = json_object();
    EXPECT(codex_accounts_entry_remove(dummy, NULL) == dummy);
    json_decref(dummy); /* remove returned incref */
    json_decref(dummy);

    /* Legacy shapes: match -> NULL, no match -> incref unchanged. */
    json_t *leg = json_pack("{s:s, s:s, s:s}", "account_id", "lg", "access_token", "at",
                            "refresh_token", "rt");
    EXPECT(codex_accounts_entry_remove(leg, "lg") == NULL);
    EXPECT(codex_accounts_entry_remove(leg, "other") == leg);
    json_decref(leg); /* remove returned incref */
    json_decref(leg);

    /* Remove first row; active_account_id absent -> active NULL branches, row 0 lacks
     * account_id -> chosen_key NULL (L562 false side), active_account_id left untouched. */
    json_t *e1 = make_remove_fixture(NULL);
    json_t *r1 = codex_accounts_entry_remove(e1, "del");
    EXPECT(r1 != NULL && r1 != e1);
    if (r1) {
        EXPECT(json_array_size(json_object_get(r1, "accounts")) == 3);
        EXPECT(json_object_get(r1, "active_account_id") == NULL);
        json_decref(r1);
    }
    json_decref(e1);

    /* Active matches bare id of composite-key row via `strcmp(id, active) == 0` (L553). */
    json_t *e2 = make_remove_fixture("comp2");
    json_t *r2 = codex_accounts_entry_remove(e2, "del");
    EXPECT(r2 != NULL);
    if (r2) {
        char *want = codex_account_pool_key("c2@x", "comp2");
        const char *act = json_string_value(json_object_get(r2, "active_account_id"));
        EXPECT(act && want && strcmp(act, want) == 0);
        free(want);
        json_decref(r2);
    }
    json_decref(e2);

    /* Remove by canonical composite key (first loop match) and active matched by key
     * (`strcmp(key, active) == 0` true at L552). */
    json_t *e3 = make_remove_fixture(NULL);
    char *k_del_comp = NULL;
    json_t *arr3 = json_object_get(e3, "accounts");
    k_del_comp = codex_accounts_object_pool_key(json_array_get(arr3, 2));
    json_object_set_new(e3, "active_account_id", json_string(k_del_comp ? k_del_comp : ""));
    /* Remove `comp` by bare id while active is `comp`'s canonical key. */
    json_t *r3 = codex_accounts_entry_remove(e3, "comp");
    EXPECT(r3 != NULL);
    if (r3) {
        /* active row `comp` was removed -> active_index SIZE_MAX -> chosen=0 (`del`). */
        const char *act = json_string_value(json_object_get(r3, "active_account_id"));
        EXPECT(act && strcmp(act, "del") == 0);
        json_decref(r3);
    }
    free(k_del_comp);
    json_decref(e3);

    /* Match via `active_account_id` equal to another row's canonical key. */
    json_t *e4 = make_remove_fixture(NULL);
    arr3 = json_object_get(e4, "accounts");
    char *k_row2 = codex_accounts_object_pool_key(json_array_get(arr3, 2));
    json_object_set_new(e4, "active_account_id", json_string(k_row2 ? k_row2 : ""));
    json_t *r4 = codex_accounts_entry_remove(e4, "del");
    EXPECT(r4 != NULL);
    if (r4) {
        const char *act = json_string_value(json_object_get(r4, "active_account_id"));
        EXPECT(act && k_row2 && strcmp(act, k_row2) == 0);
        json_decref(r4);
    }
    free(k_row2);
    json_decref(e4);

    /* Removing the last remaining account returns NULL. */
    json_t *one = json_pack("{s:[{s:s}]}", "accounts", "account_id", "only");
    EXPECT(codex_accounts_entry_remove(one, "only") == NULL);
    EXPECT(codex_accounts_entry_remove(one, "absent") == one);
    json_decref(one);
    json_decref(one);

    /* entry_set_active. */
    json_t *sa = make_remove_fixture(NULL);
    EXPECT(codex_accounts_entry_set_active(sa, "sa-missing") == -1);
    EXPECT(codex_accounts_entry_set_active(sa, "comp") == 0);
    const char *act = json_string_value(json_object_get(sa, "active_account_id"));
    char *want_comp = codex_account_pool_key("c@x", "comp");
    EXPECT(act && want_comp && strcmp(act, want_comp) == 0);
    free(want_comp);
    EXPECT(codex_accounts_entry_set_active(sa, NULL) == -1);
    json_decref(sa);

    /* Legacy entry migrates when set_active finds a match. */
    json_t *leg_sa = json_pack("{s:s, s:s, s:s}", "account_id", "lgsa", "access_token", "at",
                               "refresh_token", "rt");
    EXPECT(codex_accounts_entry_set_active(leg_sa, "lgsa") == 0);
    EXPECT(json_is_array(json_object_get(leg_sa, "accounts")));
    json_decref(leg_sa);

    /* Non-array `accounts` value (non-NULL, not array) in remove -> legacy path. */
    json_t *rem_na = json_pack("{s:s, s:i}", "account_id", "r7", "accounts", 123);
    EXPECT(codex_accounts_entry_remove(rem_na, "r7") == NULL);
    EXPECT(codex_accounts_entry_remove(rem_na, "other") == rem_na);
    json_decref(rem_na);
    json_decref(rem_na);
}

/* ---------- cred_store.c ---------- */

static enum cred_store_verdict cb_write_template(json_t *entry, json_t **replacement, void *ctx)
{
    (void)entry;
    *replacement = json_deep_copy((json_t *)ctx);
    return CRED_STORE_WRITE;
}

static enum cred_store_verdict cb_write_null_replacement(json_t *entry, json_t **replacement,
                                                         void *ctx)
{
    (void)entry;
    (void)ctx;
    *replacement = NULL;
    return CRED_STORE_WRITE;
}

static enum cred_store_verdict cb_keep(json_t *entry, json_t **replacement, void *ctx)
{
    (void)replacement;
    int *calls = ctx;
    (*calls)++;
    EXPECT(entry != NULL); /* caller only uses this on an existing entry */
    return CRED_STORE_KEEP;
}

static enum cred_store_verdict cb_error_verdict(json_t *entry, json_t **replacement, void *ctx)
{
    (void)entry;
    (void)ctx;
    *replacement = json_object();
    return (enum cred_store_verdict) - 1;
}

static enum cred_store_verdict cb_remove(json_t *entry, json_t **replacement, void *ctx)
{
    (void)entry;
    (void)replacement;
    int *calls = ctx;
    if (calls)
        (*calls)++;
    return CRED_STORE_REMOVE;
}

static void test_cred_store_path_and_lock_failures(void)
{
    char *state_dir = t_tempdir();
    char *old_xdg = replace_env("XDG_STATE_HOME", NULL);
    char *old_home = replace_env("HOME", NULL);

    /* No XDG_STATE_HOME and no HOME -> path resolution fails cleanly everywhere. */
    char *path = cred_store_file_path();
    EXPECT(path == NULL);
    free(path);
    json_t *got = cred_store_get("codex");
    EXPECT(got == NULL);
    json_decref(got);

    json_t *val = json_pack("{s:s}", "v", "one");
    EXPECT(cred_store_set("codex", val) == -1);
    EXPECT(cred_store_delete("codex") == -1);
    json_t *taken = NULL;
    EXPECT(cred_store_take("codex", &taken) == -1);
    EXPECT(taken == NULL);
    int calls = 0;
    EXPECT(cred_store_update("codex", cb_write_template, val) == -1);

    /* HOME present (fallback path) works; empty XDG_STATE_HOME uses HOME state dir. */
    restore_env("HOME", old_home);
    old_home = NULL;
    setenv("HOME", state_dir, 1);
    char *home_path = cred_store_file_path();
    EXPECT(home_path != NULL);
    free(home_path);
    setenv("XDG_STATE_HOME", state_dir, 1);

    /* Regular file at <state>/hax makes mkdir/mkdir-p fail (ENOTDIR/EEXIST). */
    char *hax_dir = xasprintf("%s/hax", state_dir);
    EXPECT(write_text_file(hax_dir, "not a dir") == 0);

    EXPECT(cred_store_set("codex", val) == -1);
    EXPECT(cred_store_take("codex", &taken) == -1);
    EXPECT(taken == NULL);
    EXPECT(cred_store_delete("codex") == -1);
    EXPECT(cred_store_update("codex", cb_write_template, val) == -1);

    unlink(hax_dir);
    EXPECT(mkdir(hax_dir, 0700) == 0);
    EXPECT(cred_store_set("codex", val) == 0);
    EXPECT(store_fixtures_auth_mode_is_0600() == 1);
    got = cred_store_get("codex");
    EXPECT(got != NULL);
    if (got)
        EXPECT_STR_EQ(json_string_value(json_object_get(got, "v")), "one");
    json_decref(got);

    /* Directory at lock path makes open() fail (EISDIR) for set/take/delete/update. */
    char *auth_path = store_fixtures_auth_path();
    char *lock_dir = xasprintf("%s.lock", auth_path);
    free(auth_path);
    unlink(lock_dir); /* remove regular sidecar lock file from earlier successful writes */
    EXPECT(mkdir(lock_dir, 0700) == 0);

    EXPECT(cred_store_set("codex", val) == -1);
    EXPECT(cred_store_take("codex", &taken) == -1);
    EXPECT(taken == NULL);
    EXPECT(cred_store_delete("codex") == -1);
    calls = 0;
    EXPECT(cred_store_update("codex", cb_keep, &calls) == -1);
    EXPECT(calls == 0);

    got = cred_store_get("codex");
    EXPECT(got != NULL);
    if (got)
        EXPECT_STR_EQ(json_string_value(json_object_get(got, "v")), "one");
    json_decref(got);

    rmdir(lock_dir);
    free(lock_dir);
    free(hax_dir);
    json_decref(val);

    /* Unwritable state dir with no hax subdir yet: cred_store_file_path succeeds (no realpath
     * failure on non-existent leaf), then ensure_parent_dir/fs_mkdir_p fails with EACCES,
     * covering store_lock `ensure_parent_dir(path) != 0` -> `return -1` (L45-46). */
    char *ro_parent = xasprintf("%s/ro_parent", state_dir);
    EXPECT(mkdir(ro_parent, 0700) == 0);
    setenv("XDG_STATE_HOME", ro_parent, 1);
    if (geteuid() == 0) {
        rmdir(ro_parent);
        int _ro_fd = open(ro_parent, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (_ro_fd >= 0)
            close(_ro_fd);
    } else {
        EXPECT(chmod(ro_parent, 0555) == 0);
    }
    json_t *ro_val = json_pack("{s:s}", "k", "v");
    EXPECT(cred_store_set("codex", ro_val) == -1);
    json_decref(ro_val);
    EXPECT(cred_store_delete("codex") == -1);
    json_t *ro_taken = NULL;
    EXPECT(cred_store_take("codex", &ro_taken) == -1);
    EXPECT(ro_taken == NULL);
    int ro_calls = 0;
    EXPECT(cred_store_update("codex", cb_keep, &ro_calls) == -1);
    EXPECT(ro_calls == 0);
    if (geteuid() == 0)
        unlink(ro_parent);
    else
        EXPECT(chmod(ro_parent, 0700) == 0);
    free(ro_parent);
    setenv("XDG_STATE_HOME", state_dir, 1);

    restore_env("XDG_STATE_HOME", old_xdg);
    restore_env("HOME", old_home);
}

static void test_cred_store_corrupt_and_serialize_failures(void)
{
    char *state_dir = t_tempdir();
    char *old_xdg = replace_env("XDG_STATE_HOME", state_dir);
    char *auth_path = store_fixtures_auth_path();

    json_t *val = json_pack("{s:s}", "v", "good");
    EXPECT(cred_store_set("codex", val) == 0);
    json_decref(val);

    /* Malformed JSON on disk -> load_root returns NULL; get NULL; delete refuses to rewrite. */
    EXPECT(write_text_file(auth_path, "{broken") == 0);
    json_t *got = cred_store_get("codex");
    EXPECT(got == NULL);
    json_decref(got);
    EXPECT(cred_store_delete("codex") == -1);
    char *disk = fs_read_file(auth_path, NULL);
    EXPECT(disk != NULL && strcmp(disk, "{broken") == 0);
    free(disk);

    /* Valid JSON array (non-object root) also rejected by load_root. */
    EXPECT(write_text_file(auth_path, "[1, 2]") == 0);
    got = cred_store_get("codex");
    EXPECT(got == NULL);
    json_decref(got);
    EXPECT(cred_store_delete("codex") == -1);
    json_t *take_bad = NULL;
    EXPECT(cred_store_take("codex", &take_bad) == -1);
    EXPECT(take_bad == NULL);

    /* cred_store_set replaces a corrupt file cleanly (load_root NULL fallback to new object). */
    val = json_pack("{s:s}", "v", "fresh");
    EXPECT(cred_store_set("codex", val) == 0);
    json_decref(val);
    got = cred_store_get("codex");
    EXPECT(got != NULL);
    if (got)
        EXPECT_STR_EQ(json_string_value(json_object_get(got, "v")), "fresh");
    json_decref(got);

    /* Missing provider entry in a valid store -> cred_store_get returns NULL. */
    got = cred_store_get("other-provider");
    EXPECT(got == NULL);
    json_decref(got);

    /* Missing file -> cred_store_take returns 0 with *entry_out NULL (ENOENT branch). */
    unlink(auth_path);
    json_t *taken = (json_t *)0x1;
    EXPECT(cred_store_take("codex", &taken) == 0);
    EXPECT(taken == NULL);

    /* save_root json_dumps failure (invalid UTF-8 string in entry) -> -1 and file intact. */
    json_t *seed = json_pack("{s:s}", "v", "keepme");
    EXPECT(cred_store_set("codex", seed) == 0);
    json_decref(seed);
    disk = fs_read_file(auth_path, NULL);
    EXPECT(disk != NULL);

    json_t *bad_utf8 = json_object();
    json_object_set_new(bad_utf8, "s", json_stringn_nocheck("\xff\xfe", 2));
    EXPECT(cred_store_set("codex", bad_utf8) == -1);
    json_decref(bad_utf8);
    char *after = fs_read_file(auth_path, NULL);
    EXPECT(after != NULL && disk != NULL && strcmp(after, disk) == 0);
    free(after);

    /* save_root write failure via test-owned write-fault helper. */
    /* delete absent never persists, so verify it while the store is readable. */
    EXPECT(cred_store_delete("absent") == 0);
    char *hax_dir = xasprintf("%s/hax", state_dir);
    EXPECT(store_fixtures_inject_write_fault() == 0);
    json_t *wval = json_pack("{s:s}", "v", "new");
    EXPECT(cred_store_set("codex", wval) == -1);
    json_decref(wval);
    /* delete returns 1-or-0-or-(-1): remove absent key already verified before fault injection;
     * remove EXISTING codex key must attempt save_root and fail with -1. */
    EXPECT(cred_store_delete("codex") == -1);
    json_t *take_out = NULL;
    EXPECT(cred_store_take("codex", &take_out) == -1);
    EXPECT(take_out == NULL); /* result != 1 && entry_out branch frees and NULLs *entry_out */

    json_t *tmpl = json_pack("{s:s}", "v", "attempt");
    EXPECT(cred_store_update("codex", cb_write_template, tmpl) == -1);
    json_decref(tmpl);
    EXPECT(cred_store_update("codex", cb_remove, NULL) == -1); /* REMOVE save_root failure L209 */

    store_fixtures_clear_write_fault();
    after = fs_read_file(auth_path, NULL);
    EXPECT(after != NULL && disk != NULL && strcmp(after, disk) == 0);
    free(after);
    free(disk);

    free(hax_dir);
    free(auth_path);
    restore_env("XDG_STATE_HOME", old_xdg);
}

static void test_cred_store_update_edges(void)
{
    char *state_dir = t_tempdir();
    char *old_xdg = replace_env("XDG_STATE_HOME", state_dir);
    char *auth_path = store_fixtures_auth_path();

    /* Store file absent: WRITE with replacement creates a brand-new root (L203-204). */
    json_t *tmpl = json_pack("{s:s, s:i}", "v", "first", "n", 1);
    EXPECT(cred_store_update("p1", cb_write_template, tmpl) == 1);
    json_decref(tmpl);
    EXPECT(store_fixtures_auth_mode_is_0600() == 1);
    json_t *got = cred_store_get("p1");
    EXPECT(got != NULL);
    if (got)
        EXPECT_STR_EQ(json_string_value(json_object_get(got, "v")), "first");
    json_decref(got);

    /* Seed a second provider so removal preserves other providers. */
    json_t *p2 = json_pack("{s:s}", "v", "second");
    EXPECT(cred_store_set("p2", p2) == 0);
    json_decref(p2);

    struct stat before_st = {0};
    struct stat after_st = {0};
    EXPECT(stat(auth_path, &before_st) == 0);
    char *before_bytes = fs_read_file(auth_path, NULL);
    EXPECT(before_bytes != NULL);

    /* WRITE verdict with NULL replacement -> no save, result 0. */
    EXPECT(cred_store_update("p1", cb_write_null_replacement, NULL) == 0);

    /* KEEP verdict -> untouched (result 0, same inode and bytes). */
    int calls = 0;
    EXPECT(cred_store_update("p1", cb_keep, &calls) == 0);
    EXPECT(calls == 1);

    /* Unknown/negative verdict -> no save, result 0, replacement cleaned up. */
    EXPECT(cred_store_update("p1", cb_error_verdict, NULL) == 0);

    EXPECT(stat(auth_path, &after_st) == 0);
    EXPECT(before_st.st_ino == after_st.st_ino);
    char *after_bytes = fs_read_file(auth_path, NULL);
    EXPECT(after_bytes != NULL && before_bytes != NULL && strcmp(before_bytes, after_bytes) == 0);
    free(before_bytes);
    free(after_bytes);

    /* WRITE with non-NULL replacement on existing root -> persists (result 1), lock released. */
    json_t *tmpl2 = json_pack("{s:s}", "v", "updated");
    EXPECT(cred_store_update("p1", cb_write_template, tmpl2) == 1);
    json_decref(tmpl2);
    got = cred_store_get("p1");
    EXPECT(got != NULL);
    if (got)
        EXPECT_STR_EQ(json_string_value(json_object_get(got, "v")), "updated");
    json_decref(got);

    /* REMOVE on absent provider -> entry NULL, no write, returns 0. */
    EXPECT(stat(auth_path, &before_st) == 0);
    calls = 0;
    EXPECT(cred_store_update("absent-provider", cb_remove, &calls) == 0);
    EXPECT(calls == 1);
    EXPECT(stat(auth_path, &after_st) == 0);
    EXPECT(before_st.st_ino == after_st.st_ino);

    /* REMOVE on existing provider -> removes ONLY p1, keeps p2, mode 0600, returns 1. */
    EXPECT(cred_store_update("p1", cb_remove, NULL) == 1);
    got = cred_store_get("p1");
    EXPECT(got == NULL);
    json_decref(got);
    got = cred_store_get("p2");
    EXPECT(got != NULL);
    if (got)
        EXPECT_STR_EQ(json_string_value(json_object_get(got, "v")), "second");
    json_decref(got);
    EXPECT(store_fixtures_auth_mode_is_0600() == 1);

    /* REMOVE when root failed to load (missing file): entry NULL -> returns 0, no file created. */
    unlink(auth_path);
    EXPECT(cred_store_update("p2", cb_remove, NULL) == 0);
    EXPECT(stat(auth_path, &after_st) != 0);

    /* cred_store_take on existing entry returns 1 and hands over ownership. */
    json_t *p2_again = json_pack("{s:s}", "v", "second");
    EXPECT(cred_store_set("p2", p2_again) == 0);
    json_decref(p2_again);
    json_t *taken = NULL;
    EXPECT(cred_store_take("p2", &taken) == 1);
    EXPECT(taken != NULL);
    if (taken)
        EXPECT_STR_EQ(json_string_value(json_object_get(taken, "v")), "second");
    json_decref(taken);
    EXPECT(cred_store_take("p2", &taken) == 0);
    EXPECT(taken == NULL);

    free(auth_path);
    restore_env("XDG_STATE_HOME", old_xdg);
}

/* ---------- config.c strategy validator ---------- */

static void test_config_strategy_validator_edges(void)
{
    char buf[2048];
    config_free();

    /* Empty objects and valid strategies. */
    EXPECT(run_config_load_capture("{}", buf, sizeof(buf)) == 0);
    EXPECT(buf[0] == '\0');
    EXPECT(run_config_load_capture("{\"providers\":{}}", buf, sizeof(buf)) == 0);
    EXPECT(buf[0] == '\0');
    EXPECT(run_config_load_capture("{\"accounts\":{\"strategy\":\"failover\"}}", buf,
                                   sizeof(buf)) == 0);
    EXPECT(run_config_load_capture("{\"accounts\":{\"strategy\":\"round-robin\"}}", buf,
                                   sizeof(buf)) == 0);

    /* Invalid strings: strategy_node_valid true/false sides, string rendering branch. */
    EXPECT(run_config_load_capture("{\"accounts\":{\"strategy\":\"\"}}", buf, sizeof(buf)) == -1);
    EXPECT(strstr(buf, "value '' for key accounts.strategy") != NULL);
    EXPECT(run_config_load_capture("{\"accounts\":{\"strategy\":\"FAILOVER\"}}", buf,
                                   sizeof(buf)) == -1);
    EXPECT(strstr(buf, "'FAILOVER'") != NULL);
    EXPECT(run_config_load_capture("{\"accounts\":{\"strategy\":\"bad\\\"quote\"}}", buf,
                                   sizeof(buf)) == -1);
    EXPECT(strstr(buf, "bad\"quote") != NULL);

    /* Non-string strategy nodes: json_dumps fallback branch at L379. */
    struct {
        const char *json;
        const char *fragment;
    } bad_nodes[] = {
        {"{\"accounts\":{\"strategy\":123}}", "'123'"},
        {"{\"accounts\":{\"strategy\":true}}", "'true'"},
        {"{\"accounts\":{\"strategy\":null}}", "'null'"},
        {"{\"accounts\":{\"strategy\":[\"round-robin\"]}}", "[\"round-robin\"]"},
        {"{\"accounts\":{\"strategy\":{}}}", "'{}'"},
        {NULL, NULL},
    };
    for (size_t i = 0; bad_nodes[i].json; i++) {
        EXPECT(run_config_load_capture(bad_nodes[i].json, buf, sizeof(buf)) == -1);
        EXPECT(strstr(buf, bad_nodes[i].fragment) != NULL);
    }

    /* Flat dotted global accounts.strategy also rejected. */
    EXPECT(run_config_load_capture("{\"accounts.strategy\":\"nope\"}", buf, sizeof(buf)) == -1);
    EXPECT(strstr(buf, "for key accounts.strategy") != NULL);

    /* providers member non-object -> json_is_object(providers) false branch, no failure. */
    EXPECT(run_config_load_capture("{\"providers\":[]}", buf, sizeof(buf)) == 0);
    EXPECT(run_config_load_capture("{\"providers\":42}", buf, sizeof(buf)) == 0);

    /* providers object with non-object block -> L401 true, L402 continue EXECUTED. */
    EXPECT(run_config_load_capture("{\"providers\":{\"a\":42,\"b\":null,\"c\":[1]}}", buf,
                                   sizeof(buf)) == 0);
    EXPECT(buf[0] == '\0');

    /* Non-object block skipped, later invalid provider block still caught and named. */
    EXPECT(run_config_load_capture(
               "{\"providers\":{\"a\":42,\"bad\":{\"accounts\":{\"strategy\":\"nope\"}}}}", buf,
               sizeof(buf)) == -1);
    EXPECT(strstr(buf, "for key providers.bad.accounts.strategy") != NULL);
    EXPECT(strstr(buf, "'nope'") != NULL);

    /* Valid provider object block. */
    EXPECT(run_config_load_capture(
               "{\"providers\":{\"ok\":{\"accounts\":{\"strategy\":\"round-robin\"}}}}", buf,
               sizeof(buf)) == 0);

    /* Flat dotted providers.<id>.accounts.strategy boundaries. */
    EXPECT(run_config_load_capture("{\"providers.x.accounts.strategy\":false}", buf, sizeof(buf)) ==
           -1);
    EXPECT(strstr(buf, "for key providers.x.accounts.strategy") != NULL);
    EXPECT(strstr(buf, "'false'") != NULL);

    /* len == 28 exactly ("providers..accounts.strategy") fails len > 28 -> accepted. */
    EXPECT(run_config_load_capture("{\"providers..accounts.strategy\":\"bad\"}", buf,
                                   sizeof(buf)) == 0);
    EXPECT(buf[0] == '\0');
    /* Prefix not `providers.` -> strncmp != 0 -> accepted even with invalid value. */
    EXPECT(run_config_load_capture("{\"providersx.accounts.strategy\":\"bad\"}", buf,
                                   sizeof(buf)) == 0);
    /* Flat key with matching prefix/length but strategy valid -> L421 false branch. */
    EXPECT(run_config_load_capture("{\"providers.cx.accounts.strategy\":\"failover\"}", buf,
                                   sizeof(buf)) == 0);

    config_free();
}

/* ---------- transport/http.c capture_sse_header ---------- */

static void test_capture_sse_header_edges(void)
{
    const char *response_text = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n"
                                "Retry-After: 0\r\n"
                                "Retry-After: nope\r\n"
                                "X-Codex-Rate-Limit-Reached-Type: header-capture\r\n"
                                "X-Custom-Quota: custom-value\r\n\r\n";
    const char *bad_names[] = {"bad\tname", "bad\nname", "bad\fname", "bad:name",
                               "bad\rname", "",          NULL};
    size_t n_bad = sizeof(bad_names) / sizeof(bad_names[0]) - 1;
    struct loopback server = {
        .response = response_text,
        .n_requests = (int)(n_bad + 2),
    };
    int port = loopback_start(&server);
    EXPECT(port > 0);
    if (port <= 0)
        return;

    char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/sse", port);
    struct http_response response = {0};

    /* Retry-After: 0 and unparseable both yield delay_ms == 0 -> L257 `delay_ms > 0` false. */
    int rc = http_sse_post(url, NULL, "{}", 2, 2, NULL, NULL, NULL, NULL, &response);
    EXPECT(rc == 0);
    EXPECT(response.status == 200);
    EXPECT(response.retry_after_ms == 0);
    EXPECT_STR_EQ(response.rate_limit_reached_type, "header-capture");
    EXPECT_STR_EQ(response.custom_quota_marker, ""); /* quota_marker_header NULL */
    free(response.error_body);

    /* Positive custom marker capture with valid quota_marker_header. */
    rc = http_sse_post_ex(url, NULL, "{}", 2, 2, NULL, NULL, NULL, NULL, "x-custom-quota",
                          &response);
    EXPECT(rc == 0);
    EXPECT(response.status == 200);
    EXPECT_STR_EQ(response.custom_quota_marker, "custom-value");
    free(response.error_body);

    /* Invalid quota_marker_header names rejected by marker_header_name_valid (control chars
     * tab/formfeed < 32 and '\n' and '\r' branches at L241). */
    for (size_t i = 0; bad_names[i]; i++) {
        rc = http_sse_post_ex(url, NULL, "{}", 2, 2, NULL, NULL, NULL, NULL, bad_names[i],
                              &response);
        EXPECT(rc == 0);
        EXPECT(response.status == 200);
        EXPECT_STR_EQ(response.custom_quota_marker, "");
        free(response.error_body);
    }

    loopback_stop(&server);

    /* Separate response with positive Retry-After so L257 `delay_ms > 0` true side runs. */
    struct loopback server2 = {
        .response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n"
                    "Retry-After: 3\r\n\r\n",
    };
    port = loopback_start(&server2);
    EXPECT(port > 0);
    if (port <= 0)
        return;
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/sse", port);
    rc = http_sse_post(url, NULL, "{}", 2, 2, NULL, NULL, NULL, NULL, &response);
    EXPECT(rc == 0);
    EXPECT(response.retry_after_ms == 3000);
    free(response.error_body);
    loopback_stop(&server2);
}

int main(void)
{
    test_pool_key_decode_edges();
    test_pool_target_resolve_edges();
    test_pool_json_and_headers_edges();
    test_pool_classifier_edges();
    test_pool_state_edges();

    test_codex_pool_from_entry_edges();
    test_codex_pool_index_edges();
    test_codex_strategy_edges();
    test_codex_parse_command_edges();
    test_codex_resolve_target_edges();
    test_codex_entry_find_edges();
    test_codex_entry_migrate_edges();
    test_codex_entry_upsert_edges();
    test_codex_entry_remove_and_set_active_edges();

    test_cred_store_path_and_lock_failures();
    test_cred_store_corrupt_and_serialize_failures();
    test_cred_store_update_edges();

    test_config_strategy_validator_edges();
    test_capture_sse_header_edges();

    T_REPORT();
}
