/* SPDX-License-Identifier: MIT */
#include <jansson.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "xalloc.h"
#include "providers/account_pool.h"
#include "providers/codex_accounts.h"
#include "transport/http.h"

static void test_key_encode_decode_and_codex_parity(void)
{
    char *k = pool_key_encode("alice@example.com", "W1");
    char *codex_k = codex_account_pool_key("alice@example.com", "W1");
    EXPECT_STR_EQ(k, "17:alice@example.com|W1");
    EXPECT_STR_EQ(codex_k, "17:alice@example.com|W1");
    if (k && codex_k)
        EXPECT(strcmp(k, codex_k) == 0);
    free(k);
    free(codex_k);

    char *bare1 = pool_key_encode(NULL, "W1");
    char *bare2 = pool_key_encode("", "W1");
    char *utf8 = pool_key_encode("é", "W1");
    char *pipe_acct = pool_key_encode("a", "b|c");
    char *null_a1 = pool_key_encode("x", NULL);
    char *null_a2 = pool_key_encode("x", "");
    EXPECT_STR_EQ(bare1, "W1");
    EXPECT_STR_EQ(bare2, "W1");
    EXPECT_STR_EQ(utf8, "2:é|W1");
    EXPECT_STR_EQ(pipe_acct, "1:a|b|c");
    EXPECT(null_a1 == NULL);
    EXPECT(null_a2 == NULL);
    free(bare1);
    free(bare2);
    free(utf8);
    free(pipe_acct);
    free(null_a1);
    free(null_a2);

    /* Round-trip matrix, cross-checked with codex_account_pool_key_parse. */
    static const struct {
        const char *email;
        const char *account_id;
    } pairs[] = {
        {"alice@example.com", "W1"}, {"é", "W1"},        {"a", "b|c"},
        {NULL, "raw-acct-1"},        {"", "acct:colon"},
    };
    for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
        char *enc = pool_key_encode(pairs[i].email, pairs[i].account_id);
        char *email = NULL;
        char *aid = NULL;
        EXPECT(enc != NULL);
        if (!enc)
            continue;
        int rc = pool_key_decode(enc, &email, &aid);
        EXPECT(rc == (pairs[i].email && *pairs[i].email ? 0 : 1));
        if (pairs[i].email && *pairs[i].email)
            EXPECT_STR_EQ(email, pairs[i].email);
        else
            EXPECT(email == NULL);
        EXPECT_STR_EQ(aid, pairs[i].account_id);
        free(email);
        free(aid);

        char *cx_email = NULL;
        char *cx_aid = NULL;
        int cx_rc = codex_account_pool_key_parse(enc, &cx_email, &cx_aid);
        EXPECT(cx_rc == rc);
        EXPECT_STR_EQ(cx_aid, pairs[i].account_id);
        free(cx_email);
        free(cx_aid);
        free(enc);
    }

    /* Bare passthrough: non-digit first byte, or digits not followed by ':'. */
    char *email = NULL;
    char *aid = NULL;
    EXPECT(pool_key_decode("W1", &email, &aid) == 1);
    EXPECT(email == NULL);
    EXPECT_STR_EQ(aid, "W1");
    free(aid);
    aid = NULL;
    EXPECT(pool_key_decode("12abc", &email, &aid) == 1);
    EXPECT(email == NULL);
    EXPECT_STR_EQ(aid, "12abc");
    free(aid);

    static const char *const malformed[] = {
        NULL,
        "",
        "01:ab|x",                   /* leading zero multi-digit prefix */
        "0:x|y",                     /* zero-length email */
        "5:alice|",                  /* empty account part */
        "5:alice",                   /* missing '|' */
        "5:ab|cd",                   /* truncated email */
        "3:abcd|x",                  /* email[len] != '|' */
        "999999999999999999999:a|b", /* size overflow */
    };
    for (size_t i = 0; i < sizeof(malformed) / sizeof(malformed[0]); i++) {
        email = (char *)0x1;
        aid = (char *)0x1;
        EXPECT(pool_key_decode(malformed[i], &email, &aid) == -1);
        EXPECT(email == NULL);
        EXPECT(aid == NULL);
        free(email);
        free(aid);
    }
}

static void test_pool_key_decode_size_max_len_rejected(void)
{
    char key[128];
    snprintf(key, sizeof(key), "%zu:x|y", (size_t)SIZE_MAX);
    char *email = (char *)0x1;
    char *aid = (char *)0x1;
    EXPECT(pool_key_decode(key, &email, &aid) == -1);
    EXPECT(email == NULL);
    EXPECT(aid == NULL);
    free(email);
    free(aid);

    char *enc = pool_key_encode("alice@example.com", "W1");
    char *e = NULL, *a = NULL;
    EXPECT(pool_key_decode(enc, &e, &a) == 0);
    EXPECT_STR_EQ(e, "alice@example.com");
    EXPECT_STR_EQ(a, "W1");
    free(e);
    free(a);
    free(enc);
}
/* ---------- target resolution fixtures ---------- */

struct target_row {
    const char *key;
    const char *label;
    const char *id;
    int enabled;
};

struct target_ctx {
    const struct target_row *rows;
    size_t count;
};

static char *tr_key_of(void *ctx, size_t index)
{
    struct target_ctx *c = ctx;
    if (!c || index >= c->count)
        return NULL;
    return xstrdup(c->rows[index].key);
}

static const char *tr_label_of(void *ctx, size_t index)
{
    struct target_ctx *c = ctx;
    if (!c || index >= c->count)
        return NULL;
    return c->rows[index].label;
}

static const char *tr_id_of(void *ctx, size_t index)
{
    struct target_ctx *c = ctx;
    if (!c || index >= c->count)
        return NULL;
    return c->rows[index].id;
}

static int tr_is_enabled(void *ctx, size_t index)
{
    struct target_ctx *c = ctx;
    if (!c || index >= c->count)
        return 0;
    return c->rows[index].enabled;
}

static int matches_contain(const struct pool_target_result *r, size_t index)
{
    for (size_t i = 0; i < r->nmatches; i++)
        if (r->matches && r->matches[i] == index)
            return 1;
    return 0;
}

static void test_target_resolution_precedence_and_ambiguity(void)
{
    static const struct target_row rows[] = {
        {"13:alice@example.com|W1", "alice@example.com", "W1", 1},
        {"13:alice@example.com|W2", "alice@example.com", "W2", 1},
        {"12:bob@example.com|W3", "bob@example.com", "shared-acct", 1},
        {"14:carol@example.com|W4", "carol@example.com", "shared-acct", 1},
        /* Label of row 4 equals the exact canonical key of row 0. */
        {"17:carol@example.com|W1", "13:alice@example.com|W1", "W4b", 1},
        {"disabled-key", "ghost@example.com", "GHOST1", 0},
    };
    struct target_ctx ctx = {.rows = rows, .count = sizeof(rows) / sizeof(rows[0])};
    struct pool_target_source src = {
        .count = ctx.count,
        .ctx = &ctx,
        .key_of = tr_key_of,
        .label_of = tr_label_of,
        .id_of = tr_id_of,
        .is_enabled = tr_is_enabled,
    };

    /* Exact pool key beats another row's label that equals that key string. */
    struct pool_target_result r;
    EXPECT(pool_target_resolve(&src, "13:alice@example.com|W1", &r) == POOL_TARGET_OK);
    EXPECT(r.index == 0);
    EXPECT(r.nmatches == 1);
    EXPECT(r.target_enabled == 1);
    pool_target_result_free(&r);

    /* Exact key on row 4 wins over everything. */
    EXPECT(pool_target_resolve(&src, "17:carol@example.com|W1", &r) == POOL_TARGET_OK);
    EXPECT(r.index == 4);
    pool_target_result_free(&r);

    /* Unique label. */
    EXPECT(pool_target_resolve(&src, "bob@example.com", &r) == POOL_TARGET_OK);
    EXPECT(r.index == 2);
    EXPECT(r.nmatches == 1);
    pool_target_result_free(&r);

    /* Ambiguous label across two accounts: never first-match. */
    EXPECT(pool_target_resolve(&src, "alice@example.com", &r) == POOL_TARGET_AMBIGUOUS);
    EXPECT(r.nmatches == 2);
    EXPECT(matches_contain(&r, 0) && matches_contain(&r, 1));
    EXPECT(r.index == (r.nmatches ? r.matches[0] : SIZE_MAX));
    pool_target_result_free(&r);

    /* Ambiguous raw account_id shared by different emails/workspaces: both candidates returned. */
    EXPECT(pool_target_resolve(&src, "shared-acct", &r) == POOL_TARGET_AMBIGUOUS);
    EXPECT(r.nmatches == 2);
    EXPECT(matches_contain(&r, 2) && matches_contain(&r, 3));
    pool_target_result_free(&r);

    /* Unique raw id. */
    EXPECT(pool_target_resolve(&src, "W2", &r) == POOL_TARGET_OK);
    EXPECT(r.index == 1);
    EXPECT(r.target_enabled == 1);
    pool_target_result_free(&r);

    /* Disabled (needs_relogin) member found for remove with target_enabled == 0 for pin. */
    EXPECT(pool_target_resolve(&src, "ghost@example.com", &r) == POOL_TARGET_OK);
    EXPECT(r.index == 5);
    EXPECT(r.target_enabled == 0);
    pool_target_result_free(&r);
    EXPECT(pool_target_resolve(&src, "GHOST1", &r) == POOL_TARGET_OK);
    EXPECT(r.index == 5);
    EXPECT(r.target_enabled == 0);
    pool_target_result_free(&r);

    /* Unknown, empty, NULL targets, and NULL source. */
    EXPECT(pool_target_resolve(&src, "missing-target", &r) == POOL_TARGET_NOT_FOUND);
    EXPECT(r.index == SIZE_MAX);
    EXPECT(r.nmatches == 0);
    EXPECT(r.matches == NULL);
    EXPECT(r.target_enabled == 0);
    pool_target_result_free(&r);

    EXPECT(pool_target_resolve(&src, "", &r) == POOL_TARGET_NOT_FOUND);
    EXPECT(r.index == SIZE_MAX);
    pool_target_result_free(&r);
    EXPECT(pool_target_resolve(&src, NULL, &r) == POOL_TARGET_NOT_FOUND);
    pool_target_result_free(&r);
    EXPECT(pool_target_resolve(NULL, "bob@example.com", &r) == POOL_TARGET_NOT_FOUND);
    pool_target_result_free(&r);
    struct pool_target_result zeroed = {0};
    pool_target_result_free(&zeroed);

    /* Label precedence over raw id: unique label beats another row's id of the same string. */
    static const struct target_row label_first_rows[] = {
        {"k0", "shared-label", "id-a", 1},
        {"k1", "lbl-b", "shared-label", 1},
    };
    struct target_ctx lctx = {.rows = label_first_rows, .count = 2};
    struct pool_target_source lsrc = {
        .count = 2,
        .ctx = &lctx,
        .key_of = tr_key_of,
        .label_of = tr_label_of,
        .id_of = tr_id_of,
        .is_enabled = tr_is_enabled,
    };
    EXPECT(pool_target_resolve(&lsrc, "shared-label", &r) == POOL_TARGET_OK);
    EXPECT(r.index == 0);
    pool_target_result_free(&r);

    /* NULL is_enabled callback treated as enabled. */
    struct pool_target_source no_en_src = lsrc;
    no_en_src.is_enabled = NULL;
    EXPECT(pool_target_resolve(&no_en_src, "id-a", &r) == POOL_TARGET_OK);
    EXPECT(r.target_enabled == 1);
    pool_target_result_free(&r);
}

static void test_json_helpers_and_capability_headers(void)
{
    json_t *obj = json_pack("{s:s,s:s,s:s,s:s}", "account_id", "acct-1", "id", "fallback-id",
                            "email", "mail@example.com", "note", "keep");
    EXPECT(obj != NULL);
    if (!obj)
        return;
    EXPECT_STR_EQ(pool_account_id_json(obj), "acct-1");
    char *email = pool_account_email_json(obj);
    char *label = pool_account_label_json(obj);
    EXPECT_STR_EQ(email, "mail@example.com");
    EXPECT_STR_EQ(label, "mail@example.com");
    free(email);
    free(label);
    EXPECT(pool_account_is_enabled_json(obj) != 0);

    json_object_set_new(obj, "needs_relogin", json_true());
    EXPECT(!pool_account_is_enabled_json(obj));
    json_object_del(obj, "needs_relogin");
    json_object_set_new(obj, "disabled", json_true());
    EXPECT(!pool_account_is_enabled_json(obj));
    json_object_del(obj, "disabled");

    json_object_del(obj, "email");
    json_object_del(obj, "account_id");
    EXPECT_STR_EQ(pool_account_id_json(obj), "fallback-id");
    EXPECT(pool_account_email_json(obj) == NULL);
    label = pool_account_label_json(obj);
    EXPECT_STR_EQ(label, "fallback-id");
    free(label);

    json_t *empty = json_object();
    EXPECT(json_object_get(empty, "email") == NULL);
    EXPECT(pool_account_id_json(empty) == NULL);
    EXPECT(pool_account_label_json(empty) == NULL);
    json_decref(empty);
    json_decref(obj);

    char **hdrs = pool_headers_for_token("tok123", "acct-9", POOL_AUTH_BEARER);
    EXPECT(hdrs != NULL);
    if (hdrs) {
        EXPECT_STR_EQ(hdrs[0], "Authorization: Bearer tok123");
        EXPECT_STR_EQ(hdrs[1], "chatgpt-account-id: acct-9");
        EXPECT(hdrs[2] == NULL);
    }
    string_array_free(hdrs);

    hdrs = pool_headers_for_token("tok123", NULL, POOL_AUTH_BEARER);
    EXPECT(hdrs != NULL);
    if (hdrs) {
        EXPECT_STR_EQ(hdrs[0], "Authorization: Bearer tok123");
        EXPECT(hdrs[1] == NULL);
    }
    string_array_free(hdrs);

    hdrs = pool_headers_for_token("tok123", "acct-9", POOL_AUTH_X_API_KEY);
    EXPECT(hdrs != NULL);
    if (hdrs) {
        EXPECT_STR_EQ(hdrs[0], "x-api-key: tok123");
        EXPECT(hdrs[1] == NULL);
    }
    string_array_free(hdrs);
}

static void test_capability_flags_contract_and_classifier_profiles(void)
{
    /* Capability flags are distinct bits so callers branch on bitmask, never route names. */
    EXPECT((POOL_CAP_STORE & POOL_CAP_ENV) == 0);
    EXPECT((POOL_CAP_LOGIN & POOL_CAP_REMOVE) == 0);
    EXPECT((POOL_CAP_REVOKE & POOL_CAP_QUOTA_FAILOVER) == 0);
    unsigned all = POOL_CAP_STORE | POOL_CAP_ENV | POOL_CAP_LOGIN | POOL_CAP_REMOVE |
                   POOL_CAP_REVOKE | POOL_CAP_QUOTA_FAILOVER;
    EXPECT((all & POOL_CAP_STORE) != 0 && (all & POOL_CAP_QUOTA_FAILOVER) != 0);

    /* Fail-closed lookup: only exact registered profile name resolves. */
    const struct pool_classifier_profile *codex = pool_classifier_find("codex-workspace-usage");
    EXPECT(codex != NULL);
    EXPECT(pool_classifier_find(NULL) == NULL);
    EXPECT(pool_classifier_find("") == NULL);
    EXPECT(pool_classifier_find("unknown-vendor") == NULL);
    EXPECT(pool_classifier_find("CODEX-WORKSPACE-USAGE") == NULL);
    if (!codex)
        return;
    EXPECT_STR_EQ(codex->name, "codex-workspace-usage");
    EXPECT(codex->http_status == 429);
    EXPECT(codex->require_not_midstream == 1);
    EXPECT(codex->require_header_match == 1);
    EXPECT(codex->nheaders == 2);
    if (codex->headers) {
        EXPECT_STR_EQ(codex->headers[0].header, "x-codex-rate-limit-reached-type");
        EXPECT_STR_EQ(codex->headers[0].value, "workspace_owner_usage_limit_reached");
        EXPECT_STR_EQ(codex->headers[1].value, "workspace_member_usage_limit_reached");
    }

    struct http_quota_evidence ev = {
        .status = 429,
        .died_midstream = 0,
        .rate_limit_marker = "workspace_owner_usage_limit_reached",
        .error_body = NULL,
    };
    EXPECT(pool_classifier_match(codex, "x-codex-rate-limit-reached-type", &ev) == 1);
    EXPECT(pool_classifier_match(NULL, "x-codex-rate-limit-reached-type", &ev) == 0);
    EXPECT(pool_classifier_match(codex, "x-codex-rate-limit-reached-type", NULL) == 0);
    EXPECT(pool_classifier_match(codex, NULL, &ev) == 0);
    EXPECT(pool_classifier_match(codex, "x-other-header", &ev) == 0);

    /* Second allowed marker value matches; case/substring/wildcard/suffix do not. */
    ev.rate_limit_marker = "workspace_member_usage_limit_reached";
    EXPECT(pool_classifier_match(codex, "x-codex-rate-limit-reached-type", &ev) == 1);
    static const char *const bad_values[] = {
        "Workspace_Owner_Usage_Limit_Reached",
        "workspace_owner_usage_limit",
        "workspace_*",
        "workspace_owner_usage_limit_reached_extra",
    };
    for (size_t i = 0; i < sizeof(bad_values) / sizeof(bad_values[0]); i++) {
        ev.rate_limit_marker = bad_values[i];
        EXPECT(pool_classifier_match(codex, "x-codex-rate-limit-reached-type", &ev) == 0);
    }

    ev.rate_limit_marker = "workspace_owner_usage_limit_reached";
    ev.status = 401;
    EXPECT(pool_classifier_match(codex, "x-codex-rate-limit-reached-type", &ev) == 0);
    ev.status = 500;
    EXPECT(pool_classifier_match(codex, "x-codex-rate-limit-reached-type", &ev) == 0);
    ev.status = 429;
    ev.died_midstream = 1;
    EXPECT(pool_classifier_match(codex, "x-codex-rate-limit-reached-type", &ev) == 0);

    /* require_header_match=1: body error.code NEVER qualifies. */
    ev.rate_limit_marker = NULL;
    ev.died_midstream = 0;
    ev.error_body = "{\"error\":{\"code\":\"insufficient_quota\"}}";
    EXPECT(pool_classifier_match(codex, "x-codex-rate-limit-reached-type", &ev) == 0);

    /* Custom typed allow-list profile (like an opt-in custom route): exact error.code only. */
    static const char *const codes[] = {"insufficient_quota", "billing_hard_limit", NULL};
    static const struct pool_header_marker hdr_markers[] = {
        {"x-quota-header", "Limit-Reached"},
    };
    struct pool_classifier_profile custom = {
        .name = "custom-profile",
        .http_status = 429,
        .require_not_midstream = 1,
        .headers = hdr_markers,
        .nheaders = 1,
        .error_codes = codes,
        .require_header_match = 0,
    };
    EXPECT(pool_classifier_match(&custom, "x-quota-header", &ev) == 1);
    ev.error_body = "{\"error\":{\"code\":\"billing_hard_limit\"}}";
    EXPECT(pool_classifier_match(&custom, NULL, &ev) == 1);
    static const char *const non_matching_bodies[] = {
        "{\"error\":{\"code\":\"INSUFFICIENT_QUOTA\"}}",
        "{\"error\":{\"code\":\"insufficient\"}}",
        "{\"error\":{\"code\":\"insufficient_quota_extra\"}}",
        "{\"error\":{\"type\":\"insufficient_quota\"}}",
        "not json",
        "{}",
        NULL,
    };
    for (size_t i = 0; i < sizeof(non_matching_bodies) / sizeof(non_matching_bodies[0]); i++) {
        ev.error_body = non_matching_bodies[i];
        EXPECT(pool_classifier_match(&custom, NULL, &ev) == 0);
    }

    /* Custom header pair exact case: 'Limit-Reached' matches, lower-case does not. */
    ev.rate_limit_marker = "limit-reached";
    EXPECT(pool_classifier_match(&custom, "x-quota-header", &ev) == 0);
    ev.rate_limit_marker = "Limit-Reached";
    EXPECT(pool_classifier_match(&custom, "x-quota-header", &ev) == 1);

    /* Any-status profile with midstream allowed. */
    custom.http_status = 0;
    custom.require_not_midstream = 0;
    ev.status = 503;
    ev.died_midstream = 1;
    ev.error_body = "{\"error\":{\"code\":\"insufficient_quota\"}}";
    EXPECT(pool_classifier_match(&custom, NULL, &ev) == 1);
}

/* ---------- selection / rotation state fixtures ---------- */

struct sel_ctx {
    size_t count;
    int enabled[4];
    int quota_exhausted[4];
    size_t def_index;
};

static size_t sel_count(void *ctx)
{
    return ((struct sel_ctx *)ctx)->count;
}

static int sel_usable(void *ctx, size_t index)
{
    struct sel_ctx *c = ctx;
    return index < c->count && c->enabled[index] && !c->quota_exhausted[index];
}

static void sel_mark_quota_exhausted(void *ctx, size_t index)
{
    struct sel_ctx *c = ctx;
    if (index < c->count)
        c->quota_exhausted[index] = 1;
}

static size_t sel_default_index(void *ctx)
{
    return ((struct sel_ctx *)ctx)->def_index;
}

static char *sel_key_at(void *ctx, size_t index)
{
    static const char *const keys[] = {"k0", "k1", "k2", "k3"};
    struct sel_ctx *c = ctx;
    if (index >= c->count || index >= 4)
        return NULL;
    return xstrdup(keys[index]);
}

static const char *sel_label_at(void *ctx, size_t index)
{
    static const char *const labels[] = {"alice", "bob", "carol", "dave"};
    (void)ctx;
    if (index >= 4)
        return NULL;
    return labels[index];
}

static struct pool_hooks make_hooks(struct sel_ctx *ctx)
{
    struct pool_hooks hooks = {
        .ctx = ctx,
        .count = sel_count,
        .is_usable = sel_usable,
        .mark_quota_exhausted = sel_mark_quota_exhausted,
        .default_index = sel_default_index,
        .key_at = sel_key_at,
        .label_at = sel_label_at,
    };
    return hooks;
}

static void test_selection_rotation_and_non_codex_notices(void)
{
    struct sel_ctx ctx = {.count = 3, .enabled = {1, 1, 1}, .def_index = SIZE_MAX};
    struct pool_hooks hooks = make_hooks(&ctx);

    /* Cyclic next usable + exclusions + boundary guards. */
    EXPECT(pool_next_usable(&hooks, 0) == 1);
    EXPECT(pool_next_usable(&hooks, 2) == 0);
    EXPECT(pool_next_usable_ex(&hooks, 0, 1) == 2);
    EXPECT(pool_next_usable_ex(&hooks, 0, SIZE_MAX) == 1);
    EXPECT(pool_next_usable(&hooks, 3) == SIZE_MAX); /* from >= count */
    ctx.count = 1;
    EXPECT(pool_next_usable(&hooks, 0) == SIZE_MAX); /* count < 2 */
    ctx.count = 0;
    EXPECT(pool_next_usable(&hooks, 0) == SIZE_MAX);
    EXPECT(pool_first_usable_from(&hooks, 0) == SIZE_MAX);

    /* pool_first_usable_from includes start and wraps; skips disabled & quota_exhausted. */
    ctx.count = 3;
    ctx.enabled[1] = 0;         /* disabled (e.g. needs_relogin) */
    ctx.quota_exhausted[2] = 1; /* quota exhausted */
    EXPECT(pool_first_usable_from(&hooks, 1) == 0);
    ctx.enabled[0] = 0;
    EXPECT(pool_first_usable_from(&hooks, 0) == SIZE_MAX);
    EXPECT(pool_next_usable(&hooks, 0) == SIZE_MAX);

    /* Restore 3 usable members. */
    memset(ctx.enabled, 1, sizeof(ctx.enabled));
    memset(ctx.quota_exhausted, 0, sizeof(ctx.quota_exhausted));

    struct pool_state st;
    pool_state_init(&st, "acme");
    EXPECT_STR_EQ(st.route_label, "acme");
    EXPECT(st.current == SIZE_MAX);
    EXPECT(st.rr_hold_once == 1);
    EXPECT(st.pin_explicit == 0);

    /* Hard pin bind vs non-explicit unpin (preferred resume). */
    pool_state_bind(&st, "k0", 0, 1);
    EXPECT_STR_EQ(st.pin_key, "k0");
    EXPECT(st.current == 0);
    EXPECT(st.pin_explicit == 1);
    pool_state_unpin(&st, &hooks, "fallback-k", 1);
    EXPECT(st.pin_explicit == 0);
    EXPECT_STR_EQ(st.pin_key, "k0"); /* rebound from key_at(current=0), not fallback */
    EXPECT(st.rr_hold_once == 1);
    st.current = 99; /* out of range -> auth_key_fallback */
    pool_state_unpin(&st, &hooks, "fallback-k", 0);
    EXPECT_STR_EQ(st.pin_key, "fallback-k");
    EXPECT(st.rr_hold_once == 0);
    pool_state_free(&st);

    /* Round-robin hold-once then advance, leaving st->current to caller's adopt step. */
    pool_state_init(&st, "acme");
    st.current = 1;
    st.rr_hold_once = 1;
    EXPECT(pool_rr_turn_step(&st, &hooks) == 1); /* held current once */
    EXPECT(st.rr_hold_once == 0);
    EXPECT(st.current == 1); /* unchanged until caller adopts */
    EXPECT(pool_rr_turn_step(&st, &hooks) == 2);
    EXPECT(st.current == 1);
    st.current = 2;                              /* caller adopted */
    EXPECT(pool_rr_turn_step(&st, &hooks) == 0); /* wraps past exhausted/disabled */

    /* Empty pool rr step. */
    ctx.count = 0;
    EXPECT(pool_rr_turn_step(&st, &hooks) == SIZE_MAX);
    ctx.count = 3;
    pool_state_free(&st);

    /* Bounded quota failover on generic route label: marks exhausted, switches, notifies once. */
    pool_state_init(&st, "acme");
    pool_state_bind(&st, "k0", 0, 1); /* hard pin binding preserved by engine primitive */
    EXPECT(pool_quota_failover_step(&st, &hooks, 0) == 1);
    EXPECT(ctx.quota_exhausted[0] == 1);
    EXPECT(st.pool_exhausted == 0);
    EXPECT(st.current == 0);         /* caller adopts */
    EXPECT_STR_EQ(st.pin_key, "k0"); /* failover never rewrites pin_key */

    char *notice = pool_state_take_notice(&st);
    EXPECT(notice != NULL);
    if (notice) {
        EXPECT_STR_EQ(notice, "acme: switched to account bob");
        EXPECT(strstr(notice, "codex") == NULL);
        free(notice);
    }
    char *none = pool_state_take_notice(&st);
    EXPECT(none == NULL);
    free(none);

    /* Next steps visit each member at most once per pass, then stop in pool_exhausted state. */
    st.current = 1; /* caller adopts */
    EXPECT(pool_quota_failover_step(&st, &hooks, 1) == 2);
    st.current = 2;
    notice = pool_state_take_notice(&st);
    EXPECT_STR_EQ(notice, "acme: switched to account carol");
    EXPECT(notice && strstr(notice, "codex") == NULL);
    free(notice);

    EXPECT(pool_quota_failover_step(&st, &hooks, 2) == SIZE_MAX);
    EXPECT(st.pool_exhausted == 1);
    EXPECT(ctx.quota_exhausted[2] == 1);
    EXPECT(st.pin_key != NULL && strcmp(st.pin_key, "k0") == 0);
    EXPECT(pool_state_take_notice(&st) == NULL); /* no further switch notice on exhaustion */

    /* Notice FIFO ordering + NULL push ignored + recovery on fresh bind. */
    pool_state_push_notice(&st, NULL);
    pool_state_push_notice(&st, xstrdup("first"));
    pool_state_queue_switch_notice(&st, "bob");
    char *n1 = pool_state_take_notice(&st);
    char *n2 = pool_state_take_notice(&st);
    EXPECT_STR_EQ(n1, "first");
    EXPECT_STR_EQ(n2, "acme: switched to account bob");
    free(n1);
    free(n2);
    EXPECT(pool_state_take_notice(&st) == NULL);

    memset(ctx.quota_exhausted, 0, sizeof(ctx.quota_exhausted));
    pool_state_bind(&st, "k2", 2, 0);
    EXPECT(st.pool_exhausted == 0);
    EXPECT(st.pin_explicit == 0);
    EXPECT(st.pin_key != NULL && strcmp(st.pin_key, "k2") == 0);
    pool_state_free(&st);
}

/* ---------- Wave B quota allow-list and named profile ---------- */

static void test_pool_allowlist_quota_match_header_rule(void)
{
    static const struct pool_header_marker markers[] = {
        {"Quota-Exhausted", "Quota-Exhausted"},
        {"x-second-quota", "Second-Marker"},
    };
    struct http_quota_evidence ev = {
        .status = 429,
        .died_midstream = 0,
        .rate_limit_marker = "Quota-Exhausted",
        .error_body = NULL,
    };

    /* Header name is case-insensitive against marker_header and markers[i].header. */
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 2, NULL, &ev) == 1);
    EXPECT(pool_allowlist_quota_match("QUOTA-EXHAUSTED", markers, 2, NULL, &ev) == 1);
    EXPECT(pool_allowlist_quota_match("quota-exhausted", markers, 2, NULL, &ev) == 1);

    /* Marker value comparison is exact case-sensitive bytes, not prefix or trimmed. */
    static const char *const bad_markers[] = {
        "quota-exhausted", "QUOTA-EXHAUSTED", "Quota-Exhausted ", "Quota-Exhausted-extra", "Quota-",
    };
    for (size_t i = 0; i < sizeof(bad_markers) / sizeof(bad_markers[0]); i++) {
        ev.rate_limit_marker = bad_markers[i];
        EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 2, NULL, &ev) == 0);
    }

    /* Second marker entry is reached, and marker_header selects which entry may match. */
    ev.rate_limit_marker = "Second-Marker";
    EXPECT(pool_allowlist_quota_match("X-SECOND-QUOTA", markers, 2, NULL, &ev) == 1);
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 2, NULL, &ev) == 0);
    EXPECT(pool_allowlist_quota_match("x-other-header", markers, 2, NULL, &ev) == 0);

    ev.rate_limit_marker = "Quota-Exhausted";
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 1, NULL, &ev) == 1);
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 0, NULL, &ev) == 0);

    static const long non_429_statuses[] = {200, 401, 403, 500};
    for (size_t i = 0; i < sizeof(non_429_statuses) / sizeof(non_429_statuses[0]); i++) {
        ev.status = non_429_statuses[i];
        EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 2, NULL, &ev) == 0);
    }

    ev.status = 429;
    ev.died_midstream = 1;
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 2, NULL, &ev) == 0);

    ev.died_midstream = 0;
    ev.rate_limit_marker = NULL;
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 2, NULL, &ev) == 0);
    ev.rate_limit_marker = "";
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 2, NULL, &ev) == 0);

    ev.rate_limit_marker = "Quota-Exhausted";
    EXPECT(pool_allowlist_quota_match(NULL, markers, 2, NULL, &ev) == 0);
}

static void test_pool_allowlist_quota_match_error_codes_rule(void)
{
    static const char *const codes[] = {"insufficient_quota", "billing_hard_limit", NULL};
    struct http_quota_evidence ev = {
        .status = 429,
        .died_midstream = 0,
        .rate_limit_marker = NULL,
        .error_body = "{\"error\":{\"code\":\"insufficient_quota\",\"message\":\"x\"}}",
    };

    EXPECT(pool_allowlist_quota_match(NULL, NULL, 0, codes, &ev) == 1);
    ev.error_body = "{\"error\":{\"code\":\"billing_hard_limit\"}}";
    EXPECT(pool_allowlist_quota_match(NULL, NULL, 0, codes, &ev) == 1);

    static const char *const bad_bodies[] = {
        "{bad",
        "{\"error\":",
        "{\"error\":{\"code\":42}}",
        "{\"error\":{\"code\":null}}",
        "{\"error\":{\"code\":{\"nested\":1}}}",
        "{\"error\":{\"code\":[\"insufficient_quota\"]}}",
        "{\"error\":{\"code\":true}}",
        "{}",
        "[]",
        "{\"error\":123}",
        "{\"error\":{\"code\":\"Insufficient_Quota\"}}",
        "{\"error\":{\"code\":\"insufficient_quota_extra\"}}",
        "",
        "null",
        NULL,
    };
    /* Repeat malformed bodies to exercise jansson load/decref cleanup on every path. */
    for (int iter = 0; iter < 200; iter++) {
        for (size_t i = 0; i < sizeof(bad_bodies) / sizeof(bad_bodies[0]); i++) {
            ev.error_body = bad_bodies[i];
            EXPECT(pool_allowlist_quota_match(NULL, NULL, 0, codes, &ev) == 0);
        }
    }

    ev.error_body = "{\"error\":{\"code\":\"insufficient_quota\"}}";
    static const long non_429_statuses[] = {400, 401, 500};
    for (size_t i = 0; i < sizeof(non_429_statuses) / sizeof(non_429_statuses[0]); i++) {
        ev.status = non_429_statuses[i];
        EXPECT(pool_allowlist_quota_match(NULL, NULL, 0, codes, &ev) == 0);
    }

    ev.status = 429;
    ev.died_midstream = 1;
    EXPECT(pool_allowlist_quota_match(NULL, NULL, 0, codes, &ev) == 0);
}

static void test_pool_allowlist_quota_match_or_and_null_safety(void)
{
    static const struct pool_header_marker markers[] = {
        {"Quota-Exhausted", "Quota-Exhausted"},
    };
    static const char *const codes[] = {"insufficient_quota", "billing_hard_limit", NULL};
    struct http_quota_evidence ev = {
        .status = 429,
        .died_midstream = 0,
        .rate_limit_marker = "Quota-Exhausted",
        .error_body = "{\"error\":{\"code\":\"unrelated_code\"}}",
    };

    /* OR semantics: marker alone suffices even with a non-matching body. */
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 1, codes, &ev) == 1);

    /* OR semantics: body code alone suffices with NULL, unlisted, or wrong-header marker. */
    ev.error_body = "{\"error\":{\"code\":\"billing_hard_limit\"}}";
    ev.rate_limit_marker = NULL;
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 1, codes, &ev) == 1);
    ev.rate_limit_marker = "unlisted-marker";
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 1, codes, &ev) == 1);
    ev.rate_limit_marker = "Quota-Exhausted";
    EXPECT(pool_allowlist_quota_match("x-unrelated-header", markers, 1, codes, &ev) == 1);
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", NULL, 0, codes, &ev) == 1);
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 0, codes, &ev) == 1);

    /* Neither side matches -> 0. */
    ev.rate_limit_marker = "unlisted-marker";
    ev.error_body = "{\"error\":{\"code\":\"unlisted_code\"}}";
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 1, codes, &ev) == 0);

    /* NULL evidence and empty allow-lists never match. */
    ev.rate_limit_marker = "Quota-Exhausted";
    ev.error_body = "{\"error\":{\"code\":\"insufficient_quota\"}}";
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 1, codes, NULL) == 0);
    EXPECT(pool_allowlist_quota_match(NULL, NULL, 0, NULL, &ev) == 0);
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", NULL, 0, NULL, &ev) == 0);
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", markers, 0, NULL, &ev) == 0);
    ev.rate_limit_marker = NULL;
    ev.error_body = NULL;
    EXPECT(pool_allowlist_quota_match("Quota-Exhausted", NULL, 0, NULL, &ev) == 0);

    /* Empty string token in error_codes never matches malformed/absent codes or bodies. */
    static const char *const with_empty[] = {"", "insufficient_quota", NULL};
    static const char *const no_code_bodies[] = {
        "{bad", "", "{}", "{\"error\":{\"code\":null}}", NULL,
    };
    for (size_t i = 0; i < sizeof(no_code_bodies) / sizeof(no_code_bodies[0]); i++) {
        ev.error_body = no_code_bodies[i];
        EXPECT(pool_allowlist_quota_match(NULL, NULL, 0, with_empty, &ev) == 0);
    }
}

static void test_pool_classifier_codex_workspace_usage_profile(void)
{
    const struct pool_classifier_profile *profile = pool_classifier_find("codex-workspace-usage");
    EXPECT(profile != NULL);
    EXPECT(pool_classifier_find("not-a-profile") == NULL);
    EXPECT(pool_classifier_find(NULL) == NULL);
    if (!profile)
        return;

    struct http_quota_evidence ev = {
        .status = 429,
        .died_midstream = 0,
        .rate_limit_marker = "workspace_owner_usage_limit_reached",
        .error_body = NULL,
    };

    EXPECT(pool_classifier_match(profile, "x-codex-rate-limit-reached-type", &ev) == 1);
    ev.rate_limit_marker = "workspace_member_usage_limit_reached";
    EXPECT(pool_classifier_match(profile, "x-codex-rate-limit-reached-type", &ev) == 1);

    static const char *const rejected_markers[] = {
        "shared_workspace_credits",
        "rate_limit_reached",
        "",
        "Workspace_Owner_Usage_Limit_Reached",
    };
    for (size_t i = 0; i < sizeof(rejected_markers) / sizeof(rejected_markers[0]); i++) {
        ev.rate_limit_marker = rejected_markers[i];
        EXPECT(pool_classifier_match(profile, "x-codex-rate-limit-reached-type", &ev) == 0);
    }

    ev.rate_limit_marker = NULL;
    EXPECT(pool_classifier_match(profile, "x-codex-rate-limit-reached-type", &ev) == 0);

    ev.rate_limit_marker = "workspace_owner_usage_limit_reached";
    ev.status = 401;
    EXPECT(pool_classifier_match(profile, "x-codex-rate-limit-reached-type", &ev) == 0);
    ev.status = 500;
    EXPECT(pool_classifier_match(profile, "x-codex-rate-limit-reached-type", &ev) == 0);
    ev.status = 429;

    ev.died_midstream = 1;
    EXPECT(pool_classifier_match(profile, "x-codex-rate-limit-reached-type", &ev) == 0);
    ev.died_midstream = 0;

    EXPECT(pool_classifier_match(profile, "x-acme-quota", &ev) == 0);
    EXPECT(pool_classifier_match(profile, NULL, &ev) == 0);
    EXPECT(pool_classifier_match(NULL, "x-codex-rate-limit-reached-type", &ev) == 0);
    EXPECT(pool_classifier_match(profile, "x-codex-rate-limit-reached-type", NULL) == 0);

    /* pool_classifier_match compares header_name case-sensitively (strcmp in account_pool.c). */
    EXPECT(pool_classifier_match(profile, "X-CODEX-RATE-LIMIT-REACHED-TYPE", &ev) == 0);
}

static void test_pool_key_decode_size_max_len_rejected(void);

int main(void)
{
    test_key_encode_decode_and_codex_parity();
    test_pool_key_decode_size_max_len_rejected();
    test_target_resolution_precedence_and_ambiguity();
    test_json_helpers_and_capability_headers();
    test_capability_flags_contract_and_classifier_profiles();
    test_selection_rotation_and_non_codex_notices();
    test_pool_allowlist_quota_match_header_rule();
    test_pool_allowlist_quota_match_error_codes_rule();
    test_pool_allowlist_quota_match_or_and_null_safety();
    test_pool_classifier_codex_workspace_usage_profile();
    T_REPORT();
    return 0;
}
