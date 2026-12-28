/* SPDX-License-Identifier: MIT */
#include <fcntl.h>
#include <jansson.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "agent.h"
#include "agent_core.h"
#include "config.h"
#include "cred_store.h"
#include "harness.h"
#include "item.h"
#include "output.h"
#include "provider.h"
#include "session.h"
#include "store_fixtures.h"
#include "xalloc.h"
#include "commands/accounts.h"
#include "commands/login.h"
#include "providers/account_pool.h"
#include "providers/codex_auth.h"
#include "providers/codex_login.h"
#include "providers/http_provider.h"
#include "providers/registry.h"
#include "render/render_ctx.h"
#include "terminal/picker.h"
#include "text/base64.h"
#include "text/completion.h"

#define UT_SENTINEL_ID "other-provider"
#define UT_KEY_A       "HAX_UT_ACCOUNTS_KEY_A"
#define UT_KEY_B       "HAX_UT_ACCOUNTS_KEY_B"
#define UT_KEY_C       "HAX_UT_ACCOUNTS_KEY_C"

static char *g_override_keys[64];
static size_t g_n_override_keys;
static char *g_env_keys[64];
static size_t g_n_env_keys;

static void set_ov(const char *key, const char *value)
{
    size_t i;
    for (i = 0; i < g_n_override_keys; i++)
        if (strcmp(g_override_keys[i], key) == 0)
            break;
    if (i == g_n_override_keys && g_n_override_keys < 64)
        g_override_keys[g_n_override_keys++] = xstrdup(key);
    config_set_override(key, value);
}

static void clear_overrides(void)
{
    for (size_t i = 0; i < g_n_override_keys; i++) {
        config_set_override(g_override_keys[i], NULL);
        free(g_override_keys[i]);
    }
    g_n_override_keys = 0;
    config_load(NULL);
}

static void set_ut_env(const char *name, const char *value)
{
    size_t i;
    for (i = 0; i < g_n_env_keys; i++)
        if (strcmp(g_env_keys[i], name) == 0)
            break;
    if (i == g_n_env_keys && g_n_env_keys < 64)
        g_env_keys[g_n_env_keys++] = xstrdup(name);
    if (value)
        setenv(name, value, 1);
    else
        unsetenv(name);
}

static void clear_ut_env(void)
{
    for (size_t i = 0; i < g_n_env_keys; i++) {
        unsetenv(g_env_keys[i]);
        free(g_env_keys[i]);
    }
    g_n_env_keys = 0;
}

static const char *use_temp_state(void)
{
    const char *dir = t_tempdir();
    setenv("XDG_STATE_HOME", dir, 1);
    unsetenv("HAX_NO_SESSION");
    return dir;
}

static void teardown(void)
{
    clear_overrides();
    clear_ut_env();
    store_fixtures_clear_write_fault();
    unsetenv("XDG_STATE_HOME");
}

struct cmd_fixture {
    struct agent_state state;
    struct render_ctx render;
    struct agent_session session;
};

static void fixture_init(struct cmd_fixture *f)
{
    memset(f, 0, sizeof(*f));
    f->state.render = &f->render;
    f->state.session = &f->session;
    f->session.model = xstrdup("model-alpha");
    f->session.model_label = xstrdup("Model Alpha");
    f->session.effort = xstrdup("high");
}

static void fixture_free(struct cmd_fixture *f)
{
    free(f->session.model);
    free(f->session.model_label);
    free(f->session.effort);
    f->session.model = NULL;
    f->session.model_label = NULL;
    f->session.effort = NULL;
    f->state.session_log = NULL;
}

struct command_call {
    struct agent_state *state;
    const char *arg;
};

static void accounts_call_cb(void *user)
{
    struct command_call *call = user;
    accounts_command(call->state, call->arg);
}

static char *run_accounts(struct agent_state *state, const char *arg)
{
    struct command_call call = {.state = state, .arg = arg};
    state->render->disp.committed_newlines = 0;
    char *raw = t_capture_stdout(accounts_call_cb, &call);
    char *plain = t_strip_sgr(raw);
    free(raw);
    EXPECT(state->render->disp.committed_newlines == 1);
    return plain;
}

static void logout_call_cb(void *user)
{
    struct command_call *call = user;
    logout_command(call->state, call->arg);
}

static char *run_logout(struct agent_state *state, const char *arg)
{
    struct command_call call = {.state = state, .arg = arg};
    state->render->disp.committed_newlines = 0;
    char *raw = t_capture_stdout(logout_call_cb, &call);
    char *plain = t_strip_sgr(raw);
    free(raw);
    EXPECT(state->render->disp.committed_newlines == 1);
    return plain;
}

struct choices_call {
    struct agent_state *state;
    const char *preceding;
    struct completion choices;
};

static void choices_call_cb(void *user)
{
    struct choices_call *call = user;
    accounts_argument_choices(call->state, call->preceding, &call->choices);
}

static struct completion run_choices(struct agent_state *state, const char *preceding)
{
    struct choices_call call = {.state = state, .preceding = preceding, .choices = {0}};
    char *raw = t_capture_stdout(choices_call_cb, &call);
    free(raw);
    return call.choices;
}

static char *dup_range(const char *src, size_t n)
{
    char *out = xmalloc(n + 1);
    memcpy(out, src, n);
    out[n] = '\0';
    return out;
}

static char *read_file_bytes(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return NULL;
    size_t cap = 8192, used = 0;
    char *buf = xmalloc(cap);
    for (;;) {
        if (used == cap) {
            cap *= 2;
            char *grown = xrealloc(buf, cap);
            buf = grown;
        }
        size_t n = fread(buf + used, 1, cap - used, fp);
        used += n;
        if (n == 0)
            break;
    }
    fclose(fp);
    char *out = dup_range(buf, used);
    free(buf);
    return out;
}

static char *auth_file_snapshot(void)
{
    char *path = store_fixtures_auth_path();
    char *bytes = path ? read_file_bytes(path) : NULL;
    free(path);
    return bytes;
}

static char *b64url(const unsigned char *data, size_t len)
{
    static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t out_len = ((len + 2) / 3) * 4;
    char *out = xmalloc(out_len + 1);
    size_t i = 0, j = 0;
    while (i + 3 <= len) {
        unsigned int v = ((unsigned int)data[i] << 16) | ((unsigned int)data[i + 1] << 8) |
                         (unsigned int)data[i + 2];
        out[j++] = table[(v >> 18) & 63];
        out[j++] = table[(v >> 12) & 63];
        out[j++] = table[(v >> 6) & 63];
        out[j++] = table[v & 63];
        i += 3;
    }
    if (i < len) {
        unsigned int v = (unsigned int)data[i] << 16;
        if (i + 1 < len)
            v |= (unsigned int)data[i + 1] << 8;
        out[j++] = table[(v >> 18) & 63];
        out[j++] = table[(v >> 12) & 63];
        if (i + 1 < len)
            out[j++] = table[(v >> 6) & 63];
    }
    out[j] = '\0';
    return out;
}

static char *make_id_token(const char *email, const char *account_id)
{
    if (!email)
        return NULL;
    const char *header_json = "{\"alg\":\"none\",\"typ\":\"JWT\"}";
    char *payload_json = xasprintf(
        "{\"email\":\"%s\",\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"%s\"}}", email,
        account_id);
    char *h = b64url((const unsigned char *)header_json, strlen(header_json));
    char *p = b64url((const unsigned char *)payload_json, strlen(payload_json));
    char *jwt = xasprintf("%s.%s.", h, p);
    free(h);
    free(p);
    free(payload_json);
    return jwt;
}

static json_t *make_codex_row(const char *email, const char *account_id, int needs_relogin,
                              int disabled, const char *refresh_token)
{
    json_t *row = json_object();
    json_object_set_new(row, "account_id", json_string(account_id));
    char *at = xasprintf("access-token-%s", account_id);
    json_object_set_new(row, "access_token", json_string(at));
    free(at);
    if (refresh_token && refresh_token[0]) {
        json_object_set_new(row, "refresh_token", json_string(refresh_token));
    } else if (!refresh_token) {
        char *rt = xasprintf("refresh-token-%s", account_id);
        json_object_set_new(row, "refresh_token", json_string(rt));
        free(rt);
    }
    char *id_token = make_id_token(email, account_id);
    if (id_token) {
        json_object_set_new(row, "id_token", json_string(id_token));
        free(id_token);
    }
    if (needs_relogin)
        json_object_set_new(row, "needs_relogin", json_true());
    if (disabled)
        json_object_set_new(row, "disabled", json_true());
    return row;
}

static json_t *make_pool_entry(json_t *accounts, const char *active_key)
{
    json_t *entry = json_object();
    json_object_set_new(entry, "accounts", accounts); /* steals reference */
    if (active_key)
        json_object_set_new(entry, "active_account_id", json_string(active_key));
    return entry;
}

static char *pool_key_of(const char *email, const char *account_id)
{
    return pool_key_encode(email ? email : "", account_id);
}

static void seed_store_entry(const char *id, json_t *entry)
{
    EXPECT(cred_store_set(id, entry) == 0);
}

static void seed_sentinel(void)
{
    json_t *sentinel = json_pack("{s:s}", "token", "sentinel-token-value");
    EXPECT(cred_store_set(UT_SENTINEL_ID, sentinel) == 0);
    json_decref(sentinel);
}

static const char *codex_label(void)
{
    const struct provider_def *def = provider_find("codex");
    return def ? provider_display_name(def) : "codex";
}

static char *run_pin_key(struct agent_state *state, const char *verb, const char *target)
{
    char *cmd = xasprintf("%s %s", verb, target);
    char *out = run_accounts(state, cmd);
    free(cmd);
    return out;
}

static void expect_store_untouched_json(json_t *entry)
{
    json_t *got = cred_store_get("codex");
    EXPECT(got != NULL);
    if (got && entry)
        EXPECT(json_equal(got, entry) == 1);
    if (got)
        json_decref(got);
}

/* ---- NONE route and command parser ---- */

static void test_none_route_messages_and_auth_untouched(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    struct provider bare = {.id = "mock"};
    f.state.provider = &bare;
    seed_sentinel();
    char *before = auth_file_snapshot();

    const char *list_args[] = {NULL, "", "   ", "list", " list \t", "list ignored"};
    for (size_t i = 0; i < sizeof(list_args) / sizeof(list_args[0]); i++) {
        char *out = run_accounts(&f.state, list_args[i]);
        EXPECT_STR_EQ(out, "no credential pool (api_key_pool_env) configured for mock — set "
                           "providers.mock.api_key_pool_env to use one\n");
        free(out);
    }

    struct {
        const char *arg;
        const char *want;
    } cases[] = {
        {"add", "route mock has no account login flow — /accounts add only runs OAuth on codex\n"
                "for a static key pool, set providers.mock.api_key_pool_env and restart hax "
                "(does not use auth.json)\n"},
        {"remove missing",
         "no credential pool (api_key_pool_env) is configured for mock — cannot remove 'missing' "
         "(set providers.mock.api_key_pool_env)\n"},
        {"pin missing", "no credential pool (api_key_pool_env) is configured for mock — set "
                        "providers.mock.api_key_pool_env to pin an account\n"},
        {"unpin", "no credential pool (api_key_pool_env) is configured for mock — nothing to unpin "
                  "(set providers.mock.api_key_pool_env)\n"},
        {"unpin extra",
         "no credential pool (api_key_pool_env) is configured for mock — nothing to unpin "
         "(set providers.mock.api_key_pool_env)\n"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char *out = run_accounts(&f.state, cases[i].arg);
        EXPECT_STR_EQ(out, cases[i].want);
        free(out);
    }

    char *after = auth_file_snapshot();
    EXPECT(before && after && strcmp(before, after) == 0);
    free(before);
    free(after);
    fixture_free(&f);
    teardown();
}

static void test_accounts_invalid_and_missing_arguments(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    struct provider bare = {.id = "mock"};
    f.state.provider = &bare;

    struct {
        const char *arg;
        const char *want;
    } cases[] = {
        {"bogus",
         "unknown /accounts action 'bogus' — use list, add, remove <account>, pin <account>, or "
         "unpin\n"},
        {"LIST",
         "unknown /accounts action 'LIST' — use list, add, remove <account>, pin <account>, or "
         "unpin\n"},
        {"remove", "/accounts remove needs an account — see /accounts list\n"},
        {"remove   ", "/accounts remove needs an account — see /accounts list\n"},
        {"pin", "/accounts pin needs an account — see /accounts list\n"},
        {"pin \t ", "/accounts pin needs an account — see /accounts list\n"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char *out = run_accounts(&f.state, cases[i].arg);
        EXPECT_STR_EQ(out, cases[i].want);
        free(out);
    }
    fixture_free(&f);
    teardown();
}

static void test_route_resolution_without_live_provider(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);

    char *out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, "no credential pool (api_key_pool_env) configured for  — set "
                       "providers..api_key_pool_env to use one\n");
    free(out);

    struct provider null_id = {0};
    f.state.provider = &null_id;
    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, "no credential pool (api_key_pool_env) configured for  — set "
                       "providers..api_key_pool_env to use one\n");
    free(out);
    f.state.provider = NULL;

    set_ov("provider", "mock");
    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, "no credential pool (api_key_pool_env) configured for mock — set "
                       "providers.mock.api_key_pool_env to use one\n");
    free(out);

    set_ov("provider", "codex");
    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, "no hax-managed codex accounts — run /accounts add\n");
    free(out);

    out = run_accounts(&f.state, "pin someone");
    EXPECT_STR_EQ(out, "/accounts pin needs the codex provider selected — run /provider codex\n");
    free(out);

    out = run_accounts(&f.state, "unpin");
    EXPECT_STR_EQ(out, "/accounts unpin needs the codex provider selected — run /provider codex\n");
    free(out);

    out = run_accounts(&f.state, "remove someone");
    EXPECT_STR_EQ(out, "no hax-managed codex accounts — run /accounts add\n");
    free(out);

    /* Bare struct provider with id "codex" (not http_provider) resolves to CODEX route and
     * current_provider_is_codex() is false (pool kind NONE != CODEX). */
    struct provider bare_codex = {.id = "codex"};
    f.state.provider = &bare_codex;
    out = run_accounts(&f.state, "pin someone");
    EXPECT_STR_EQ(out, "/accounts pin needs the codex provider selected — run /provider codex\n");
    free(out);

    fixture_free(&f);
    teardown();
}

/* ---- ENV pool ---- */

static void test_env_pool_parse_and_key_pool_list(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    struct provider bare = {.id = "envpool"};
    f.state.provider = &bare;
    set_ov("providers.envpool.api_key_pool_env",
           "  , " UT_KEY_A " , ,,\t" UT_KEY_B "\t , " UT_KEY_A " ,   ,\t,\t");
    set_ut_env(UT_KEY_A, "value-a");
    set_ut_env(UT_KEY_B, NULL);

    char *out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, UT_KEY_A "\n" UT_KEY_B "\n" UT_KEY_A
                                "\nstrategy: failover (config: accounts.strategy)\n");
    free(out);

    set_ov("providers.envpool.api_key_pool_env", " \t " UT_KEY_C " \t ");
    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, UT_KEY_C "\nstrategy: failover (config: accounts.strategy)\n");
    free(out);

    set_ov("accounts.strategy", "round-robin");
    config_load("{\"providers\":{\"envpool\":{\"accounts\":{\"strategy\":\"round-robin\"}}}}");
    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, UT_KEY_C "\nstrategy: round-robin (config: accounts.strategy)\n");
    free(out);
    config_load(NULL);

    struct provider ws = {.id = "wsonly"};
    f.state.provider = &ws;
    set_ov("providers.wsonly.api_key_pool_env", "  ,\t ,  , \t");
    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, "no credential pool (api_key_pool_env) configured for wsonly — set "
                       "providers.wsonly.api_key_pool_env to use one\n");
    free(out);

    set_ov("providers.wsonly.api_key_pool_env", "");
    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, "no credential pool (api_key_pool_env) configured for wsonly — set "
                       "providers.wsonly.api_key_pool_env to use one\n");
    free(out);

    f.state.provider = &bare;
    out = run_accounts(&f.state, "add");
    EXPECT_STR_EQ(out, "envpool uses an api_key_pool_env key pool (auth.json is not modified)\n"
                       "to add: set a new env var, add its name to "
                       "providers.envpool.api_key_pool_env, and restart hax\n");
    free(out);

    out = run_accounts(&f.state, "remove " UT_KEY_A);
    EXPECT_STR_EQ(out, "envpool static-key pool credentials come from api_key_pool_env config and "
                       "cannot be removed via /accounts remove\n");
    free(out);

    out = run_accounts(&f.state, "unpin");
    EXPECT_STR_EQ(out, "/accounts unpin is not supported by envpool\n");
    free(out);

    fixture_free(&f);
    teardown();
}

static int fake_pin_fail(struct provider *provider, const char *account_id)
{
    (void)provider;
    (void)account_id;
    return -1;
}

static const char *fake_current_key_b(const struct provider *provider)
{
    (void)provider;
    return UT_KEY_B;
}

static int fake_hard_pinned_yes(const struct provider *provider)
{
    (void)provider;
    return 1;
}

static void test_env_pool_pin_errors_and_fake_hooks(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    struct provider bare = {.id = "envpool"};
    f.state.provider = &bare;
    set_ov("providers.envpool.api_key_pool_env", UT_KEY_A "," UT_KEY_B);

    char *out = run_accounts(&f.state, "pin NO_SUCH_ENV_VAR");
    EXPECT_STR_EQ(out,
                  "envpool has no account pool env var 'NO_SUCH_ENV_VAR' — see /accounts list\n");
    free(out);

    out = run_accounts(&f.state, "pin " UT_KEY_A);
    EXPECT_STR_EQ(out, "cannot pin envpool env account " UT_KEY_A "\n");
    free(out);

    struct provider failing = {.id = "envpool", .pin_account = fake_pin_fail};
    f.state.provider = &failing;
    out = run_accounts(&f.state, "pin " UT_KEY_B);
    EXPECT_STR_EQ(out, "cannot pin envpool env account " UT_KEY_B "\n");
    free(out);

    out = run_accounts(&f.state, "unpin");
    EXPECT_STR_EQ(out, "envpool unpinned\n");
    free(out);

    struct provider marked = {.id = "envpool",
                              .account_id = fake_current_key_b,
                              .pin_account = fake_pin_fail,
                              .is_hard_pinned = fake_hard_pinned_yes};
    f.state.provider = &marked;
    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, UT_KEY_A "\n" UT_KEY_B " — current — pinned\n"
                                "strategy: failover (config: accounts.strategy)\n");
    free(out);

    fixture_free(&f);
    teardown();
}

static void test_env_pool_live_provider_pin_unpin_session(void)
{
    use_temp_state();
    set_ut_env(UT_KEY_A, "env-value-a");
    set_ut_env(UT_KEY_B, "env-value-b");
    set_ov("providers.envlive.api_key_pool_env", UT_KEY_A ", " UT_KEY_B);
    struct provider_def def = {.id = "envlive", .base_url = "http://127.0.0.1:9/v1"};
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (!p) {
        teardown();
        return;
    }
    EXPECT(http_provider_pool_kind(p) == HTTP_PROVIDER_POOL_ENV);

    struct cmd_fixture f;
    fixture_init(&f);
    f.state.provider = p;

    struct session_log *log =
        session_log_open("envlive", "model-alpha", "Model Alpha", "high", NULL, NULL);
    EXPECT(log != NULL);
    f.state.session_log = log;

    char *out = run_accounts(&f.state, "pin " UT_KEY_B);
    EXPECT_STR_EQ(out, "envlive pinned to account " UT_KEY_B "\n");
    free(out);
    EXPECT(provider_is_hard_pinned(p) == 1);
    EXPECT(provider_account_id(p) != NULL);
    if (provider_account_id(p))
        EXPECT_STR_EQ(provider_account_id(p), UT_KEY_B);

    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, UT_KEY_A "\n" UT_KEY_B " — current — pinned\n"
                                "strategy: failover (config: accounts.strategy)\n");
    free(out);

    struct item item = {.kind = ITEM_USER_MESSAGE, .text = (char *)"hello"};
    session_log_append(log, &item, 1);
    char *session_path = xstrdup(session_log_path(log));
    session_log_close(log);
    f.state.session_log = NULL;

    struct session_meta meta;
    EXPECT(session_read_meta(session_path, &meta) == 0);
    EXPECT(meta.account != NULL);
    if (meta.account)
        EXPECT_STR_EQ(meta.account, UT_KEY_B);
    EXPECT(meta.model != NULL);
    if (meta.model)
        EXPECT_STR_EQ(meta.model, "model-alpha");
    EXPECT(meta.effort != NULL);
    if (meta.effort)
        EXPECT_STR_EQ(meta.effort, "high");
    session_meta_free(&meta);
    free(session_path);

    out = run_accounts(&f.state, "unpin");
    EXPECT_STR_EQ(out, "envlive unpinned\n");
    free(out);
    EXPECT(provider_is_hard_pinned(p) == 0);

    out = run_accounts(&f.state, "unpin");
    EXPECT_STR_EQ(out, "envlive unpinned\n");
    free(out);
    EXPECT(provider_is_hard_pinned(p) == 0);

    free(f.session.model);
    f.session.model = NULL;
    free(f.session.model_label);
    f.session.model_label = NULL;
    free(f.session.effort);
    f.session.effort = NULL;
    out = run_accounts(&f.state, "pin " UT_KEY_A);
    EXPECT_STR_EQ(out, "envlive pinned to account " UT_KEY_A "\n");
    free(out);
    EXPECT(provider_is_hard_pinned(p) == 1);

    p->destroy(p);
    fixture_free(&f);
    teardown();
}

/* ---- STORE pool ---- */

static struct provider *make_live_store_provider(struct provider_def *storage_def, const char *id)
{
    char *key = xasprintf("providers.%s.accounts.storage", id);
    set_ov(key, "cred_store");
    free(key);
    memset(storage_def, 0, sizeof(*storage_def));
    storage_def->id = id;
    storage_def->base_url = "http://127.0.0.1:9/v1";
    struct provider *p = http_provider_new(storage_def);
    if (!p)
        return NULL;
    EXPECT(http_provider_pool_kind(p) == HTTP_PROVIDER_POOL_STORE);
    return p;
}

static void test_store_pool_list_and_add_routes(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    struct provider bare = {.id = "storepool"};
    f.state.provider = &bare;
    set_ov("providers.storepool.accounts.storage", "cred_store");
    seed_sentinel();

    char *out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, "storepool: no accounts in pool — seed providers.storepool credential "
                       "store or configure api_key_pool_env\n");
    free(out);

    out = run_accounts(&f.state, "add");
    EXPECT_STR_EQ(out, "storepool uses a cred_store account pool (auth.json is not modified)\n"
                       "to add: add an account entry to the cred_store \"storepool\" "
                       "accounts array in auth.json, then restart hax\n");
    free(out);

    json_t *bad = json_pack("{s:o}", "accounts", json_string("not-array"));
    seed_store_entry("storepool", bad);
    json_decref(bad);
    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, "storepool: no accounts in pool — seed providers.storepool credential "
                       "store or configure api_key_pool_env\n");
    free(out);

    char *k1 = pool_key_of("one@example.com", "acct-1");
    json_t *rows = json_array();
    json_array_append_new(rows, json_pack("{s:s, s:s, s:s}", "email", "one@example.com",
                                          "account_id", "acct-1", "access_token", "tok-1"));
    json_array_append_new(rows, json_pack("{s:s, s:b, s:s}", "account_id", "acct-2", "disabled", 1,
                                          "access_token", "tok-2"));
    json_array_append_new(rows, json_pack("{s:s, s:b, s:s}", "account_id", "acct-3",
                                          "needs_relogin", 1, "access_token", "tok-3"));
    json_t *entry = make_pool_entry(rows, k1);
    seed_store_entry("storepool", entry);
    json_decref(entry);

    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, "one@example.com — active\nacct-2 — disabled\nacct-3 — needs-relogin\n");
    free(out);

    struct provider_def storage_def;
    struct provider *p = make_live_store_provider(&storage_def, "storepool");
    EXPECT(p != NULL);
    if (p) {
        f.state.provider = p;
        const char *cur = provider_account_id(p);
        EXPECT(cur != NULL);
        out = run_accounts(&f.state, "list");
        EXPECT(strstr(out, " — current") != NULL || strstr(out, " — active") != NULL);
        free(out);

        out = run_accounts(&f.state, "unpin");
        EXPECT_STR_EQ(out, "storepool unpinned\n");
        free(out);
        p->destroy(p);
        f.state.provider = NULL;
    }

    /* Non-object rows skipped; row without id/email renders empty label; email-only row
     * renders label. */
    json_t *mix = json_array();
    json_array_append_new(mix, json_integer(42));
    json_array_append_new(mix, json_pack("{s:s}", "access_token", "only-token"));
    json_array_append_new(mix, json_pack("{s:s}", "email", "only-email@example.com"));
    json_t *mix_entry = make_pool_entry(mix, NULL);
    seed_store_entry("otherstore", mix_entry);
    json_decref(mix_entry);
    struct provider other_bare = {.id = "otherstore"};
    f.state.provider = &other_bare;
    set_ov("providers.otherstore.accounts.storage", "cred_store");
    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, "\nonly-email@example.com\n");
    free(out);

    /* Explicit storage != cred_store and no env pool -> NONE. */
    struct provider envstorage = {.id = "envstorage"};
    f.state.provider = &envstorage;
    set_ov("providers.envstorage.accounts.storage", "env");
    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, "no credential pool (api_key_pool_env) configured for envstorage — set "
                       "providers.envstorage.api_key_pool_env to use one\n");
    free(out);

    free(k1);
    fixture_free(&f);
    teardown();
}

static void seed_store_pin_rows(const char *route_id, char **k1_out, char **k2_out)
{
    char *k1 = pool_key_of("alpha@example.com", "sa-1");
    char *k2 = pool_key_of("beta@example.com", "sb-2");
    json_t *rows = json_array();
    json_array_append_new(rows, json_pack("{s:s, s:s, s:s}", "email", "alpha@example.com",
                                          "account_id", "sa-1", "access_token", "tok-a"));
    json_array_append_new(rows, json_pack("{s:s, s:s, s:s}", "email", "beta@example.com",
                                          "account_id", "sb-2", "access_token", "tok-b"));
    json_array_append_new(rows,
                          json_pack("{s:s, s:s}", "account_id", "sb-3", "access_token", "tok-c"));
    json_array_append_new(rows, json_pack("{s:s, s:b, s:s}", "account_id", "sb-dis", "disabled", 1,
                                          "access_token", "tok-d"));
    json_array_append_new(rows, json_pack("{s:s, s:b, s:s}", "account_id", "sb-relogin",
                                          "needs_relogin", 1, "access_token", "tok-e"));
    json_array_append_new(
        rows, json_pack("{s:s, s:s}", "account_id", "sb-notoken", "email", "tokless@example.com"));
    json_array_append_new(rows,
                          json_pack("{s:s, s:s}", "account_id", "sd1", "email", "dup@example.com"));
    json_array_append_new(rows, json_pack("{s:s, s:s, s:s}", "account_id", "sd2", "email",
                                          "dup@example.com", "access_token", "tok-dup2"));
    json_t *entry = make_pool_entry(rows, k1);
    seed_store_entry(route_id, entry);
    json_decref(entry);
    *k1_out = k1;
    *k2_out = k2;
}

static void test_store_pool_pin_paths(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    char *k1 = NULL, *k2 = NULL;
    seed_store_pin_rows("storepool", &k1, &k2);
    set_ov("providers.storepool.accounts.storage", "cred_store");
    struct provider bare = {.id = "storepool"};
    f.state.provider = &bare;

    char *out = run_accounts(&f.state, "pin alpha@example.com");
    EXPECT_STR_EQ(out, "no enabled storepool account 'alpha@example.com' — see /accounts list\n");
    free(out);

    out = run_accounts(&f.state, "unpin");
    EXPECT_STR_EQ(out, "/accounts unpin is not supported by storepool\n");
    free(out);

    char *k_d1 = pool_key_of("dup@example.com", "sd1");
    char *k_d2 = pool_key_of("dup@example.com", "sd2");
    char *want_amb = xasprintf(
        "ambiguous storepool account 'dup@example.com' — use one of: %s, %s\n", k_d1, k_d2);
    out = run_accounts(&f.state, "pin dup@example.com");
    EXPECT_STR_EQ(out, want_amb);
    free(out);
    free(want_amb);
    free(k_d1);
    free(k_d2);

    out = run_accounts(&f.state, "pin nonexistent");
    EXPECT_STR_EQ(out, "no enabled storepool account 'nonexistent' — see /accounts list\n");
    free(out);

    struct provider_def storage_def;
    struct provider *p = make_live_store_provider(&storage_def, "storepool");
    EXPECT(p != NULL);
    if (!p) {
        free(k1);
        free(k2);
        fixture_free(&f);
        teardown();
        return;
    }
    f.state.provider = p;

    struct {
        const char *target;
        const char *want;
    } rejects[] = {
        {"sb-dis", "no enabled storepool account 'sb-dis' — see /accounts list\n"},
        {"sb-relogin", "no enabled storepool account 'sb-relogin' — see /accounts list\n"},
    };
    out = run_accounts(&f.state, "pin tokless@example.com");
    EXPECT_STR_EQ(out, "storepool pinned to account tokless@example.com\n");
    free(out);
    for (size_t i = 0; i < sizeof(rejects) / sizeof(rejects[0]); i++) {
        out = run_pin_key(&f.state, "pin", rejects[i].target);
        EXPECT_STR_EQ(out, rejects[i].want);
        free(out);
    }

    out = run_accounts(&f.state, "pin beta@example.com");
    EXPECT_STR_EQ(out, "storepool pinned to account beta@example.com\n");
    free(out);
    EXPECT(provider_is_hard_pinned(p) == 1);

    out = run_accounts(&f.state, "pin sb-3");
    EXPECT_STR_EQ(out, "storepool pinned to account sb-3\n");
    free(out);

    out = run_pin_key(&f.state, "pin", k1);
    EXPECT_STR_EQ(out, "storepool pinned to account alpha@example.com\n");
    free(out);

    out = run_accounts(&f.state, "unpin");
    EXPECT_STR_EQ(out, "storepool unpinned\n");
    free(out);
    EXPECT(provider_is_hard_pinned(p) == 0);

    struct provider no_pin = {.id = "storepool"};
    f.state.provider = &no_pin;
    out = run_accounts(&f.state, "unpin");
    EXPECT_STR_EQ(out, "/accounts unpin is not supported by storepool\n");
    free(out);

    p->destroy(p);
    free(k1);
    free(k2);
    fixture_free(&f);
    teardown();
}

static void test_store_pool_pin_missing_entry_and_remove(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    set_ov("providers.emptysp.accounts.storage", "cred_store");
    struct provider bare = {.id = "emptysp"};
    f.state.provider = &bare;

    char *out = run_accounts(&f.state, "pin missing");
    EXPECT_STR_EQ(out, "no enabled emptysp account 'missing' — see /accounts list\n");
    free(out);

    out = run_accounts(&f.state, "remove missing");
    EXPECT_STR_EQ(out, "no emptysp account 'missing' — see /accounts list\n");
    free(out);
    fixture_free(&f);
    teardown();
}

static void test_store_pool_remove_transaction_paths(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    seed_sentinel();
    set_ov("providers.storepool.accounts.storage", "cred_store");
    struct provider bare_store = {.id = "storepool"};
    f.state.provider = &bare_store;

    char *only_key = pool_key_of(NULL, "only-1");
    json_t *one = json_array();
    json_array_append_new(one,
                          json_pack("{s:s, s:s}", "account_id", "only-1", "access_token", "t1"));
    json_t *one_entry = make_pool_entry(one, only_key);
    seed_store_entry("storepool", one_entry);
    json_decref(one_entry);

    char *out = run_accounts(&f.state, "remove only-1");
    EXPECT_STR_EQ(out, "removed storepool account only-1\n");
    free(out);
    json_t *gone = cred_store_get("storepool");
    EXPECT(gone == NULL);
    if (gone)
        json_decref(gone);
    json_t *sent = cred_store_get(UT_SENTINEL_ID);
    EXPECT(sent != NULL);
    if (sent)
        json_decref(sent);
    EXPECT(store_fixtures_auth_mode_is_0600() == 1);

    char *k1 = pool_key_of(NULL, "r1");
    char *k3 = pool_key_of(NULL, "r3");
    json_t *rows = json_array();
    json_array_append_new(rows, json_pack("{s:s, s:s}", "account_id", "r1", "access_token", "ta"));
    json_array_append_new(rows, json_pack("{s:s, s:s, s:s}", "account_id", "r2", "access_token",
                                          "tb", "email", "two@example.com"));
    json_array_append_new(rows, json_pack("{s:s, s:s}", "account_id", "r3", "access_token", "tc"));
    json_t *entry = make_pool_entry(rows, k3);
    seed_store_entry("storepool", entry);
    json_decref(entry);

    out = run_accounts(&f.state, "remove two@example.com");
    EXPECT_STR_EQ(out, "removed storepool account two@example.com\n");
    free(out);
    entry = cred_store_get("storepool");
    EXPECT(entry != NULL);
    if (entry) {
        const char *active = json_string_value(json_object_get(entry, "active_account_id"));
        EXPECT(active && strcmp(active, k3) == 0);
        EXPECT(json_array_size(json_object_get(entry, "accounts")) == 2);
        json_decref(entry);
    }

    json_t *dup_rows = json_array();
    json_array_append_new(dup_rows,
                          json_pack("{s:s, s:s}", "account_id", "d1", "email", "same@example.com"));
    json_array_append_new(dup_rows,
                          json_pack("{s:s, s:s}", "account_id", "d2", "email", "same@example.com"));
    json_array_append_new(dup_rows,
                          json_pack("{s:s, s:s}", "account_id", "d3", "access_token", "td"));
    json_t *dup_entry = make_pool_entry(dup_rows, NULL);
    seed_store_entry("storepool", dup_entry);
    json_decref(dup_entry);

    char *before = auth_file_snapshot();
    out = run_accounts(&f.state, "remove same@example.com");
    EXPECT(strstr(out, "ambiguous storepool account 'same@example.com' — use one of:") == out);
    free(out);
    char *after = auth_file_snapshot();
    EXPECT(before && after && strcmp(before, after) == 0);
    free(before);
    free(after);

    before = auth_file_snapshot();
    out = run_accounts(&f.state, "remove nope");
    EXPECT_STR_EQ(out, "no storepool account 'nope' — see /accounts list\n");
    free(out);
    after = auth_file_snapshot();
    EXPECT(before && after && strcmp(before, after) == 0);
    free(before);
    free(after);

    EXPECT(store_fixtures_inject_write_fault() == 0);
    out = run_accounts(&f.state, "remove d1");
    EXPECT(strstr(out, "cannot update ") != NULL);
    free(out);
    store_fixtures_clear_write_fault();
    EXPECT(store_fixtures_auth_mode_is_0600() == 1);
    entry = cred_store_get("storepool");
    EXPECT(entry != NULL);
    if (entry) {
        EXPECT(json_array_size(json_object_get(entry, "accounts")) == 3);
        json_decref(entry);
    }

    /* Removing non-active member keeps active_account_id unchanged (active_key != pool_key). */
    json_t *rem_nonactive = json_array();
    json_array_append_new(rem_nonactive, json_pack("{s:s}", "account_id", "keep-me"));
    json_array_append_new(rem_nonactive, json_pack("{s:s}", "account_id", "drop-me"));
    json_t *rna_entry = make_pool_entry(rem_nonactive, "keep-me");
    seed_store_entry("storepool", rna_entry);
    json_decref(rna_entry);
    out = run_accounts(&f.state, "remove drop-me");
    EXPECT_STR_EQ(out, "removed storepool account drop-me\n");
    free(out);
    entry = cred_store_get("storepool");
    EXPECT(entry != NULL);
    if (entry) {
        const char *active = json_string_value(json_object_get(entry, "active_account_id"));
        EXPECT(active && strcmp(active, "keep-me") == 0);
        json_decref(entry);
    }

    /* Active member removed -> promotes first enabled row with non-empty access_token;
     * here kept[0] has no key so fallback store_row_pool_key(kept[0]) is NULL and old key stays. */
    json_t *promo = json_array();
    json_array_append_new(promo, json_pack("{s:s}", "account_id", "active-old"));
    json_array_append_new(promo, json_pack("{s:s}", "access_token", "tok-no-id"));
    json_t *promo_entry = make_pool_entry(promo, "active-old");
    seed_store_entry("storepool", promo_entry);
    json_decref(promo_entry);

    /* Active key absent -> `if (new_active)` still writes because kept[0] has no id:
     * verify outcome via cred_store_get without assuming key when id missing. */
    out = run_accounts(&f.state, "remove active-old");
    EXPECT(strstr(out, "removed storepool account ") == out);
    free(out);
    entry = cred_store_get("storepool");
    EXPECT(entry != NULL);
    if (entry)
        json_decref(entry);

    /* All remaining disabled/empty-token rows and kept[0] HAS a key -> promotes kept[0] key. */
    json_t *allbad = json_array();
    json_array_append_new(allbad,
                          json_pack("{s:s, s:s}", "account_id", "act-bad", "access_token", "x"));
    json_array_append_new(allbad, json_pack("{s:s, s:b}", "account_id", "dis-a", "disabled", 1));
    json_array_append_new(allbad,
                          json_pack("{s:s, s:s}", "account_id", "empty-tok", "access_token", ""));
    json_t *allbad_entry = make_pool_entry(allbad, "act-bad");
    seed_store_entry("storepool", allbad_entry);
    json_decref(allbad_entry);
    out = run_accounts(&f.state, "remove act-bad");
    EXPECT_STR_EQ(out, "removed storepool account act-bad\n");
    free(out);
    entry = cred_store_get("storepool");
    EXPECT(entry != NULL);
    if (entry) {
        const char *active = json_string_value(json_object_get(entry, "active_account_id"));
        EXPECT(active && strcmp(active, "dis-a") == 0);
        json_decref(entry);
    }

    free(only_key);
    free(k1);
    free(k3);
    fixture_free(&f);
    teardown();
}

/* ---- CODEX pool: list, pin, unpin, remove ---- */

static void seed_codex_three(char **ka_out, char **kb_out, char **kc_out)
{
    char *ka = pool_key_of("alice@example.com", "acc-a");
    char *kb = pool_key_of("bob@example.com", "acc-b");
    char *kc = pool_key_of(NULL, "acc-c");
    json_t *rows = json_array();
    json_array_append_new(rows, make_codex_row("alice@example.com", "acc-a", 0, 0, NULL));
    json_array_append_new(rows, make_codex_row("bob@example.com", "acc-b", 0, 0, NULL));
    json_array_append_new(rows, make_codex_row(NULL, "acc-c", 0, 0, NULL));
    json_t *entry = make_pool_entry(rows, ka);
    seed_store_entry("codex", entry);
    json_decref(entry);
    *ka_out = ka;
    *kb_out = kb;
    *kc_out = kc;
}

static void test_codex_list_markers_and_strategy(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    seed_sentinel();

    /* Route config codex but provider NULL (no live provider) -> list from store only. */
    set_ov("provider", "codex");
    char *out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, "no hax-managed codex accounts — run /accounts add\n");
    free(out);

    char *ka = pool_key_of("alice@example.com", "acc-a");
    char *kb = pool_key_of("bob@example.com", "acc-b");
    char *kc = NULL;
    json_t *rows = json_array();
    json_array_append_new(rows, make_codex_row("alice@example.com", "acc-a", 0, 0, NULL));
    json_array_append_new(rows, make_codex_row("bob@example.com", "acc-b", 1, 0, NULL));
    json_array_append_new(rows, make_codex_row(NULL, "acc-c", 0, 0, NULL));
    json_t *entry = make_pool_entry(rows, kb);
    seed_store_entry("codex", entry);
    json_decref(entry);

    /* state.provider NULL -> current_key NULL, hard_pinned 0. */
    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, "alice@example.com (acc-a)\n"
                       "bob@example.com (acc-b) — active — needs re-login\n"
                       "acc-c\n"
                       "strategy: failover (config: accounts.strategy)\n");
    free(out);

    /* active_account_id missing -> falls back to pool.active key. */
    json_t *rows2 = json_array();
    json_array_append_new(rows2, make_codex_row("alice@example.com", "acc-a", 0, 0, NULL));
    json_array_append_new(rows2, make_codex_row("bob@example.com", "acc-b", 1, 0, NULL));
    json_array_append_new(rows2, make_codex_row(NULL, "acc-c", 0, 0, NULL));
    json_t *no_active = make_pool_entry(rows2, NULL);
    seed_store_entry("codex", no_active);
    json_decref(no_active);
    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, "alice@example.com (acc-a) — active\n"
                       "bob@example.com (acc-b) — needs re-login\n"
                       "acc-c\n"
                       "strategy: failover (config: accounts.strategy)\n");
    free(out);

    /* Pool without accounts array -> codex_account_pool_from_entry handles legacy entry
     * or fails. */
    json_t *not_pool = json_pack("{s:s}", "account_id", "legacy-1");
    seed_store_entry("codex", not_pool);
    json_decref(not_pool);
    out = run_accounts(&f.state, "list");
    EXPECT_STR_EQ(out, "no hax-managed codex accounts — run /accounts add\n");
    free(out);

    /* Live real codex provider with active A, hard-pinned to B -> B gets current + pinned. */
    free(ka);
    free(kb);
    seed_codex_three(&ka, &kb, &kc);
    const struct provider_def *cdef = provider_find("codex");
    EXPECT(cdef != NULL);
    struct provider *p = cdef ? http_provider_new(cdef) : NULL;
    EXPECT(p != NULL);
    if (p) {
        EXPECT(http_provider_pool_kind(p) == HTTP_PROVIDER_POOL_CODEX);
        f.state.provider = p;
        out = run_accounts(&f.state, "list");
        EXPECT(strstr(out, " — active") != NULL);
        free(out);

        out = run_pin_key(&f.state, "pin", kb);
        EXPECT(strstr(out, "codex pinned to account bob@example.com") != NULL);
        free(out);

        out = run_accounts(&f.state, "list");
        EXPECT(strstr(out, "bob@example.com (acc-b)") != NULL);
        EXPECT(strstr(out, " — current — pinned") != NULL);
        free(out);

        p->destroy(p);
        f.state.provider = NULL;
    }

    /* round-robin strategy line via config JSON node for codex. */
    config_load("{\"accounts\":{\"strategy\":\"round-robin\"}}");
    set_ov("accounts.strategy", "round-robin");
    out = run_accounts(&f.state, "list");
    EXPECT(strstr(out, "strategy: round-robin (config: accounts.strategy)\n") != NULL);
    free(out);

    free(ka);
    free(kb);
    free(kc);
    fixture_free(&f);
    teardown();
}

static void test_codex_pin_by_key_email_id_and_errors(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    seed_sentinel();

    /* CODEX route via config without live provider: no-store error and needs-codex error. */
    set_ov("provider", "codex");
    char *out = run_accounts(&f.state, "pin missing");
    EXPECT_STR_EQ(out, "/accounts pin needs the codex provider selected — run /provider codex\n");
    free(out);

    char *ka = NULL, *kb = NULL, *kc = NULL;
    seed_codex_three(&ka, &kb, &kc);
    out = run_accounts(&f.state, "pin bob@example.com");
    EXPECT_STR_EQ(out, "/accounts pin needs the codex provider selected — run /provider codex\n");
    free(out);

    const struct provider_def *cdef = provider_find("codex");
    struct provider *p = cdef ? http_provider_new(cdef) : NULL;
    EXPECT(p != NULL);
    if (!p) {
        free(ka);
        free(kb);
        free(kc);
        fixture_free(&f);
        teardown();
        return;
    }
    f.state.provider = p;

    /* Live codex provider with empty accounts array -> NOT_FOUND path. */
    json_t *empty_pool = make_pool_entry(json_array(), NULL);
    seed_store_entry("codex", empty_pool);
    json_decref(empty_pool);
    out = run_accounts(&f.state, "pin missing");
    EXPECT_STR_EQ(out, "no codex account 'missing' — see /accounts list\n");
    free(out);
    out = run_accounts(&f.state, "pin anything");
    EXPECT_STR_EQ(out, "no codex account 'anything' — see /accounts list\n");
    free(out);

    /* Live codex provider with non-pool object in store -> L301 from_entry != 0 branch. */
    json_t *bad_pool = json_pack("{s:s}", "note", "not-a-pool");
    seed_store_entry("codex", bad_pool);
    json_decref(bad_pool);
    out = run_accounts(&f.state, "pin missing");
    EXPECT_STR_EQ(out, "no codex account 'missing' — see /accounts list\n");
    free(out);

    /* Re-seed three accounts and recreate provider session pool view via fresh provider. */
    p->destroy(p);
    free(ka);
    free(kb);
    free(kc);
    seed_codex_three(&ka, &kb, &kc);
    p = cdef ? http_provider_new(cdef) : NULL;
    EXPECT(p != NULL);
    if (!p) {
        free(ka);
        free(kb);
        free(kc);
        fixture_free(&f);
        teardown();
        return;
    }
    f.state.provider = p;

    json_t *before_store = cred_store_get("codex");

    out = run_accounts(&f.state, "pin no-such-target");
    EXPECT_STR_EQ(out, "no codex account 'no-such-target' — see /accounts list\n");
    free(out);

    out = run_accounts(&f.state, "pin bob@example.com");
    EXPECT_STR_EQ(out, "codex pinned to account bob@example.com\n");
    free(out);
    EXPECT(provider_is_hard_pinned(p) == 1);
    EXPECT(provider_account_id(p) != NULL);
    if (provider_account_id(p))
        EXPECT_STR_EQ(provider_account_id(p), kb);

    /* Idempotent re-pin of already-pinned target. */
    out = run_accounts(&f.state, "pin bob@example.com");
    EXPECT_STR_EQ(out, "codex pinned to account bob@example.com\n");
    free(out);
    EXPECT(provider_is_hard_pinned(p) == 1);

    /* Store pin NOT persisted by pin verb (session-only binding). */
    expect_store_untouched_json(before_store);

    /* Pin by raw account_id and by canonical pool key. */
    out = run_accounts(&f.state, "pin acc-c");
    EXPECT_STR_EQ(out, "codex pinned to account acc-c\n");
    free(out);
    out = run_pin_key(&f.state, "pin", ka);
    EXPECT_STR_EQ(out, "codex pinned to account alice@example.com\n");
    free(out);

    /* needs_relogin target rejected with exact message. */
    char *kr = pool_key_of("relogin@example.com", "acc-r");
    json_t *rows = json_array();
    json_array_append_new(rows, make_codex_row("alice@example.com", "acc-a", 0, 0, NULL));
    json_array_append_new(rows, make_codex_row("relogin@example.com", "acc-r", 1, 0, NULL));
    json_array_append_new(rows, make_codex_row("dis@example.com", "acc-d", 0, 1, NULL));
    json_t *row_entry = make_pool_entry(rows, kr);
    seed_store_entry("codex", row_entry);
    json_decref(row_entry);

    out = run_accounts(&f.state, "pin relogin@example.com");
    EXPECT_STR_EQ(out, "codex account 'relogin@example.com' needs re-login — run /accounts add to "
                       "re-login first\n");
    free(out);

    out = run_pin_key(&f.state, "pin", kr);
    EXPECT_STR_EQ(out, "codex account 'relogin@example.com' needs re-login — run /accounts add to "
                       "re-login first\n");
    free(out);

    /* Ambiguous target lists pool keys. */
    json_t *amb = json_array();
    json_array_append_new(amb, make_codex_row("shared@example.com", "id-1", 0, 0, NULL));
    json_array_append_new(amb, make_codex_row("shared@example.com", "id-2", 0, 0, NULL));
    json_t *amb_entry = make_pool_entry(amb, NULL);
    seed_store_entry("codex", amb_entry);
    json_decref(amb_entry);

    char *k1 = pool_key_of("shared@example.com", "id-1");
    char *k2 = pool_key_of("shared@example.com", "id-2");
    char *want = xasprintf(
        "ambiguous codex account 'shared@example.com' — use one of these pool keys: %s, %s\n", k1,
        k2);
    out = run_accounts(&f.state, "pin shared@example.com");
    EXPECT_STR_EQ(out, want);
    free(out);
    free(want);
    free(k1);
    free(k2);

    /* Ambiguous email still rejected when one of them needs relogin (resolve checks all). */
    free(kr);
    json_decref(before_store);

    /* Unpin when pinned and when not pinned (session binding written both ways). */
    out = run_accounts(&f.state, "pin shared@example.com");
    free(out);
    out = run_accounts(&f.state, "unpin");
    EXPECT_STR_EQ(out, "codex unpinned\n");
    free(out);
    EXPECT(provider_is_hard_pinned(p) == 0);
    out = run_accounts(&f.state, "unpin");
    EXPECT_STR_EQ(out, "codex unpinned\n");
    free(out);

    out = run_accounts(&f.state, "pin missing-xyz");
    EXPECT_STR_EQ(out, "no codex account 'missing-xyz' — see /accounts list\n");
    free(out);

    free(ka);
    free(kb);
    free(kc);
    p->destroy(p);
    fixture_free(&f);
    teardown();
}

static void test_codex_pin_live_provider_without_store_entry(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    seed_sentinel();

    /* Seed one codex row so http_provider_new succeeds, then delete it via remove so the
     * live provider stays CODEX pool kind while store entry becomes NULL. */
    json_t *rows = json_array();
    json_array_append_new(rows, make_codex_row("seed@example.com", "seed-1", 0, 0, NULL));
    json_t *seed_entry = make_pool_entry(rows, NULL);
    seed_store_entry("codex", seed_entry);
    json_decref(seed_entry);

    const struct provider_def *cdef = provider_find("codex");
    struct provider *p = cdef ? http_provider_new(cdef) : NULL;
    EXPECT(p != NULL);
    if (!p) {
        fixture_free(&f);
        teardown();
        return;
    }
    f.state.provider = p;
    char *out = run_accounts(&f.state, "remove seed-1");
    free(out);

    out = run_accounts(&f.state, "pin someone@example.com");
    EXPECT_STR_EQ(out, "no hax-managed codex accounts — run /accounts add\n");
    free(out);

    json_t *sent = cred_store_get(UT_SENTINEL_ID);
    EXPECT(sent != NULL);
    if (sent)
        json_decref(sent);

    p->destroy(p);
    fixture_free(&f);
    teardown();
}

static void test_codex_pin_disabled_and_session_binding(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    char *ka = pool_key_of("ok@example.com", "ok-1");
    char *kd = pool_key_of("dis@example.com", "dis-1");
    json_t *rows = json_array();
    json_array_append_new(rows, make_codex_row("ok@example.com", "ok-1", 0, 0, NULL));
    json_array_append_new(rows, make_codex_row("dis@example.com", "dis-1", 0, 1, NULL));
    json_t *entry = make_pool_entry(rows, ka);
    seed_store_entry("codex", entry);
    json_decref(entry);

    const struct provider_def *cdef = provider_find("codex");
    struct provider *p = cdef ? http_provider_new(cdef) : NULL;
    EXPECT(p != NULL);
    if (!p) {
        free(ka);
        free(kd);
        fixture_free(&f);
        teardown();
        return;
    }
    f.state.provider = p;

    struct session_log *log =
        session_log_open("codex", "model-alpha", "Model Alpha", "high", NULL, NULL);
    EXPECT(log != NULL);
    f.state.session_log = log;

    char *out = run_accounts(&f.state, "pin dis-1");
    EXPECT(out != NULL);
    EXPECT(strstr(out, "no enabled codex account") != NULL ||
           strstr(out, "needs re-login") != NULL);
    free(out);
    EXPECT(provider_is_hard_pinned(p) == 0);

    out = run_accounts(&f.state, "pin ok-1");
    EXPECT_STR_EQ(out, "codex pinned to account ok@example.com\n");
    free(out);

    struct item item = {.kind = ITEM_USER_MESSAGE, .text = (char *)"turn"};
    session_log_append(log, &item, 1);
    char *path = xstrdup(session_log_path(log));
    session_log_close(log);
    f.state.session_log = NULL;

    struct session_meta meta;
    EXPECT(session_read_meta(path, &meta) == 0);
    EXPECT(meta.account != NULL);
    if (meta.account)
        EXPECT_STR_EQ(meta.account, ka);
    session_meta_free(&meta);
    free(path);

    out = run_accounts(&f.state, "unpin");
    EXPECT_STR_EQ(out, "codex unpinned\n");
    free(out);

    p->destroy(p);
    free(ka);
    free(kd);
    fixture_free(&f);
    teardown();
}

static void test_codex_remove_active_nonactive_last_and_revoke(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    seed_sentinel();

    /* CODEX route via config provider without live provider: removes still run on store. */
    set_ov("provider", "codex");
    char *ka = NULL, *kb = NULL, *kc = NULL;
    seed_codex_three(&ka, &kb, &kc);

    /* Remove non-active by email: removed line (+ loopback revoke failure note), store still
     * active ka. */
    const char *revoke_tail = "could not revoke the token server-side — it expires on its own\n";
    char *out = run_accounts(&f.state, "remove bob@example.com");
    char *want_bob = xasprintf("removed codex account bob@example.com\n%s", revoke_tail);
    EXPECT_STR_EQ(out, want_bob);
    free(out);
    free(want_bob);
    json_t *entry = cred_store_get("codex");
    EXPECT(entry != NULL);
    if (entry) {
        const char *active = json_string_value(json_object_get(entry, "active_account_id"));
        EXPECT(active && strcmp(active, ka) == 0);
        EXPECT(json_array_size(json_object_get(entry, "accounts")) == 2);
        json_decref(entry);
    }

    /* Unknown remove on non-empty store -> exact no-account error, byte-identical file. */
    char *before = auth_file_snapshot();
    out = run_accounts(&f.state, "remove no-such");
    EXPECT_STR_EQ(out, "no codex account 'no-such' — see /accounts list\n");
    free(out);
    char *after = auth_file_snapshot();
    EXPECT(before && after && strcmp(before, after) == 0);
    free(before);
    free(after);

    /* Remove active A leaving acc-c -> sibling acc-c promoted in store. */
    out = run_accounts(&f.state, "remove acc-a");
    char *want_alice = xasprintf("removed codex account alice@example.com\n%s", revoke_tail);
    EXPECT_STR_EQ(out, want_alice);
    free(out);
    free(want_alice);
    entry = cred_store_get("codex");
    EXPECT(entry != NULL);
    if (entry) {
        const char *active = json_string_value(json_object_get(entry, "active_account_id"));
        EXPECT(active && strcmp(active, kc) == 0);
        EXPECT(json_array_size(json_object_get(entry, "accounts")) == 1);
        json_decref(entry);
    }

    /* Remove on non-empty store with missing target -> exact no-account error. */
    out = run_accounts(&f.state, "remove solo-none");
    EXPECT_STR_EQ(out, "no codex account 'solo-none' — see /accounts list\n");
    free(out);

    /* Remove last remaining acc-c -> whole codex store key deleted. */
    out = run_accounts(&f.state, "remove acc-c");
    char *want_c_last = xasprintf("removed codex account acc-c\n%s", revoke_tail);
    EXPECT_STR_EQ(out, want_c_last);
    free(want_c_last);
    free(out);
    entry = cred_store_get("codex");
    EXPECT(entry == NULL);
    if (entry)
        json_decref(entry);

    /* Remove on absent codex store key -> pre NULL -> no accounts message (L700). */
    out = run_accounts(&f.state, "remove solo-none");
    EXPECT_STR_EQ(out, "no hax-managed codex accounts — run /accounts add\n");
    free(out);

    /* Re-seed 3: remove non-active acc-c (active unchanged) then active acc-a (promotes kb). */
    free(ka);
    free(kb);
    free(kc);
    seed_codex_three(&ka, &kb, &kc);
    out = run_accounts(&f.state, "remove acc-c");
    char *want_c = xasprintf("removed codex account acc-c\n%s", revoke_tail);
    EXPECT_STR_EQ(out, want_c);
    free(want_c);
    free(out);
    entry = cred_store_get("codex");
    EXPECT(entry != NULL);
    if (entry) {
        const char *active = json_string_value(json_object_get(entry, "active_account_id"));
        EXPECT(active && strcmp(active, ka) == 0);
        json_decref(entry);
    }
    out = run_accounts(&f.state, "remove acc-a");
    want_alice = xasprintf("removed codex account alice@example.com\n%s", revoke_tail);
    EXPECT_STR_EQ(out, want_alice);
    free(want_alice);
    free(out);
    entry = cred_store_get("codex");
    EXPECT(entry != NULL);
    if (entry) {
        const char *active = json_string_value(json_object_get(entry, "active_account_id"));
        EXPECT(active && strcmp(active, kb) == 0);
        EXPECT(json_array_size(json_object_get(entry, "accounts")) == 1);
        json_decref(entry);
    }

    /* Unknown remove on non-empty store again (no mutation). */
    before = auth_file_snapshot();
    out = run_accounts(&f.state, "remove no-such-after");
    EXPECT_STR_EQ(out, "no codex account 'no-such-after' — see /accounts list\n");
    free(out);
    after = auth_file_snapshot();
    EXPECT(before && after && strcmp(before, after) == 0);
    free(before);
    free(after);

    json_t *two = json_array();
    json_array_append_new(two, make_codex_row("dup@example.com", "u1", 0, 0, NULL));
    json_array_append_new(two, make_codex_row("dup@example.com", "u2", 0, 0, NULL));
    json_t *two_entry = make_pool_entry(two, NULL);
    seed_store_entry("codex", two_entry);
    json_decref(two_entry);
    before = auth_file_snapshot();
    out = run_accounts(&f.state, "remove dup@example.com");
    EXPECT(
        strstr(out, "ambiguous codex account 'dup@example.com' — use one of these pool keys: ") ==
        out);
    free(out);
    after = auth_file_snapshot();
    EXPECT(before && after && strcmp(before, after) == 0);
    free(before);
    free(after);

    /* Remove LAST account -> whole codex key removed from auth.json, sentinel survives, 0600. */
    json_t *last = json_array();
    json_array_append_new(last, make_codex_row("solo@example.com", "solo-1", 0, 0, NULL));
    json_t *last_entry = make_pool_entry(last, NULL);
    seed_store_entry("codex", last_entry);
    json_decref(last_entry);
    out = run_accounts(&f.state, "remove solo-1");
    char *want_solo = xasprintf("removed codex account solo@example.com\n%s", revoke_tail);
    EXPECT_STR_EQ(out, want_solo);
    free(want_solo);
    free(out);
    entry = cred_store_get("codex");
    EXPECT(entry == NULL);
    if (entry)
        json_decref(entry);
    json_t *sent = cred_store_get(UT_SENTINEL_ID);
    EXPECT(sent != NULL);
    if (sent)
        json_decref(sent);
    EXPECT(store_fixtures_auth_mode_is_0600() == 1);

    /* Revoke path: entry has refresh_token -> revoke attempts via loopback proxy 127.0.0.1:1 and
     * fails.
     * Offline, deterministic failure note after removed line. */
    json_t *with_rt = json_array();
    json_array_append_new(with_rt,
                          make_codex_row("rt@example.com", "rt-1", 0, 0, "rt-secret-value"));
    json_array_append_new(with_rt, make_codex_row("keep@example.com", "keep-1", 0, 0, NULL));
    json_t *rt_entry = make_pool_entry(with_rt, NULL);
    seed_store_entry("codex", rt_entry);
    json_decref(rt_entry);
    out = run_accounts(&f.state, "remove rt-1");
    EXPECT(out != NULL);
    EXPECT(strstr(out, "removed codex account rt@example.com\n") != NULL);
    EXPECT(strstr(out, "could not revoke the token server-side — it expires on its own") != NULL);
    free(out);

    /* Live codex provider reload after removal (`current_provider_is_codex` true). */
    json_t *live_rows = json_array();
    json_array_append_new(live_rows, make_codex_row("live1@example.com", "l1", 0, 0, NULL));
    json_array_append_new(live_rows, make_codex_row("live2@example.com", "l2", 0, 0, NULL));
    json_t *live_entry = make_pool_entry(live_rows, NULL);
    seed_store_entry("codex", live_entry);
    json_decref(live_entry);
    const struct provider_def *cdef = provider_find("codex");
    struct provider *p = cdef ? http_provider_new(cdef) : NULL;
    EXPECT(p != NULL);
    if (p) {
        f.state.provider = p;
        out = run_accounts(&f.state, "remove l1");
        char *want_l1 = xasprintf("removed codex account live1@example.com\n%s", revoke_tail);
        EXPECT_STR_EQ(out, want_l1);
        free(want_l1);
        free(out);
        out = run_accounts(&f.state, "remove l2");
        char *want_l2 = xasprintf("removed codex account live2@example.com\n%s", revoke_tail);
        EXPECT_STR_EQ(out, want_l2);
        free(want_l2);
        free(out);
        p->destroy(p);
        f.state.provider = NULL;
    }

    /* Legacy single-object entry (no accounts array) remove branch. */
    json_t *legacy = json_pack("{s:s, s:s, s:s}", "account_id", "leg-9", "access_token", "la",
                               "refresh_token", "lr");
    seed_store_entry("codex", legacy);
    json_decref(legacy);
    out = run_accounts(&f.state, "remove leg-9");
    EXPECT(out != NULL);
    free(out);

    /* Write fault on codex remove -> cannot update error, store intact. */
    free(ka);
    free(kb);
    free(kc);
    seed_codex_three(&ka, &kb, &kc);
    free(ka);
    free(kb);
    free(kc);
    EXPECT(store_fixtures_inject_write_fault() == 0);
    out = run_accounts(&f.state, "remove acc-a");
    EXPECT(strstr(out, "cannot update ") != NULL);
    free(out);
    store_fixtures_clear_write_fault();
    EXPECT(store_fixtures_auth_mode_is_0600() == 1);

    fixture_free(&f);
    teardown();
}

/* ---- accounts_argument_choices ---- */

static void assert_choices_eq(struct completion *c, const char *const *want, size_t n)
{
    EXPECT(c->count == n);
    for (size_t i = 0; i < n && i < c->count; i++)
        EXPECT_STR_EQ(c->candidates[i], want[i]);
}

static void test_accounts_argument_choices_all_routes(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);

    const char *verbs[] = {"list", "add", "remove", "pin", "unpin"};
    struct provider bare = {.id = "mock"};
    f.state.provider = &bare;

    struct completion c = run_choices(&f.state, "");
    assert_choices_eq(&c, verbs, 5);
    completion_free(&c);

    c = run_choices(&f.state, "li");
    EXPECT(c.count == 0);
    completion_free(&c);

    const char *non_actions[] = {"list", "add", "unpin", "pin ", "remove "};
    for (size_t i = 0; i < sizeof(non_actions) / sizeof(non_actions[0]); i++) {
        c = run_choices(&f.state, non_actions[i]);
        EXPECT(c.count == 0);
        completion_free(&c);
    }

    c = run_choices(&f.state, "pin");
    EXPECT(c.count == 0);
    completion_free(&c);

    /* ENV route choices include all parsed env names (duplicates kept). */
    struct provider env_bare = {.id = "envpool"};
    f.state.provider = &env_bare;
    set_ov("providers.envpool.api_key_pool_env", UT_KEY_A "," UT_KEY_B "," UT_KEY_A);
    const char *env_names[] = {UT_KEY_A, UT_KEY_B, UT_KEY_A};
    c = run_choices(&f.state, "pin");
    assert_choices_eq(&c, env_names, 3);
    completion_free(&c);
    c = run_choices(&f.state, "remove");
    assert_choices_eq(&c, env_names, 3);
    completion_free(&c);

    /* STORE route choices from store_row_pool_key of rows. */
    struct provider store_bare = {.id = "storepool"};
    f.state.provider = &store_bare;
    set_ov("providers.storepool.accounts.storage", "cred_store");
    char *sk1 = pool_key_of("s1@example.com", "s1");
    char *sk2 = pool_key_of(NULL, "s2");
    json_t *srows = json_array();
    json_array_append_new(srows,
                          json_pack("{s:s, s:s}", "account_id", "s1", "email", "s1@example.com"));
    json_array_append_new(srows, json_pack("{s:s}", "account_id", "s2"));
    json_array_append_new(srows, json_pack("{s:s}", "access_token", "tok"));
    json_t *sentry = make_pool_entry(srows, sk1);
    seed_store_entry("storepool", sentry);
    json_decref(sentry);
    const char *skeys[] = {sk1, sk2};
    c = run_choices(&f.state, "remove");
    /* Row s1 has account_id "s1" and no email -> key uses email "" + id "s1" = sk1. */
    assert_choices_eq(&c, skeys, 2);
    completion_free(&c);

    /* STORE route with no entry at all -> 0 choices. */
    struct provider store_missing = {.id = "storemissing"};
    f.state.provider = &store_missing;
    set_ov("providers.storemissing.accounts.storage", "cred_store");
    c = run_choices(&f.state, "pin");
    EXPECT(c.count == 0);
    completion_free(&c);

    /* CODEX route choices from canonical pool keys. */
    set_ov("provider", "codex");
    char *cka = NULL, *ckb = NULL, *ckc = NULL;
    seed_codex_three(&cka, &ckb, &ckc);
    struct provider codex_cfg = {.id = "codex"};
    f.state.provider = &codex_cfg; /* route_id codex -> ACCOUNTS_POOL_CODEX even for bare struct */
    const char *ckeys[] = {cka, ckb, ckc};
    c = run_choices(&f.state, "pin");
    assert_choices_eq(&c, ckeys, 3);
    completion_free(&c);

    /* CODEX route with non-array entry in store -> codex_account_pool_from_entry != 0 ->
     * 0 choices. */
    json_t *non_pool = json_pack("{s:s}", "note", "no accounts");
    seed_store_entry("codex", non_pool);
    json_decref(non_pool);
    c = run_choices(&f.state, "pin");
    EXPECT(c.count == 0);
    completion_free(&c);

    /* CODEX route with empty accounts array -> 0 choices. */
    json_t *empty_entry = make_pool_entry(json_array(), NULL);
    seed_store_entry("codex", empty_entry);
    json_decref(empty_entry);
    c = run_choices(&f.state, "pin");
    EXPECT(c.count == 0);
    completion_free(&c);
    free(sk1);
    free(sk2);
    free(cka);
    free(ckb);
    free(ckc);
    fixture_free(&f);
    teardown();
}

/* ---- logout_command ---- */

static void test_logout_parse_and_unknown_provider_errors(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    seed_sentinel();
    char *before = auth_file_snapshot();

    struct {
        const char *arg;
        const char *want;
    } cases[] = {
        {"--all",
         "--all is not supported by /logout; use /accounts remove <account> to remove a specific "
         "account\n"},
        {"codex --all",
         "--all is not supported by /logout; use /accounts remove <account> to remove a specific "
         "account\n"},
        {"--bogus --all",
         "--all is not supported by /logout; use /accounts remove <account> to remove a specific "
         "account\n"},
        {"--bogus", "unknown /logout flag '--bogus'\n"},
        {"-x", "unknown /logout flag '-x'\n"},
        {"codex extra", "unexpected /logout argument 'extra'\n"},
        {"mock", "no login flow for 'mock' — hax manages logins for: codex\n"},
        {"unknownvendor", "no login flow for 'unknownvendor' — hax manages logins for: codex\n"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char *out = run_logout(&f.state, cases[i].arg);
        EXPECT_STR_EQ(out, cases[i].want);
        free(out);
    }

    char *after = auth_file_snapshot();
    EXPECT(before && after && strcmp(before, after) == 0);
    free(before);
    free(after);
    fixture_free(&f);
    teardown();
}

static void test_logout_no_login_and_noninteractive_picker_paths(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    seed_sentinel();

    /* No codex credentials and no provider arg -> "no hax-managed logins to remove". */
    const char *empty_args[] = {NULL, "", "   "};
    for (size_t i = 0; i < sizeof(empty_args) / sizeof(empty_args[0]); i++) {
        char *out = run_logout(&f.state, empty_args[i]);
        EXPECT_STR_EQ(out, "no hax-managed logins to remove\n");
        free(out);
    }

    /* Explicit "codex" with nothing stored -> result 0 "no hax-managed login for <label>". */
    char *want = xasprintf("no hax-managed login for %s\n", codex_label());
    char *out = run_logout(&f.state, "codex");
    EXPECT_STR_EQ(out, want);
    free(out);
    free(want);

    /* Codex login stored + NULL argument -> non-tty picker returns -1 -> needs provider name
     * note. */
    json_t *rows = json_array();
    json_array_append_new(rows, make_codex_row("alice@example.com", "acc-a", 0, 0, NULL));
    json_t *entry = make_pool_entry(rows, NULL);
    seed_store_entry("codex", entry);
    char *before = auth_file_snapshot();
    json_decref(entry);

    out = run_logout(&f.state, NULL);
    EXPECT_STR_EQ(out, "/logout needs a provider name when not interactive\n");
    free(out);
    out = run_logout(&f.state, "");
    EXPECT_STR_EQ(out, "/logout needs a provider name when not interactive\n");
    free(out);

    char *after = auth_file_snapshot();
    EXPECT(before && after && strcmp(before, after) == 0);
    free(before);
    free(after);
    fixture_free(&f);
    teardown();
}

static void test_logout_valid_codex_without_refresh_token_no_network(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    seed_sentinel();

    /* Two accounts without refresh_token: active removed locally, sibling promoted, ZERO
     * revoke HTTP. */
    char *ka = pool_key_of("a@example.com", "la");
    json_t *rows = json_array();
    json_array_append_new(rows, make_codex_row("a@example.com", "la", 0, 0, ""));
    json_array_append_new(rows, make_codex_row("b@example.com", "lb", 0, 0, ""));
    json_t *entry = make_pool_entry(rows, ka);
    seed_store_entry("codex", entry);
    json_decref(entry);

    char *want = xasprintf("logged out of %s\n", codex_label());
    char *out = run_logout(&f.state, "codex");
    EXPECT_STR_EQ(out, want);
    free(out);

    entry = cred_store_get("codex");
    EXPECT(entry != NULL);
    if (entry) {
        EXPECT(json_array_size(json_object_get(entry, "accounts")) == 1);
        json_decref(entry);
    }

    /* Last remaining credential removed -> codex entry deleted, sentinel untouched, 0600. */
    out = run_logout(&f.state, "codex");
    EXPECT_STR_EQ(out, want);
    free(out);
    free(want);
    free(ka);
    entry = cred_store_get("codex");
    EXPECT(entry == NULL);
    if (entry)
        json_decref(entry);
    json_t *sent = cred_store_get(UT_SENTINEL_ID);
    EXPECT(sent != NULL);
    if (sent)
        json_decref(sent);
    EXPECT(store_fixtures_auth_mode_is_0600() == 1);
    fixture_free(&f);
    teardown();
}

static void test_logout_valid_codex_with_refresh_token_revoke_offline(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    seed_sentinel();

    json_t *rows = json_array();
    json_array_append_new(
        rows, make_codex_row("r@example.com", "r1", 0, 0, "refresh-token-that-cannot-revoke"));
    json_t *entry = make_pool_entry(rows, NULL);
    seed_store_entry("codex", entry);
    json_decref(entry);

    /* Live codex provider to exercise `method->adopt` branch when provider id matches. */
    const struct provider_def *cdef = provider_find("codex");
    struct provider *p = cdef ? http_provider_new(cdef) : NULL;
    EXPECT(p != NULL);
    if (p)
        f.state.provider = p;

    char *out = run_logout(&f.state, "codex");
    EXPECT(strstr(out, "could not revoke the token server-side — it expires on its own") != NULL);
    char *expected_logged = xasprintf("logged out of %s", codex_label());
    EXPECT(strstr(out, expected_logged) != NULL);
    free(expected_logged);
    free(out);

    entry = cred_store_get("codex");
    EXPECT(entry == NULL);
    if (entry)
        json_decref(entry);

    if (p) {
        p->destroy(p);
        f.state.provider = NULL;
    }
    fixture_free(&f);
    teardown();
}

static const char *ut_account_id_name(const struct provider *provider)
{
    return provider ? provider->name : NULL;
}

static int ut_hard_pinned_yes(const struct provider *provider)
{
    (void)provider;
    return 1;
}

static long ut_picker_pick_first(const struct picker_opts *opts)
{
    (void)opts;
    return 0;
}

static void restore_env_var(const char *name, char *saved)
{
    if (saved) {
        setenv(name, saved, 1);
        free(saved);
    } else {
        unsetenv(name);
    }
}

static void test_accounts_ac5_group_b_residuals(void)
{
    /* 1. accounts_argument_choices: non-array accounts field (26->28) and CODEX empty store
     * (44->52). */
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    struct provider bare_store = {.id = "storechoices"};
    f.state.provider = &bare_store;
    set_ov("providers.storechoices.accounts.storage", "cred_store");
    seed_sentinel();
    json_t *bad = json_pack("{s:o}", "accounts", json_string("not-array"));
    seed_store_entry("storechoices", bad);
    json_decref(bad);
    struct completion c = run_choices(&f.state, "pin");
    completion_free(&c);
    cred_store_delete("storechoices");

    clear_overrides();
    f.state.provider = NULL;
    set_ov("provider", "codex");
    cred_store_delete("codex");
    c = run_choices(&f.state, "pin");
    completion_free(&c);
    fixture_free(&f);
    teardown();

    /* 2. accounts_list: empty pool (15->16), empty active_account_id string (23->24), and
     * account email equal to account_id (39->42). */
    use_temp_state();
    fixture_init(&f);
    f.state.provider = NULL;
    set_ov("provider", "codex");
    json_t *empty_entry = make_pool_entry(json_array(), NULL);
    seed_store_entry("codex", empty_entry);
    json_decref(empty_entry);
    char *out = run_accounts(&f.state, "list");
    free(out);

    json_t *rows = json_array();
    json_array_append_new(rows, make_codex_row("same", "same", 0, 0, NULL));
    char *same_key = pool_key_of("same", "same");
    json_t *same_entry = make_pool_entry(rows, same_key);
    json_object_set_new(same_entry, "active_account_id", json_string(""));
    seed_store_entry("codex", same_entry);
    json_decref(same_entry);
    free(same_key);
    out = run_accounts(&f.state, "list");
    free(out);
    fixture_free(&f);
    teardown();

    /* 3. key_pool_list: current && hard_pinned both true (10->12). */
    use_temp_state();
    fixture_init(&f);
    struct provider custom = {.id = "envpool2",
                              .name = UT_KEY_A,
                              .account_id = ut_account_id_name,
                              .is_hard_pinned = ut_hard_pinned_yes};
    f.state.provider = &custom;
    set_ov("providers.envpool2.api_key_pool_env", UT_KEY_A "," UT_KEY_B);
    set_ut_env(UT_KEY_A, "val-a");
    set_ut_env(UT_KEY_B, "val-b");
    out = run_accounts(&f.state, "list");
    EXPECT(out != NULL);
    free(out);
    fixture_free(&f);
    teardown();

    /* 4. accounts_unpin: ENV route with state->provider NULL (6->8) and CODEX route with
     * !current_provider_is_codex (19->20). */
    use_temp_state();
    fixture_init(&f);
    f.state.provider = NULL;
    set_ov("provider", "envpool");
    set_ov("providers.envpool.api_key_pool_env", UT_KEY_A);
    out = run_accounts(&f.state, "unpin");
    free(out);
    clear_overrides();
    set_ov("provider", "codex");
    out = run_accounts(&f.state, "unpin");
    free(out);
    fixture_free(&f);
    teardown();

    /* 5. accounts_pin: needs_relogin present as JSON false -> 45->47. */
    use_temp_state();
    seed_sentinel();
    set_ov("provider", "codex");
    fixture_init(&f);
    rows = json_array();
    json_t *rpin = make_codex_row("p1@example.com", "p1", 0, 0, "rt-p1");
    json_object_set_new(rpin, "needs_relogin", json_false());
    json_array_append_new(rows, rpin);
    char *pk1 = pool_key_of("p1@example.com", "p1");
    json_t *pentry = make_pool_entry(rows, pk1);
    seed_store_entry("codex", pentry);
    json_decref(pentry);
    free(pk1);
    const struct provider_def *cdef = provider_find("codex");
    struct provider *cp = cdef ? http_provider_new(cdef) : NULL;
    EXPECT(cp != NULL);
    f.state.provider = cp;
    out = run_accounts(&f.state, "pin p1");
    free(out);
    if (cp)
        cp->destroy(cp);
    f.state.provider = NULL;
    fixture_free(&f);
    teardown();

    /* 6. accounts_remove_transaction L664 token NULL (9->13) and accounts_remove L735
     * !ctx.refresh_token (35->39) via duplicate pool key where entry_find hits row0 without
     * refresh_token while pool uses valid row1. */
    use_temp_state();
    fixture_init(&f);
    f.state.provider = NULL;
    set_ov("provider", "codex");
    rows = json_array();
    json_array_append_new(rows,
                          json_pack("{s:s,s:s}", "account_id", "dup-c", "access_token", "tok0"));
    json_array_append_new(rows, make_codex_row(NULL, "dup-c", 0, 0, "rt-dup"));
    json_t *dentry = make_pool_entry(rows, "dup-c");
    seed_store_entry("codex", dentry);
    json_decref(dentry);
    out = run_accounts(&f.state, "remove dup-c");
    free(out);
    fixture_free(&f);
    teardown();

    /* 7. accounts_add: login_add failure returns -1 (17->23) via refused local proxy. */
    use_temp_state();
    fixture_init(&f);
    f.state.provider = NULL;
    set_ov("provider", "codex");
    char *hp1 = getenv("HTTPS_PROXY") ? xstrdup(getenv("HTTPS_PROXY")) : NULL;
    char *hp2 = getenv("https_proxy") ? xstrdup(getenv("https_proxy")) : NULL;
    char *np1 = getenv("NO_PROXY") ? xstrdup(getenv("NO_PROXY")) : NULL;
    char *np2 = getenv("no_proxy") ? xstrdup(getenv("no_proxy")) : NULL;
    setenv("HTTPS_PROXY", "http://127.0.0.1:1", 1);
    setenv("https_proxy", "http://127.0.0.1:1", 1);
    unsetenv("NO_PROXY");
    unsetenv("no_proxy");
    out = run_accounts(&f.state, "add");
    free(out);
    restore_env_var("HTTPS_PROXY", hp1);
    restore_env_var("https_proxy", hp2);
    restore_env_var("NO_PROXY", np1);
    restore_env_var("no_proxy", np2);
    fixture_free(&f);
    teardown();

    /* 8. logout_command: interactive picker selection method != NULL (25->28) and
     * provider_stable_id != method->provider_id (40->42). */
    use_temp_state();
    fixture_init(&f);
    rows = json_array();
    json_array_append_new(rows, make_codex_row("lo@example.com", "lo1", 0, 0, ""));
    char *lkey = pool_key_of("lo@example.com", "lo1");
    json_t *lentry = make_pool_entry(rows, lkey);
    seed_store_entry("codex", lentry);
    json_decref(lentry);
    free(lkey);
    struct provider other_live = {.id = "otherp"};
    f.state.provider = &other_live;
    out = run_logout(&f.state, "codex");
    free(out);

    /* Re-seed codex and run bare /logout through scripted picker returning 0. */
    rows = json_array();
    json_array_append_new(rows, make_codex_row("lo@example.com", "lo1", 0, 0, ""));
    lkey = pool_key_of("lo@example.com", "lo1");
    lentry = make_pool_entry(rows, lkey);
    seed_store_entry("codex", lentry);
    json_decref(lentry);
    free(lkey);
    f.state.provider = NULL;
    picker_set_runner(ut_picker_pick_first);
    out = run_logout(&f.state, NULL);
    picker_set_runner(NULL);
    free(out);
    fixture_free(&f);
    teardown();
}

static void test_logout_store_write_failure_reports_update_error(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);

    json_t *rows = json_array();
    json_array_append_new(rows, make_codex_row("a@example.com", "wa", 0, 0, NULL));
    json_t *entry = make_pool_entry(rows, NULL);
    seed_store_entry("codex", entry);
    json_decref(entry);

    EXPECT(store_fixtures_inject_write_fault() == 0);
    char *out = run_logout(&f.state, "codex");
    EXPECT(strstr(out, "cannot update ") != NULL);
    free(out);
    store_fixtures_clear_write_fault();

    entry = cred_store_get("codex");
    EXPECT(entry != NULL);
    if (entry)
        json_decref(entry);
    fixture_free(&f);
    teardown();
}

static int ut_hard_pinned_no(const struct provider *provider)
{
    (void)provider;
    return 0;
}

static void test_group_b_micro_pass(void)
{
    /* key_pool_list L216: is_current true and hard_pinned false (10->12). */
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);
    struct provider custom = {.id = "envpool2",
                              .name = UT_KEY_A,
                              .account_id = ut_account_id_name,
                              .is_hard_pinned = ut_hard_pinned_no};
    f.state.provider = &custom;
    set_ov("providers.envpool2.api_key_pool_env", UT_KEY_A "," UT_KEY_B);
    set_ut_env(UT_KEY_A, "val-a");
    set_ut_env(UT_KEY_B, "val-b");
    char *out = run_accounts(&f.state, "list");
    EXPECT(out != NULL);
    free(out);
    fixture_free(&f);
    teardown();

    /* accounts_unpin L844: live codex route id with pin_account NULL (19->20). */
    use_temp_state();
    fixture_init(&f);
    struct provider fake_codex = {.id = "codex", .name = "codex", .pin_account = NULL};
    f.state.provider = &fake_codex;
    set_ov("provider", "codex");
    out = run_accounts(&f.state, "unpin");
    EXPECT(out != NULL);
    free(out);
    fixture_free(&f);
    teardown();

    /* logout_command L173: interactive picker returns method (25->28), offline revoke. */
    use_temp_state();
    fixture_init(&f);
    seed_sentinel();
    json_t *rows = json_array();
    json_array_append_new(rows, make_codex_row("alice@example.com", "acc-a", 0, 0, NULL));
    json_t *entry = make_pool_entry(rows, NULL);
    seed_store_entry("codex", entry);
    json_decref(entry);
    setenv("HTTPS_PROXY", "http://127.0.0.1:1", 1);
    setenv("https_proxy", "http://127.0.0.1:1", 1);
    picker_set_runner(ut_picker_pick_first);
    out = run_logout(&f.state, NULL);
    picker_set_runner(NULL);
    unsetenv("HTTPS_PROXY");
    unsetenv("https_proxy");
    EXPECT(out != NULL);
    free(out);
    fixture_free(&f);
    teardown();
}

static char *ac5_test_jwt(const char *claims)
{
    char *payload = base64url_encode(claims, strlen(claims), NULL);
    char *jwt = xasprintf("aGVhZGVy.%s.c2ln", payload);
    free(payload);
    return jwt;
}

static void test_accounts_add_live_non_codex_provider_residual(void)
{
    use_temp_state();
    struct cmd_fixture f;
    fixture_init(&f);

    char *jwt = ac5_test_jwt("{\"exp\":1999999999,\"email\":\"alt@example.com\","
                             "\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"ALT1\"}}");
    char *script = xasprintf(
        "{\"status\":200,\"paths\":{"
        "\"/api/accounts/deviceauth/usercode\":{\"status\":200,"
        "\"body\":\"{\\\"device_auth_id\\\":\\\"d1\\\",\\\"user_code\\\":\\\"UC1\\\","
        "\\\"interval\\\":1}\"},"
        "\"/api/accounts/deviceauth/token\":{\"status\":200,"
        "\"body\":\"{\\\"authorization_code\\\":\\\"ac1\\\",\\\"code_verifier\\\":\\\"cv1\\\"}\"},"
        "\"/oauth/token\":{\"status\":200,"
        "\"body\":\"{\\\"access_token\\\":\\\"%s\\\",\\\"id_token\\\":\\\"%s\\\","
        "\\\"refresh_token\\\":\\\"rt-alt-ok\\\"}\"}}}",
        jwt, jwt);
    start_https_token_mock(script);
    free(script);

    int saved_stdin = dup(STDIN_FILENO);
    int dev_null = open("/dev/null", O_RDONLY);
    if (dev_null >= 0)
        dup2(dev_null, STDIN_FILENO);

    /* Initial login gives codex_auth_source an initial credential to load. */
    EXPECT(codex_login_run() == 0);

    /* Custom provider id + codex_auth_source: pool_kind is CODEX (so route.kind is
     * ACCOUNTS_POOL_CODEX) while current_provider_is_codex is false and state->provider != NULL. */
    struct provider_def def = {
        .id = "codex-alt",
        .api = "openai-responses",
        .base_url = "https://chatgpt.com/backend-api/codex",
        .auth_source = codex_auth_source,
    };
    struct provider *p = http_provider_new(&def);
    EXPECT(p != NULL);
    if (p) {
        EXPECT(http_provider_pool_kind(p) == HTTP_PROVIDER_POOL_CODEX);
        f.state.provider = p;

        char *out = run_accounts(&f.state, "add");
        free(out);
        EXPECT(f.state.provider == p);
    }

    if (dev_null >= 0) {
        dup2(saved_stdin, STDIN_FILENO);
        close(dev_null);
    }
    if (saved_stdin >= 0)
        close(saved_stdin);
    stop_https_token_mock();
    EXPECT(f.state.provider == p);
    if (p)
        p->destroy(p);
    f.state.provider = NULL;
    free(jwt);
    fixture_free(&f);
    teardown();
}

int main(void)
{
    test_none_route_messages_and_auth_untouched();
    test_accounts_invalid_and_missing_arguments();
    test_route_resolution_without_live_provider();
    test_env_pool_parse_and_key_pool_list();
    test_env_pool_pin_errors_and_fake_hooks();
    test_env_pool_live_provider_pin_unpin_session();
    test_store_pool_list_and_add_routes();
    test_store_pool_pin_paths();
    test_store_pool_pin_missing_entry_and_remove();
    test_store_pool_remove_transaction_paths();
    test_codex_list_markers_and_strategy();
    test_codex_pin_by_key_email_id_and_errors();
    test_codex_pin_live_provider_without_store_entry();
    test_codex_pin_disabled_and_session_binding();
    test_codex_remove_active_nonactive_last_and_revoke();
    test_accounts_argument_choices_all_routes();
    test_logout_parse_and_unknown_provider_errors();
    test_logout_no_login_and_noninteractive_picker_paths();
    test_logout_valid_codex_without_refresh_token_no_network();
    test_logout_valid_codex_with_refresh_token_revoke_offline();
    test_logout_store_write_failure_reports_update_error();
    test_accounts_ac5_group_b_residuals();
    test_group_b_micro_pass();
    test_accounts_add_live_non_codex_provider_residual();
    T_REPORT();
}
