/* SPDX-License-Identifier: MIT */
#include <jansson.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>

#include "config.h"
#include "cred_store.h"
#include "harness.h"
#include "provider.h"
#include "xalloc.h"
#include "providers/account_pool.h"
#include "providers/codex_auth.h"
#include "providers/http_provider.h"
#include "providers/registry.h"
#include "system/fs.h"
#include "text/base64.h"
#include "transport/http.h"

/* Pure C reference model + BFS + seeded walks over real in-process http_auth_ops vtables.
 *
 * The model never calls production pool functions to compute expected values. Every action runs
 * the pure model first and the real vtable second, then asserts observables and drains both notice
 * queues. No network is reachable: credentials carry far-future JWT exp values, only failover with
 * explicit evidence / pin / preferred / prepare(allow_refresh=0) / headers / begin_user_turn run in
 * the loop, codex recover is only invoked with *retried == 1 in boundary tests, and HTTPS_PROXY /
 * HTTP_PROXY point at 127.0.0.1:1.
 *
 * Getter mapping per adapter (verified against source):
 * - codex OAuth pool (codex_auth.c): ops->account_id() returns session->sel.pin_key (session
 *   account_pin / D4 session binding), which changes on pin/unpin-adoption/preferred adoption/
 *   fallback but NOT on failover. Live serving credential is sel.current /
 *   pool.accounts[sel.current],
 *   observed via headers() ("Authorization: Bearer <token>" + "chatgpt-account-id: <raw id>") and
 *   cross-checked with codex_auth_session_pool_current(). In the model: pin_key_idx tracks pin_key
 *   (the account_pin binding), serving tracks sel.current (live serving account).
 * - store_pool (http_provider.c): ops->account_id() returns rows[pool->current].key (current
 *   serving
 *   row pool key), NOT st.pin_key. Model serving tracks pool->current; model pin_key_idx tracks
 *   st.pin_key index (which stays unchanged on failover and unpin updates to serving's key).
 * - key_pool (http_provider.c): ops->account_id() returns env_names[pool->current], i.e. the
 *   selected
 *   environment variable NAME (e.g. "HAXPM_E0"), not the secret token value. Model serving tracks
 *   pool->current; pin_env tracks pin_env index (hard pin when >= 0, NULL when -1).
 *
 * Account_pin mapping note: m->pin_key_idx is the model's `account_pin` (session meta binding):
 * sel.pin_key for codex (what ops->account_id() returns) and st.pin_key for store_pool (whose
 * ops->account_id() instead returns live serving key rows[pool->current].key). D4 invariance of
 * account_pin under failover is asserted on m->pin_key_idx and on codex ops->account_id(). */

#define MAX_POOL       8
#define MAX_ALPHA      128
#define MAX_NOTICES    32
#define NOTICE_CAP     512
#define WHY_CAP        256
#define STORE_KEY_SIZE 32

enum adapter_kind {
    ADAPTER_CODEX = 0,
    ADAPTER_KEY_POOL,
    ADAPTER_STORE_POOL,
};

enum strategy_kind {
    STRAT_FAILOVER = 0,
    STRAT_RR = 1,
};

enum action_kind {
    ACT_TURN_BURST = 0,
    ACT_FAILOVER,
    ACT_PIN,
    ACT_PREF,
    ACT_ENV_SET,
    ACT_ENV_UNSET,
    ACT_PREPARE,
    ACT_RESTART,
};

enum shape_kind {
    SHAPE_N0 = 0,
    SHAPE_N1,
    SHAPE_N2,
    SHAPE_N3,
    SHAPE_WS_COLLIDE,
    SHAPE_EMAIL_2WS,
    SHAPE_N4_NULL_EMAIL,
    SHAPE_FLAGS,
    SHAPE_COUNT,
};

struct action {
    int kind;
    int arg;
};

struct caps {
    int can_be_empty;          /* ctor succeeds with 0 pool members */
    int can_env;               /* ENV_SET / ENV_UNSET mutate pool availability */
    int has_quota_failover;    /* configured verified classifier + quota_failover */
    int account_id_is_pin;     /* ops->account_id() is session pin_key (D4 account_pin) */
    int has_disabled_metadata; /* rows support disabled / needs_relogin flags */
};

static const char *adapter_name(int adapter)
{
    switch (adapter) {
    case ADAPTER_CODEX:
        return "codex_oauth";
    case ADAPTER_KEY_POOL:
        return "key_pool";
    default:
        return "store_pool";
    }
}

static struct caps caps_for(int adapter)
{
    struct caps c = {0, 0, 1, 0, 1};
    if (adapter == ADAPTER_KEY_POOL) {
        c.can_env = 1;
        c.has_disabled_metadata = 0;
    } else if (adapter == ADAPTER_STORE_POOL) {
        c.can_be_empty = 1;
    } else {
        c.account_id_is_pin = 1;
    }
    return c;
}

struct mstate {
    size_t rr_cursor;
    int serving;        /* live current selection / sel.current */
    int pin_env;        /* key_pool pin_env index, or -1 */
    int preferred_env;  /* key_pool preferred_env index, or -1 */
    int pin_key_idx;    /* index of pin_key string in cfg->key[], or -1 */
    int pin_explicit;   /* hard pin flag for store_pool / codex */
    int pool_active;    /* codex pool.active */
    int rr_started;     /* key_pool rr_started */
    int rr_hold_once;   /* pool_state rr_hold_once */
    int pool_exhausted; /* in-memory pool_exhausted flag */
    unsigned char present[MAX_POOL];
    unsigned char enabled[MAX_POOL];
    unsigned char needs_relogin[MAX_POOL];
    unsigned char quota_exhausted[MAX_POOL];
    unsigned char env_set[MAX_POOL];
};

struct nqueue {
    int n;
    char text[MAX_NOTICES][NOTICE_CAP];
};

struct env_cfg {
    int adapter;
    int strategy;
    int shape;
    int n;
    struct caps caps;
    char key[MAX_POOL][160];
    char label[MAX_POOL][96];
    char id[MAX_POOL][96];
    char email[MAX_POOL][96];
    char token[MAX_POOL][320];
    char env_val[MAX_POOL][64];
    int enabled_init[MAX_POOL];
    int needs_relogin_init[MAX_POOL];
    int env_init[MAX_POOL];
    int store_initial_idx;
    int store_active_pool_idx;
    char route_label[32];
    char store_key[STORE_KEY_SIZE];
    char env_names_env[512];
    char *config_json;
    char *store_bytes;
    size_t store_len;
    struct mstate init_model;
};

struct inst {
    const struct env_cfg *cfg;
    struct provider *provider;
    const struct http_auth_ops *ops;
    void *auth_state;
};

struct check_res {
    int failed;
    int code;
    char why[WHY_CAP];
};

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static uint64_t splitmix64(uint64_t *s)
{
    uint64_t z = (*s += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static void nq_push(struct nqueue *q, const char *s)
{
    if (q->n < MAX_NOTICES) {
        snprintf(q->text[q->n], NOTICE_CAP, "%s", s);
        q->n++;
    }
}

static void nq_push2(struct nqueue *q, const char *fmt, const char *a, const char *b)
{
    char tmp[NOTICE_CAP];
    snprintf(tmp, sizeof(tmp), fmt, a, b);
    nq_push(q, tmp);
}

static int model_usable(const struct mstate *m, int i)
{
    if (i < 0)
        return 0;
    return m->enabled[i] && !m->needs_relogin[i] && !m->quota_exhausted[i];
}

static int model_pinnable(const struct mstate *m, int i)
{
    if (i < 0)
        return 0;
    return m->enabled[i] && !m->needs_relogin[i];
}

static int member_usable(const struct env_cfg *cfg, const struct mstate *m, int i)
{
    if (i < 0 || i >= cfg->n)
        return 0;
    if (cfg->adapter == ADAPTER_KEY_POOL)
        return m->env_set[i] && !m->quota_exhausted[i];
    return model_usable(m, i);
}

static int model_next_usable(const struct env_cfg *cfg, const struct mstate *m, int from)
{
    if (cfg->n < 2 || from < 0 || from >= cfg->n)
        return -1;
    for (int step = 1; step < cfg->n; step++) {
        int idx = (from + step) % cfg->n;
        if (member_usable(cfg, m, idx))
            return idx;
    }
    return -1;
}

static int model_first_usable_from(const struct env_cfg *cfg, const struct mstate *m, int start)
{
    if (cfg->n == 0)
        return -1;
    if (start < 0 || start >= cfg->n)
        start = 0;
    for (int step = 0; step < cfg->n; step++) {
        int idx = (start + step) % cfg->n;
        if (member_usable(cfg, m, idx))
            return idx;
    }
    return -1;
}

static int model_rr_turn_step(const struct env_cfg *cfg, struct mstate *m, int default_index)
{
    if (cfg->n == 0)
        return -1;
    int c = m->serving;
    if (c < 0 || c >= cfg->n) {
        c = default_index;
        if (c < 0 || c >= cfg->n)
            c = 0;
    }
    if (m->rr_hold_once) {
        m->rr_hold_once = 0;
        if (member_usable(cfg, m, c))
            return c;
    }
    return model_next_usable(cfg, m, c);
}

/* Pure C port of pool_target_resolve semantics (never calls production resolver). */
static int resolve_pool_target(const struct env_cfg *cfg, const char *target, int include_id,
                               int *found_out)
{
    if (!target || !*target)
        return 0;
    int nfound = 0;
    for (int i = 0; i < cfg->n; i++) {
        if (strcmp(cfg->key[i], target) == 0) {
            found_out[nfound++] = i;
            break;
        }
    }
    if (nfound == 0) {
        for (int i = 0; i < cfg->n; i++) {
            if (cfg->label[i][0] && strcmp(cfg->label[i], target) == 0)
                found_out[nfound++] = i;
        }
    }
    if (nfound == 0 && include_id) {
        for (int i = 0; i < cfg->n; i++) {
            if (strcmp(cfg->id[i], target) == 0)
                found_out[nfound++] = i;
        }
    }
    return nfound;
}

/* Pure C port of pool_key_decode return classification: 0 composite, 1 bare id, -1 malformed. */
static int model_key_decode(const char *s, char *acct_out, size_t acct_sz)
{
    if (!s || !*s)
        return -1;
    if (!(s[0] >= '0' && s[0] <= '9')) {
        snprintf(acct_out, acct_sz, "%s", s);
        return 1;
    }
    const char *colon = s;
    while (*colon >= '0' && *colon <= '9')
        colon++;
    if (*colon != ':') {
        snprintf(acct_out, acct_sz, "%s", s);
        return 1;
    }
    size_t nd = (size_t)(colon - s);
    if (nd > 1 && s[0] == '0')
        return -1;
    size_t len = 0;
    for (size_t i = 0; i < nd; i++) {
        size_t d = (size_t)(s[i] - '0');
        if (len > (SIZE_MAX - d) / 10)
            return -1;
        len = len * 10 + d;
    }
    if (len == 0 || len == SIZE_MAX)
        return -1;
    const char *email = colon + 1;
    if (strlen(email) < len + 1 || email[len] != '|' || !email[len + 1])
        return -1;
    snprintf(acct_out, acct_sz, "%s", email + len + 1);
    return 0;
}

static int key_env_index(const struct env_cfg *cfg, const char *target)
{
    if (!target)
        return -1;
    for (int i = 0; i < cfg->n; i++) {
        if (strcmp(cfg->key[i], target) == 0)
            return i;
    }
    return -1;
}

static int key_initial_index(const struct env_cfg *cfg, const struct mstate *m)
{
    int pin_idx = m->pin_env;
    int pref_idx = m->preferred_env;
    int idx = pin_idx >= 0 ? pin_idx : pref_idx;
    if (idx >= 0 && idx < cfg->n && (pin_idx >= 0 || m->env_set[idx]))
        return idx;
    for (int i = 0; i < cfg->n; i++) {
        if (m->env_set[i])
            return i;
    }
    return -1;
}

static int evidence_eligible(const struct http_quota_evidence *ev)
{
    if (!ev || ev->status != 429 || ev->died_midstream || !ev->rate_limit_marker)
        return 0;
    return strcmp(ev->rate_limit_marker, "workspace_owner_usage_limit_reached") == 0 ||
           strcmp(ev->rate_limit_marker, "workspace_member_usage_limit_reached") == 0;
}

static void build_evidence(int which, struct http_quota_evidence *ev, int *pass_null)
{
    memset(ev, 0, sizeof(*ev));
    *pass_null = 0;
    ev->status = 429;
    switch (which) {
    case 0:
        ev->rate_limit_marker = "workspace_owner_usage_limit_reached";
        break;
    case 1:
        ev->rate_limit_marker = "workspace_member_usage_limit_reached";
        break;
    case 2:
        ev->rate_limit_marker = "credits_depleted";
        break;
    case 3:
        ev->rate_limit_marker = NULL;
        break;
    case 4:
        ev->rate_limit_marker = NULL;
        ev->error_body = "{\"error\":{\"code\":\"insufficient_quota\"}}";
        break;
    case 5:
        ev->rate_limit_marker = "workspace_owner_usage_limit_reached ";
        break;
    case 6:
        ev->rate_limit_marker = "workspace_owner_usage_limit_reached";
        ev->died_midstream = 1;
        break;
    case 7:
        ev->status = 500;
        ev->rate_limit_marker = "workspace_owner_usage_limit_reached";
        break;
    case 8:
        ev->status = 401;
        ev->rate_limit_marker = NULL;
        break;
    case 9:
        ev->status = 403;
        ev->rate_limit_marker = "workspace_owner_usage_limit_reached";
        break;
    case 10:
        ev->rate_limit_marker = "WORKSPACE_OWNER_USAGE_LIMIT_REACHED";
        break;
    case 11:
        *pass_null = 1;
        break;
    default:
        ev->status = 200;
        ev->rate_limit_marker = "workspace_owner_usage_limit_reached";
        break;
    }
}

static const char *pin_target_str(const struct env_cfg *cfg, int arg)
{
    int n = cfg->n;
    if (arg < n)
        return cfg->key[arg];
    if (arg < 2 * n)
        return cfg->label[arg - n];
    if (arg < 3 * n)
        return cfg->id[arg - 2 * n];
    if (arg == 3 * n)
        return NULL;
    if (arg == 3 * n + 1)
        return "";
    if (arg == 3 * n + 2)
        return "unknown-account-target";
    return "01:ab|c";
}

static const char *pref_target_str(const struct env_cfg *cfg, int arg)
{
    int n = cfg->n;
    if (arg < n)
        return cfg->key[arg];
    if (arg < 2 * n)
        return cfg->label[arg - n];
    if (arg < 3 * n)
        return cfg->id[arg - 2 * n];
    switch (arg - 3 * n) {
    case 0:
        return NULL;
    case 1:
        return "";
    case 2:
        return "missing-user@nowhere.test";
    case 3:
        return "99:missing@nowhere.test|acct-miss";
    case 4:
        return "01:ab|c";
    default:
        return "0";
    }
}

static void push_switch_notice(const struct env_cfg *cfg, struct nqueue *q, int idx)
{
    nq_push2(q, "%s: switched to account %s", cfg->route_label, cfg->label[idx]);
}

static void model_do_turn(const struct env_cfg *cfg, struct mstate *m)
{
    int n = cfg->n;
    if (cfg->adapter == ADAPTER_KEY_POOL) {
        m->pool_exhausted = 0;
        if (cfg->strategy != STRAT_RR || m->pin_env >= 0 || n == 0)
            return;
        if (!m->rr_started) {
            m->rr_started = 1;
            if (m->serving < 0 || m->serving >= n || !m->env_set[m->serving])
                m->serving = key_initial_index(cfg, m);
            if (m->serving >= 0 && m->serving < n)
                m->rr_cursor = (size_t)(m->serving + 1) % (size_t)n;
            return;
        }
        for (int step = 0; step < n; step++) {
            int idx = (int)(((size_t)step + m->rr_cursor) % (size_t)n);
            if (!m->quota_exhausted[idx] && m->env_set[idx]) {
                m->serving = idx;
                m->rr_cursor = (size_t)(idx + 1) % (size_t)n;
                return;
            }
        }
        return;
    }
    if (cfg->adapter == ADAPTER_STORE_POOL) {
        m->pool_exhausted = 0;
        if (cfg->strategy != STRAT_RR || m->pin_explicit || n == 0)
            return;
        int next = model_rr_turn_step(cfg, m, cfg->store_initial_idx);
        if (next >= 0)
            m->serving = next;
        return;
    }
    /* Codex begin_user_turn never touches pool_exhausted (codex_auth.c:693-706). */
    if (m->pin_explicit || n == 0 || cfg->strategy != STRAT_RR)
        return;
    int next = model_rr_turn_step(cfg, m, m->pool_active);
    if (next >= 0) {
        m->serving = next;
        m->pool_active = next;
    }
}

static int model_failover(const struct env_cfg *cfg, struct mstate *m,
                          const struct http_quota_evidence *ev, struct nqueue *q)
{
    int eligible = evidence_eligible(ev);
    if (cfg->adapter == ADAPTER_KEY_POOL) {
        if (!cfg->caps.has_quota_failover || m->pin_env >= 0 || !eligible)
            return 0;
        int from = (m->serving >= 0 && m->serving < cfg->n) ? m->serving : 0;
        if (cfg->n > 0 && from >= 0)
            m->quota_exhausted[from] = 1;
        int next = model_next_usable(cfg, m, from);
        if (next >= 0) {
            m->pool_exhausted = 0;
            push_switch_notice(cfg, q, next);
            m->serving = next;
            m->rr_cursor = (size_t)(next + 1) % (size_t)cfg->n;
            return 1;
        }
        m->pool_exhausted = 1;
        return 0;
    }
    if (cfg->adapter == ADAPTER_STORE_POOL) {
        if (m->pin_explicit || !cfg->caps.has_quota_failover || !eligible)
            return 0;
        int from = (m->serving >= 0 && m->serving < cfg->n) ? m->serving : 0;
        if (cfg->n > 0 && from >= 0)
            m->quota_exhausted[from] = 1;
        int next = model_next_usable(cfg, m, from);
        if (next >= 0) {
            m->pool_exhausted = 0;
            push_switch_notice(cfg, q, next);
            m->serving = next;
            return 1;
        }
        m->pool_exhausted = 1;
        return 0;
    }
    m->pool_exhausted = 0;
    if (!ev || ev->status == 401)
        return 0;
    if (!eligible || m->pin_explicit || !cfg->caps.has_quota_failover || cfg->n == 0)
        return 0;
    int from = (m->serving >= 0 && m->serving < cfg->n)
                   ? m->serving
                   : ((m->pool_active >= 0 && m->pool_active < cfg->n) ? m->pool_active : 0);
    m->quota_exhausted[from] = 1;
    int next = model_next_usable(cfg, m, from);
    if (next >= 0) {
        m->pool_exhausted = 0;
        push_switch_notice(cfg, q, next);
        m->serving = next;
        m->pool_active = next;
        return 1;
    }
    m->pool_exhausted = 1;
    return 0;
}

static int model_pin(const struct env_cfg *cfg, struct mstate *m, const char *target)
{
    if (cfg->adapter == ADAPTER_KEY_POOL) {
        m->pool_exhausted = 0;
        if (!target) {
            int was_pinned = m->pin_env >= 0;
            m->pin_env = -1;
            if (was_pinned) {
                /* Canonical D-CURSOR: after unpin turn #1 holds serving, turn #2 successor. */
                m->rr_cursor = (m->serving >= 0 && m->serving < cfg->n && cfg->n > 0)
                                   ? (size_t)(m->serving + 1) % (size_t)cfg->n
                                   : 0;
                m->rr_started = 0;
            }
            return 0;
        }
        int idx = key_env_index(cfg, target);
        if (idx < 0)
            return -1;
        m->pin_env = idx;
        m->serving = idx;
        return 0;
    }
    if (cfg->adapter == ADAPTER_STORE_POOL) {
        m->pool_exhausted = 0;
        if (!target || !*target) {
            /* store_pool_pin_account calls pool_state_unpin(..., hold_once=1) unconditionally. */
            m->pin_explicit = 0;
            m->rr_hold_once = 1;
            m->pin_key_idx = (m->serving >= 0 && m->serving < cfg->n) ? m->serving : -1;
            return 0;
        }
        int found[MAX_POOL] = {0};
        int nfound = resolve_pool_target(cfg, target, 1, found);
        if (nfound != 1 || !model_pinnable(m, found[0]))
            return -1;
        int idx = found[0];
        m->pin_key_idx = idx;
        m->pin_explicit = 1;
        m->serving = idx;
        m->rr_hold_once = 1;
        return 0;
    }
    if (!target || !*target) {
        /* codex_auth_session_pin calls pool_state_unpin(..., hold_once=0) unconditionally. */
        m->pin_explicit = 0;
        m->rr_hold_once = 0;
        m->pin_key_idx = (m->serving >= 0 && m->serving < cfg->n) ? m->serving : -1;
        return 0;
    }
    int found[MAX_POOL] = {0};
    int nfound = resolve_pool_target(cfg, target, 1, found);
    if (nfound != 1 || !model_pinnable(m, found[0]))
        return -1;
    int idx = found[0];
    m->serving = idx;
    m->pool_active = idx;
    m->pin_key_idx = idx;
    m->pin_explicit = 1;
    m->pool_exhausted = 0;
    return 0;
}

static void codex_adopt_preferred(struct mstate *m, int idx)
{
    m->serving = idx;
    m->pool_active = idx;
    m->pin_key_idx = idx;
    m->pin_explicit = 0;
    m->pool_exhausted = 0;
    m->rr_hold_once = 1;
}

static int codex_fallback_missing(const struct env_cfg *cfg, struct mstate *m, struct nqueue *q)
{
    int def = cfg->store_active_pool_idx;
    if (def < 0 || def >= cfg->n || !member_usable(cfg, m, def))
        def = model_first_usable_from(cfg, m, def);
    if (def < 0)
        def = model_first_usable_from(cfg, m, 0);
    if (def < 0)
        return PROVIDER_PREFERRED_MISSING;
    codex_adopt_preferred(m, def);
    m->rr_hold_once = 1;
    char tmp[NOTICE_CAP];
    snprintf(tmp, sizeof(tmp), "codex: session account unavailable — using %s", cfg->label[def]);
    nq_push(q, tmp);
    return PROVIDER_PREFERRED_MISSING;
}

static int model_pref(const struct env_cfg *cfg, struct mstate *m, const char *target,
                      struct nqueue *q)
{
    if (cfg->adapter == ADAPTER_KEY_POOL) {
        m->pool_exhausted = 0;
        if (!target) {
            m->preferred_env = -1;
            return PROVIDER_PREFERRED_OK;
        }
        int idx = key_env_index(cfg, target);
        if (idx < 0)
            return PROVIDER_PREFERRED_MISSING;
        m->preferred_env = idx;
        if (m->pin_env < 0 && m->env_set[idx]) {
            m->serving = idx;
            m->rr_cursor = (size_t)(idx + 1) % (size_t)cfg->n;
            m->rr_started = 0;
        }
        return PROVIDER_PREFERRED_OK;
    }
    if (cfg->adapter == ADAPTER_STORE_POOL) {
        m->pool_exhausted = 0;
        m->pin_explicit = 0;
        if (!target || !*target)
            return PROVIDER_PREFERRED_OK;
        int found[MAX_POOL] = {0};
        int nfound = resolve_pool_target(cfg, target, 1, found);
        if (nfound != 1 || !model_pinnable(m, found[0]))
            return PROVIDER_PREFERRED_MISSING;
        int idx = found[0];
        m->pin_key_idx = idx;
        m->serving = idx;
        m->rr_hold_once = 1;
        return PROVIDER_PREFERRED_OK;
    }

    m->pin_explicit = 0;
    m->pool_exhausted = 0;
    if (!target || !*target)
        return PROVIDER_PREFERRED_OK;
    char acct[256] = {0};
    int parsed = model_key_decode(target, acct, sizeof(acct));
    if (parsed == 0) {
        int found[MAX_POOL] = {0};
        int nfound = resolve_pool_target(cfg, target, 0, found);
        if (nfound == 1 && model_pinnable(m, found[0])) {
            codex_adopt_preferred(m, found[0]);
            return PROVIDER_PREFERRED_OK;
        }
        return codex_fallback_missing(cfg, m, q);
    }
    if (parsed != 1 || !acct[0])
        return codex_fallback_missing(cfg, m, q);
    int matches[MAX_POOL];
    int nmatches = 0;
    for (int i = 0; i < cfg->n; i++) {
        if (model_pinnable(m, i) && strcmp(cfg->id[i], acct) == 0)
            matches[nmatches++] = i;
    }
    if (nmatches == 1) {
        codex_adopt_preferred(m, matches[0]);
        return PROVIDER_PREFERRED_OK;
    }
    if (nmatches > 1) {
        int def = cfg->store_active_pool_idx;
        int chosen = matches[0];
        for (int i = 0; i < nmatches; i++) {
            if (matches[i] == def)
                chosen = def;
        }
        codex_adopt_preferred(m, chosen);
        nq_push2(q, "codex: session account unavailable — multiple accounts match %s; using %s",
                 acct, cfg->label[chosen]);
        return PROVIDER_PREFERRED_OK;
    }
    return codex_fallback_missing(cfg, m, q);
}

static int model_prepare(const struct env_cfg *cfg, struct mstate *m)
{
    if (cfg->adapter == ADAPTER_KEY_POOL) {
        if (m->pin_env >= 0)
            m->serving = m->pin_env;
        else if (m->serving < 0 || m->serving >= cfg->n || !m->env_set[m->serving])
            m->serving = key_initial_index(cfg, m);
        return (m->serving >= 0 && m->serving < cfg->n && m->env_set[m->serving]) ? 0 : -1;
    }
    if (cfg->adapter == ADAPTER_STORE_POOL) {
        if (m->pin_explicit && m->pin_key_idx >= 0) {
            if (model_pinnable(m, m->pin_key_idx)) {
                m->serving = m->pin_key_idx;
                return 0;
            }
            return -1;
        }
        if (m->serving >= 0 && m->serving < cfg->n && model_pinnable(m, m->serving))
            return 0;
        if (cfg->store_initial_idx < 0)
            return -1;
        m->serving = cfg->store_initial_idx;
        return 0;
    }
    return 0;
}

static void model_restart(const struct env_cfg *cfg, struct mstate *m)
{
    unsigned char env_save[MAX_POOL];
    memcpy(env_save, m->env_set, sizeof(env_save));
    memcpy(m, &cfg->init_model, sizeof(*m));
    if (cfg->adapter == ADAPTER_KEY_POOL) {
        memcpy(m->env_set, env_save, sizeof(m->env_set));
        m->serving = key_initial_index(cfg, m);
        m->rr_cursor = m->serving >= 0 ? (size_t)(m->serving + 1) % (size_t)cfg->n : 0;
        m->rr_started = 0;
    }
}

/* Returns expected return code (pin_account, set_preferred, failover, prepare); pushes expected
 * notices onto q. Model FIFO is drained per step so m itself needs no queue storage. */
static int model_step(const struct env_cfg *cfg, struct mstate *m, struct action a,
                      struct nqueue *q)
{
    switch (a.kind) {
    case ACT_TURN_BURST:
        for (int i = 0; i < a.arg; i++)
            model_do_turn(cfg, m);
        return 0;
    case ACT_FAILOVER: {
        struct http_quota_evidence ev;
        int pass_null = 0;
        build_evidence(a.arg, &ev, &pass_null);
        return model_failover(cfg, m, pass_null ? NULL : &ev, q);
    }
    case ACT_PIN:
        return model_pin(cfg, m, pin_target_str(cfg, a.arg));
    case ACT_PREF:
        return model_pref(cfg, m, pref_target_str(cfg, a.arg), q);
    case ACT_ENV_SET:
        m->env_set[a.arg] = 1;
        return 0;
    case ACT_ENV_UNSET:
        m->env_set[a.arg] = 0;
        return 0;
    case ACT_PREPARE:
        return model_prepare(cfg, m);
    default:
        model_restart(cfg, m);
        return 0;
    }
}

static void inst_close(struct inst *inst)
{
    if (inst->cfg && inst->cfg->adapter == ADAPTER_CODEX) {
        if (inst->ops && inst->ops->destroy)
            inst->ops->destroy(inst->auth_state);
    } else if (inst->provider) {
        inst->provider->destroy(inst->provider);
    }
    inst->provider = NULL;
    inst->ops = NULL;
    inst->auth_state = NULL;
}

static int inst_open(struct inst *inst, const struct env_cfg *cfg)
{
    memset(inst, 0, sizeof(*inst));
    inst->cfg = cfg;
    if (config_load(cfg->config_json) != 0)
        return -1;
    if (cfg->adapter == ADAPTER_CODEX) {
        struct provider_def def = {0};
        def.id = "codex";
        def.base_url = "https://chatgpt.com/backend-api/codex";
        struct http_auth_source src = {0};
        if (codex_auth_source(&def, &src) != 0 || !src.ops)
            return -2;
        inst->ops = src.ops;
        inst->auth_state = src.state;
        return 0;
    }
    struct provider_def def = {0};
    def.id = cfg->route_label;
    def.base_url = "http://127.0.0.1:1/v1";
    inst->provider = http_provider_new(&def);
    if (!inst->provider)
        return -3;
    const struct http_auth_source *auth = http_provider_auth(inst->provider);
    if (!auth || !auth->ops)
        return -4;
    inst->ops = auth->ops;
    inst->auth_state = auth->state;
    return 0;
}

static void cfg_apply_initial_env(const struct env_cfg *cfg)
{
    for (int i = 0; i < cfg->n; i++) {
        if (cfg->env_init[i])
            setenv(cfg->key[i], cfg->env_val[i], 1);
        else
            unsetenv(cfg->key[i]);
    }
}

static char *make_jwt(const char *email, int i)
{
    char hdr[] = "eyJhbGciOiJub25lIn0";
    json_t *claims = json_object();
    json_object_set_new(claims, "exp", json_integer(4102444800));
    char sub[32];
    snprintf(sub, sizeof(sub), "sub-%d", i);
    json_object_set_new(claims, "sub", json_string(sub));
    if (email && email[0])
        json_object_set_new(claims, "email", json_string(email));
    char *raw = json_dumps(claims, JSON_COMPACT);
    json_decref(claims);
    size_t plen = 0;
    char *b64 = base64url_encode(raw, strlen(raw), &plen);
    free(raw);
    char *jwt = xasprintf("%s.%s.c2ln", hdr, b64);
    free(b64);
    return jwt;
}

static int read_store_bytes(char **out, size_t *out_len)
{
    char *path = cred_store_file_path();
    if (!path)
        return -1;
    char *data = fs_read_file(path, out_len);
    free(path);
    if (!data)
        return -1;
    *out = data;
    return 0;
}

static int cfg_build(struct env_cfg *cfg, int adapter, int strategy, int shape, int all_env)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->adapter = adapter;
    cfg->strategy = strategy;
    cfg->shape = shape;
    cfg->caps = caps_for(adapter);
    snprintf(cfg->route_label, sizeof(cfg->route_label), "%s",
             adapter == ADAPTER_KEY_POOL ? "kpm0del"
                                         : (adapter == ADAPTER_STORE_POOL ? "spm0del" : "codex"));
    snprintf(cfg->store_key, sizeof(cfg->store_key), "%s",
             adapter == ADAPTER_CODEX ? "codex" : cfg->route_label);

    switch (shape) {
    case SHAPE_N0:
        cfg->n = 0;
        break;
    case SHAPE_N1:
        cfg->n = 1;
        break;
    case SHAPE_N2:
        cfg->n = 2;
        break;
    case SHAPE_N4_NULL_EMAIL:
        cfg->n = 4;
        break;
    default:
        cfg->n = 3;
        break;
    }
    int n = cfg->n;
    static const char *const ids[4] = {"ws-alpha", "ws-beta", "ws-gamma", "ws-delta"};
    static const char *const mails[4] = {"alpha@ex.test", "beta@ex.test", "gamma@ex.test",
                                         "delta@ex.test"};

    for (int i = 0; i < n; i++) {
        snprintf(cfg->env_val[i], sizeof(cfg->env_val[i]), "env-secret-%d", i);
        snprintf(cfg->id[i], sizeof(cfg->id[i]), "%s", ids[i]);
        snprintf(cfg->email[i], sizeof(cfg->email[i]), "%s", mails[i]);
        cfg->enabled_init[i] = 1;
        cfg->needs_relogin_init[i] = 0;
        cfg->env_init[i] = (all_env || i < 2 || n == 1) ? 1 : 0;
        if (adapter == ADAPTER_KEY_POOL)
            cfg->env_init[i] = (all_env || i < 2) ? 1 : (n == 1 ? 1 : 0);

        if (shape == SHAPE_WS_COLLIDE) {
            snprintf(cfg->id[i], sizeof(cfg->id[i]), "ws-shared-id");
        } else if (shape == SHAPE_EMAIL_2WS && i < 2) {
            snprintf(cfg->email[i], sizeof(cfg->email[i]), "shared@ex.test");
        } else if (shape == SHAPE_N4_NULL_EMAIL && i >= 2) {
            cfg->email[i][0] = '\0';
        } else if (shape == SHAPE_FLAGS) {
            if (i == 0)
                cfg->enabled_init[i] = 0;
            if (i == 1) {
                cfg->enabled_init[i] = 0;
                cfg->needs_relogin_init[i] = 1;
            }
        }
        char *jwt = make_jwt(cfg->email[i], i);
        snprintf(cfg->token[i], sizeof(cfg->token[i]), "%s", jwt);
        free(jwt);
    }

    for (int i = 0; i < n; i++) {
        if (adapter == ADAPTER_KEY_POOL) {
            snprintf(cfg->key[i], sizeof(cfg->key[i]), "HAXPM_E%d", i);
            snprintf(cfg->label[i], sizeof(cfg->label[i]), "%.95s", cfg->key[i]);
            snprintf(cfg->id[i], sizeof(cfg->id[i]), "%.95s", cfg->key[i]);
            cfg->email[i][0] = '\0';
            cfg->enabled_init[i] = 1;
            cfg->needs_relogin_init[i] = 0;
        } else {
            if (cfg->email[i][0]) {
                size_t elen = strnlen(cfg->email[i], sizeof(cfg->email[i]) - 1);
                snprintf(cfg->key[i], sizeof(cfg->key[i]), "%zu:%.60s|%.60s", elen, cfg->email[i],
                         cfg->id[i]);
            } else {
                snprintf(cfg->key[i], sizeof(cfg->key[i]), "%.60s", cfg->id[i]);
            }
            snprintf(cfg->label[i], sizeof(cfg->label[i]), "%s",
                     cfg->email[i][0] ? cfg->email[i] : cfg->id[i]);
        }
    }

    /* env_names_env list for key_pool config */
    size_t off = 0;
    for (int i = 0; i < n && off < sizeof(cfg->env_names_env); i++) {
        int w = snprintf(cfg->env_names_env + off, sizeof(cfg->env_names_env) - off, "%s%s",
                         i ? "," : "", cfg->key[i]);
        if (w > 0)
            off += (size_t)w;
    }

    if (adapter == ADAPTER_KEY_POOL) {
        const char *strat = strategy == STRAT_RR ? "round-robin" : "failover";
        cfg->config_json =
            xasprintf("{\"providers\":{\"kpm0del\":{\"api_key_pool_env\":\"%s\",\"accounts\":"
                      "{\"storage\":\"env\",\"strategy\":\"%s\",\"quota_failover\":true,"
                      "\"classifier\":\"codex-workspace-usage\"}}}}",
                      cfg->env_names_env, strat);
        cfg_apply_initial_env(cfg);
    } else {
        const char *strat = strategy == STRAT_RR ? "round-robin" : "failover";
        json_t *entry = json_object();
        json_t *accounts = json_array();
        for (int i = 0; i < n; i++) {
            json_t *row = json_object();
            json_object_set_new(row, "account_id", json_string(cfg->id[i]));
            json_object_set_new(row, "access_token", json_string(cfg->token[i]));
            char rt[32];
            snprintf(rt, sizeof(rt), "rt-%d", i);
            json_object_set_new(row, "refresh_token", json_string(rt));
            if (cfg->email[i][0]) {
                json_object_set_new(row, "email", json_string(cfg->email[i]));
                char *idjwt = make_jwt(cfg->email[i], i);
                json_object_set_new(row, "id_token", json_string(idjwt));
                free(idjwt);
            }
            if (!cfg->enabled_init[i])
                json_object_set_new(row, "disabled", json_true());
            if (cfg->needs_relogin_init[i])
                json_object_set_new(row, "needs_relogin", json_true());
            json_array_append_new(accounts, row);
        }
        json_object_set_new(entry, "accounts", accounts);
        if (n > 0)
            json_object_set_new(entry, "active_account_id", json_string(cfg->key[0]));
        int rc = cred_store_set(cfg->store_key, entry);
        json_decref(entry);
        if (rc != 0)
            return -1;
        if (adapter == ADAPTER_STORE_POOL)
            cfg->config_json =
                xasprintf("{\"providers\":{\"spm0del\":{\"accounts\":{\"storage\":\"cred_store\","
                          "\"strategy\":\"%s\",\"quota_failover\":true,"
                          "\"classifier\":\"codex-workspace-usage\"}}}}",
                          strat);
        else
            cfg->config_json =
                xasprintf("{\"providers\":{\"codex\":{\"accounts\":{\"strategy\":\"%s\","
                          "\"quota_failover\":true,\"classifier\":\"codex-workspace-usage\"}}}}",
                          strat);
        if (read_store_bytes(&cfg->store_bytes, &cfg->store_len) != 0)
            return -1;
    }

    struct mstate *m = &cfg->init_model;
    memset(m, 0, sizeof(*m));
    m->pin_env = -1;
    m->preferred_env = -1;
    m->pin_key_idx = -1;
    for (int i = 0; i < n; i++) {
        m->present[i] = 1;
        m->enabled[i] = (unsigned char)(cfg->enabled_init[i]);
        m->needs_relogin[i] = (unsigned char)(cfg->needs_relogin_init[i]);
        m->env_set[i] = (unsigned char)(cfg->env_init[i]);
    }
    if (adapter == ADAPTER_KEY_POOL) {
        m->serving = key_initial_index(cfg, m);
        m->rr_cursor = m->serving >= 0 ? (size_t)(m->serving + 1) % (size_t)n : 0;
        cfg->store_initial_idx = -1;
        cfg->store_active_pool_idx = -1;
        return 0;
    }
    /* store_pool ctor: current = store_pool_initial_index (first enabled && !needs_relogin row),
     * pin_key = key_at(current), pin_explicit = 0, rr_hold_once = 1. */
    int initial = -1;
    for (int i = 0; i < n; i++) {
        if (m->enabled[i] && !m->needs_relogin[i]) {
            initial = i;
            break;
        }
    }
    cfg->store_initial_idx = initial;
    cfg->store_active_pool_idx = n > 0 ? 0 : -1;
    if (adapter == ADAPTER_CODEX) {
        /* codex ctor loads store active_account_id row (row 0 here) into session->auth, then
         * sync_current_account + set_pool_binding bind pin_key to that row's pool key. */
        m->serving = n > 0 ? 0 : -1;
        m->pool_active = m->serving >= 0 ? m->serving : 0;
        m->pin_key_idx = m->serving;
    } else {
        m->serving = initial;
        m->pool_active = initial < 0 ? 0 : initial;
        m->pin_key_idx = initial;
    }
    m->rr_hold_once = 1;
    return 0;
}

static void cfg_free(struct env_cfg *cfg)
{
    free(cfg->config_json);
    cfg->config_json = NULL;
    free(cfg->store_bytes);
    cfg->store_bytes = NULL;
}

static void real_step(struct inst *inst, struct action a, int *ret_out)
{
    const struct env_cfg *cfg = inst->cfg;
    *ret_out = 0;
    switch (a.kind) {
    case ACT_TURN_BURST:
        for (int i = 0; i < a.arg; i++)
            inst->ops->begin_user_turn(inst->auth_state);
        break;
    case ACT_FAILOVER: {
        struct http_quota_evidence ev;
        int pass_null = 0;
        build_evidence(a.arg, &ev, &pass_null);
        *ret_out = inst->ops->failover(inst->auth_state, pass_null ? NULL : &ev, NULL, NULL);
        break;
    }
    case ACT_PIN:
        *ret_out = inst->ops->pin_account(inst->auth_state, pin_target_str(cfg, a.arg));
        break;
    case ACT_PREF:
        *ret_out = inst->ops->set_preferred(inst->auth_state, pref_target_str(cfg, a.arg));
        break;
    case ACT_ENV_SET:
        if (setenv(cfg->key[a.arg], cfg->env_val[a.arg], 1) != 0)
            *ret_out = -99;
        break;
    case ACT_ENV_UNSET:
        if (unsetenv(cfg->key[a.arg]) != 0)
            *ret_out = -99;
        break;
    case ACT_PREPARE:
        *ret_out = inst->ops->prepare(inst->auth_state, 0, NULL, NULL);
        break;
    default: {
        inst_close(inst);
        *ret_out = inst_open(inst, cfg);
        break;
    }
    }
}

enum check_code {
    CHK_OK = 0,
    CHK_RC = 1,
    CHK_ACCOUNT_ID = 2,
    CHK_HARD_PIN = 3,
    CHK_NOTICES = 4,
    CHK_HEADERS = 5,
    CHK_STORE = 6,
    CHK_POOL_EXHAUSTED = 7,
    CHK_POOL_SIZE = 8,
    CHK_INVARIANT = 9,
};

static void set_fail(struct check_res *cr, int code, const char *fmt, ...)
{
    if (cr->failed)
        return;
    cr->failed = 1;
    cr->code = code;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cr->why, sizeof(cr->why), fmt, ap);
    va_end(ap);
}

static int count_hdr_prefix(char **hs, const char *prefix)
{
    if (!hs)
        return 0;
    size_t plen = strlen(prefix);
    int n = 0;
    for (int i = 0; hs[i]; i++) {
        if (strncmp(hs[i], prefix, plen) == 0)
            n++;
    }
    return n;
}

static int has_hdr_exact(char **hs, const char *want)
{
    if (!hs)
        return 0;
    for (int i = 0; hs[i]; i++) {
        if (strcmp(hs[i], want) == 0)
            return 1;
    }
    return 0;
}

static int str_eq_opt(const char *a, const char *b)
{
    if (!a || !b)
        return a == b;
    return strcmp(a, b) == 0;
}

static void drain_real_notices(const struct http_auth_ops *ops, void *state, struct nqueue *q,
                               struct check_res *cr)
{
    int real_n = 0;
    char first_extra[NOTICE_CAP];
    first_extra[0] = '\0';
    for (int i = 0; i < MAX_NOTICES + 4; i++) {
        char *msg = ops->take_notice ? ops->take_notice(state) : NULL;
        if (!msg)
            break;
        if (real_n < q->n && strcmp(msg, q->text[real_n]) != 0) {
            set_fail(cr, CHK_NOTICES, "notice[%d] expected '%s' got '%s'", real_n, q->text[real_n],
                     msg);
        } else if (real_n >= q->n) {
            snprintf(first_extra, sizeof(first_extra), "%s", msg);
            set_fail(cr, CHK_NOTICES, "unexpected extra notice[%d] '%s' (model expected %d)",
                     real_n, msg, q->n);
        }
        real_n++;
        free(msg);
    }
    if (!cr->failed && real_n < q->n)
        set_fail(cr, CHK_NOTICES, "notice[%d] expected '%s' got NULL (model FIFO %d, real %d)",
                 real_n, q->text[real_n], q->n, real_n);
    q->n = 0;
}

static int check_observables(const struct env_cfg *cfg, struct inst *inst, const struct mstate *m,
                             struct nqueue *q, struct check_res *cr, int report)
{
    int n = cfg->n;
    size_t want_ps = (size_t)(n < 0 ? 0 : n);
    if (inst->ops->pool_size && inst->ops->pool_size(inst->auth_state) != want_ps)
        set_fail(cr, CHK_POOL_SIZE, "pool_size() expected %zu got %zu", want_ps,
                 inst->ops->pool_size(inst->auth_state));

    int want_hp = (cfg->adapter == ADAPTER_KEY_POOL) ? (m->pin_env >= 0) : m->pin_explicit;
    int got_hp = inst->ops->is_hard_pinned ? inst->ops->is_hard_pinned(inst->auth_state) : 0;
    if (!!got_hp != !!want_hp)
        set_fail(cr, CHK_HARD_PIN, "is_hard_pinned() expected %d got %d", want_hp, got_hp);

    const char *want_aid = NULL;
    if (cfg->adapter == ADAPTER_CODEX) {
        if (m->pin_key_idx >= 0 && m->pin_key_idx < n)
            want_aid = cfg->key[m->pin_key_idx];
    } else {
        if (m->serving >= 0 && m->serving < n)
            want_aid = cfg->key[m->serving];
    }
    const char *got_aid = inst->ops->account_id ? inst->ops->account_id(inst->auth_state) : NULL;
    if (!str_eq_opt(want_aid, got_aid))
        set_fail(cr, CHK_ACCOUNT_ID, "account_id() expected '%s' got '%s'",
                 want_aid ? want_aid : "(null)", got_aid ? got_aid : "(null)");

    drain_real_notices(inst->ops, inst->auth_state, q, cr);

    char **headers = inst->ops->headers(inst->auth_state, "sess-pool-model", 1);
    if (cfg->adapter == ADAPTER_CODEX && n > 0) {
        int idx = m->serving;
        if (idx < 0 || idx >= n)
            idx = 0;
        char *wb = xasprintf("Authorization: Bearer %s", cfg->token[idx]);
        char *wa = xasprintf("chatgpt-account-id: %s", cfg->id[idx]);
        if (count_hdr_prefix(headers, "Authorization:") != 1 || !has_hdr_exact(headers, wb))
            set_fail(cr, CHK_HEADERS, "codex Bearer header mismatch for serving idx %d", idx);
        else if (count_hdr_prefix(headers, "chatgpt-account-id:") != 1 ||
                 !has_hdr_exact(headers, wa))
            set_fail(cr, CHK_HEADERS, "codex chatgpt-account-id header mismatch for idx %d", idx);
        else if (codex_auth_session_pool_current((struct codex_auth_session *)inst->auth_state) !=
                 (size_t)idx)
            set_fail(cr, CHK_HEADERS, "codex pool_current() mismatch for serving idx %d", idx);
        free(wb);
        free(wa);
    } else if (cfg->adapter == ADAPTER_STORE_POOL) {
        int hidx = -1;
        if (m->pin_explicit && m->pin_key_idx >= 0 && m->pin_key_idx < n &&
            model_pinnable(m, m->pin_key_idx))
            hidx = m->pin_key_idx;
        else if (m->serving >= 0 && m->serving < n && model_pinnable(m, m->serving))
            hidx = m->serving;
        else
            hidx = cfg->store_initial_idx;
        char *wb =
            hidx >= 0 && hidx < n ? xasprintf("Authorization: Bearer %s", cfg->token[hidx]) : NULL;
        int want_n = wb ? 1 : 0;
        if (count_hdr_prefix(headers, "Authorization:") != want_n ||
            (wb && !has_hdr_exact(headers, wb)))
            set_fail(cr, CHK_HEADERS, "store_pool Bearer mismatch (expected hidx=%d)", hidx);
        free(wb);
    } else {
        int hidx = (m->pin_env >= 0 && m->pin_env < n) ? m->pin_env : m->serving;
        if (hidx < 0 || hidx >= n || (m->pin_env < 0 && !m->env_set[hidx]))
            hidx = key_initial_index(cfg, m);
        const char *tok = (hidx >= 0 && hidx < n && m->env_set[hidx]) ? cfg->env_val[hidx] : NULL;
        char *wb = tok ? xasprintf("Authorization: Bearer %s", tok) : NULL;
        int want_n = wb ? 1 : 0;
        if (count_hdr_prefix(headers, "Authorization:") != want_n ||
            (wb && !has_hdr_exact(headers, wb)))
            set_fail(cr, CHK_HEADERS, "key_pool Bearer mismatch (expected hidx=%d)", hidx);
        free(wb);
    }
    string_array_free(headers);

    if (inst->ops->error_message) {
        char *em429 = inst->ops->error_message(inst->auth_state, 429, NULL);
        if (!!em429 != !!m->pool_exhausted)
            set_fail(cr, CHK_POOL_EXHAUSTED, "pool_exhausted mismatch: expected %d via 429 msg",
                     m->pool_exhausted);
        free(em429);
        char *em500 = inst->ops->error_message(inst->auth_state, 500, NULL);
        if (em500)
            set_fail(cr, CHK_POOL_EXHAUSTED, "unexpected error_message(500) '%s'", em500);
        free(em500);
    }

    if (cfg->store_bytes) {
        char *cur = NULL;
        size_t cur_len = 0;
        if (read_store_bytes(&cur, &cur_len) != 0 || cur_len != cfg->store_len ||
            memcmp(cur, cfg->store_bytes, cfg->store_len) != 0) {
            set_fail(cr, CHK_STORE,
                     "scratch store file changed (store_active / active_account_id)");
        }
        free(cur);
    }

    if (cr->failed && report)
        FAIL("%s (adapter=%s strategy=%s shape=%d)", cr->why, adapter_name(cfg->adapter),
             cfg->strategy == STRAT_RR ? "round-robin" : "failover", cfg->shape);
    return cr->failed ? 0 : 1;
}

static int model_invariants_ok(const struct env_cfg *cfg, const struct mstate *before,
                               const struct mstate *after, struct action a, const char **why);

static int do_step(const struct env_cfg *cfg, struct inst *inst, struct mstate *m, struct action a,
                   struct check_res *cr, int report)
{
    struct mstate before = *m;
    struct nqueue q = {.n = 0};
    int want_rc = model_step(cfg, m, a, &q);
    const char *inv_why = NULL;
    if (!model_invariants_ok(cfg, &before, m, a, &inv_why)) {
        set_fail(cr, CHK_INVARIANT, "model invariant failed: %s (action kind %d arg %d)", inv_why,
                 a.kind, a.arg);
        if (inst->ops) {
            struct nqueue drain_q = {.n = 0};
            struct check_res dummy = {0};
            drain_real_notices(inst->ops, inst->auth_state, &drain_q, &dummy);
        }
        real_step(inst, a, &want_rc);
        return 0;
    }
    int got_rc = 0;
    real_step(inst, a, &got_rc);
    if (want_rc != got_rc) {
        char buf[WHY_CAP];
        snprintf(buf, sizeof(buf), "return code expected %d got %d for kind %d arg %d", want_rc,
                 got_rc, a.kind, a.arg);
        if (inst->ops) {
            struct check_res tmp = {0};
            drain_real_notices(inst->ops, inst->auth_state, &q, &tmp);
        }
        set_fail(cr, CHK_RC, "%s", buf);
        if (report)
            FAIL("%s (adapter=%s shape=%d)", cr->why, adapter_name(cfg->adapter), cfg->shape);
        return 0;
    }
    if (!inst->ops || !inst->auth_state) {
        set_fail(cr, CHK_RC, "instance lost ops after action kind %d arg %d", a.kind, a.arg);
        if (report)
            FAIL("%s (adapter=%s)", cr->why, adapter_name(cfg->adapter));
        return 0;
    }
    return check_observables(cfg, inst, m, &q, cr, report);
}

static const char *const ev_names[13] = {
    "owner429",     "member429",       "credits429", "bare429", "body_insuff",
    "owner_space",  "owner_midstream", "500_marker", "401",     "403_marker",
    "upper_marker", "null_ev",         "200_marker",
};

static void action_label(const struct env_cfg *cfg, struct action a, char *buf, size_t sz)
{
    int n = cfg->n;
    switch (a.kind) {
    case ACT_TURN_BURST:
        snprintf(buf, sz, "turn_burst(%d)", a.arg);
        break;
    case ACT_FAILOVER:
        snprintf(buf, sz, "failover(%s)", (a.arg >= 0 && a.arg < 13) ? ev_names[a.arg] : "?");
        break;
    case ACT_PIN:
        snprintf(buf, sz, "pin(%s)", a.arg == 3 * n ? "NULL" : pin_target_str(cfg, a.arg));
        break;
    case ACT_PREF:
        snprintf(buf, sz, "set_preferred(%s)",
                 a.arg == 3 * n ? "NULL" : pref_target_str(cfg, a.arg));
        break;
    case ACT_ENV_SET:
        snprintf(buf, sz, "env_set(%s)", a.arg >= 0 && a.arg < n ? cfg->key[a.arg] : "?");
        break;
    case ACT_ENV_UNSET:
        snprintf(buf, sz, "env_unset(%s)", a.arg >= 0 && a.arg < n ? cfg->key[a.arg] : "?");
        break;
    case ACT_PREPARE:
        snprintf(buf, sz, "prepare(no_refresh)");
        break;
    default:
        snprintf(buf, sz, "restart_process");
        break;
    }
}

static void format_trace(const struct env_cfg *cfg, const struct action *acts, size_t n, char *out,
                         size_t out_sz)
{
    size_t off = 0;
    out[0] = '\0';
    for (size_t i = 0; i < n && off + 4 < out_sz; i++) {
        char lbl[256];
        action_label(cfg, acts[i], lbl, sizeof(lbl));
        int w = snprintf(out + off, out_sz - off, "%s%s", i ? " -> " : "", lbl);
        if (w < 0)
            break;
        if ((size_t)w >= out_sz - off) {
            off = out_sz - 1;
            break;
        }
        off += (size_t)w;
    }
}

static int replay_fresh(const struct env_cfg *cfg, const struct action *seq, size_t n,
                        int resync_cursor, struct check_res *out_cr, int report)
{
    (void)resync_cursor;
    cfg_apply_initial_env(cfg);
    struct inst inst;
    if (inst_open(&inst, cfg) != 0) {
        inst_close(&inst);
        if (out_cr)
            set_fail(out_cr, CHK_RC, "fresh instance open failed during replay");
        return 0;
    }
    struct mstate m;
    memcpy(&m, &cfg->init_model, sizeof(m));
    struct check_res cr = {0};
    for (size_t i = 0; i < n; i++) {
        memset(&cr, 0, sizeof(cr));
        if (!do_step(cfg, &inst, &m, seq[i], &cr, 0)) {
            if (out_cr)
                memcpy(out_cr, &cr, sizeof(cr));
            if (report) {
                FAIL("repro failure at step %zu: %s (adapter=%s strategy=%s shape=%d)", i, cr.why,
                     adapter_name(cfg->adapter),
                     cfg->strategy == STRAT_RR ? "round-robin" : "failover", cfg->shape);
            }
            inst_close(&inst);
            return 0;
        }
    }
    inst_close(&inst);
    return 1;
}

static uint64_t hash_bytes(const void *p, size_t n)
{
    const unsigned char *b = p;
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)b[i];
        h *= UINT64_C(0x100000001b3);
    }
    return h;
}

/* Bounded greedy chunk-deletion shrinker preserving failure kind target_code. */
static size_t shrink_trace(const struct env_cfg *cfg, const struct action *in_seq, size_t in_n,
                           int resync_cursor, int target_code, struct action *out_seq)
{
    struct action *cur = malloc(sizeof(*cur) * (in_n + 1));
    struct action *cand = malloc(sizeof(*cand) * (in_n + 1));
    memcpy(cur, in_seq, sizeof(*cur) * in_n);
    size_t len = in_n;
    for (size_t chunk = len > 1 ? len / 2 : 1; chunk >= 1; chunk /= 2) {
        size_t pos = 0;
        int tries = 0;
        while (pos < len && tries < 20) {
            size_t cnt = (pos + chunk <= len) ? chunk : (len - pos);
            size_t clen = len - cnt;
            memcpy(cand, cur, sizeof(*cand) * pos);
            memcpy(cand + pos, cur + pos + cnt, sizeof(*cand) * (len - pos - cnt));
            struct check_res cr = {0};
            int clean = replay_fresh(cfg, cand, clen, resync_cursor, &cr, 0);
            tries++;
            if (!clean && cr.code == target_code) {
                memcpy(cur, cand, sizeof(*cur) * clen);
                len = clen;
                if (len == 1)
                    break;
            } else {
                pos++;
            }
        }
        if (chunk == 1)
            break;
    }
    memcpy(out_seq, cur, sizeof(*out_seq) * len);
    free(cur);
    free(cand);
    return len;
}

static int model_failover_pass_ok(const struct env_cfg *cfg, const struct mstate *from,
                                  const char **why)
{
    int hp = (cfg->adapter == ADAPTER_KEY_POOL) ? (from->pin_env >= 0) : from->pin_explicit;
    if (!cfg->caps.has_quota_failover || hp || cfg->n <= 1)
        return 1;
    struct mstate m = *from;
    struct nqueue q = {.n = 0};
    int seen[MAX_POOL];
    int nseen = 0;
    if (m.serving >= 0 && m.serving < cfg->n)
        seen[nseen++] = m.serving;
    for (int step = 0; step <= cfg->n; step++) {
        struct http_quota_evidence ev;
        int pass_null = 0;
        build_evidence(0, &ev, &pass_null);
        q.n = 0;
        int prev_serving = m.serving;
        int rc = model_failover(cfg, &m, &ev, &q);
        if (rc != 1 || m.serving == prev_serving)
            break;
        for (int k = 0; k < nseen; k++) {
            if (seen[k] == m.serving) {
                *why = "A->B->A revisit within one bounded failover pass";
                return 0;
            }
        }
        if (nseen < MAX_POOL)
            seen[nseen++] = m.serving;
    }
    return 1;
}

static int model_invariants_ok(const struct env_cfg *cfg, const struct mstate *before,
                               const struct mstate *after, struct action a, const char **why)
{
    if (memcmp(before->present, after->present, MAX_POOL) != 0 ||
        memcmp(before->enabled, after->enabled, MAX_POOL) != 0 ||
        memcmp(before->needs_relogin, after->needs_relogin, MAX_POOL) != 0) {
        *why = "immutable membership flags changed";
        return 0;
    }
    if (a.kind == ACT_FAILOVER) {
        if (after->pin_key_idx != before->pin_key_idx) {
            *why = "D4 account_pin changed on failover";
            return 0;
        }
        if (after->pin_env != before->pin_env || after->pin_explicit != before->pin_explicit) {
            *why = "hard pin changed on failover";
            return 0;
        }
        if (!model_failover_pass_ok(cfg, before, why))
            return 0;
    }
    int hp = (cfg->adapter == ADAPTER_KEY_POOL) ? (before->pin_env >= 0) : before->pin_explicit;
    if (hp && a.kind == ACT_TURN_BURST && after->serving != before->serving) {
        *why = "hard pin did not block RR begin_user_turn";
        return 0;
    }
    if (hp && a.kind == ACT_FAILOVER &&
        memcmp(after->quota_exhausted, before->quota_exhausted, MAX_POOL) != 0) {
        *why = "hard pin failover modified quota_exhausted";
        return 0;
    }
    return 1;
}

static int build_alphabet(const struct env_cfg *cfg, struct action *alpha)
{
    int k = 0;
    for (int b = 1; b <= 3; b++)
        alpha[k++] = (struct action){ACT_TURN_BURST, b};
    for (int e = 0; e < 13; e++)
        alpha[k++] = (struct action){ACT_FAILOVER, e};
    for (int t = 0; t < 3 * cfg->n + 4; t++)
        alpha[k++] = (struct action){ACT_PIN, t};
    for (int t = 0; t < 3 * cfg->n + 6; t++)
        alpha[k++] = (struct action){ACT_PREF, t};
    if (cfg->caps.can_env && cfg->n > 0) {
        for (int i = 0; i < cfg->n; i++) {
            alpha[k++] = (struct action){ACT_ENV_SET, i};
            alpha[k++] = (struct action){ACT_ENV_UNSET, i};
        }
    }
    alpha[k++] = (struct action){ACT_PREPARE, 0};
    alpha[k++] = (struct action){ACT_RESTART, 0};
    return k;
}

struct mkey {
    uint64_t rr_cursor;
    int32_t ints[11];
    uint8_t flags[4][MAX_POOL];
};

static void mstate_to_key(const struct mstate *m, struct mkey *out)
{
    memset(out, 0, sizeof(*out));
    out->rr_cursor = (uint64_t)m->rr_cursor;
    out->ints[0] = m->serving;
    out->ints[1] = m->pin_env;
    out->ints[2] = m->preferred_env;
    out->ints[3] = m->pin_key_idx;
    out->ints[4] = m->pin_explicit;
    out->ints[5] = m->pool_active;
    out->ints[6] = m->rr_started;
    out->ints[7] = m->rr_hold_once;
    out->ints[8] = m->pool_exhausted;
    memcpy(out->flags[0], m->present, MAX_POOL);
    memcpy(out->flags[1], m->enabled, MAX_POOL);
    memcpy(out->flags[2], m->needs_relogin, MAX_POOL);
    memcpy(out->flags[3], m->quota_exhausted, MAX_POOL);
}

/* Canonical byte serialization of model state (pool order preserved; env_set serialized too). */
static size_t serialize_mstate(const struct mstate *m, unsigned char *buf)
{
    struct mkey k;
    mstate_to_key(m, &k);
    memcpy(buf, &k, sizeof(k));
    memcpy(buf + sizeof(k), m->env_set, MAX_POOL);
    return sizeof(k) + MAX_POOL;
}

struct bnode {
    struct mstate m;
    int parent;
    struct action act;
    int depth;
    int first_child;
    int last_child;
    int next_sibling;
    unsigned char key[sizeof(struct mkey) + MAX_POOL];
};

struct bfs_stats {
    int adapter;
    int strategy;
    int shape;
    int n;
    int visited_states;
    uint64_t bfs_transitions;
    int expanded_states;
    int real_expanded_states;
    uint64_t real_tree_edges;
    uint64_t real_mismatches;
    uint64_t cursor_divs;
    int real_skipped;
    int exhausted;
    double wall_ms;
};

/* Open-addressing hash index over node canonical serializations. */
static int ht_lookup_or_insert(int *slots, size_t ht_cap, struct bnode *nodes, int *count,
                               int max_n, const struct mstate *m, int parent, struct action act,
                               int *is_new)
{
    unsigned char raw[sizeof(struct mkey) + MAX_POOL];
    size_t rlen = serialize_mstate(m, raw);
    uint64_t h = hash_bytes(raw, rlen);
    size_t pos = (size_t)h & (ht_cap - 1);
    for (;;) {
        int idx = slots[pos];
        if (idx == 0) {
            if (*count >= max_n) {
                *is_new = 0;
                return -1;
            }
            int ni = (*count)++;
            nodes[ni].m = *m;
            nodes[ni].parent = parent;
            nodes[ni].act = act;
            nodes[ni].depth = (parent >= 0) ? nodes[parent].depth + 1 : 0;
            nodes[ni].first_child = -1;
            nodes[ni].last_child = -1;
            nodes[ni].next_sibling = -1;
            memcpy(nodes[ni].key, raw, sizeof(raw));
            slots[pos] = ni + 1;
            *is_new = 1;
            return ni;
        }
        int ni = idx - 1;
        if (memcmp(nodes[ni].key, raw, sizeof(raw)) == 0) {
            *is_new = 0;
            return ni;
        }
        pos = (pos + 1) & (ht_cap - 1);
    }
}

/* Pure reference-model exhaustive BFS; returns nodes in BFS discovery order. Newly discovered
 * nodes form a spanning tree via first_child / next_sibling (existing states are not re-linked). */
static struct bnode *pure_bfs(const struct env_cfg *cfg, int max_states, struct bfs_stats *st,
                              struct action *alpha, int n_alpha)
{
    struct bnode *nodes = calloc((size_t)max_states, sizeof(*nodes));
    size_t ht_cap = 1;
    while (ht_cap < (size_t)max_states * 3)
        ht_cap <<= 1;
    int *slots = calloc(ht_cap, sizeof(*slots));
    int count = 0;
    struct mstate root = cfg->init_model;
    int is_new = 0;
    ht_lookup_or_insert(slots, ht_cap, nodes, &count, max_states, &root, -1, (struct action){-1, 0},
                        &is_new);
    for (int head = 0; head < count; head++) {
        st->expanded_states++;
        for (int ai = 0; ai < n_alpha; ai++) {
            struct mstate next = nodes[head].m;
            struct nqueue q = {.n = 0};
            model_step(cfg, &next, alpha[ai], &q);
            st->bfs_transitions++;
            ht_lookup_or_insert(slots, ht_cap, nodes, &count, max_states, &next, head, alpha[ai],
                                &is_new);
            if (is_new) {
                int ni = count - 1;
                if (nodes[head].last_child == -1) {
                    nodes[head].first_child = ni;
                } else {
                    nodes[nodes[head].last_child].next_sibling = ni;
                }
                nodes[head].last_child = ni;
            }
            if (count >= max_states)
                break;
        }
        if (count >= max_states)
            break;
    }
    st->exhausted = (count < max_states) ? 1 : 0;
    st->visited_states = count;
    free(slots);
    return nodes;
}

static int path_for_node(const struct bnode *nodes, int u, struct action *out, size_t cap)
{
    size_t n = 0;
    for (int cur = u; cur > 0; cur = nodes[cur].parent)
        n++;
    size_t total = n;
    for (int cur = u; cur > 0; cur = nodes[cur].parent)
        out[--n] = nodes[cur].act;
    (void)cap;
    return (int)total;
}

static void advance_real_only(const struct env_cfg *cfg, struct inst *inst, struct mstate *m,
                              struct action a)
{
    struct nqueue q = {.n = 0};
    model_step(cfg, m, a, &q);
    int rc = 0;
    real_step(inst, a, &rc);
    if (inst->ops && inst->ops->take_notice) {
        for (int i = 0; i < MAX_NOTICES + 8; i++) {
            char *s = inst->ops->take_notice(inst->auth_state);
            if (!s)
                break;
            free(s);
        }
    }
}

static int restore_real_to_node(const struct env_cfg *cfg, struct inst *inst, struct mstate *m)
{
    inst_close(inst);
    cfg_apply_initial_env(cfg);
    if (inst_open(inst, cfg) != 0)
        return 0;
    memcpy(m, &cfg->init_model, sizeof(*m));
    return 1;
}

static void print_minimal_repro(const struct env_cfg *cfg, const struct action *full, size_t full_n,
                                int resync, const char *tag)
{
    struct check_res cr = {0};
    int clean = replay_fresh(cfg, full, full_n, resync, &cr, 0);
    if (clean) {
        fprintf(stderr,
                "  [%s] could not reproduce %zu-step path on fresh instance; printing as-is\n", tag,
                full_n);
        char *tr = malloc(65536);
        format_trace(cfg, full, full_n, tr, 65536);
        fprintf(stderr, "    trace: %s\n", tr);
        free(tr);
        return;
    }
    struct action *shrunk = malloc(sizeof(*shrunk) * (full_n + 1));
    size_t mlen = shrink_trace(cfg, full, full_n, resync, cr.code, shrunk);
    struct check_res cr2 = {0};
    replay_fresh(cfg, shrunk, mlen, resync, &cr2, 0);
    char *tr = malloc(65536);
    format_trace(cfg, shrunk, mlen, tr, 65536);
    fprintf(stderr,
            "  [%s] minimal repro (len=%zu, code=%d, adapter=%s strategy=%s shape=%d): %s\n"
            "    why: %s\n",
            tag, mlen, cr2.code, adapter_name(cfg->adapter),
            cfg->strategy == STRAT_RR ? "round-robin" : "failover", cfg->shape, tr, cr2.why);
    free(tr);
    free(shrunk);
    FAIL("%s %s/%s shape %d: %s (%s minimal trace len %zu)", tag, adapter_name(cfg->adapter),
         cfg->strategy == STRAT_RR ? "round-robin" : "failover", cfg->shape, cr2.why,
         adapter_name(cfg->adapter), mlen);
}

struct verify_ctx {
    const struct env_cfg *cfg;
    const struct bnode *nodes;
    int expanded_states;
    uint64_t rep_why_hash[6];
    int rep_n;
    struct bfs_stats *st;
};

static void verify_tree_dfs(struct verify_ctx *vc, struct inst *inst, int u, int depth,
                            struct action *path)
{
    if (u >= vc->expanded_states)
        return;
    for (int v = vc->nodes[u].first_child; v != -1; v = vc->nodes[v].next_sibling) {
        struct mstate cur = vc->nodes[u].m;
        struct action a = vc->nodes[v].act;
        struct check_res cr = {0};
        path[depth] = a;
        int ok = do_step(vc->cfg, inst, &cur, a, &cr, 0);
        vc->st->real_tree_edges++;
        if (!ok) {
            vc->st->real_mismatches++;
            uint64_t sig = hash_bytes(cr.why, strlen(cr.why)) ^ ((uint64_t)cr.code << 56);
            int seen = 0;
            for (int i = 0; i < vc->rep_n; i++) {
                if (vc->rep_why_hash[i] == sig)
                    seen = 1;
            }
            if (!seen && vc->rep_n < 6) {
                vc->rep_why_hash[vc->rep_n++] = sig;
                int plen = path_for_node(vc->nodes, u, path, 512);
                path[plen++] = a;
                print_minimal_repro(vc->cfg, path, (size_t)plen, 0, "bfs-edge");
            }
        }
        if (v < vc->expanded_states && depth + 1 < 500) {
            if (!ok) {
                struct mstate rm = vc->cfg->init_model;
                restore_real_to_node(vc->cfg, inst, &rm);
                for (int i = 0; i <= depth; i++)
                    advance_real_only(vc->cfg, inst, &rm, path[i]);
            }
            verify_tree_dfs(vc, inst, v, depth + 1, path);
        }
        /* Restore real instance to parent u for next sibling edge check. */
        struct mstate rm = vc->cfg->init_model;
        restore_real_to_node(vc->cfg, inst, &rm);
        for (int i = 0; i < depth; i++)
            advance_real_only(vc->cfg, inst, &rm, path[i]);
    }
}

static struct action pick_walk_action(const struct env_cfg *cfg, uint64_t *prng)
{
    int n = cfg->n;
    uint64_t r = splitmix64(prng) % 1000;
    if (r < 150) {
        uint64_t b = 1 + splitmix64(prng) % 3;
        return (struct action){ACT_TURN_BURST, (int)b};
    }
    if (r < 480)
        return (struct action){ACT_FAILOVER, (int)(splitmix64(prng) % 13)};
    if (r < 680)
        return (struct action){ACT_PIN, (int)(splitmix64(prng) % (uint64_t)(3 * n + 4))};
    if (r < 850)
        return (struct action){ACT_PREF, (int)(splitmix64(prng) % (uint64_t)(3 * n + 6))};
    if (r < 935 && cfg->caps.can_env && n > 0) {
        int idx = (int)(splitmix64(prng) % (uint64_t)n);
        int kind = (splitmix64(prng) & 1) ? ACT_ENV_SET : ACT_ENV_UNSET;
        return (struct action){kind, idx};
    }
    if (r < 985)
        return (struct action){ACT_PREPARE, 0};
    return (struct action){ACT_RESTART, 0};
}

struct walk_totals {
    int adapter;
    int strategy;
    int seeds_run;
    uint64_t steps;
    uint64_t failed_steps;
    uint64_t restarts;
    double wall_ms;
};

static void run_walks_for_shape(const struct env_cfg *cfg, int num_seeds, int steps_per_seed,
                                const uint64_t *seeds, struct walk_totals *wt)
{
    struct walk_totals local = {cfg->adapter, cfg->strategy, 0, 0, 0, 0, 0.0};
    int64_t t0 = now_ms();
    for (int si = 0; si < num_seeds; si++) {
        uint64_t seed = seeds[si];
        uint64_t prng = seed ^ UINT64_C(0x9e3779b97f4a7c15);
        if (prng == 0)
            prng = 1;
        cfg_apply_initial_env(cfg);
        struct inst inst;
        if (inst_open(&inst, cfg) != 0) {
            inst_close(&inst);
            if (cfg->caps.can_be_empty || cfg->n > 0)
                FAIL("walk instance open failed: %s/%s shape %d", adapter_name(cfg->adapter),
                     cfg->strategy == STRAT_RR ? "round-robin" : "failover", cfg->shape);
            continue;
        }
        struct mstate m = cfg->init_model;
        local.seeds_run++;
        for (int step = 0; step < steps_per_seed; step++) {
            struct action a = pick_walk_action(cfg, &prng);
            if (a.kind == ACT_RESTART)
                local.restarts++;
            struct check_res cr = {0};
            local.steps++;
            if (!do_step(cfg, &inst, &m, a, &cr, 0)) {
                local.failed_steps++;
                fprintf(stderr,
                        "  WALK FAIL seed=0x%llx step=%d adapter=%s strategy=%s shape=%d "
                        "action(kind=%d,arg=%d): %s\n",
                        (unsigned long long)seed, step, adapter_name(cfg->adapter),
                        cfg->strategy == STRAT_RR ? "round-robin" : "failover", cfg->shape, a.kind,
                        a.arg, cr.why);
                /* Bounded window shrink over last up-to-256 actions via deterministic re-run from
                 * seed up to step-start-window. */
                int win = step >= 256 ? 256 : step;
                size_t start_step = (size_t)(step - win);
                struct action *win_seq = malloc(sizeof(*win_seq) * (size_t)(win + 1));
                uint64_t p2 = (seed ^ UINT64_C(0x9e3779b97f4a7c15))
                                  ? (seed ^ UINT64_C(0x9e3779b97f4a7c15))
                                  : 1;
                struct action skip_a;
                for (size_t k = 0; k < start_step; k++)
                    skip_a = pick_walk_action(cfg, &p2);
                (void)skip_a;
                for (int k = 0; k <= win; k++)
                    win_seq[k] = pick_walk_action(cfg, &p2);
                struct check_res wcr = {0};
                if (replay_fresh(cfg, win_seq, win + 1, 0, &wcr, 0) == 0) {
                    struct action *shr = malloc(sizeof(*shr) * (win + 2));
                    size_t sl = shrink_trace(cfg, win_seq, win + 1, 0, wcr.code, shr);
                    char *tr = malloc(65536);
                    format_trace(cfg, shr, sl, tr, 65536);
                    fprintf(stderr, "  walk window minimal repro (len=%zu): %s\n    why: %s\n", sl,
                            tr, wcr.why);
                    free(tr);
                    free(shr);
                } else {
                    fprintf(stderr, "  window replay passed; rerun with HAX_POOL_MODEL_SEED=%llu\n",
                            (unsigned long long)seed);
                }
                free(win_seq);
                FAIL("seeded walk failure seed=0x%llx step=%d %s: %s", (unsigned long long)seed,
                     step, adapter_name(cfg->adapter), cr.why);
                break;
            }
        }
        inst_close(&inst);
    }
    local.wall_ms = (double)(now_ms() - t0);
    wt->adapter = cfg->adapter;
    wt->strategy = cfg->strategy;
    wt->seeds_run += local.seeds_run;
    wt->steps += local.steps;
    wt->failed_steps += local.failed_steps;
    wt->restarts += local.restarts;
    wt->wall_ms += local.wall_ms;
}

/* tests/harness.c constructor unsets HAX_* before main; recover HAX_POOL_MODEL_* overrides from the
 * original process environment block exposed by the kernel on Linux (and accept non-HAX alias). */
static const char *model_env(const char *name)
{
    const char *v = getenv(name);
    if (v)
        return v;
    v = getenv(name[0] == 'H' && name[1] == 'A' && name[2] == 'X' ? name + 4 : name);
    if (v)
        return v;
#ifdef __linux__
    size_t len = 0;
    char *buf = fs_read_file("/proc/self/environ", &len);
    if (!buf)
        return NULL;
    static char val[256];
    val[0] = '\0';
    size_t nl = strlen(name);
    size_t pos = 0;
    while (pos < len) {
        size_t sl = strnlen(buf + pos, len - pos);
        if (sl > nl && sl <= sizeof(val) + nl && buf[pos + nl] == '=' &&
            memcmp(buf + pos, name, nl) == 0) {
            snprintf(val, sizeof(val), "%s", buf + pos + nl + 1);
            break;
        }
        pos += sl + 1;
    }
    free(buf);
    return val[0] ? val : NULL;
#else
    return NULL;
#endif
}

static int env_int_or(const char *name, int def)
{
    const char *v = model_env(name);
    if (!v || !*v)
        return def;
    char *end = NULL;
    long n = strtol(v, &end, 10);
    return (end && *end == '\0' && n > 0 && n <= 100000000) ? (int)n : def;
}

static int compute_real_cap(int visited, int n_alpha, uint64_t edge_budget)
{
    uint64_t cum = 0;
    int k = 0;
    while (k < visited && cum + (uint64_t)n_alpha <= edge_budget) {
        cum += (uint64_t)n_alpha;
        k++;
    }
    return k;
}

static const char *shape_name(int shape)
{
    switch (shape) {
    case SHAPE_N0:
        return "N=0";
    case SHAPE_N1:
        return "N=1";
    case SHAPE_N2:
        return "N=2";
    case SHAPE_N3:
        return "N=3 std";
    case SHAPE_WS_COLLIDE:
        return "N=3 ws-collision";
    case SHAPE_EMAIL_2WS:
        return "N=3 email-2ws";
    case SHAPE_N4_NULL_EMAIL:
        return "N=4 null-email";
    default:
        return "N=3 flags";
    }
}

static int run_config(int adapter, int strategy, int shape, int bfs_max_states,
                      uint64_t real_edge_budget, int steps_per_seed, int single_seed,
                      uint64_t single_seed_val, struct walk_totals *wt)
{
    struct env_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    int all_env = (shape == SHAPE_N4_NULL_EMAIL);
    if (cfg_build(&cfg, adapter, strategy, shape, all_env) != 0) {
        FAIL("cfg_build failed for adapter=%d strategy=%d shape=%d", adapter, strategy, shape);
        cfg_free(&cfg);
        return 1;
    }
    int64_t t0 = now_ms();
    struct bfs_stats st;
    memset(&st, 0, sizeof(st));
    st.adapter = adapter;
    st.strategy = strategy;
    st.shape = shape;
    st.n = cfg.n;
    struct action alpha[MAX_ALPHA];
    int n_alpha = build_alphabet(&cfg, alpha);
    struct bnode *nodes = pure_bfs(&cfg, bfs_max_states, &st, alpha, n_alpha);

    int real_skip = 0;
    if (!cfg.caps.can_be_empty && cfg.n == 0) {
        cfg_apply_initial_env(&cfg);
        struct inst probe = {0};
        if (inst_open(&probe, &cfg) != 0) {
            real_skip = 1;
            st.real_skipped = 1;
        }
        inst_close(&probe);
    }
    if (!real_skip) {
        st.real_expanded_states = compute_real_cap(st.visited_states, n_alpha, real_edge_budget);
        struct verify_ctx vc = {&cfg, nodes, st.real_expanded_states, {0}, 0, &st};
        cfg_apply_initial_env(&cfg);
        struct inst inst = {0};
        if (inst_open(&inst, &cfg) != 0) {
            inst_close(&inst);
            real_skip = 1;
            st.real_skipped = 1;
        } else {
            struct action path[512];
            verify_tree_dfs(&vc, &inst, 0, 0, path);
            inst_close(&inst);
        }
    }

    /* Ten fixed seeds per (adapter, strategy), distributed below across shapes 1..7. */
    static const uint64_t fixed_seeds[10] = {
        UINT64_C(0x243f6a8885a308d3), UINT64_C(0x13198a2e03707344), UINT64_C(0xa4093822299f31d0),
        UINT64_C(0x082efa98ec4e6c89), UINT64_C(0x452821e638d01377), UINT64_C(0xbe5466cf34e90c6c),
        UINT64_C(0xc0ac29b7c97c50dd), UINT64_C(0x3f84d5b5b5470917), UINT64_C(0x9216d5d98979fb1b),
        UINT64_C(0xd1310ba698dfb5ac),
    };
    /* Default schedule distributes the 10 fixed seeds across the 7 non-empty shapes (1..7):
     * shape 1 gets {0,1,9}, shape 2 gets {2,8}, shapes 3..7 each get {shape}. N=0 cannot
     * construct a real codex/key_pool instance (ctor rejects empty pool) and is covered by
     * exhaustive pure BFS there and by full real walks on store_pool (same uniform schedule
     * keeps counts comparable). */
    uint64_t shape_seeds[3];
    int n_seeds = 0;
    if (single_seed) {
        if (shape != SHAPE_N0 || !real_skip)
            shape_seeds[n_seeds++] = single_seed_val;
    } else if (shape == 1) {
        shape_seeds[n_seeds++] = fixed_seeds[0];
        shape_seeds[n_seeds++] = fixed_seeds[1];
        shape_seeds[n_seeds++] = fixed_seeds[9];
    } else if (shape == 2) {
        shape_seeds[n_seeds++] = fixed_seeds[2];
        shape_seeds[n_seeds++] = fixed_seeds[8];
    } else if (shape != SHAPE_N0) {
        shape_seeds[n_seeds++] = fixed_seeds[shape];
    }
    if (!real_skip && n_seeds > 0)
        run_walks_for_shape(&cfg, n_seeds, steps_per_seed, shape_seeds,
                            &wt[adapter * 2 + strategy]);

    st.wall_ms = (double)(now_ms() - t0);
    printf("BFS %-10s %-11s %-19s n=%d visited=%6d bfs_tx=%9llu exh=%d real_states=%5d "
           "real_edges=%8llu mism=%6llu ms=%8.1f%s\n",
           adapter_name(adapter), strategy == STRAT_RR ? "round-robin" : "failover",
           shape_name(shape), cfg.n, st.visited_states, (unsigned long long)st.bfs_transitions,
           st.exhausted, st.real_expanded_states, (unsigned long long)st.real_tree_edges,
           (unsigned long long)st.real_mismatches, st.wall_ms,
           st.real_skipped ? " [pure-only]" : "");

    free(nodes);
    cfg_free(&cfg);
    return 0;
}

/* In-process ops->recover checks that never reach network refresh: codex_auth_recover returns 0
 * before codex_login_ensure_fresh when *retried != 0 (src/providers/codex_auth.c:861); key_pool and
 * store_pool recover are pure no-op stubs returning 0 (http_provider.c:604, :1255). */
static void test_recover_boundary(void)
{
    for (int adapter = 0; adapter < 3; adapter++) {
        for (int strategy = 0; strategy < 2; strategy++) {
            struct env_cfg cfg;
            memset(&cfg, 0, sizeof(cfg));
            if (cfg_build(&cfg, adapter, strategy, SHAPE_N3, 0) != 0)
                FAIL("%s", "recover boundary cfg_build failed");
            cfg_apply_initial_env(&cfg);
            struct inst inst;
            if (inst_open(&inst, &cfg) != 0 || !inst.ops || !inst.ops->recover)
                FAIL("recover boundary inst_open failed adapter=%d", adapter);
            free(cfg.store_bytes);
            cfg.store_bytes = NULL;
            cfg.store_len = 0;
            if (cfg.adapter != ADAPTER_KEY_POOL &&
                read_store_bytes(&cfg.store_bytes, &cfg.store_len) != 0)
                FAIL("%s", "recover boundary store snapshot failed");
            if (inst.ops->take_notice) {
                char *pre = NULL;
                while ((pre = inst.ops->take_notice(inst.auth_state)) != NULL)
                    free(pre);
            }
            char *aid_before =
                strdup(inst.ops->account_id ? inst.ops->account_id(inst.auth_state) : "");
            int retried = 1;
            int rc = inst.ops->recover(inst.auth_state, &retried, NULL, NULL);
            if (rc != 0 || retried != 1)
                FAIL("recover(*retried=1) expected rc=0 retried=1 got rc=%d retried=%d", rc,
                     retried);
            const char *aid_after =
                inst.ops->account_id ? inst.ops->account_id(inst.auth_state) : "";
            if (strcmp(aid_before, aid_after) != 0)
                FAIL("recover(*retried=1) changed account_id '%s' -> '%s'", aid_before, aid_after);
            free(aid_before);
            if (inst.ops->take_notice) {
                char *nt = inst.ops->take_notice(inst.auth_state);
                if (nt) {
                    free(nt);
                    FAIL("%s", "recover(*retried=1) emitted unexpected notice");
                }
            }
            if (cfg.adapter != ADAPTER_CODEX) {
                retried = 0;
                rc = inst.ops->recover(inst.auth_state, &retried, NULL, NULL);
                if (rc != 0)
                    FAIL("key/store recover expected no-op rc=0 got %d", rc);
            }
            char *cur = NULL;
            size_t cur_len = 0;
            int store_changed = 0;
            if (cfg.adapter != ADAPTER_KEY_POOL) {
                if (read_store_bytes(&cur, &cur_len) != 0 || cur_len != cfg.store_len ||
                    (cfg.store_len > 0 && memcmp(cur, cfg.store_bytes, cfg.store_len) != 0))
                    store_changed = 1;
            }
            free(cur);
            if (store_changed)
                FAIL("%s", "scratch store bytes changed after recover");
            inst_close(&inst);
            cfg_free(&cfg);
        }
    }
}

int main(void)
{
    char *home = t_tempdir();
    char *codex_dir = xasprintf("%s/.codex", home);
    if (mkdir(codex_dir, 0700) != 0)
        FAIL("%s", "mkdir scratch .codex failed");
    free(codex_dir);
    setenv("HOME", home, 1);
    unsetenv("XDG_STATE_HOME");
    unsetenv("XDG_CONFIG_HOME");
    unsetenv("HAX_ACCOUNTS_STRATEGY");
    setenv("HTTPS_PROXY", "http://127.0.0.1:1", 1);
    setenv("https_proxy", "http://127.0.0.1:1", 1);
    setenv("HTTP_PROXY", "http://127.0.0.1:1", 1);
    setenv("http_proxy", "http://127.0.0.1:1", 1);

    int bfs_max_states = env_int_or("HAX_POOL_MODEL_BFS_STATES", 30000);
    uint64_t real_edge_budget = (uint64_t)env_int_or("HAX_POOL_MODEL_REAL_EDGES", 60000);
    int steps_per_seed = env_int_or("HAX_POOL_MODEL_WALK_STEPS", 10000);
    int single_seed = 0;
    uint64_t single_seed_val = 0;
    const char *seed_env = model_env("HAX_POOL_MODEL_SEED");
    if (seed_env && *seed_env) {
        single_seed = 1;
        single_seed_val = strtoull(seed_env, NULL, 0);
    }

    int64_t t_start = now_ms();
    test_recover_boundary();
    struct walk_totals wt[6];
    memset(wt, 0, sizeof(wt));

    printf(
        "=== Pure-model BFS (<= %d states/config) + real vtable BFS tree verification (edge budget "
        "%llu/config) ===\n",
        bfs_max_states, (unsigned long long)real_edge_budget);
    for (int adapter = 0; adapter < 3; adapter++) {
        for (int strategy = 0; strategy < 2; strategy++) {
            for (int shape = 0; shape < SHAPE_COUNT; shape++) {
                run_config(adapter, strategy, shape, bfs_max_states, real_edge_budget,
                           steps_per_seed, single_seed, single_seed_val, wt);
            }
        }
    }

    double total_s = (double)(now_ms() - t_start) / 1000.0;
    printf("\n=== Seeded walk totals (per adapter x strategy) ===\n");
    for (int adapter = 0; adapter < 3; adapter++) {
        for (int strategy = 0; strategy < 2; strategy++) {
            struct walk_totals *w = &wt[adapter * 2 + strategy];
            printf("WALKS %-10s %-11s seed_values=%2d seed_runs=%2d steps_per_seed=%5d "
                   "total_steps=%8llu "
                   "failed=%llu restarts=%7llu wall_ms=%7.1f\n",
                   adapter_name(adapter), strategy == STRAT_RR ? "round-robin" : "failover",
                   single_seed ? 1 : 10, w->seeds_run, steps_per_seed, (unsigned long long)w->steps,
                   (unsigned long long)w->failed_steps, (unsigned long long)w->restarts,
                   w->wall_ms);
        }
    }
    printf("TOTAL WALL TIME: %.3f s\n", total_s);
    T_REPORT();
}
