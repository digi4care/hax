/* SPDX-License-Identifier: MIT */
// Bounded reference state-machine model of OMP-style provider fallback for CBMC.
//
// SCOPE AND CLAIM BOUNDARY
// This harness proves a reference state machine, NOT the full C implementation. It is an
// integer/boolean abstraction of the guards and route-selection transitions in
// src/provider_fallback.c, the fallback gate in src/agent_loop.c, size-rejection predicates in
// src/agent_stream.c, refusal-as-text mapping in src/providers/responses_events.c and src/turn.c,
// and serving-view/identity handling in src/agent_core.c. It does NOT model heap string
// ownership/lifetimes, jansson objects, mutexes, instance caches, HTTP/socket behavior, or
// metadata probes. Formal proof credit applies only to Main's CBMC run on the staged harness.
//
// FINITENESS BOUNDS (override with -DNAME=value; loop unwinding must exceed max(STEPS, TARGETS))
//   MODEL_MAX_PROVIDERS = 4   distinct canonical provider ids: 0 .. MODEL_MAX_PROVIDERS-1
//   MODEL_NUM_MODELS    = 3   non-empty model ids: 1 .. MODEL_NUM_MODELS (0 is never a valid model)
//   MODEL_MAX_TARGETS   = 4   max raw chain elements AND max resolved chain targets
//   MODEL_MAX_STEPS     = 8   nondeterministic trace steps after the initial turn-0 hook
//   Clock horizon: now_ms starts at 0 and advances by [0, MAX_CLOCK_STEP_MS] per step and per
//   loop attempt, so now_ms is bounded by (2*MODEL_MAX_STEPS + 2) * MAX_CLOCK_STEP_MS < 1e10 ms
//   (well below LONG_MAX). Only one cooldown key "<primary_pid>/<session_model>" exists for a
//   fixed session identity, so COOLDOWN_TABLE_MAX eviction (provider_fallback.c:195-199) is
//   unreachable for this key and cooldown state is one exact scalar cooldown_until_ms.
//
// EXPLICIT ASSUMPTIONS (stated per model boundary)
// A1. session != NULL, primary != NULL, and session->model is a non-empty string that never
//     changes; session->provider_id (canonical primary id primary_pid) never changes. Guards
//     on !session, !primary, and !session->model (provider_fallback.c:333,358,388) are false.
// A2. Canonical string identity: primary_pid is provider_canonical_id(primary_stable_id)
//     (provider_fallback.c:164-170); serving.provider_id = provider_stable_id(instance)
//     (provider_fallback.c:319) equals resolved canonical target_pid because instances are
//     found/constructed for canonical target_pid. Selector string grammar, whitespace/colon
//     rejection, and alias canonicalization in parse_selector (provider_fallback.c:48-79) are
//     abstracted to raw_selector_valid and already-canonical raw_pid integers.
// A3. Config keys: exact-vs-wildcard JSON key lookup (provider_fallback.c:227-235) is modeled
//     as the already-selected config node `chain` for this primary (`present`, `is_array`,
//     raw entries); chain contents are immutable for the session and re-resolved identically
//     on each call. `chain_count` is computed once from that pure resolution (proving dedup
//     and self-omission once at init). No chain concatenation or recursive chains exist.
// A4. provider_known[pid] abstracts provider_find(pid) != NULL for registry tier membership
//     (provider_fallback.c:258,338,364,376,415). It is constant per trace after config load.
//     `available[pid]` abstracts provider_available(def, NULL) (provider_fallback.c:339,365,
//     377,416). It is mutable between model steps (credential login/logout/expiry between
//     turns or attempts) and held fixed within each model function call, matching C's
//     synchronous evaluation inside a single hook call.
// A5. candidate_instance non-NULL result (provider_fallback.c:291-307): same-provider targets
//     reuse non-NULL primary (line 294-295 -> always non-NULL); cross-provider targets yield a
//     nondeterministic boolean for provider_construct_unwarmed success at each loop visit.
//     Evaluating loop skips in ascending order mirrors first-eligible selection.
// A6. Refusal blocking: a provider refusal content delta (`response.refusal.delta`) is emitted
//     via handle_text_delta (src/providers/responses_events.c:423-427) and applied as
//     EV_TEXT_DELTA to assembly->text (src/turn.c:188-191). `refusal_text_non_ws` models such a
//     refusal delta carrying non-whitespace text. `text_non_ws == false` covers empty or
//     whitespace-only assembly->text. Reasoning-only output sets none of the visible flags
//     (src/turn.c:207-218) and therefore permits discard-and-fallback on TURN_FAILED.
// A7. Cancellation is read at the two distinct production sampling points: pre-send preflight
//     (src/agent_loop.c:319-320) and the post-failure fallback gate (src/agent_loop.c:340).
//     Nondeterministic latch values model async/interrupt latch changes between reads. On
//     clean streams, post-stream AGENT_SIGNAL_ABORT (src/agent_loop.c:418-419) exits before
//     fallback anyway; non-failed turns never enter the TURN_FAILED block (agent_loop.c:332).
// A8. Scheduling is over-approximated: steps freely interleave top-level user-turn boundaries
//     (`begin_user_turn` via src/agent_loop.c:535-536, src/agent.c:1292, src/oneshot.c:701) and
//     loop attempts (`loop_run_active` iterations calling preflight and advance_on_error at
//     src/agent_loop.c:320,352). Real executions are a subset of model traces. Ghost field
//     excursion_mask tracks candidate indices selected since last return to primary (reset by
//     clear_serving) and is never read by any model transition — only asserted on.
//
// EXACT TRANSITION / GUARD SOURCE MAP (line numbers on staged tree, base commit b5d9484)
// - parse_selector failure / unknown provider -> count = -1:
//     src/provider_fallback.c:247-252, 258-263 (plus non-array :236-237; absent :221-223,234-235)
// - resolve_chain (`*` -> session->model, self omission, dedup keep-first, count):
//     src/provider_fallback.c:217-285 (wild :254-257, self :264-268, dedup :269-280, add :281-282)
// - find_primary_cooldown (`until_ms > now` else 0):
//     src/provider_fallback.c:162-176
// - record_primary_cooldown (`duration > 0 && duration < LONG_MAX/2` ? now+duration : default):
//     src/provider_fallback.c:178-184, single-key overwrite :186-192, default :23
// - clear_serving (zero serving, chain_index = -1):
//     src/agent_core.c:191-197
// - serving_view (active route vs session->provider_id / session->model):
//     src/agent_core.c:200-217
// - set_serving_route (fields assigned: provider_id, model, active=1, unpinned, chain_index):
//     src/provider_fallback.c:314-329 (metadata warm at :323-328 does not change route identity)
// - begin_user_turn (unpinned checks provider_available; pinned checks !cooldown; stay or clear
//   and preflight): src/provider_fallback.c:331-354; called at src/agent_loop.c:535-536,
//   src/agent.c:1292, src/oneshot.c:701 only at top-level user turns
// - preflight (no-op when serving active; send primary when provider_available; first available
//   target unpinned=1; NO record_primary_cooldown): src/provider_fallback.c:356-383; called
//   when signal latch clear at src/agent_loop.c:319-320 and inside begin_user_turn :353
// - advance_on_error (count<=0 handling with clear on count<0; start_index/unpinned from active
//   route else record cooldown from retry_after_ms/backoff_ms; first available instance at
//   i >= start_index, no wrap, leaves serving unchanged if none selected):
//     src/provider_fallback.c:385-429; called at src/agent_loop.c:351-352 under gate
//     src/agent_loop.c:332 (TURN_FAILED), :339-341 (!rejected_for_size, latch == NONE,
//     !turn_has_visible_output); on selected advance discards uncommitted turn and continues
//     with same turn_n at src/agent_loop.c:353-366; on non-advance ends turn without fallback
//     at src/agent_loop.c:377-412
// - turn_has_visible_output (n_pending_calls > 0, non-whitespace text, ITEM_TOOL_CALL,
//   ITEM_ASSISTANT_MESSAGE non-whitespace text): src/agent_loop.c:42-59
// - agent_stream_rejected_for_size / filled_window (WINDOW_SHORTFALL_TOKENS = 256,
//   API_ERROR_* values 0..4 from src/transport/api_error.h:28-32):
//     src/agent_stream.c:121-142
//
// CBMC invocation: run tests/formal/run_cbmc.sh (uses Nix cbmc 6.11.0 or $CBMC override; never a
// project dependency), or invoke CBMC directly with flags:
//   --unwind 12 --bounds-check --pointer-check --div-by-zero-check --signed-overflow-check
// Defaults MODEL_MAX_STEPS=8 and MODEL_MAX_TARGETS=4 need only --unwind 9 (max + 1).

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef __CPROVER__
void __CPROVER_assume(int condition);
void __CPROVER_assert(int condition, const char *description);
#else
/* Host-only PRNG and abort-based assertion shim for non-CBMC smoke fuzzing. */
static uint64_t host_rng_state = 0x9e3779b97f4a7c15ULL;

static uint64_t host_rng_next(void)
{
    host_rng_state ^= host_rng_state << 13;
    host_rng_state ^= host_rng_state >> 7;
    host_rng_state ^= host_rng_state << 17;
    return host_rng_state;
}

#define __CPROVER_assume(cond) ((void)(cond))

static void host_assert_fail(const char *message, int line)
{
    fprintf(stderr, "host assertion failed at line %d: %s\n", line, message);
    abort();
}

#define __CPROVER_assert(cond, msg)                                                                \
    do {                                                                                           \
        if (!(cond))                                                                               \
            host_assert_fail((msg), __LINE__);                                                     \
    } while (0)
#endif

#ifndef MODEL_MAX_PROVIDERS
#define MODEL_MAX_PROVIDERS 4
#endif
#ifndef MODEL_NUM_MODELS
#define MODEL_NUM_MODELS 3
#endif
#ifndef MODEL_MAX_TARGETS
#define MODEL_MAX_TARGETS 4
#endif
#ifndef MODEL_MAX_STEPS
#define MODEL_MAX_STEPS 8
#endif

_Static_assert(MODEL_MAX_PROVIDERS >= 2, "need at least 2 provider ids");
_Static_assert(MODEL_NUM_MODELS >= 2, "need at least 2 model ids");
_Static_assert(MODEL_MAX_TARGETS >= 1 && MODEL_MAX_TARGETS <= 16, "chain bitset width 1..16");
_Static_assert(MODEL_MAX_STEPS >= 1 && MODEL_MAX_STEPS <= 100, "step bound 1..100");

/* src/provider_fallback.c:23 */
#define DEFAULT_COOLDOWN_MS  (5L * 60L * 1000L)
#define MAX_BACKOFF_INPUT_MS (4L * DEFAULT_COOLDOWN_MS)
#define MAX_CLOCK_STEP_MS    (30L * 60L * 1000L)
/* src/agent_stream.c:121 */
#define WINDOW_SHORTFALL_TOKENS 256L
/* src/transport/api_error.h:28-32 (API_ERROR_OTHER=0 .. API_ERROR_OUTPUT_CAP=4). */
#define MODEL_API_ERROR_OUTPUT_CAP_MAX 4

struct chain_config {
    bool present;  /* selected exact/wild config value non-null: provider_fallback.c:221-235 */
    bool is_array; /* json_is_array(selected chain): provider_fallback.c:236-237 */
    int raw_count; /* 0..MODEL_MAX_TARGETS */
    bool raw_selector_valid[MODEL_MAX_TARGETS]; /* json string && parse_selector ok: :247-252 */
    int raw_pid[MODEL_MAX_TARGETS];             /* 0..MODEL_MAX_PROVIDERS-1 */
    int raw_model_sel[MODEL_MAX_TARGETS];       /* 0 = "*" wildcard, 1..MODEL_NUM_MODELS exact */
};

struct machine_state {
    int session_provider_id; /* session->provider_id (configured primary canonical id) */
    int session_model;       /* session->model (always >= 1, non-empty) */

    bool serving_active;     /* session->serving.active */
    bool serving_unpinned;   /* session->serving.unpinned */
    int serving_chain_index; /* session->serving.chain_index (-1 when inactive) */
    int serving_provider_id; /* session->serving.provider_id */
    int serving_model;       /* session->serving.model */

    long cooldown_until_ms; /* single key "<primary_pid>/<session_model>" until_ms (0 = absent) */
    long now_ms;            /* monotonic_ms() */

    uint32_t excursion_mask; /* ghost only: selected chain indices in current excursion */
};

struct world {
    int primary_pid; /* canonical primary pid used for chain keys and cooldown key */
    bool provider_known[MODEL_MAX_PROVIDERS]; /* provider_find(pid) != NULL (constant per trace) */
    bool available[MODEL_MAX_PROVIDERS];      /* provider_available(def, NULL) snapshot */
    struct chain_config chain;
    int chain_count; /* resolved count (0..MODEL_MAX_TARGETS) or -1 for malformed chain */
    int target_pid[MODEL_MAX_TARGETS];
    int target_model[MODEL_MAX_TARGETS];
};

static bool nondet_bool(void)
{
#ifdef __CPROVER__
    int v;
    __CPROVER_assume(v == 0 || v == 1);
    return v == 1;
#else
    return (host_rng_next() & 1U) != 0;
#endif
}

static int nondet_below(int upper_exclusive)
{
#ifdef __CPROVER__
    int v;
    __CPROVER_assume(v >= 0 && v < upper_exclusive);
    return v;
#else
    return (int)(host_rng_next() % (uint64_t)upper_exclusive);
#endif
}

static long nondet_long_range(long lo, long hi)
{
#ifdef __CPROVER__
    long v;
    __CPROVER_assume(v >= lo && v <= hi);
    return v;
#else
    uint64_t span = (uint64_t)(hi - lo) + 1U;
    return lo + (long)(host_rng_next() % span);
#endif
}

static int effective_provider_id(const struct machine_state *st)
{
    /* src/agent_core.c:203-214: session->serving.active (with provider non-NULL when active) */
    return st->serving_active ? st->serving_provider_id : st->session_provider_id;
}

static int effective_model(const struct machine_state *st)
{
    return st->serving_active ? st->serving_model : st->session_model;
}

static bool same_serving(const struct machine_state *a, const struct machine_state *b)
{
    return a->serving_active == b->serving_active && a->serving_unpinned == b->serving_unpinned &&
           a->serving_chain_index == b->serving_chain_index &&
           a->serving_provider_id == b->serving_provider_id && a->serving_model == b->serving_model;
}

/* src/agent_core.c:191-197 (plus ghost excursion_mask reset on return to primary). */
static void clear_serving_model(struct machine_state *st)
{
    st->serving_active = false;
    st->serving_unpinned = false;
    st->serving_chain_index = -1;
    st->serving_provider_id = st->session_provider_id;
    st->serving_model = st->session_model;
    st->excursion_mask = 0;
}

/* src/provider_fallback.c:314-329 */
static void set_serving_route_model(struct machine_state *st, int provider_id, int model,
                                    bool unpinned, int chain_index)
{
    st->serving_active = true;
    st->serving_provider_id = provider_id;
    st->serving_model = model;
    st->serving_unpinned = unpinned;
    st->serving_chain_index = chain_index;
}

/* src/provider_fallback.c:162-176 */
static long find_primary_cooldown_model(long until_ms, long now_ms)
{
    return until_ms > now_ms ? until_ms : 0;
}

/* src/provider_fallback.c:178-192 for the single session cooldown key. */
static void record_primary_cooldown_model(struct machine_state *st, long duration_ms)
{
    long now = st->now_ms;
    long until = duration_ms > 0 && duration_ms < (long)LONG_MAX / 2 ? now + duration_ms
                                                                     : now + DEFAULT_COOLDOWN_MS;
    st->cooldown_until_ms = until;
}

/* src/provider_fallback.c:217-285 (pure resolution over fixed config/registry/session model). */
static int resolve_chain_model(const struct machine_state *st, const struct world *w, int *out_pid,
                               int *out_model)
{
    const struct chain_config *c = &w->chain;
    if (!c->present)
        return 0;
    if (!c->is_array)
        return -1;

    int count = 0;
    for (int i = 0; i < MODEL_MAX_TARGETS; i++) {
        if (i >= c->raw_count)
            break;
        if (!c->raw_selector_valid[i])
            return -1;
        int tid = c->raw_pid[i];
        int tmodel = c->raw_model_sel[i] == 0 ? st->session_model : c->raw_model_sel[i];
        if (!w->provider_known[tid])
            return -1;
        if (tid == w->primary_pid && tmodel == st->session_model)
            continue;
        bool duplicate = false;
        for (int k = 0; k < MODEL_MAX_TARGETS; k++) {
            if (k >= count)
                break;
            if (out_pid[k] == tid && out_model[k] == tmodel) {
                duplicate = true;
                break;
            }
        }
        if (duplicate)
            continue;
        out_pid[count] = tid;
        out_model[count] = tmodel;
        count++;
    }
    return count;
}

/* src/provider_fallback.c:356-383. Returns selected chain index or -1. */
static int preflight_model(struct machine_state *st, const struct world *w)
{
    if (st->serving_active)
        return -1;
    int pid = w->primary_pid;
    if (w->provider_known[pid] && w->available[pid])
        return -1;

    int pid_list[MODEL_MAX_TARGETS] = {0};
    int model_list[MODEL_MAX_TARGETS] = {0};
    int count = resolve_chain_model(st, w, pid_list, model_list);
    if (count <= 0)
        return -1;

    for (int i = 0; i < MODEL_MAX_TARGETS; i++) {
        if (i >= count)
            break;
        int tid = pid_list[i];
        if (!w->provider_known[tid] || !w->available[tid])
            continue;
        bool instance_ok = tid == w->primary_pid ? true : nondet_bool();
        if (!instance_ok)
            continue;
        __CPROVER_assert(!(st->excursion_mask & (UINT32_C(1) << i)),
                         "INV2 preflight candidate not repeated in excursion");
        set_serving_route_model(st, tid, model_list[i], true, i);
        st->excursion_mask |= UINT32_C(1) << i;
        return i;
    }
    return -1;
}

/* src/provider_fallback.c:331-354 */
static void begin_user_turn_model(struct machine_state *st, const struct world *w)
{
    int pid = w->primary_pid;
    if (st->serving_active) {
        bool primary_back;
        if (st->serving_unpinned)
            primary_back = w->provider_known[pid] && w->available[pid];
        else
            primary_back = find_primary_cooldown_model(st->cooldown_until_ms, st->now_ms) == 0;
        if (!primary_back)
            return;
        clear_serving_model(st);
    }
    preflight_model(st, w);
}

/* src/provider_fallback.c:385-429. Returns 1 when a target was selected, 0 otherwise. */
static int advance_on_error_model(struct machine_state *st, const struct world *w,
                                  long retry_after_ms, long backoff_ms)
{
    int pid_list[MODEL_MAX_TARGETS] = {0};
    int model_list[MODEL_MAX_TARGETS] = {0};
    int count = resolve_chain_model(st, w, pid_list, model_list);
    if (count <= 0) {
        if (count < 0)
            clear_serving_model(st);
        return 0;
    }

    int start_index = 0;
    bool unpinned = false;
    if (st->serving_active) {
        start_index = st->serving_chain_index + 1;
        unpinned = st->serving_unpinned;
    } else {
        long backoff = retry_after_ms > 0 ? retry_after_ms : (backoff_ms > 0 ? backoff_ms : 0);
        record_primary_cooldown_model(st, backoff > 0 ? backoff : DEFAULT_COOLDOWN_MS);
    }

    for (int i = 0; i < MODEL_MAX_TARGETS; i++) {
        if (i < start_index || i >= count)
            continue;
        int tid = pid_list[i];
        if (!w->provider_known[tid] || !w->available[tid])
            continue;
        bool instance_ok = tid == w->primary_pid ? true : nondet_bool();
        if (!instance_ok)
            continue;
        __CPROVER_assert(!(st->excursion_mask & (UINT32_C(1) << i)),
                         "INV2 advance candidate not repeated in excursion");
        set_serving_route_model(st, tid, model_list[i], unpinned, i);
        st->excursion_mask |= UINT32_C(1) << i;
        return 1;
    }
    return 0;
}

/* src/agent_loop.c:42-59 (text_non_ws is OR of non-whitespace open buffer and refusal text). */
static bool turn_has_visible_output_model(int n_pending_calls, bool text_non_ws,
                                          bool tool_call_item, bool msg_item_non_ws)
{
    if (n_pending_calls > 0)
        return true;
    if (text_non_ws)
        return true;
    if (tool_call_item)
        return true;
    if (msg_item_non_ws)
        return true;
    return false;
}

/* src/agent_stream.c:121-142 (state is TURN_FAILED iff `failed`; enum values 0..4). */
static int agent_stream_rejected_for_size_model(bool failed, int error_kind, long context_limit,
                                                long input_tokens, long output_tokens)
{
    if (!failed)
        return 0;
    if (error_kind == 3) /* API_ERROR_LENGTH_LIMIT */
        return context_limit <= 0 ||
               (input_tokens >= 0 && output_tokens >= 0 &&
                output_tokens >= context_limit - WINDOW_SHORTFALL_TOKENS - input_tokens);
    return error_kind == 1 || /* API_ERROR_CONTEXT_OVERFLOW */
           error_kind == 2;   /* API_ERROR_PAYLOAD_TOO_LARGE */
}

static void advance_clock_and_availability(struct machine_state *st, struct world *w)
{
    long delta = nondet_long_range(0, MAX_CLOCK_STEP_MS);
    st->now_ms += delta;
    __CPROVER_assume(st->now_ms <= (long)(2 * MODEL_MAX_STEPS + 2) * MAX_CLOCK_STEP_MS);
    for (int p = 0; p < MODEL_MAX_PROVIDERS; p++)
        w->available[p] = nondet_bool();
}

static void check_invariants(const struct machine_state *st, const struct world *w,
                             int initial_primary_pid, int initial_session_model)
{
    /* INV-1: every serving target is primary or explicitly configured. */
    bool inv1;
    if (!st->serving_active) {
        inv1 = st->serving_chain_index == -1 &&
               effective_provider_id(st) == st->session_provider_id &&
               effective_model(st) == st->session_model;
    } else {
        int ci = st->serving_chain_index;
        bool ci_ok = ci >= 0 && ci < w->chain_count && ci < MODEL_MAX_TARGETS;
        int safe_ci = (ci >= 0 && ci < MODEL_MAX_TARGETS) ? ci : 0;
        bool pid_ok = st->serving_provider_id >= 0 && st->serving_provider_id < MODEL_MAX_PROVIDERS;
        int safe_pid = pid_ok ? st->serving_provider_id : 0;
        inv1 = ci_ok && pid_ok && st->serving_provider_id == w->target_pid[safe_ci] &&
               st->serving_model == w->target_model[safe_ci] && w->provider_known[safe_pid] &&
               !(st->serving_provider_id == st->session_provider_id &&
                 st->serving_model == st->session_model) &&
               effective_provider_id(st) == st->serving_provider_id &&
               effective_model(st) == st->serving_model;
    }
    __CPROVER_assert(inv1, "INV1 every serving target is primary or explicitly configured");

    /* INV-5: configured primary / session identity never changes. */
    __CPROVER_assert(st->session_provider_id == initial_primary_pid &&
                         st->session_model == initial_session_model && st->session_model >= 1,
                     "INV5 configured primary and session identity remain stable");

    __CPROVER_assert(st->now_ms >= 0 &&
                         st->now_ms <= (long)(2 * MODEL_MAX_STEPS + 2) * MAX_CLOCK_STEP_MS &&
                         st->cooldown_until_ms >= 0 && st->excursion_mask != UINT32_MAX,
                     "state well-formed (clock horizon, nonnegative cooldown, mask bits < 31)");
}

/* Top-level user-turn boundary step: src/provider_fallback.c:331-354. */
static void step_begin_user_turn(struct machine_state *st, struct world *w, int init_pid,
                                 int init_model)
{
    advance_clock_and_availability(st, w);
    struct machine_state before = *st;
    int pid = w->primary_pid;

    begin_user_turn_model(st, w);
    check_invariants(st, w, init_pid, init_model);

    bool ok_primary_turn =
        st->cooldown_until_ms == before.cooldown_until_ms && st->now_ms == before.now_ms;
    if (before.serving_active && !before.serving_unpinned) {
        if (before.cooldown_until_ms > before.now_ms)
            ok_primary_turn = ok_primary_turn && same_serving(&before, st);
        else
            ok_primary_turn =
                ok_primary_turn && (!st->serving_active || st->serving_unpinned) &&
                (!(w->provider_known[pid] && w->available[pid]) || !st->serving_active);
    }
    __CPROVER_assert(
        ok_primary_turn,
        "INV4 pinned cooldown holds fallback across turns; primary retried at boundary");

    bool ok_unpinned_turn = true;
    if (before.serving_active && before.serving_unpinned)
        ok_unpinned_turn = (w->provider_known[pid] && w->available[pid])
                               ? !st->serving_active
                               : same_serving(&before, st);
    __CPROVER_assert(
        ok_unpinned_turn,
        "INV4 unpinned preflight excursion recovers to primary iff credential returns");
}

/* One loop_run_active iteration: src/agent_loop.c:319-367. */
static void step_loop_attempt(struct machine_state *st, struct world *w, int init_pid,
                              int init_model)
{
    advance_clock_and_availability(st, w);
    struct machine_state before_step = *st;
    int pid = w->primary_pid;

    /* Pre-send preflight at src/agent_loop.c:319-320. */
    bool latch_preflight = nondet_bool();
    struct machine_state pre_pf = *st;
    int pf_selected = -1;
    if (!latch_preflight)
        pf_selected = preflight_model(st, w);
    check_invariants(st, w, init_pid, init_model);

    bool pf_ok = st->cooldown_until_ms == pre_pf.cooldown_until_ms &&
                 (!pre_pf.serving_active || same_serving(&pre_pf, st));
    if (latch_preflight)
        pf_ok = pf_ok && same_serving(&pre_pf, st);
    __CPROVER_assert(pf_ok,
                     "INV3/4 preflight respects cancel latch, active route, and no-cooldown rule");
    if (pf_selected >= 0)
        __CPROVER_assert(pf_selected < w->chain_count && st->serving_chain_index == pf_selected &&
                             st->serving_unpinned && w->available[st->serving_provider_id] &&
                             !(w->provider_known[pid] && w->available[pid]),
                         "INV4 preflight selects available target unpinned without cooldown");
    else if (!pre_pf.serving_active)
        __CPROVER_assert(!st->serving_active, "no preflight selection leaves primary serving");

    /* Request executes; time passes before failure handling (monotonic_ms at cooldown write). */
    long attempt_ms = nondet_long_range(0, MAX_CLOCK_STEP_MS);
    st->now_ms += attempt_ms;
    __CPROVER_assume(st->now_ms <= (long)(2 * MODEL_MAX_STEPS + 2) * MAX_CLOCK_STEP_MS);

    bool failed = nondet_bool(); /* loop_turn.assembly.state == TURN_FAILED: agent_loop.c:332 */
    int error_kind = nondet_below(MODEL_API_ERROR_OUTPUT_CAP_MAX + 1);
    long context_choices[3] = {-1, 4096, 128000};
    long context_limit = context_choices[nondet_below(3)];
    long input_choices[3] = {-1, 0, 2000};
    long output_choices[4] = {-1, 0, 3000, 130000};
    long input_tokens = input_choices[nondet_below(3)];
    long output_tokens = output_choices[nondet_below(4)];
    int rejected_for_size = agent_stream_rejected_for_size_model(failed, error_kind, context_limit,
                                                                 input_tokens, output_tokens);

    bool latch_gate = nondet_bool(); /* agent_interrupt_signal() != NONE at agent_loop.c:340 */
    int n_pending_calls = nondet_below(2);
    bool text_non_ws = nondet_bool();
    bool refusal_text_non_ws = nondet_bool();
    bool tool_call_item = nondet_bool();
    bool msg_item_non_ws = nondet_bool();
    bool visible = turn_has_visible_output_model(
        n_pending_calls, text_non_ws || refusal_text_non_ws, tool_call_item, msg_item_non_ws);

    struct machine_state pre_gate = *st;
    long retry_after_ms = nondet_long_range(0, MAX_BACKOFF_INPUT_MS);
    long backoff_ms = nondet_long_range(0, MAX_BACKOFF_INPUT_MS);

    bool gate_open = failed && !rejected_for_size && !latch_gate && !visible;
    int advanced = 0;
    if (gate_open)
        advanced = advance_on_error_model(st, w, retry_after_ms, backoff_ms);

    check_invariants(st, w, init_pid, init_model);

    /* INV-3: every blocking guard individually asserted, with its exact source line cited. */
    if (!failed) {
        __CPROVER_assert(
            same_serving(&pre_gate, st) && st->cooldown_until_ms == pre_gate.cooldown_until_ms &&
                st->excursion_mask == pre_gate.excursion_mask,
            "INV3 non-failed (TURN_DONE) turn never advances fallback (agent_loop.c:332)");
    }
    if (failed && rejected_for_size) {
        __CPROVER_assert(
            same_serving(&pre_gate, st) && st->cooldown_until_ms == pre_gate.cooldown_until_ms &&
                st->excursion_mask == pre_gate.excursion_mask,
            "INV3 rejected_for_size blocks fallback (agent_loop.c:339-340, agent_stream.c)");
    }
    if (failed && latch_gate) {
        __CPROVER_assert(same_serving(&pre_gate, st) &&
                             st->cooldown_until_ms == pre_gate.cooldown_until_ms &&
                             st->excursion_mask == pre_gate.excursion_mask,
                         "INV3 cancellation latch blocks fallback (agent_loop.c:340)");
    }
    if (failed && !rejected_for_size && !latch_gate) {
        if (n_pending_calls > 0) {
            __CPROVER_assert(same_serving(&pre_gate, st) &&
                                 st->cooldown_until_ms == pre_gate.cooldown_until_ms,
                             "INV3 pending tool call blocks fallback (agent_loop.c:44-45)");
        }
        if (text_non_ws) {
            __CPROVER_assert(same_serving(&pre_gate, st) &&
                                 st->cooldown_until_ms == pre_gate.cooldown_until_ms,
                             "INV3 non-whitespace text blocks fallback (agent_loop.c:46-48)");
        }
        if (refusal_text_non_ws) {
            __CPROVER_assert(same_serving(&pre_gate, st) &&
                                 st->cooldown_until_ms == pre_gate.cooldown_until_ms,
                             "INV3 refusal text blocks fallback (responses_events.c:423-427, "
                             "agent_loop.c:46-48)");
        }
        if (tool_call_item) {
            __CPROVER_assert(same_serving(&pre_gate, st) &&
                                 st->cooldown_until_ms == pre_gate.cooldown_until_ms,
                             "INV3 ITEM_TOOL_CALL blocks fallback (agent_loop.c:51-52)");
        }
        if (msg_item_non_ws) {
            __CPROVER_assert(same_serving(&pre_gate, st) &&
                                 st->cooldown_until_ms == pre_gate.cooldown_until_ms,
                             "INV3 assistant item text blocks fallback (agent_loop.c:53-56)");
        }
    }

    /* Advance / non-advance postconditions and INV-4 cooldown/unpinned semantics. */
    if (gate_open) {
        bool cd_ok = true;
        if (!pre_gate.serving_active && w->chain_count > 0) {
            long backoff = retry_after_ms > 0 ? retry_after_ms : (backoff_ms > 0 ? backoff_ms : 0);
            long duration = backoff > 0 ? backoff : DEFAULT_COOLDOWN_MS;
            cd_ok = st->cooldown_until_ms == pre_gate.now_ms + duration &&
                    st->cooldown_until_ms > st->now_ms;
        } else {
            cd_ok = st->cooldown_until_ms == pre_gate.cooldown_until_ms;
        }
        bool nonadv_ok = advanced != 0 || w->chain_count < 0 || same_serving(&pre_gate, st);
        __CPROVER_assert(cd_ok && nonadv_ok,
                         "INV4 cooldown write rules and non-advance keeps route without wrap");

        if (advanced == 1) {
            __CPROVER_assert(st->serving_active && st->serving_chain_index >= 0 &&
                                 st->serving_chain_index < w->chain_count &&
                                 w->available[st->serving_provider_id],
                             "INV1/4 advance selects available configured chain target");
            __CPROVER_assert(!pre_gate.serving_active ||
                                 st->serving_chain_index > pre_gate.serving_chain_index,
                             "INV2 advance strictly increases chain_index from active fallback");
            __CPROVER_assert(
                st->serving_unpinned ==
                        (pre_gate.serving_active ? pre_gate.serving_unpinned : false) &&
                    (pre_gate.serving_active || st->cooldown_until_ms > st->now_ms),
                "INV4 advance keeps/pins unpinned state and primary error cooldown");
        }
    }

    /* Pinned cooldown holds throughout mid-turn loop attempts (with well-formed chain). */
    if (w->chain_count >= 0 && before_step.serving_active && !before_step.serving_unpinned &&
        before_step.cooldown_until_ms > before_step.now_ms) {
        __CPROVER_assert(
            st->serving_active && !st->serving_unpinned,
            "INV4 pinned error cooldown holds fallback active mid-turn (never primary)");
    }
}

static void check_chain_static_properties(const struct machine_state *st, const struct world *w)
{
    bool static_ok = w->chain_count >= -1 && w->chain_count <= MODEL_MAX_TARGETS;
    for (int i = 0; i < MODEL_MAX_TARGETS; i++) {
        if (i < w->chain_count) {
            int tp = w->target_pid[i];
            int tm = w->target_model[i];
            bool item_ok = tp >= 0 && tp < MODEL_MAX_PROVIDERS && w->provider_known[tp] &&
                           tm >= 1 && tm <= MODEL_NUM_MODELS &&
                           !(tp == st->session_provider_id && tm == st->session_model);
            for (int j = 0; j < MODEL_MAX_TARGETS; j++) {
                if (j >= i)
                    break;
                if (w->target_pid[j] == tp && w->target_model[j] == tm)
                    item_ok = false;
            }
            bool from_config_or_wild = (tm == st->session_model);
            for (int r = 0; r < MODEL_MAX_TARGETS; r++) {
                if (r >= w->chain.raw_count)
                    break;
                if (w->chain.raw_model_sel[r] == tm)
                    from_config_or_wild = true;
            }
            static_ok = static_ok && item_ok && from_config_or_wild;
        }
    }
    __CPROVER_assert(static_ok,
                     "resolve_chain yields unique configured non-self targets in [-1,MAX] count");
}

int main(void)
{
    struct machine_state st;
    struct world w;
    int pid = nondet_below(MODEL_MAX_PROVIDERS);

    st.session_provider_id = pid;
    st.session_model = 1 + nondet_below(MODEL_NUM_MODELS);
    clear_serving_model(&st);
    st.cooldown_until_ms = 0;
    st.now_ms = 0;

    w.primary_pid = pid;
    for (int p = 0; p < MODEL_MAX_PROVIDERS; p++) {
        w.provider_known[p] = nondet_bool();
        w.available[p] = nondet_bool();
    }
    w.chain.present = nondet_bool();
    w.chain.is_array = nondet_bool();
    w.chain.raw_count = nondet_below(MODEL_MAX_TARGETS + 1);
    for (int i = 0; i < MODEL_MAX_TARGETS; i++) {
        w.chain.raw_selector_valid[i] = nondet_bool();
        w.chain.raw_pid[i] = nondet_below(MODEL_MAX_PROVIDERS);
        w.chain.raw_model_sel[i] = nondet_below(MODEL_NUM_MODELS + 1);
    }
    w.chain_count = resolve_chain_model(&st, &w, w.target_pid, w.target_model);

    const int init_pid = st.session_provider_id;
    const int init_model = st.session_model;
    check_chain_static_properties(&st, &w);
    check_invariants(&st, &w, init_pid, init_model);

    /* Turn 0 top-level hook before the first user send (src/agent_loop.c:535-536). */
    step_begin_user_turn(&st, &w, init_pid, init_model);

    for (int step = 0; step < MODEL_MAX_STEPS; step++) {
        int action = nondet_below(2);
        if (action == 0)
            step_begin_user_turn(&st, &w, init_pid, init_model);
        else
            step_loop_attempt(&st, &w, init_pid, init_model);
        __CPROVER_assert(st.session_provider_id == init_pid && st.session_model == init_model,
                         "INV5 identity unchanged across whole trace");
    }
    return 0;
}
