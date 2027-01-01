/* SPDX-License-Identifier: MIT */
#ifndef HAX_EVENT_LOG_H
#define HAX_EVENT_LOG_H

#include "compact.h"
#include "transport/api_error.h"

/* Opt-in, privacy-safe workflow event log (JSONL). Disabled unless HAX_EVENT_LOG names a file.
 * Payloads are fixed-schema fields and validated provider/model slugs only: never prompts,
 * completions, tool arguments, headers, URLs, account identifiers, or error text. All functions
 * are thread-safe no-ops while disabled and preserve the caller's errno. */

enum event_log_pool_kind {
    EL_POOL_NONE = 0,
    EL_POOL_CODEX,
    EL_POOL_ENV,
    EL_POOL_STORE,
};

enum event_log_request_outcome {
    EL_REQ_DONE = 0,
    EL_REQ_FAILED,
    EL_REQ_INCOMPLETE,
};

enum event_log_gate_outcome {
    EL_GATE_ADVANCE_TRIED = 0,
    EL_GATE_SIZE_TERMINAL,
    EL_GATE_SIZE_COMPACT,
    EL_GATE_CANCELLED,
    EL_GATE_NO_REPLAY_VISIBLE,
    EL_GATE_TERMINAL_ERROR,
};

enum event_log_turn_reset_action {
    EL_RESET_STAYED = 0,
    EL_RESET_RETURNED,
};

enum event_log_preflight_reason {
    EL_PF_PRIMARY_AVAILABLE = 0,
    EL_PF_ACTIVE_SERVING,
    EL_PF_NO_MODEL,
    EL_PF_EMPTY_OR_INVALID_CHAIN,
    EL_PF_SELECTED_TARGET,
    EL_PF_NO_AVAILABLE_TARGET,
};

enum event_log_advance_reason {
    EL_ADV_SELECTED = 0,
    EL_ADV_EMPTY_CHAIN,
    EL_ADV_INVALID_CHAIN,
    EL_ADV_EXHAUSTED_TARGETS,
};

enum event_log_rotate_pair {
    EL_ROT_ADVANCED = 0,
    EL_ROT_INITIAL_HELD,
    EL_ROT_INITIAL_ROTATED,
    EL_ROT_HOLD_ONCE,
    EL_ROT_NO_USABLE_NEXT,
    EL_ROT_HARD_PIN,
    EL_ROT_NOT_ROUND_ROBIN,
    EL_ROT_EMPTY_POOL,
    EL_ROT_EXTERNAL_AUTH,
};

enum event_log_failover_pair {
    EL_FO_SWITCHED = 0,
    EL_FO_EXHAUSTED,
    EL_FO_NOT_MARKER,
    EL_FO_HARD_PIN,
    EL_FO_QUOTA_DISABLED,
    EL_FO_EXTERNAL_AUTH,
    EL_FO_EMPTY_POOL,
};

enum event_log_auth_outcome {
    EL_AUTH_REFRESHED = 0,
    EL_AUTH_SWITCHED,
    EL_AUTH_TRANSIENT,
    EL_AUTH_ALREADY_RETRIED,
    EL_AUTH_EXTERNAL_SOURCE,
    EL_AUTH_RELOGIN,
    EL_AUTH_DEAD_RELOADED,
};

enum event_log_pin_op {
    EL_PIN_OP_PIN = 0,
    EL_PIN_OP_UNPIN,
    EL_PIN_OP_PREFERRED,
};

enum event_log_pin_result {
    EL_PIN_OK = 0,
    EL_PIN_MISSING,
    EL_PIN_UNAVAILABLE,
    EL_PIN_REJECTED,
    EL_PIN_CLEARED,
};

/* Non-zero while the event log sink is open and healthy; no allocation, preserves errno. */
int event_log_is_enabled(void);

void event_log_init(const char *path);
void event_log_shutdown(int exit_code);
void event_log_session_init(const char *provider, const char *model,
                            enum event_log_pool_kind pool_kind, int session_record, int resumed);
void event_log_turn_begin(int continued, const char *provider, const char *model, int serving,
                          int chain_index);
void event_log_compact_start(enum compact_reason reason);
void event_log_compact_end(enum compact_reason reason, enum compact_outcome outcome, int attempts,
                           int auto_suspended);
void event_log_request_start(const char *provider, const char *model);
void event_log_request_retry(int attempt, int max_attempts, int http_status, long long delay_ms,
                             int has_usage);
void event_log_request_error(int http_status, enum api_error_kind kind, long long retry_after_ms,
                             int has_usage);
void event_log_request_end(int rc, enum event_log_request_outcome outcome, enum api_error_kind kind,
                           long long retry_after_ms, long long in_tokens, long long out_tokens);
void event_log_turn_fallback_gate(enum event_log_gate_outcome outcome);
void event_log_fallback_turn_reset(enum event_log_turn_reset_action action, int chain_index_before,
                                   int unpinned, const char *provider, const char *model);
void event_log_fallback_preflight(enum event_log_preflight_reason reason, int chain_count,
                                  int to_chain_index, const char *to_provider, const char *to_model,
                                  int skipped_unavailable);
void event_log_fallback_advance(enum event_log_advance_reason reason, int chain_count,
                                int start_index, int from_chain_index, int to_chain_index,
                                const char *to_provider, const char *to_model, int cooldown_set,
                                long long cooldown_ms, int skipped_unavailable);
void event_log_pool_rotate(enum event_log_pool_kind pool_kind, int strategy_rr,
                           enum event_log_rotate_pair pair, int from_slot, int to_slot,
                           int pool_size, int pinned);
void event_log_pool_failover(enum event_log_pool_kind pool_kind, enum event_log_failover_pair pair,
                             int from_slot, int to_slot, int pool_size, int pool_exhausted);
void event_log_pool_auth_recover(int prepare_stage, enum event_log_auth_outcome outcome,
                                 int from_slot, int to_slot, int pool_size, int pinned);
void event_log_pool_pin(enum event_log_pool_kind pool_kind, enum event_log_pin_op op,
                        enum event_log_pin_result result, int slot, int pool_size, int pinned);

#endif /* HAX_EVENT_LOG_H */
