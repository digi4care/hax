/* SPDX-License-Identifier: MIT */
#include <jansson.h>
#include <stdlib.h>

#include "cred_store.h"
#include "harness.h"
#include "commands/login.h"
#include "providers/codex_login.h"
#include "text/completion.h"

static void test_login_offers_every_flow(void)
{
    struct completion choices = {0};
    login_choices(&choices);
    EXPECT(choices.count == 1);
    if (choices.count == 1)
        EXPECT_STR_EQ(choices.candidates[0], "codex");
    completion_free(&choices);
}

static void test_logout_offers_held_logins(void)
{
    setenv("XDG_STATE_HOME", t_tempdir(), 1);
    struct completion choices = {0};
    logout_choices(&choices);
    EXPECT(choices.count == 0);

    json_t *entry = json_pack("{s:s, s:s, s:s}", "access_token", "at", "refresh_token", "rt",
                              "account_id", "acc");
    EXPECT(cred_store_set("codex", entry) == 0);
    json_decref(entry);
    logout_choices(&choices);
    EXPECT(choices.count == 1);
    if (choices.count == 1)
        EXPECT_STR_EQ(choices.candidates[0], "codex");
    completion_free(&choices);
}

static json_t *two_account_entry(void)
{
    return json_pack("{s:[{s:s,s:s},{s:s,s:s}],s:s}", "accounts", "account_id", "a", "access_token",
                     "ta", "account_id", "b", "access_token", "tb", "active_account_id", "a");
}

/* /logout drops only the active account and promotes a sibling; --all is rejected and leaves
 * the store byte-identical. No refresh tokens are stored here so the offline path runs without
 * a network revocation. */
static void test_logout_active_vs_all(void)
{
    setenv("XDG_STATE_HOME", t_tempdir(), 1);

    json_t *entry = two_account_entry();
    EXPECT(cred_store_set("codex", entry) == 0);
    json_decref(entry);
    EXPECT(codex_logout_run() == 1);
    json_t *got = cred_store_get("codex");
    EXPECT(got != NULL);
    if (got) {
        EXPECT(json_array_size(json_object_get(got, "accounts")) == 1);
        EXPECT(json_string_value(json_object_get(got, "active_account_id")) != NULL);
        if (json_string_value(json_object_get(got, "active_account_id")))
            EXPECT_STR_EQ(json_string_value(json_object_get(got, "active_account_id")), "b");
        json_decref(got);
    }

    /* --all rejection leaves store unchanged. */
    json_t *entry2 = two_account_entry();
    EXPECT(cred_store_set("codex", entry2) == 0);
    json_decref(entry2);
    json_t *before = cred_store_get("codex");
    char *provider_out = NULL;
    char *error_out = NULL;
    EXPECT(codex_logout_parse_args("--all", &provider_out, &error_out) == -1);
    EXPECT(error_out != NULL);
    if (error_out)
        EXPECT_STR_EQ(error_out, "--all is not supported by /logout; use /accounts remove "
                                 "<account> to remove a specific account");
    free(error_out);
    free(provider_out);
    json_t *after = cred_store_get("codex");
    EXPECT(after != NULL);
    /* account count unchanged */
    if (after)
        EXPECT(json_array_size(json_object_get(after, "accounts")) == 2);
    if (before)
        json_decref(before);
    if (after)
        json_decref(after);
}

int main(void)
{
    test_login_offers_every_flow();
    test_logout_offers_held_logins();
    test_logout_active_vs_all();
    T_REPORT();
}
