/* SPDX-License-Identifier: MIT */
#include <jansson.h>
#include <stddef.h>

#include "harness.h"
#include "provider_fallback.h"

static void test_valid_chain(void)
{
    json_t *root = json_pack("{s:{s:[ss],s:[s]}}", "provider_fallbacks", "openai/gpt-5", "codex/*",
                             "openrouter/openai/gpt-5", "openai/*", "openrouter/*");
    EXPECT(provider_fallback_validate_tier(root) == 0);
    json_decref(root);
}

static void test_absent_or_null(void)
{
    json_t *root = json_object();
    EXPECT(provider_fallback_validate_tier(root) == 0);
    json_object_set_new(root, "provider_fallbacks", json_null());
    EXPECT(provider_fallback_validate_tier(root) == 0);
    json_decref(root);
    EXPECT(provider_fallback_validate_tier(NULL) == 0);
}

static void test_malformed_key(void)
{
    json_t *root = json_pack("{s:{s:[]}}", "provider_fallbacks", "openai", "codex/*");
    EXPECT(provider_fallback_validate_tier(root) == -1);
    json_decref(root);
}

static void test_unknown_provider_key(void)
{
    json_t *root = json_pack("{s:{s:[]}}", "provider_fallbacks", "nope/gpt-5", "codex/*");
    EXPECT(provider_fallback_validate_tier(root) == -1);
    json_decref(root);
}

static void test_non_array_value(void)
{
    json_t *root = json_pack("{s:{s:s}}", "provider_fallbacks", "openai/gpt-5", "codex/*");
    EXPECT(provider_fallback_validate_tier(root) == -1);
    json_decref(root);
}

static void test_unknown_target(void)
{
    json_t *root = json_pack("{s:{s:[s]}}", "provider_fallbacks", "openai/gpt-5", "nope/*");
    EXPECT(provider_fallback_validate_tier(root) == -1);
    json_decref(root);
}

static void test_malformed_target(void)
{
    json_t *root = json_pack("{s:{s:[s]}}", "provider_fallbacks", "openai/gpt-5", "codex/gpt-*");
    EXPECT(provider_fallback_validate_tier(root) == -1);
    json_decref(root);
}

static void test_custom_provider_in_tier(void)
{
    json_t *root =
        json_pack("{s:{s:{s:s}},s:{s:[s]}}", "providers", "mycustom", "base_url",
                  "http://127.0.0.1:9/v1", "provider_fallbacks", "mycustom/m", "openai/*");
    EXPECT(provider_fallback_validate_tier(root) == 0);
    json_decref(root);
}

static void test_selector_shape_edge_cases(void)
{
    const char *bad_keys[] = {
        "openai/",       "openai//m",    "/gpt-5",        "openai/gpt-5:high",
        "openai /gpt-5", "openai/gpt 5", "openai/gpt-5 ",
    };
    for (size_t i = 0; i < sizeof(bad_keys) / sizeof(bad_keys[0]); i++) {
        json_t *root = json_object();
        json_t *fb = json_object();
        json_object_set_new(fb, bad_keys[i], json_pack("[s]", "codex/*"));
        json_object_set_new(root, "provider_fallbacks", fb);
        EXPECT(provider_fallback_validate_tier(root) == -1);
        json_decref(root);
    }

    const char *bad_vals[] = {"codex/", "codex/*extra", "codex/gpt-5:low", "codex//m"};
    for (size_t i = 0; i < sizeof(bad_vals) / sizeof(bad_vals[0]); i++) {
        json_t *root = json_pack("{s:{s:[s]}}", "provider_fallbacks", "openai/gpt-5", bad_vals[i]);
        EXPECT(provider_fallback_validate_tier(root) == -1);
        json_decref(root);
    }
}

static void test_non_object_tier_and_non_string_member(void)
{
    json_t *root = json_pack("{s:s}", "provider_fallbacks", "openai/*");
    EXPECT(provider_fallback_validate_tier(root) == -1);
    json_decref(root);

    json_t *fb = json_pack("{s:[i]}", "openai/gpt-5", 3);
    root = json_object();
    json_object_set_new(root, "provider_fallbacks", fb);
    EXPECT(provider_fallback_validate_tier(root) == -1);
    json_decref(root);
}

int main(void)
{
    test_valid_chain();
    test_absent_or_null();
    test_malformed_key();
    test_unknown_provider_key();
    test_non_array_value();
    test_unknown_target();
    test_malformed_target();
    test_custom_provider_in_tier();
    test_selector_shape_edge_cases();
    test_non_object_tier_and_non_string_member();
    T_REPORT();
    return 0;
}
