/* SPDX-License-Identifier: MIT */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

#include "harness.h"
#include "xalloc.h"
#include "system/browser.h"
#include "system/fs.h"
#include "text/shell_quote.h"

static char *resolve_printf(void)
{
    char *found = fs_which("printf");
    if (found)
        return found;

    static const char *const candidates[] = {
        "/bin/printf",
        "/usr/bin/printf",
        "/run/current-system/sw/bin/printf",
    };
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        if (access(candidates[i], X_OK) == 0)
            return xstrdup(candidates[i]);
    }
    return NULL;
}

static char *resolve_mv(void)
{
    char *found = fs_which("mv");
    if (found)
        return found;

    static const char *const candidates[] = {
        "/bin/mv",
        "/usr/bin/mv",
        "/run/current-system/sw/bin/mv",
    };
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        if (access(candidates[i], X_OK) == 0)
            return xstrdup(candidates[i]);
    }
    return NULL;
}

/* Both platform opener names point at the same recorder so the test is platform-independent.
 * The recording is published by rename, so a poll never observes a partially written file. */
static void write_fake_opener(const char *dir, const char *name, const char *out_path)
{
    char *path = xasprintf("%s/%s", dir, name);
    char *printf_path = resolve_printf();
    char *mv_path = resolve_mv();
    EXPECT(printf_path != NULL);
    EXPECT(mv_path != NULL);
    if (printf_path == NULL || mv_path == NULL) {
        free(path);
        free(printf_path);
        free(mv_path);
        return;
    }

    char *quoted_printf = shell_single_quote(printf_path);
    char *quoted_mv = shell_single_quote(mv_path);
    FILE *script = fopen(path, "w");
    EXPECT(script != NULL);
    if (script) {
        /* Absolute command paths: the test replaces PATH with just the fixture directory, and
         * printf is not a builtin in every /bin/sh (OpenBSD's pdksh). */
        fprintf(script, "#!/bin/sh\n%s '%%s' \"$1\" > '%s.tmp' && %s '%s.tmp' '%s'\n",
                quoted_printf, out_path, quoted_mv, out_path, out_path);
        fclose(script);
        EXPECT(chmod(path, 0755) == 0);
    }
    free(quoted_printf);
    free(quoted_mv);
    free(path);
    free(printf_path);
    free(mv_path);
}

static void test_hands_url_to_opener(void)
{
    char *dir = t_tempdir();
    char *out_path = xasprintf("%s/url.txt", dir);
    write_fake_opener(dir, "open", out_path);
    write_fake_opener(dir, "xdg-open", out_path);

    char *saved_path = t_path_replace(dir);
    browser_open_url("https://example.test/authorize?x=1&y=2");
    t_path_restore(saved_path);

    /* The opener runs detached, so the recording lands asynchronously. */
    char *recorded = NULL;
    for (int i = 0; i < 300 && !recorded; i++) {
        recorded = fs_read_file(out_path, NULL);
        if (!recorded) {
            struct timespec pause = {.tv_nsec = 10 * 1000 * 1000};
            nanosleep(&pause, NULL);
        }
    }
    EXPECT(recorded != NULL);
    if (recorded)
        EXPECT_STR_EQ(recorded, "https://example.test/authorize?x=1&y=2");
    free(recorded);
    free(out_path);
}

int main(void)
{
    test_hands_url_to_opener();
    T_REPORT();
}
