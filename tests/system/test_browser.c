/* SPDX-License-Identifier: MIT */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <sys/stat.h>

#include "harness.h"
#include "xalloc.h"
#include "system/browser.h"
#include "system/fs.h"

/* Both platform opener names point at the same recorder so the test is platform-independent.
 * The recording is published by rename, so a poll never observes a partially written file. */
static void write_fake_opener(const char *dir, const char *name, const char *out_path)
{
    char *path = xasprintf("%s/%s", dir, name);
    FILE *script = fopen(path, "w");
    EXPECT(script != NULL);
    if (script) {
        /* Resolve the utilities while the original PATH is still in place; the test replaces PATH
         * with just the fixture directory afterwards. */
        char *printf_path = fs_which("printf");
        char *mv_path = fs_which("mv");
        EXPECT(printf_path != NULL);
        EXPECT(mv_path != NULL);
        if (printf_path == NULL || mv_path == NULL) {
            free(printf_path);
            free(mv_path);
            fclose(script);
            free(path);
            return;
        }
        fprintf(script,
                "#!/bin/sh\n'%s' '%%s' \"$1\" > '%s.tmp' && '%s' '%s.tmp' '%s'\n",
                printf_path, out_path, mv_path, out_path, out_path);
        free(printf_path);
        free(mv_path);
        fclose(script);
        EXPECT(chmod(path, 0755) == 0);
    }
    free(path);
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
