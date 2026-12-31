/* SPDX-License-Identifier: MIT */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include "harness.h"
#include "xalloc.h"
#include "system/fs.h"
#include "system/spawn.h"
#include "terminal/pager.h"
#include "text/shell_quote.h"

static char *resolve_cat(void)
{
    char *found = fs_which("cat");
    if (found)
        return found;

    static const char *const candidates[] = {
        "/bin/cat",
        "/usr/bin/cat",
        "/run/current-system/sw/bin/cat",
    };
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        if (access(candidates[i], X_OK) == 0)
            return xstrdup(candidates[i]);
    }
    return NULL;
}

/* A pager named `name` in `dir` that records its arguments and what it reads beside itself. The
 * test replaces PATH, so the script names its commands by absolute path. `cat_path` must be
 * resolved before PATH is replaced and must not be NULL. */
static void install_pager(const char *dir, const char *name, const char *cat_path)
{
    char *path = xasprintf("%s/%s", dir, name);
    char *quoted_cat = shell_single_quote(cat_path);
    char *script =
        xasprintf("#!/bin/sh\necho \"$*\" >'%s/args'\n%s >'%s/input'\n", dir, quoted_cat, dir);
    EXPECT(fs_write_atomic(path, script, strlen(script), 0) == 0);
    EXPECT(chmod(path, 0755) == 0);
    free(quoted_cat);
    free(script);
    free(path);
}

static char *read_recorded(const char *dir, const char *name)
{
    char *path = xasprintf("%s/%s", dir, name);
    char *text = fs_read_file(path, NULL);
    free(path);
    return text;
}

/* Page "text" and return the arguments the pager received, or NULL when it did not start. */
static char *page_text(const char *dir)
{
    struct spawn_pipe pager;
    char *error = NULL;
    if (pager_open(&pager, &error) < 0) {
        fprintf(stderr, "pager_open: %s\n", error);
        free(error);
        return NULL;
    }
    fputs("text", pager.stream);
    EXPECT(spawn_pipe_close(&pager) == 0);

    char *input = read_recorded(dir, "input");
    EXPECT(input && strcmp(input, "text") == 0);
    free(input);
    return read_recorded(dir, "args");
}

static void test_configured_less_gets_color(void)
{
    char *dir = t_tempdir();
    char *cat_path = resolve_cat();
    EXPECT(cat_path != NULL);
    if (cat_path == NULL)
        return;
    install_pager(dir, "less", cat_path);
    free(cat_path);

    char *configured = xasprintf("%s/less -S", dir);
    setenv("PAGER", configured, 1);

    /* -R goes right after the command word, ahead of the user's own options. */
    char *args = page_text(dir);
    EXPECT(args && strcmp(args, "-R -S\n") == 0);

    free(args);
    unsetenv("PAGER");
    free(configured);
}

static void test_fallback_prefers_less_over_more(void)
{
    char *dir = t_tempdir();
    unsetenv("PAGER");
    char *cat_path = resolve_cat();
    EXPECT(cat_path != NULL);
    if (cat_path == NULL)
        return;

    char *saved_path = t_path_replace(dir);

    install_pager(dir, "more", cat_path);
    char *args = page_text(dir);
    EXPECT(args && strcmp(args, "\n") == 0);
    free(args);

    install_pager(dir, "less", cat_path);
    args = page_text(dir);
    EXPECT(args && strcmp(args, "-R\n") == 0);
    free(args);

    t_path_restore(saved_path);
    free(cat_path);
}

static void test_unusable_pager_is_reported(void)
{
    struct spawn_pipe pager;
    char *error = NULL;

    /* A broken $PAGER is the user's to fix, so it is reported rather than replaced. */
    setenv("PAGER", "/nonexistent/pager", 1);
    EXPECT(pager_open(&pager, &error) == -1);
    EXPECT(error && strstr(error, "$PAGER (/nonexistent/pager) not found"));
    free(error);
    unsetenv("PAGER");

    char *saved_path = t_path_replace(t_tempdir());
    error = NULL;
    EXPECT(pager_open(&pager, &error) == -1);
    EXPECT(error && strstr(error, "no pager found"));
    free(error);
    t_path_restore(saved_path);
}

int main(void)
{
    test_configured_less_gets_color();
    test_fallback_prefers_less_over_more();
    test_unusable_pager_is_reported();

    T_REPORT();
}
