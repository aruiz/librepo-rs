/* Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
 * Copyright (C) 2026 Red Hat, LLC
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * Alternatively, this file may be used under the terms of the GNU Lesser
 * General Public License, version 2.1 or (at your option) any later
 * version, see LICENSE.lgpl2.1.
 */

/* Deterministic C-ABI workloads for run-pgo.py, not built by default. */
#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <librepo/librepo.h>

static GError *error;
static unsigned callbacks;

static void require(gboolean ok, const char *what)
{
    if (!ok) {
        g_printerr("%s: %s\n", what, error ? error->message : "unexpected result");
        exit(1);
    }
}

static int progress(void *data, double total, double now)
{
    (void)data;
    (void)total;
    (void)now;
    ++callbacks;
    return LR_CB_OK;
}

static void metadata(char **args)
{
    const gboolean local = strcmp(args[0], "local") == 0;
    const char *urls[] = {args[1], NULL};
    const char *download[] = {"primary", NULL};
    LrHandle *handle = lr_handle_init();
    LrResult *result = lr_result_init();
    require(lr_handle_setopt(handle, &error, LRO_URLS, urls), "metadata URL");
    require(lr_handle_setopt(handle, &error, LRO_REPOTYPE, LR_YUMREPO), "repotype");
    require(lr_handle_setopt(handle, &error, LRO_LOCAL, (long)local), "local config");
    require(lr_handle_setopt(handle, &error, LRO_YUMDLIST, download), "metadata selection");
    if (!local)
        require(lr_handle_setopt(handle, &error, LRO_DESTDIR, args[2]), "destdir");
    require(lr_handle_perform(handle, result, &error), "metadata perform");
    gint64 stamp = 0;
    require(lr_result_getinfo(result, &error, LRR_YUM_TIMESTAMP, &stamp) && stamp > 0,
            "metadata timestamp");
    if (strcmp(args[3], "repo") == 0) {
        LrYumRepo *repo = NULL;
        require(lr_result_getinfo(result, &error, LRR_YUM_REPO, &repo) && repo, "repo view");
    } else if (strcmp(args[3], "repomd") == 0) {
        LrYumRepoMd *md = NULL;
        require(lr_result_getinfo(result, &error, LRR_YUM_REPOMD, &md) && md, "repomd view");
    }
    lr_result_free(result);
    lr_handle_free(handle);
}

static void packages(int argc, char **args)
{
    const char *urls[] = {args[0], args[1], NULL};
    LrHandle *handle = lr_handle_init();
    require(lr_handle_setopt(handle, &error, LRO_URLS, urls), "package mirrors");
    GSList *targets = NULL;
    for (int i = 3; i < argc; i += 3) {
        gchar *dest = g_build_filename(args[2], args[i], NULL);
        LrPackageTarget *t = lr_packagetarget_new(handle, args[i], dest,
            LR_CHECKSUM_SHA256, args[i + 1], g_ascii_strtoll(args[i + 2], NULL, 10),
            NULL, FALSE, progress, NULL, &error);
        g_free(dest);
        require(t != NULL, "package target");
        targets = g_slist_prepend(targets, t);
    }
    targets = g_slist_reverse(targets);
    require(lr_download_packages(targets, LR_PACKAGEDOWNLOAD_FAILFAST, &error), "batch download");
    require(callbacks > 0, "package progress callbacks");
    for (GSList *l = targets; l; l = l->next) {
        LrPackageTarget *t = l->data;
        if (t->err)
            g_printerr("%s\n", t->err);
        require(t->err == NULL && t->local_path != NULL, "package outcome");
    }
    require(lr_check_packages(targets, LR_PACKAGECHECK_FAILFAST, &error), "cached package check");
    g_slist_free_full(targets, (GDestroyNotify)lr_packagetarget_free);
    lr_handle_free(handle);
}

static void checksum(char **args)
{
    int fd = open(args[0], O_RDONLY);
    require(fd >= 0, "open checksum fixture");
    for (int i = 0; i < atoi(args[2]); ++i) {
        gboolean matches = FALSE;
        gboolean cache = strcmp(args[3], "cache") == 0;
        require(lr_checksum_fd_cmp(LR_CHECKSUM_SHA256, fd, args[1], cache, &matches, &error)
                && matches, "SHA256 verification");
    }
    close(fd);
}

int main(int argc, char **argv)
{
    if (argc == 6 && strcmp(argv[1], "metadata") == 0)
        metadata(argv + 2);
    else if (argc >= 8 && (argc - 5) % 3 == 0 && strcmp(argv[1], "packages") == 0)
        packages(argc - 2, argv + 2);
    else if (argc == 6 && strcmp(argv[1], "checksum") == 0)
        checksum(argv + 2);
    else
        require(FALSE, "invalid consumer command");
    return 0;
}
