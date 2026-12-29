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

/* Direct C package API consumer. Timings exclude fixture setup and teardown. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#include <librepo/librepo.h>

struct callbacks {
    unsigned progress, mirror, end, wrong_thread;
    int status;
    GThread *caller;
};

static int progress(void *data, double total, double now)
{
    (void)total;
    (void)now;
    struct callbacks *c = data;
    ++c->progress;
    c->wrong_thread += g_thread_self() != c->caller;
    return LR_CB_OK;
}

static int mirror(void *data, const char *message, const char *url)
{
    (void)message;
    (void)url;
    struct callbacks *c = data;
    ++c->mirror;
    c->wrong_thread += g_thread_self() != c->caller;
    return LR_CB_OK;
}

static int end(void *data, LrTransferStatus status, const char *message)
{
    (void)message;
    struct callbacks *c = data;
    ++c->end;
    c->status = status;
    c->wrong_thread += g_thread_self() != c->caller;
    return LR_CB_OK;
}

static int64_t ns(clockid_t clock)
{
    struct timespec t;
    if (clock_gettime(clock, &t))
        abort();
    return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "clear")) {
        int fd = open(argv[2], O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            return 1;
        lr_checksum_clear_cache(fd);
        return close(fd) != 0;
    }
    if (argc < 8) {
        fputs("usage: probe URL DEST SHA256|SHA512|UNKNOWN DIGEST SIZE FLAGS RESUME [COUNT [PRESERVE]]\n", stderr);
        return 2;
    }
    unsigned n = argc > 8 ? strtoul(argv[8], NULL, 10) : 1;
    if (!n || n > 16)
        return 2;
    GError *error = NULL;
    LrHandle *handle = lr_handle_init();
    const char *urls[] = {argv[1], NULL};
    if (!lr_handle_setopt(handle, &error, LRO_URLS, urls) ||
        !lr_handle_setopt(handle, &error, LRO_REPOTYPE, LR_YUMREPO) ||
        !lr_handle_setopt(handle, &error, LRO_MAXMIRRORTRIES, 1L) ||
        !lr_handle_setopt(handle, &error, LRO_PRESERVETIME, argc > 9 ? atol(argv[9]) : 0L))
        return 2;
    LrChecksumType kind = lr_checksum_type(argv[3]);
    GSList *targets = NULL;
    struct callbacks cb[16] = {0};
    for (unsigned i = 0; i < n; ++i) {
        char file[64];
        snprintf(file, sizeof(file), "cache-probe-%u.rpm", i);
        cb[i].caller = g_thread_self();
        cb[i].status = -1;
        LrPackageTarget *t = lr_packagetarget_new_v3(handle, file, argv[2], kind,
            kind == LR_CHECKSUM_UNKNOWN ? NULL : argv[4], strtoll(argv[5], NULL, 10),
            NULL, atoi(argv[7]), progress, &cb[i], end, mirror, 0, 0, &error);
        if (!t)
            return 2;
        targets = g_slist_prepend(targets, t);
    }
    targets = g_slist_reverse(targets);
    int64_t wall = ns(CLOCK_MONOTONIC), cpu = ns(CLOCK_PROCESS_CPUTIME_ID);
    gboolean ok = lr_download_packages(targets, atoi(argv[6]), &error);
    cpu = ns(CLOCK_PROCESS_CPUTIME_ID) - cpu;
    wall = ns(CLOCK_MONOTONIC) - wall;
    struct rusage usage;
    if (getrusage(RUSAGE_SELF, &usage))
        return 2;
    printf("{\"ok\":%d,\"error\":%d,\"wall_ns\":%" PRId64 ",\"cpu_ns\":%" PRId64
           ",\"peak_rss_kib\":%ld,\"targets\":[", !!ok, error ? error->code : 0, wall, cpu, usage.ru_maxrss);
    unsigned i = 0;
    for (GSList *l = targets; l; l = l->next, ++i) {
        LrPackageTarget *t = l->data;
        printf("%s{\"status\":%d,\"progress\":%u,\"mirror\":%u,\"end\":%u,"
               "\"wrong_thread\":%u,\"target_error\":%d,\"local_path_set\":%d}",
               i ? "," : "", cb[i].status, cb[i].progress, cb[i].mirror, cb[i].end,
               cb[i].wrong_thread, t->err != NULL && cb[i].status != LR_TRANSFER_ALREADYEXISTS,
               t->local_path != NULL);
        lr_packagetarget_free(t);
    }
    puts("]}");
    g_slist_free(targets);
    g_clear_error(&error);
    lr_handle_free(handle);
    return 0;
}
