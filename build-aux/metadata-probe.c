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

#define _GNU_SOURCE
#include <dlfcn.h>
#include <glib/gstdio.h>
#include <librepo/librepo.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Public ABI only. One process per scenario so even a library crash is observable. */
typedef struct {
    LrMetadataTarget *target;
    int progress_rc, mirror_rc, end_rc;
    double progress_min;
    LrYumRepo *prior_repo;
    LrYumRepoMd *prior_md;
} Target;

static Target targets[2];
static int handles_data[2];
static GThread *caller;
static GMutex trace_lock;
static unsigned seq;
static const char *phase = "batch";
static const char *scenario;

/* JSON strings, including arbitrary (possibly non-UTF-8) library messages. */
static void str(const char *s)
{
    if (!s) {
        fputs("null", stdout);
        return;
    }
    char *valid = g_utf8_make_valid(s, -1);
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)valid; *p; ++p) {
        if (*p == '"' || *p == '\\')
            printf("\\%c", *p);
        else if (*p < 32)
            printf("\\u%04x", (unsigned)*p);
        else
            putchar(*p);
    }
    putchar('"');
    g_free(valid);
}

static void real(double n)
{
    if (isfinite(n)) {
        char buf[G_ASCII_DTOSTR_BUF_SIZE];
        fputs(g_ascii_dtostr(buf, sizeof buf, n), stdout);
    } else
        fputs("null", stdout);
}

static void field(const char *key, const char *value)
{
    printf(",\"%s\":", key);
    str(value);
}

static void begin(const char *event)
{
    g_mutex_lock(&trace_lock);
    printf("{\"seq\":%u,\"mono_us\":%" G_GINT64_FORMAT, ++seq, g_get_monotonic_time());
    field("phase", phase);
    field("event", event);
}

static void finish(void)
{
    puts("}");
    fflush(stdout);
    g_mutex_unlock(&trace_lock);
}

static void file_digest(const char *key, const char *path)
{
    char *data = NULL;
    gsize length;
    if (!path || !g_file_test(path, G_FILE_TEST_IS_REGULAR) ||
        !g_file_get_contents(path, &data, &length, NULL)) {
        field(key, NULL);
        return;
    }
    char *sha256 = g_compute_checksum_for_data(G_CHECKSUM_SHA256, (const guchar *)data, length);
    field(key, sha256);
    g_free(sha256);
    g_free(data);
}

static void snapshot(const Target *ctx, gboolean full)
{
    const LrMetadataTarget *t = ctx->target;
    if (!t)
        return;
    const LrYumRepo *r = t->repo;
    const LrYumRepoMd *m = t->repomd;
    printf(",\"done\":%d,\"planned\":%d,\"repo\":%d,\"md\":%d,\"errors\":%u",
           t->repomd_records_downloaded, t->repomd_records_to_download,
           r != NULL, m != NULL, g_list_length(t->err));
    field("index", r ? r->repomd : NULL);
    field("revision", m ? m->revision : NULL);
    if (!full)
        return;
    if (ctx->prior_repo)
        printf(",\"same_repo\":%d", r == ctx->prior_repo);
    if (ctx->prior_md)
        printf(",\"same_md\":%d", m == ctx->prior_md);
    field("destdir", r ? r->destdir : NULL);
    field("url", r ? r->url : NULL);
    field("signature", r ? r->signature : NULL);
    field("mirrorlist", r ? r->mirrorlist : NULL);
    field("metalink", r ? r->metalink : NULL);
    file_digest("index_sha256", r ? r->repomd : NULL);
    fputs(",\"paths\":[", stdout);
    for (const GSList *l = r ? r->paths : NULL; l; l = l->next) {
        const LrYumRepoPath *path = l->data;
        printf("%s{\"type\":", l == r->paths ? "" : ",");
        str(path->type);
        field("path", path->path);
        printf(",\"file\":%d", path->path && g_file_test(path->path, G_FILE_TEST_IS_REGULAR));
        file_digest("sha256", path->path);
        putchar('}');
    }
    fputs("],\"records\":[", stdout);
    for (const GSList *l = m ? m->records : NULL; l; l = l->next) {
        const LrYumRepoMdRecord *record = l->data;
        printf("%s{\"type\":", l == m->records ? "" : ",");
        str(record->type);
        field("href", record->location_href);
        field("checksum", record->checksum);
        printf(",\"size\":%" G_GINT64_FORMAT "}", record->size);
    }
    fputs("],\"target_errors\":[", stdout);
    for (const GList *l = t->err; l; l = l->next) {
        if (l != t->err)
            putchar(',');
        str(l->data);
    }
    putchar(']');
}

static int userdata_index(void *data, gboolean handle)
{
    for (int i = 0; i < 2; ++i)
        if (data == (handle ? (void *)&handles_data[i] : (void *)&targets[i]))
            return i;
    return -1;
}

static int callback(const char *event, void *data, gboolean handle, int status,
                    const char *msg, const char *url, const char *metadata,
                    double total, double now)
{
    int id = userdata_index(data, handle);
    gboolean on_caller = caller == g_thread_self();
    Target *ctx = !handle && id >= 0 && on_caller ? &targets[id] : NULL;
    int rc = LR_CB_OK;
    begin(event);
    printf(",\"slot\":\"%s\",\"id\":%d,\"caller_thread\":%d,\"userdata_ok\":%d",
           handle ? "handle" : "target", id, on_caller, id >= 0);
    if (event[0] == 'p') {
        fputs(",\"total\":", stdout);
        real(total);
        fputs(",\"now\":", stdout);
        real(now);
        if (ctx && now > 0 && (now >= ctx->progress_min || total >= ctx->progress_min))
            rc = ctx->progress_rc;
    } else {
        field("message", msg);
        if (event[0] == 'm') {
            field("url", url);
            field("metadata", metadata);
            if (ctx)
                rc = ctx->mirror_rc;
        } else {
            printf(",\"status\":%d", status);
            if (ctx)
                rc = ctx->end_rc;
        }
    }
    if (ctx)
        snapshot(ctx, event[0] == 'e');
    printf(",\"callback_rc\":%d", rc);
    finish();
    return rc;
}

static int progress(void *p, double total, double now)
{
    return callback("progress", p, FALSE, 0, NULL, NULL, NULL, total, now);
}

static int handle_progress(void *p, double total, double now)
{
    return callback("progress", p, TRUE, 0, NULL, NULL, NULL, total, now);
}

static int mirror(void *p, const char *msg, const char *url)
{
    return callback("mirror", p, FALSE, 0, msg, url, NULL, 0, 0);
}

static int handle_mirror(void *p, const char *msg, const char *url, const char *metadata)
{
    return callback("mirror", p, TRUE, 0, msg, url, metadata, 0, 0);
}

static int end(void *p, LrTransferStatus status, const char *msg)
{
    return callback("end", p, FALSE, status, msg, NULL, NULL, 0, 0);
}

static gboolean is(const char *name)
{
    return strcmp(scenario, name) == 0;
}

static void api_failure(const char *what, GError *err)
{
    fprintf(stderr, "%s: %s\n", what, err ? err->message : "failed without GError");
    g_clear_error(&err);
    exit(2);
}

#define SET(handle, option, value) do { \
    GError *set_error = NULL; \
    if (!lr_handle_setopt((handle), &set_error, (option), (value))) \
        api_failure(#option, set_error); \
} while (0)

static void set_urls(LrHandle *h, const char *primary, const char *fallback)
{
    const char *urls[] = {primary, fallback, NULL};
    SET(h, LRO_URLS, urls);
}

static void result(const char *event, gboolean ok, GError *error)
{
    begin(event);
    printf(",\"ok\":%d,\"code\":%d", !!ok, error ? error->code : 0);
    field("domain", error ? g_quark_to_string(error->domain) : NULL);
    field("message", error ? error->message : NULL);
    finish();
}

static void download(int count)
{
    GSList list[2];
    for (int i = 0; i < count; ++i) {
        list[i] = (GSList){.data = targets[i].target, .next = i + 1 < count ? &list[i + 1] : NULL};
        begin("before");
        printf(",\"id\":%d", i);
        snapshot(&targets[i], TRUE);
        finish();
    }
    GError *error = NULL;
    begin("call");
    finish();
    gboolean ok = lr_download_metadata(count ? list : NULL, &error);
    result("return", ok, error);
    g_clear_error(&error);
    for (int i = 0; i < count; ++i) {
        begin("after");
        printf(",\"id\":%d", i);
        snapshot(&targets[i], TRUE);
        finish();
    }
}

static void set_phase(const char *root, const char *next)
{
    char *marker = g_build_filename(root, "phase", NULL);
    GError *error = NULL;
    if (!g_file_set_contents(marker, next, -1, &error))
        api_failure("set fixture phase", error);
    g_free(marker);
    phase = next;
}

int main(int argc, char **argv)
{
    if (argc != 5) {
        fprintf(stderr, "usage: %s CASE FIXTURE_ROOT HTTP_ORIGIN FALLBACK_ORIGIN\n", argv[0]);
        return 2;
    }
    scenario = argv[1];
    const char *root = argv[2], *base = argv[3], *fallback_base = argv[4];
    caller = g_thread_self();
    Dl_info dso;
    /* Resolve the dynamic symbol, not the executable's possible PLT address. */
    if (!dladdr(dlsym(RTLD_DEFAULT, "lr_download_metadata"), &dso))
        api_failure("resolve lr_download_metadata", NULL);
    char *loaded = realpath(dso.dli_fname, NULL);
    if (!loaded)
        api_failure("canonicalize loaded library", NULL);
    begin("library");
    field("path", loaded);
    finish();
    free(loaded);
    if (is("empty")) {
        download(0);
        begin("done");
        finish();
        return 0;
    }

    gboolean two = is("overlap") || is("mixed-local-remote") || is("no-handle") ||
        is("no-url") || is("zero-peer") || is("record-missing") || is("record-corrupt") ||
        is("index-missing") || is("index-malformed") || is("signature-missing") || is("mirrorlist-missing") ||
        is("index-progress-abort") || is("index-progress-error") || is("progress-abort") ||
        is("progress-error") || is("mirror-abort") || is("mirror-error") ||
        is("end-error") || is("zero-end-error") || is("end-abort") ||
        is("shared-handle") || is("shared-dest");
    int n = two ? 2 : 1;
    gboolean update = is("update") || is("update-missing") || is("update-same");
    LrHandle *handles[2] = {NULL, NULL};
    const char *primary[] = {"primary", NULL};
    const char *filelists[] = {"filelists", NULL};
    const char *none[] = {"not-listed", NULL};
    for (int i = 0; i < n; ++i) {
        gboolean local = !i && (is("local") || is("mixed-local-remote"));
        gboolean offline_file = !i && is("offline-file");
        const char *repo = i ? "b" : "a";
        LrHandle *h = NULL;
        if (i && is("shared-handle")) {
            h = handles[0];
        } else if (i || !is("no-handle")) {
            handles[i] = h = lr_handle_init();
            char *dest = g_build_filename(root, "dest", is("shared-dest") ? "a" : repo, NULL);
            SET(h, LRO_REPOTYPE, LR_YUMREPO);
            SET(h, LRO_DESTDIR, dest);
            SET(h, LRO_CHECKSUM, 1L);
            SET(h, LRO_MAXPARALLELDOWNLOADS, 3L);
            SET(h, LRO_MAXDOWNLOADSPERMIRROR, 3L);
            SET(h, LRO_PROGRESSCB, handle_progress);
            SET(h, LRO_PROGRESSDATA, (void *)&handles_data[i]);
            SET(h, LRO_HMFCB, handle_mirror);
            g_free(dest);
            if (local || offline_file) {
                char *directory = g_build_filename(root, "source", repo, NULL);
                char *uri = g_filename_to_uri(directory, NULL, NULL);
                set_urls(h, uri, NULL);
                g_free(uri);
                g_free(directory);
            } else if (!i && is("metalink")) {
                char *url = g_strdup_printf("%s/%s/metalink", base, repo);
                SET(h, LRO_METALINKURL, url);
                g_free(url);
            } else if (!i && (is("mirrorlist") || is("mirrorlist-missing") || is("fetch") ||
                             is("offline-mirrorlist"))) {
                char *url = g_strdup_printf("%s/%s/mirrorlist", base, repo);
                SET(h, LRO_MIRRORLISTURL, url);
                g_free(url);
            } else if (i || !is("no-url")) {
                char *url = g_strdup_printf("%s/%s", base, repo);
                char *fallback = is("retry") ? g_strdup_printf("%s/%s", fallback_base, repo) : NULL;
                set_urls(h, url, fallback);
                g_free(fallback);
                g_free(url);
            }
            if (local)
                SET(h, LRO_LOCAL, 1L);
            if (offline_file || (!i && (is("offline-remote") || is("offline-mirrorlist"))))
                SET(h, LRO_OFFLINE, 1L);
            if (!i && is("signature-missing"))
                SET(h, LRO_GPGCHECK, 1L);
            if (!i && is("fetch"))
                SET(h, LRO_FETCHMIRRORS, 1L);
            if (!i && (is("zero-peer") || is("zero-end-error")))
                SET(h, LRO_YUMDLIST, none);
            if (!i && (update || is("retry") || is("unknown-length") || is("filter") ||
                       is("record-missing-only")))
                SET(h, LRO_YUMDLIST, primary);
            if (!i && is("filter"))
                SET(h, LRO_YUMBLIST, filelists);
        }

        Target *ctx = &targets[i];
        GError *error = NULL;
        if (!i && is("legacy")) {
            ctx->prior_repo = lr_yum_repo_init();
            ctx->prior_md = lr_yum_repomd_init();
            ctx->target = lr_metadatatarget_new(h, ctx->prior_repo, ctx->prior_md, ctx, &error);
        } else {
            ctx->target = lr_metadatatarget_new2(h, ctx, progress, mirror, end, NULL, &error);
        }
        if (!ctx->target)
            api_failure("create metadata target", error);
        if (!i) {
            if (is("index-progress-abort") || is("progress-abort"))
                ctx->progress_rc = LR_CB_ABORT;
            if (is("index-progress-error") || is("progress-error"))
                ctx->progress_rc = LR_CB_ERROR;
            if (is("progress-abort") || is("progress-error"))
                ctx->progress_min = 4096; /* Index is smaller; record bodies are >= 4096 bytes. */
            if (is("mirror-abort"))
                ctx->mirror_rc = LR_CB_ABORT;
            if (is("mirror-error"))
                ctx->mirror_rc = LR_CB_ERROR;
            if (is("end-error") || is("zero-end-error"))
                ctx->end_rc = LR_CB_ERROR;
            if (is("end-abort"))
                ctx->end_rc = LR_CB_ABORT;
        }
    }
    download(n);
    if (update) {
        Target *ctx = &targets[0];
        ctx->prior_repo = ctx->target->repo;
        ctx->prior_md = ctx->target->repomd;
        if (!is("update-same")) {
            /* Transfer ownership into a fresh legacy target, rather than borrowing a result. */
            ctx->target->repo = NULL;
            ctx->target->repomd = NULL;
            lr_metadatatarget_free(ctx->target);
            ctx->target = lr_metadatatarget_new(handles[0], ctx->prior_repo, ctx->prior_md, ctx, NULL);
            if (!ctx->target)
                api_failure("create update target", NULL);
            ctx->target->progresscb = progress;
            ctx->target->mirrorfailurecb = mirror;
            ctx->target->endcb = end;
        }
        set_phase(root, "update");
        SET(handles[0], LRO_UPDATE, 1L);
        /* Primary was installed by the first call. Select both or only the missing filelists. */
        SET(handles[0], LRO_YUMDLIST, is("update-missing") ? filelists : NULL);
        download(1);
    }
    if (is("fresh") || is("record-missing") || is("index-progress-error") ||
        is("progress-error") || is("mirror-error") || is("zero-end-error")) {
        set_phase(root, "reuse");
        LrResult *r = lr_result_init();
        GError *error = NULL;
        begin("handle_call");
        finish();
        gboolean ok = lr_handle_perform(handles[0], r, &error);
        result("handle_return", ok, error);
        g_clear_error(&error);
        lr_result_free(r);
    }
    for (int i = 0; i < n; ++i)
        lr_metadatatarget_free(targets[i].target);
    for (int i = 0; i < n; ++i)
        if (handles[i])
            lr_handle_free(handles[i]);
    begin("done");
    finish();
    return 0;
}
