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

/* Diagnostic-only Linux interposer for the generated package fixtures. Never print paths or digests. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <sys/time.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#include <librepo/librepo.h>

#define NEXT(symbol) __typeof__(&symbol) next = (__typeof__(&symbol))dlsym(RTLD_NEXT, #symbol)
#define LOG(...) fprintf(stderr, "CACHE_PROBE " __VA_ARGS__)
#define MTIME "user.librepo.checksum.mtime"
#define PREFIX "user.librepo.checksum."

static _Thread_local const char *scope;
static const char *fixture;
static const char *fault;
static GMutex identity_lock;
static struct { dev_t dev; ino_t ino; } identities[64];
static unsigned id_count;

__attribute__((constructor)) static void init(void)
{
    fixture = getenv("CACHE_PROBE_FIXTURE");
    fault = getenv("CACHE_PROBE_FAULT");
    if (!fault)
        fault = "";
}

static const char *stage(void)
{
    return scope ? scope : "outside";
}

static int64_t ns(clockid_t clock)
{
    struct timespec t;
    if (clock_gettime(clock, &t))
        abort();
    return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static unsigned file_id(int fd, struct stat *meta)
{
    char link[64], path[PATH_MAX];
    if (!fixture)
        return 0;
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t len = readlink(link, path, sizeof(path) - 1);
    if (len < 0)
        return 0;
    path[len] = '\0';
    const char *name = strrchr(path, '/');
    if (!name)
        return 0;
    ++name;
    if (strcmp(name, fixture) && !(strcmp(fixture, "cache-probe-") == 0 &&
            strncmp(name, fixture, strlen(fixture)) == 0 && g_str_has_suffix(name, ".rpm")))
        return 0;
    if (fstat(fd, meta))
        return 0;
    g_mutex_lock(&identity_lock);
    unsigned i = 0;
    while (i < id_count && (identities[i].dev != meta->st_dev || identities[i].ino != meta->st_ino))
        ++i;
    if (i == id_count) {
        if (id_count >= G_N_ELEMENTS(identities))
            abort();
        identities[i].dev = meta->st_dev;
        identities[i].ino = meta->st_ino;
        ++id_count;
    }
    g_mutex_unlock(&identity_lock);
    return i + 1;
}

static const char *key_name(const char *key)
{
    static const char *const keys[] = {"mtime", "md5", "sha1", "sha224", "sha256", "sha384", "sha512"};
    if (!strcmp(key, "user.librepo.downloadinprogress"))
        return "in-progress";
    if (!g_str_has_prefix(key, PREFIX))
        return "other";
    for (unsigned i = 0; i < G_N_ELEMENTS(keys); ++i)
        if (strcmp(key + sizeof(PREFIX) - 1, keys[i]) == 0)
            return keys[i];
    return "other";
}

static const char *value_class(const char *key, const char *value, ssize_t len, const struct stat *meta)
{
    if (len < 0 || !value)
        return "none";
    if (!strcmp(key, "mtime")) {
        char now[32];
        int n = snprintf(now, sizeof(now), "%" PRId64,
            (int64_t)meta->st_mtim.tv_sec * 1000000000 + meta->st_mtim.tv_nsec);
        if (n == len && !memcmp(now, value, len))
            return "current";
        ssize_t start = len > 0 && value[0] == '-' ? 1 : 0;
        if (start == len)
            return "malformed";
        for (ssize_t i = start; i < len; ++i)
            if (!g_ascii_isdigit(value[i]))
                return "malformed";
        return "stale";
    }
    int expected = !strcmp(key, "sha256") ? 64 : !strcmp(key, "sha512") ? 128 :
        !strcmp(key, "md5") ? 32 : !strcmp(key, "sha1") ? 40 : !strcmp(key, "sha224") ? 56 :
        !strcmp(key, "sha384") ? 96 : 0;
    if (!expected)
        return "other";
    if (len != expected)
        return "malformed";
    for (ssize_t i = 0; i < len; ++i)
        if (!g_ascii_isxdigit(value[i]))
            return "malformed";
    return "digest-shaped";
}

ssize_t fgetxattr(int fd, const char *key, void *value, size_t size)
{
    NEXT(fgetxattr);
    struct stat meta;
    int entry_errno = errno;
    unsigned id = file_id(fd, &meta);
    errno = entry_errno;
    ssize_t ret;
    if (id && !strcmp(key, MTIME) && (!strcmp(fault, "unsupported") || !strcmp(fault, "denied") || !strcmp(fault, "get-io"))) {
        errno = !strcmp(fault, "unsupported") ? EOPNOTSUPP : !strcmp(fault, "denied") ? EACCES : EIO;
        ret = -1;
    } else
        ret = next(fd, key, value, size);
    int saved = errno;
    if (id) {
        const char *kind = key_name(key);
        LOG("{\"event\":\"get\",\"scope\":\"%s\",\"id\":%u,\"key\":\"%s\",\"ret\":%zd,"
            "\"errno\":%d,\"value\":\"%s\",\"size\":%jd,\"mtime_sec\":%jd,\"mtime_nsec\":%ld}\n",
            stage(), id, kind, ret, ret < 0 ? saved : 0,
            value_class(kind, size ? value : NULL, ret, &meta),
            (intmax_t)meta.st_size, (intmax_t)meta.st_mtim.tv_sec, meta.st_mtim.tv_nsec);
    }
    errno = saved;
    return ret;
}

int fsetxattr(int fd, const char *key, const void *value, size_t size, int flags)
{
    NEXT(fsetxattr);
    struct stat meta;
    int entry_errno = errno;
    unsigned id = file_id(fd, &meta);
    const char *kind = key_name(key);
    errno = entry_errno;
    int ret;
    if (id && !strcmp(fault, "write-denied") && (!strcmp(kind, "sha256") || !strcmp(kind, "sha512"))) {
        errno = EACCES;
        ret = -1;
    } else
        ret = next(fd, key, value, size, flags);
    int saved = errno;
    if (id)
        LOG("{\"event\":\"set\",\"scope\":\"%s\",\"id\":%u,\"key\":\"%s\",\"ret\":%d,"
            "\"errno\":%d,\"value\":\"%s\"}\n", stage(), id, kind, ret, ret < 0 ? saved : 0,
            value_class(kind, value, size, &meta));
    errno = saved;
    return ret;
}

int fremovexattr(int fd, const char *key)
{
    NEXT(fremovexattr);
    int ret = next(fd, key);
    int saved = errno;
    struct stat meta;
    unsigned id = file_id(fd, &meta);
    if (id)
        LOG("{\"event\":\"remove\",\"scope\":\"%s\",\"id\":%u,\"key\":\"%s\",\"ret\":%d,\"errno\":%d}\n",
            stage(), id, key_name(key), ret, ret < 0 ? saved : 0);
    errno = saved;
    return ret;
}

int fsync(int fd)
{
    NEXT(fsync);
    struct stat meta;
    int entry_errno = errno;
    unsigned id = file_id(fd, &meta);
    int64_t start = id ? ns(CLOCK_MONOTONIC) : 0;
    errno = entry_errno;
    int ret;
    if (id && !strcmp(fault, "sync-io")) {
        errno = EIO;
        ret = -1;
    } else
        ret = next(fd);
    int saved = errno;
    if (id)
        LOG("{\"event\":\"sync\",\"scope\":\"%s\",\"id\":%u,\"ret\":%d,\"errno\":%d,\"wall_ns\":%" PRId64 "}\n",
            stage(), id, ret, ret < 0 ? saved : 0, ns(CLOCK_MONOTONIC) - start);
    errno = saved;
    return ret;
}

int futimes(int fd, const struct timeval times[2])
{
    NEXT(futimes);
    int ret = next(fd, times);
    int saved = errno;
    struct stat meta;
    unsigned id = file_id(fd, &meta);
    if (id)
        LOG("{\"event\":\"futimes\",\"scope\":\"%s\",\"id\":%u,\"ret\":%d,\"mtime_sec\":%jd,\"mtime_nsec\":%ld}\n",
            stage(), id, ret, (intmax_t)meta.st_mtim.tv_sec, meta.st_mtim.tv_nsec);
    errno = saved;
    return ret;
}

/* A positive-read-to-next-read CPU gap approximates digest update CPU, not I/O or finalization. */
static _Thread_local struct {
    unsigned id, calls;
    int fd;
    int64_t bytes, after, between;
} reads;

static void flush_reads(int eof)
{
    if (reads.id) {
        LOG("{\"event\":\"read\",\"scope\":\"%s\",\"id\":%u,\"calls\":%u,\"bytes\":%" PRId64
            ",\"between_cpu_ns\":%" PRId64 ",\"eof\":%d}\n",
            stage(), reads.id, reads.calls, reads.bytes, reads.between, eof);
        memset(&reads, 0, sizeof(reads));
    }
}

ssize_t read(int fd, void *buffer, size_t size)
{
    int entry_errno = errno;
    int64_t before = reads.id ? ns(CLOCK_THREAD_CPUTIME_ID) : 0;
    NEXT(read);
    struct stat meta;
    unsigned id = file_id(fd, &meta);
    if (reads.id && (reads.id != id || reads.fd != fd))
        flush_reads(0);
    if (reads.id)
        reads.between += before - reads.after;
    errno = entry_errno;
    ssize_t ret = next(fd, buffer, size);
    int saved = errno;
    if (id && ret > 0) {
        reads.id = id;
        reads.fd = fd;
        ++reads.calls;
        reads.bytes += ret;
        reads.after = ns(CLOCK_THREAD_CPUTIME_ID);
    } else if (id && ret <= 0) {
        flush_reads(ret == 0);
    }
    errno = saved;
    return ret;
}

ssize_t pread64(int fd, void *buffer, size_t size, off64_t offset)
{
    NEXT(pread64);
    ssize_t ret = next(fd, buffer, size, offset);
    int saved = errno;
    struct stat meta;
    unsigned id = file_id(fd, &meta);
    if (id && ret > 0)
        LOG("{\"event\":\"pread\",\"scope\":\"%s\",\"id\":%u,\"bytes\":%zd}\n", stage(), id, ret);
    errno = saved;
    return ret;
}

/* DNF calls the public comparison API for its own package cache. Rust package
 * preflight calls core directly, so observe it via fd operations instead. */
gboolean lr_checksum_fd_cmp(LrChecksumType type, int fd, const char *expected,
    gboolean caching, gboolean *matches, GError **err)
{
    NEXT(lr_checksum_fd_cmp);
    struct stat meta;
    unsigned id = file_id(fd, &meta);
    if (!id)
        return next(type, fd, expected, caching, matches, err);
    flush_reads(0);
    const char *old = scope;
    scope = "caller-checksum";
    int64_t start = ns(CLOCK_MONOTONIC), cpu = ns(CLOCK_THREAD_CPUTIME_ID);
    gboolean ret = next(type, fd, expected, caching, matches, err);
    flush_reads(0);
    LOG("{\"event\":\"compare\",\"scope\":\"%s\",\"id\":%u,\"algorithm\":%d,\"caching\":%d,"
        "\"ok\":%d,\"matches\":%d,\"wall_ns\":%" PRId64 ",\"cpu_ns\":%" PRId64 "}\n", stage(), id,
        type, !!caching, !!ret, ret && matches && *matches, ns(CLOCK_MONOTONIC) - start, ns(CLOCK_THREAD_CPUTIME_ID) - cpu);
    scope = old;
    return ret;
}

gboolean lr_download_packages(GSList *targets, LrPackageDownloadFlag flags, GError **err)
{
    NEXT(lr_download_packages);
    flush_reads(0);
    const char *old = scope;
    scope = "package-api";
    LOG("{\"event\":\"enter\",\"scope\":\"%s\",\"targets\":%u,\"flags\":%d}\n",
        stage(), g_slist_length(targets), flags);
    gboolean ret = next(targets, flags, err);
    flush_reads(0);
    LOG("{\"event\":\"leave\",\"scope\":\"%s\",\"ok\":%d,\"error\":%d}\n",
        stage(), !!ret, err && *err ? (*err)->code : 0);
    scope = old;
    return ret;
}
