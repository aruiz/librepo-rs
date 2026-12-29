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

/* C shim for the variadic librepo entry points.
 *
 * Defining variadic C functions from Rust is still unstable (needs
 * #![feature(c_variadic)]), so these five functions live here and
 * forward to the typed rust_lr_* exports provided by the Rust library.
 * The option->value-type mapping matches handle.h/repoconf.h exactly.
 */

#include <stdarg.h>
#include <string.h>
#include <glib.h>

#include "librepo/librepo.h"

/* Rust exports (typed) */
gboolean rust_lr_handle_setopt_long(LrHandle *h, GError **err, int option, glong value);
gboolean rust_lr_handle_setopt_str(LrHandle *h, GError **err, int option, const char *value);
gboolean rust_lr_handle_setopt_strv(LrHandle *h, GError **err, int option, const char **value);
gboolean rust_lr_handle_setopt_ptr(LrHandle *h, GError **err, int option, void *value);
gboolean rust_lr_handle_setopt_int64(LrHandle *h, GError **err, int option, gint64 value);
gboolean rust_lr_handle_setopt_double(LrHandle *h, GError **err, int option, gdouble value);
gboolean rust_lr_handle_setopt_urlvars(LrHandle *h, GError **err, int option, LrUrlVars *value);
gboolean rust_lr_handle_setopt_progresscb(LrHandle *h, GError **err, LrProgressCb cb);
gboolean rust_lr_handle_setopt_hmfcb(LrHandle *h, GError **err, LrHandleMirrorFailureCb cb);

gboolean rust_lr_handle_getinfo_long(LrHandle *h, GError **err, int option, glong *out);
gboolean rust_lr_handle_getinfo_str(LrHandle *h, GError **err, int option, char **out);
gboolean rust_lr_handle_getinfo_strv(LrHandle *h, GError **err, int option, char ***out);
gboolean rust_lr_handle_getinfo_double(LrHandle *h, GError **err, int option, gdouble *out);
gboolean rust_lr_handle_getinfo_ptr(LrHandle *h, GError **err, int option, void **out);
gboolean rust_lr_handle_getinfo_mirrors(LrHandle *h, GError **err, int option, char ***out);
gboolean rust_lr_handle_getinfo_metalink(LrHandle *h, GError **err, int option, LrMetalink **out);

gboolean rust_lr_result_getinfo_repo(LrResult *r, GError **err, int option, LrYumRepo **out);
gboolean rust_lr_result_getinfo_repomd(LrResult *r, GError **err, int option, LrYumRepoMd **out);
gboolean rust_lr_result_getinfo_timestamp(LrResult *r, GError **err, int option, gint64 *out);

gboolean rust_lr_yum_repoconf_getinfo_str(LrYumRepoConf *c, GError **err, int option, char **out);
gboolean rust_lr_yum_repoconf_getinfo_strv(LrYumRepoConf *c, GError **err, int option, char ***out);
gboolean rust_lr_yum_repoconf_getinfo_bool(LrYumRepoConf *c, GError **err, int option, gboolean *out);
gboolean rust_lr_yum_repoconf_getinfo_int(LrYumRepoConf *c, GError **err, int option, glong *out);
gboolean rust_lr_yum_repoconf_getinfo_int64(LrYumRepoConf *c, GError **err, int option, gint64 *out);
gboolean rust_lr_yum_repoconf_getinfo_uint64(LrYumRepoConf *c, GError **err, int option, guint64 *out);
gboolean rust_lr_yum_repoconf_setopt_str(LrYumRepoConf *c, GError **err, int option, const char *value);
gboolean rust_lr_yum_repoconf_setopt_strv(LrYumRepoConf *c, GError **err, int option, const char **value);
gboolean rust_lr_yum_repoconf_setopt_bool(LrYumRepoConf *c, GError **err, int option, gboolean value);
gboolean rust_lr_yum_repoconf_setopt_int(LrYumRepoConf *c, GError **err, int option, glong value);
gboolean rust_lr_yum_repoconf_setopt_int64(LrYumRepoConf *c, GError **err, int option, gint64 value);
gboolean rust_lr_yum_repoconf_setopt_uint64(LrYumRepoConf *c, GError **err, int option, guint64 value);
gboolean rust_lr_yum_repoconf_setopt_ipresolve(LrYumRepoConf *c, GError **err, int option, glong value);

char *rust_lr_pathconcat(const char **parts);

/* -------------------------------------------------------------------------
 * lr_handle_setopt
 * -------------------------------------------------------------------------
 */

gboolean
lr_handle_setopt(LrHandle *handle, GError **err, LrHandleOption option, ...)
{
    va_list arg;
    gboolean ret;

    if (!handle) {
        g_set_error(err, LR_HANDLE_ERROR, LRE_BADFUNCARG,
                    "No handle specified");
        return FALSE;
    }

    va_start(arg, option);
    switch (option) {
        /* long values */
        case LRO_UPDATE:
        case LRO_LOCAL:
        case LRO_HTTPAUTH:
        case LRO_PROXYPORT:
        case LRO_PROXYTYPE:
        case LRO_PROXYAUTH:
        case LRO_REPOTYPE:
        case LRO_CONNECTTIMEOUT:
        case LRO_IGNOREMISSING:
        case LRO_INTERRUPTIBLE:
        case LRO_FETCHMIRRORS:
        case LRO_MAXMIRRORTRIES:
        case LRO_MAXPARALLELDOWNLOADS:
        case LRO_MAXDOWNLOADSPERMIRROR:
        case LRO_FASTESTMIRROR:
        case LRO_FASTESTMIRRORMAXAGE:
        case LRO_LOWSPEEDTIME:
        case LRO_LOWSPEEDLIMIT:
        case LRO_GPGCHECK:
        case LRO_CHECKSUM:
        case LRO_SSLVERIFYPEER:
        case LRO_SSLVERIFYHOST:
        case LRO_IPRESOLVE:
        case LRO_ALLOWEDMIRRORFAILURES:
        case LRO_ADAPTIVEMIRRORSORTING:
        case LRO_HTTPAUTHMETHODS:
        case LRO_PROXYAUTHMETHODS:
        case LRO_FTPUSEEPSV:
        case LRO_PRESERVETIME:
        case LRO_SSLVERIFYSTATUS:
        case LRO_OFFLINE:
        case LRO_PROXY_SSLVERIFYPEER:
        case LRO_PROXY_SSLVERIFYHOST:
            ret = rust_lr_handle_setopt_long(handle, err, option,
                                             va_arg(arg, glong));
            break;
        /* string values */
        case LRO_MIRRORLIST:
        case LRO_MIRRORLISTURL:
        case LRO_METALINKURL:
        case LRO_ONETIMEFLAG:
        case LRO_USERPWD:
        case LRO_USERNAME:
        case LRO_PASSWORD:
        case LRO_PROXY:
        case LRO_PROXYUSERPWD:
        case LRO_DESTDIR:
        case LRO_USERAGENT:
        case LRO_FASTESTMIRRORCACHE:
        case LRO_GNUPGHOMEDIR:
        case LRO_CACHEDIR:
        case LRO_SSLCLIENTCERT:
        case LRO_SSLCLIENTKEY:
        case LRO_SSLCACERT:
        case LRO_PROXY_SSLCLIENTCERT:
        case LRO_PROXY_SSLCLIENTKEY:
        case LRO_PROXY_SSLCACERT:
        case LRO_METALINK_EXCLUDE_DOMAIN:
        case LRO_METALINK_EXCLUDE_LOCATION:
            ret = rust_lr_handle_setopt_str(handle, err, option,
                                            va_arg(arg, const char *));
            break;
        /* strv values */
        case LRO_URLS:
        case LRO_YUMDLIST:
        case LRO_YUMBLIST:
        case LRO_HTTPHEADER:
            ret = rust_lr_handle_setopt_strv(handle, err, option,
                                             va_arg(arg, const char **));
            break;
        /* pointer values */
        case LRO_PROGRESSDATA:
        case LRO_FASTESTMIRRORDATA:
            ret = rust_lr_handle_setopt_ptr(handle, err, option,
                                            va_arg(arg, void *));
            break;
        /* callbacks */
        case LRO_PROGRESSCB:
            ret = rust_lr_handle_setopt_progresscb(handle, err,
                                                   va_arg(arg, LrProgressCb));
            break;
        case LRO_HMFCB:
            ret = rust_lr_handle_setopt_hmfcb(handle, err,
                                              va_arg(arg, LrHandleMirrorFailureCb));
            break;
        case LRO_FASTESTMIRRORCB:
            /* fastestmirror callback is only used through the stage
             * callback; store as plain pointer */
            ret = rust_lr_handle_setopt_ptr(handle, err, option,
                                            va_arg(arg, void *));
            break;
        /* gint64 */
        case LRO_MAXSPEED:
            ret = rust_lr_handle_setopt_int64(handle, err, option,
                                              va_arg(arg, gint64));
            break;
        /* double */
        case LRO_FASTESTMIRRORTIMEOUT:
            ret = rust_lr_handle_setopt_double(handle, err, option,
                                               va_arg(arg, gdouble));
            break;
        /* urlvars takeover */
        case LRO_VARSUB:
        case LRO_YUMSLIST:
            ret = rust_lr_handle_setopt_urlvars(handle, err, option,
                                                va_arg(arg, LrUrlVars *));
            break;
        default:
            g_set_error(err, LR_HANDLE_ERROR, LRE_BADOPTARG,
                        "Unknown option");
            ret = FALSE;
            break;
    }
    va_end(arg);
    return ret;
}

/* -------------------------------------------------------------------------
 * lr_handle_getinfo
 * -------------------------------------------------------------------------
 */

gboolean
lr_handle_getinfo(LrHandle *handle, GError **err, LrHandleInfoOption option, ...)
{
    va_list arg;
    gboolean ret;

    if (!handle) {
        g_set_error(err, LR_HANDLE_ERROR, LRE_BADFUNCARG,
                    "No handle specified");
        return FALSE;
    }

    va_start(arg, option);
    switch (option) {
        /* long out */
        case LRI_UPDATE:
        case LRI_LOCAL:
        case LRI_REPOTYPE:
        case LRI_FETCHMIRRORS:
        case LRI_MAXMIRRORTRIES:
        case LRI_FASTESTMIRROR:
        case LRI_FASTESTMIRRORMAXAGE:
        case LRI_SSLVERIFYPEER:
        case LRI_SSLVERIFYHOST:
        case LRI_IPRESOLVE:
        case LRI_ALLOWEDMIRRORFAILURES:
        case LRI_ADAPTIVEMIRRORSORTING:
        case LRI_OFFLINE:
        case LRI_LOWSPEEDTIME:
        case LRI_LOWSPEEDLIMIT:
        case LRI_HTTPAUTHMETHODS:
        case LRI_PROXYAUTHMETHODS:
        case LRI_FTPUSEEPSV:
        case LRI_SSLVERIFYSTATUS:
        case LRI_PROXY_SSLVERIFYPEER:
        case LRI_PROXY_SSLVERIFYHOST:
            ret = rust_lr_handle_getinfo_long(handle, err, option,
                                              va_arg(arg, glong *));
            break;
        /* char* out */
        case LRI_MIRRORLIST:
        case LRI_MIRRORLISTURL:
        case LRI_METALINKURL:
        case LRI_DESTDIR:
        case LRI_USERAGENT:
        case LRI_FASTESTMIRRORCACHE:
        case LRI_GNUPGHOMEDIR:
        case LRI_SSLCLIENTCERT:
        case LRI_SSLCLIENTKEY:
        case LRI_SSLCACERT:
        case LRI_CACHEDIR:
        case LRI_PROXY_SSLCLIENTCERT:
        case LRI_PROXY_SSLCLIENTKEY:
        case LRI_PROXY_SSLCACERT:
            ret = rust_lr_handle_getinfo_str(handle, err, option,
                                             va_arg(arg, char **));
            break;
        /* char** out (malloced; g_strfreev) */
        case LRI_URLS:
        case LRI_YUMDLIST:
        case LRI_YUMBLIST:
        case LRI_HTTPHEADER:
            ret = rust_lr_handle_getinfo_strv(handle, err, option,
                                              va_arg(arg, char ***));
            break;
        case LRI_MIRRORS:
            ret = rust_lr_handle_getinfo_mirrors(handle, err, option,
                                                 va_arg(arg, char ***));
            break;
        case LRI_METALINK:
            ret = rust_lr_handle_getinfo_metalink(handle, err, option,
                                                  va_arg(arg, LrMetalink **));
            break;
        /* double out */
        case LRI_FASTESTMIRRORTIMEOUT:
            ret = rust_lr_handle_getinfo_double(handle, err, option,
                                                va_arg(arg, gdouble *));
            break;
        /* pointer out */
        case LRI_PROGRESSCB:
        case LRI_PROGRESSDATA:
        case LRI_HMFCB:
        case LRI_VARSUB:
        case LRI_YUMSLIST:
            ret = rust_lr_handle_getinfo_ptr(handle, err, option,
                                             va_arg(arg, void **));
            break;
        default:
            g_set_error(err, LR_HANDLE_ERROR, LRE_UNKNOWNOPT,
                        "Unknown option");
            ret = FALSE;
            break;
    }
    va_end(arg);
    return ret;
}

/* -------------------------------------------------------------------------
 * lr_result_getinfo
 * -------------------------------------------------------------------------
 */

gboolean
lr_result_getinfo(LrResult *result, GError **err, LrResultInfoOption option, ...)
{
    va_list arg;
    gboolean ret;

    if (!result) {
        g_set_error(err, LR_RESULT_ERROR, LRE_BADFUNCARG,
                    "No result argument passed");
        return FALSE;
    }

    va_start(arg, option);
    switch (option) {
        case LRR_YUM_REPO:
        case LRR_RPMMD_REPO:
            ret = rust_lr_result_getinfo_repo(result, err, option,
                                              va_arg(arg, LrYumRepo **));
            break;
        case LRR_YUM_REPOMD:
        case LRR_RPMMD_REPOMD:
            ret = rust_lr_result_getinfo_repomd(result, err, option,
                                                 va_arg(arg, LrYumRepoMd **));
            break;
        case LRR_YUM_TIMESTAMP:
        case LRR_RPMMD_TIMESTAMP:
            ret = rust_lr_result_getinfo_timestamp(result, err, option,
                                                   va_arg(arg, gint64 *));
            break;
        default:
            g_set_error(err, LR_RESULT_ERROR, LRE_UNKNOWNOPT,
                        "Unknown option");
            ret = FALSE;
            break;
    }
    va_end(arg);
    return ret;
}

/* -------------------------------------------------------------------------
 * lr_yum_repoconf_getinfo / setopt
 * -------------------------------------------------------------------------
 */

gboolean
lr_yum_repoconf_getinfo(LrYumRepoConf *repoconf, GError **err,
                        LrYumRepoConfOption option, ...)
{
    va_list arg;
    gboolean ret;

    if (!repoconf) {
        g_set_error(err, LR_REPOCONF_ERROR, LRE_BADFUNCARG,
                    "No repoconf specified");
        return FALSE;
    }

    va_start(arg, option);
    switch (option) {
        case LR_YRC_ID:
        case LR_YRC_NAME:
        case LR_YRC_MIRRORLIST:
        case LR_YRC_METALINK:
        case LR_YRC_MEDIAID:
        case LR_YRC_PROXY:
        case LR_YRC_PROXY_USERNAME:
        case LR_YRC_PROXY_PASSWORD:
        case LR_YRC_USERNAME:
        case LR_YRC_PASSWORD:
        case LR_YRC_THROTTLE:
        case LR_YRC_SSLCACERT:
        case LR_YRC_SSLCLIENTCERT:
        case LR_YRC_SSLCLIENTKEY:
        case LR_YRC_FAILOVERMETHOD:
            ret = rust_lr_yum_repoconf_getinfo_str(repoconf, err, option,
                                                   va_arg(arg, char **));
            break;
        case LR_YRC_BASEURL:
        case LR_YRC_GPGKEY:
        case LR_YRC_GPGCAKEY:
        case LR_YRC_EXCLUDE:
        case LR_YRC_INCLUDE:
        case LR_YRC_DELTAREPOBASEURL:
            ret = rust_lr_yum_repoconf_getinfo_strv(repoconf, err, option,
                                                    va_arg(arg, char ***));
            break;
        case LR_YRC_ENABLED:
        case LR_YRC_FASTESTMIRROR:
        case LR_YRC_GPGCHECK:
        case LR_YRC_REPO_GPGCHECK:
        case LR_YRC_ENABLEGROUPS:
        case LR_YRC_SSLVERIFY:
        case LR_YRC_SKIP_IF_UNAVAILABLE:
            ret = rust_lr_yum_repoconf_getinfo_bool(repoconf, err, option,
                                                    va_arg(arg, gboolean *));
            break;
        case LR_YRC_IP_RESOLVE:
            ret = rust_lr_yum_repoconf_getinfo_int(repoconf, err, option,
                                                   va_arg(arg, glong *));
            break;
        case LR_YRC_METADATA_EXPIRE:
            ret = rust_lr_yum_repoconf_getinfo_int64(repoconf, err, option,
                                                     va_arg(arg, gint64 *));
            break;
        case LR_YRC_BANDWIDTH:
            ret = rust_lr_yum_repoconf_getinfo_uint64(repoconf, err, option,
                                                      va_arg(arg, guint64 *));
            break;
        case LR_YRC_COST:
        case LR_YRC_PRIORITY:
            ret = rust_lr_yum_repoconf_getinfo_int(repoconf, err, option,
                                                   va_arg(arg, glong *));
            break;
        default:
            g_set_error(err, LR_REPOCONF_ERROR, LRE_UNKNOWNOPT,
                        "Unknown option");
            ret = FALSE;
            break;
    }
    va_end(arg);
    return ret;
}

gboolean
lr_yum_repoconf_setopt(LrYumRepoConf *repoconf, GError **err,
                       LrYumRepoConfOption option, ...)
{
    va_list arg;
    gboolean ret;

    if (!repoconf) {
        g_set_error(err, LR_REPOCONF_ERROR, LRE_BADFUNCARG,
                    "No repoconf specified");
        return FALSE;
    }

    va_start(arg, option);
    switch (option) {
        case LR_YRC_ID:
            g_set_error(err, LR_REPOCONF_ERROR, LRE_BADOPTARG,
                        "ID is read only option");
            ret = FALSE;
            break;
        case LR_YRC_NAME:
        case LR_YRC_MIRRORLIST:
        case LR_YRC_METALINK:
        case LR_YRC_MEDIAID:
        case LR_YRC_PROXY:
        case LR_YRC_PROXY_USERNAME:
        case LR_YRC_PROXY_PASSWORD:
        case LR_YRC_USERNAME:
        case LR_YRC_PASSWORD:
        case LR_YRC_THROTTLE:
        case LR_YRC_SSLCACERT:
        case LR_YRC_SSLCLIENTCERT:
        case LR_YRC_SSLCLIENTKEY:
        case LR_YRC_FAILOVERMETHOD:
            ret = rust_lr_yum_repoconf_setopt_str(repoconf, err, option,
                                                  va_arg(arg, const char *));
            break;
        case LR_YRC_BASEURL:
        case LR_YRC_GPGKEY:
        case LR_YRC_GPGCAKEY:
        case LR_YRC_EXCLUDE:
        case LR_YRC_INCLUDE:
        case LR_YRC_DELTAREPOBASEURL:
            ret = rust_lr_yum_repoconf_setopt_strv(repoconf, err, option,
                                                   va_arg(arg, const char **));
            break;
        case LR_YRC_ENABLED:
        case LR_YRC_FASTESTMIRROR:
        case LR_YRC_GPGCHECK:
        case LR_YRC_REPO_GPGCHECK:
        case LR_YRC_ENABLEGROUPS:
        case LR_YRC_SSLVERIFY:
        case LR_YRC_SKIP_IF_UNAVAILABLE:
            ret = rust_lr_yum_repoconf_setopt_bool(repoconf, err, option,
                                                   va_arg(arg, gboolean));
            break;
        case LR_YRC_IP_RESOLVE:
            ret = rust_lr_yum_repoconf_setopt_ipresolve(repoconf, err, option,
                                                        va_arg(arg, glong));
            break;
        case LR_YRC_METADATA_EXPIRE:
            ret = rust_lr_yum_repoconf_setopt_int64(repoconf, err, option,
                                                    va_arg(arg, gint64));
            break;
        case LR_YRC_BANDWIDTH:
            ret = rust_lr_yum_repoconf_setopt_uint64(repoconf, err, option,
                                                     va_arg(arg, guint64));
            break;
        case LR_YRC_COST:
        case LR_YRC_PRIORITY:
            ret = rust_lr_yum_repoconf_setopt_int(repoconf, err, option,
                                                  va_arg(arg, glong));
            break;
        default:
            g_set_error(err, LR_REPOCONF_ERROR, LRE_UNKNOWNOPT,
                        "Unknown option");
            ret = FALSE;
            break;
    }
    va_end(arg);
    return ret;
}

/* -------------------------------------------------------------------------
 * lr_pathconcat (NULL-terminated char* list)
 * -------------------------------------------------------------------------
 */

char *
lr_pathconcat(const char *first, ...)
{
    va_list arg;
    const char *parts[128];
    size_t count = 0;

    if (!first)
        return NULL;

    parts[count++] = first;
    va_start(arg, first);
    while (count < 127) {
        const char *next = va_arg(arg, const char *);
        if (!next)
            break;
        parts[count++] = next;
    }
    va_end(arg);
    parts[count] = NULL;

    return rust_lr_pathconcat(parts);
}

/* Anchor symbol: the Rust library references this in a #[used] static,
 * which pulls the whole shim object (all variadic entry points) into the
 * cdylib via archive-member linking. */

/* Keep-alive table: rust_shim_anchor references this table, whose
 * relocations pin every variadic entry point against --gc-sections. */
static void *(*shim_keep_table[])(void) = {
    (void *(*)(void)) lr_pathconcat,
    (void *(*)(void)) lr_handle_setopt,
    (void *(*)(void)) lr_handle_getinfo,
    (void *(*)(void)) lr_result_getinfo,
    (void *(*)(void)) lr_yum_repoconf_getinfo,
    (void *(*)(void)) lr_yum_repoconf_setopt,
};

void rust_shim_anchor(void) { volatile void *p = (volatile void *) shim_keep_table; (void) p; }
