/* What cbindgen can't take from the Rust sources: variadic functions, which
 * shim.c defines, functions made by Rust macros, and C macros. */

G_BEGIN_DECLS

/** Set an option of a handle. The option tells the type of the value. */
gboolean lr_handle_setopt(LrHandle *handle, GError **err, LrHandleOption option, ...);
/** Read an option of a handle into a pointer, whose type the option tells. */
gboolean lr_handle_getinfo(LrHandle *handle, GError **err, LrHandleInfoOption option, ...);
/** Read a part of a result into a pointer, whose type the option tells. */
gboolean lr_result_getinfo(LrResult *result, GError **err, LrResultInfoOption option, ...);
/** Set a key of a repository. The option tells the type of the value. */
gboolean lr_yum_repoconf_setopt(LrYumRepoConf *repoconf, GError **err, LrYumRepoConfOption option, ...);
/** Read a key of a repository into a pointer to the type the option tells. */
gboolean lr_yum_repoconf_getinfo(LrYumRepoConf *repoconf, GError **err, LrYumRepoConfOption option, ...);
/** Join paths with single slashes. The list ends with NULL. */
char *lr_pathconcat(const char *str, ...) G_GNUC_NULL_TERMINATED;

/** Not zero after `lr_sigint_handler()` ran. */
extern volatile sig_atomic_t lr_interrupt;

/* Error domains. */
GQuark lr_checksum_error_quark(void);
GQuark lr_downloader_error_quark(void);
GQuark lr_fastestmirror_error_quark(void);
GQuark lr_gpg_error_quark(void);
GQuark lr_handle_error_quark(void);
GQuark lr_metalink_error_quark(void);
GQuark lr_mirrorlist_error_quark(void);
GQuark lr_package_downloader_error_quark(void);
GQuark lr_repoconf_error_quark(void);
GQuark lr_repomd_error_quark(void);
GQuark lr_repoutil_yum_error_quark(void);
GQuark lr_result_error_quark(void);
GQuark lr_xml_parser_error_quark(void);
GQuark lr_yum_error_quark(void);

G_END_DECLS

#define LR_CHECKSUM_ERROR lr_checksum_error_quark()
#define LR_DOWNLOADER_ERROR lr_downloader_error_quark()
#define LR_FASTESTMIRROR_ERROR lr_fastestmirror_error_quark()
#define LR_GPG_ERROR lr_gpg_error_quark()
#define LR_HANDLE_ERROR lr_handle_error_quark()
#define LR_METALINK_ERROR lr_metalink_error_quark()
#define LR_MIRRORLIST_ERROR lr_mirrorlist_error_quark()
#define LR_PACKAGE_DOWNLOADER_ERROR lr_package_downloader_error_quark()
#define LR_REPOCONF_ERROR lr_repoconf_error_quark()
#define LR_REPOMD_ERROR lr_repomd_error_quark()
#define LR_REPOUTIL_YUM_ERROR lr_repoutil_yum_error_quark()
#define LR_RESULT_ERROR lr_result_error_quark()
#define LR_XML_PARSER_ERROR lr_xml_parser_error_quark()
#define LR_YUM_ERROR lr_yum_error_quark()

/** Tells that `LRO_CACHEDIR` exists. */
#define LRO_SUPPORTS_CACHEDIR

/* Defaults and limits of the options. */
#define LRO_FASTESTMIRRORMAXAGE_DEFAULT 2592000L
#define LRO_FASTESTMIRRORMAXAGE_MIN 0L
#define LRO_PROXYPORT_DEFAULT 1080L
#define LRO_PROXYTYPE_DEFAULT LR_PROXY_HTTP
#define LRO_MAXSPEED_DEFAULT G_GINT64_CONSTANT(0)
#define LRO_CONNECTTIMEOUT_DEFAULT 30L
#define LRO_MAXMIRRORTRIES_DEFAULT 0L
#define LRO_MAXMIRRORTRIES_MIN 0L
#define LRO_MAXPARALLELDOWNLOADS_DEFAULT 3L
#define LRO_MAXPARALLELDOWNLOADS_MIN 1L
#define LRO_MAXPARALLELDOWNLOADS_MAX 20L
#define LRO_MAXDOWNLOADSPERMIRROR_DEFAULT 3L
#define LRO_MAXDOWNLOADSPERMIRROR_MIN 1L
#define LRO_LOWSPEEDTIME_MIN 0L
#define LRO_LOWSPEEDTIME_DEFAULT 30L
#define LRO_LOWSPEEDLIMIT_MIN 0L
#define LRO_LOWSPEEDLIMIT_DEFAULT 1000L
#define LRO_IPRESOLVE_DEFAULT LR_IPRESOLVE_WHATEVER
#define LRO_ALLOWEDMIRRORFAILURES_DEFAULT 4L
#define LRO_ADAPTIVEMIRRORSORTING_DEFAULT 1L
#define LRO_GNUPGHOMEDIR_DEFAULT NULL
#define LRO_FASTESTMIRRORTIMEOUT_DEFAULT 2.0
#define LRO_OFFLINE_DEFAULT 0L
#define LRO_HTTPAUTHMETHODS_DEFAULT LR_AUTH_BASIC
#define LRO_PROXYAUTHMETHODS_DEFAULT LR_AUTH_BASIC
#define LRO_FTPUSEEPSV_DEFAULT 1L

#define LR_YUMREPOCONF_BANDWIDTH_DEFAULT G_GUINT64_CONSTANT(0)
#define LR_YUMREPOCONF_IP_RESOLVE_DEFAULT LR_IPRESOLVE_WHATEVER
#define LR_YUMREPOCONF_METADATA_EXPIRE_DEFAULT G_GINT64_CONSTANT(172800)
#define LR_YUMREPOCONF_COST_DEFAULT 1000
#define LR_YUMREPOCONF_PRIORITY_DEFAULT 99

/* Second names. */
#define LRO_RPMMDDLIST LRO_YUMDLIST
#define LRO_RPMMDBLIST LRO_YUMBLIST
#define LRI_RPMMDDLIST LRI_YUMDLIST
#define LRI_RPMMDBLIST LRI_YUMBLIST
#define LR_RPMMDREPO LR_YUMREPO
#define LR_TRANSFER_ALREDYEXISTS LR_TRANSFER_ALREADYEXISTS

/* Values for `LRO_YUMDLIST`. */
#define LR_YUM_FULL NULL
#define LR_YUM_REPOMDONLY {NULL}
#define LR_YUM_BASEXML {"primary", "filelists", "other", NULL}
#define LR_YUM_BASEDB {"primary_db", "filelists_db", "other_db", NULL}
#define LR_YUM_HAWKEY {"primary", "filelists", "prestodelta", NULL}
#define LR_RPMMD_FULL LR_YUM_FULL
#define LR_RPMMD_REPOMDONLY LR_YUM_REPOMDONLY
#define LR_RPMMD_BASEXML LR_YUM_BASEXML
#define LR_RPMMD_BASEDB LR_YUM_BASEDB
#define LR_RPMMD_HAWKEY LR_YUM_HAWKEY

/* What an `LrXmlParserWarningCb` returns. */
#define LR_CB_RET_OK 0
#define LR_CB_RET_ERR 1

/** How often a transfer is resumed before it starts over. */
#define LR_DOWNLOADER_MAXIMAL_RESUME_COUNT 1

/** `lr_download_package()` with only the necessary arguments. */
#define lr_download_simple(handle, relative_url, err) \
    lr_download_package((handle), (relative_url), NULL, LR_CHECKSUM_UNKNOWN, NULL, 0, NULL, FALSE, (err))

#define LR_VERSION \
    G_STRINGIFY(LR_VERSION_MAJOR) "." G_STRINGIFY(LR_VERSION_MINOR) "." G_STRINGIFY(LR_VERSION_PATCH)

/** Whether the version is at least this one. */
#define LR_VERSION_CHECK(major, minor, patch) \
    (LR_VERSION_MAJOR > (major) || \
     (LR_VERSION_MAJOR == (major) && (LR_VERSION_MINOR > (minor) || \
      (LR_VERSION_MINOR == (minor) && LR_VERSION_PATCH >= (patch)))))

#endif
