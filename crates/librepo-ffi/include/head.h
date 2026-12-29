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
 *
 * Generated from the Rust sources of librepo-rs, do not edit.
 */

#ifndef LIBREPO_H
#define LIBREPO_H

#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
/* libdnf relies on getting this one from here. */
#include <sys/time.h>
#include <glib.h>
#include <gio/gio.h>

/** Settings of a repository and everything around it. */
typedef struct _LrHandle LrHandle;
/** What `lr_handle_perform()` found. */
typedef struct _LrResult LrResult;
/** The repositories of a set of .repo files. */
typedef struct _LrYumRepoConfs LrYumRepoConfs;
/** One repository of a .repo file. */
typedef struct _LrYumRepoConf LrYumRepoConf;
/** A key in a gpg home. */
typedef struct tLrGpgKey LrGpgKey;
/** A subkey of an `LrGpgKey`. */
typedef struct tLrGpgSubkey LrGpgSubkey;
/** Not for callers. */
typedef struct _LrCurlHandle LrCurlHandle;
