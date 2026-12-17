#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
/*
 * Copyright (C) 2026 Daniel Markstedt <daniel@mindani.net>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program; if not, see <https://www.gnu.org/licenses/>.
 */

/*!
 * @file
 * libFuzzer fuzz target for afpd file/directory operations
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif /* HAVE_CONFIG_H */

#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <atalk/cnid.h>
#include <atalk/directory.h>
#include <atalk/globals.h>
#include <atalk/logger.h>
#include <atalk/netatalk_conf.h>
#include <atalk/volume.h>

#include "afp_config.h"
#include "afpfunc_helpers.h"
#include "dircache.h"
#include "directory.h"
#include "file.h"
#include "filedir.h"
#include "hash.h"
#include "subtests.h"
#include "test.h"
#include "volume.h"

unsigned char nologin = 0;

static AFPObj obj, aspobj;
static uint16_t vid;
static int initialized;
static char start_cwd[4096];

int LLVMFuzzerInitialize(int *argc _U_, char ***argv _U_)
{
    static char *args[] = {"fuzz", "-F", "test.conf"};
    signal(SIGPIPE, SIG_IGN);

    /*
     * Save the working directory before initialization.
     * AFP operations change cwd into the volume path, which would
     * break libFuzzer's resolution of relative seed corpus paths.
     * We restore it after init and after every fuzz iteration.
     */
    if (getcwd(start_cwd, sizeof(start_cwd)) == NULL) {
        return fprintf(stderr,"INITFAIL 1\n") * 0;
    }

    setuplog("default:note", "/dev/null", true);
    afp_options_parse_cmdline(&obj, 3, &args[0]);

    if (afp_config_parse(&obj, NULL) != 0) {
        return fprintf(stderr,"INITFAIL 2\n") * 0;
    }

    if (configinit(&obj, &aspobj) != 0) {
        return fprintf(stderr,"INITFAIL 3\n") * 0;
    }

    cnid_init();
    load_afp_conf_vols(&obj, LV_ALL);

    if (dircache_init(8192) != 0) {
        return fprintf(stderr,"INITFAIL 4\n") * 0;
    }

    obj.afp_version = 34;
    obj.ipc_fd = -1;
    obj.hint_fd = -1;
    AFPobj = &obj;
    vid = afpd_test_openvol(&obj, "afpd_test");

    if (vid != 0) {
        initialized = 1;
    }

    /* Restore cwd so libFuzzer can find the seed corpus */
    if (chdir(start_cwd) != 0) {
        return fprintf(stderr,"INITFAIL 5\n") * 0;
    }

    fprintf(stderr,"INIT OK vid=%u initialized=%d\n", vid, initialized); return 0;
}

#include "switch.h"

/* hunt8 6 Dec 2026: whole-protocol harness. Input = a raw AFP request (byte 0 = command,
 * as afpd's dsi_getsession dispatch passes it) handed to postauth_switch[cmd] on an opened volume.
 * Commands that need a live DSI socket (read/write/login/logout/changepw) are excluded. */
/* v5 (hunt8, 12:55 UTC): added 73,74 (AFP_GETACL/AFP_SETACL) -- Haiku source audit flagged
 * acls.c:2202-2213 (afp_setacl): ace_count bound check uses ibuflen0=ibuflen (the ORIGINAL
 * total request length, param is _U_ but still read here) against ibuf0=ibuf (the CURRENT,
 * already-advanced pointer after cname()+UUID fields), not the remaining length from ibuf0.
 * Verified by reading real afpd dsi_tcp.c:116 (dsi->commands = malloc(server_quantum), NOT
 * calloc, reused across requests) + afp_dsi.c:1303 (ibuflen param = dsi->cmdlen, the real
 * per-request length): a crafted ace_count can make the ACE-array read run past cmdlen by up
 * to the consumed-prefix length, and if cmdlen is close to server_quantum this reads past the
 * malloc'd buffer itself (real heap-buffer-overflow READ, not just stale-byte reuse within the
 * same allocation -- that was the already-known false-positive class from file.c v1). 73/74
 * were NOT in the old allow[] list, so v1-v4 never exercised this code at all. */
static const uint8_t allow[] = {1,3,4,5,6,7,8,9,10,11,14,17,21,22,23,25,26,28,29,30,31,32,34,35,38,
    39,40,41,42,48,49,51,52,53,54,55,56,57,58,73,74,78,79,96,97,192};
static unsigned long iters;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!initialized) { fprintf(stderr,"NOT INITIALIZED\n"); _exit(77); }
    if (size < 2) {
        return 0;
    }

    int ok = 0;
    for (size_t i = 0; i < sizeof(allow); i++) {
        if (allow[i] == data[0]) { ok = 1; break; }
    }
    if (!ok) {
        return 0;
    }

    /* Model afpd: dsi->commands is a calloc-like server-quantum buffer holding the request at
     * the front (rest zero/stale), dsi->data (the reply buffer) is exactly DSI_DATASIZ = 65536 bytes.
     * server_quantum is CLIENT-NEGOTIATED (DSIOPT_SERVQUANT at open-session) -- a real attacker picks
     * it as small as the protocol allows, close to their own request length, to minimize slack past
     * cmdlen. Model that worst case exactly for AFP_SETACL/AFP_GETACL (73/74): ibuf sized to `size`
     * itself, so any read past cmdlen is an immediate ASan heap-buffer-overflow, not a same-allocation
     * stale-byte read. Keep the old fixed 1 MB buffer for every other command (that's the real
     * large-quantum-default case; a tight buffer there would just reintroduce the already-known
     * false-positive class from the v1 file.c harness). */
    int tight = (data[0] == 73 || data[0] == 74);
    if (size > (1 << 20)) size = 1 << 20;
    char *ibuf = tight ? calloc(1, size) : calloc(1, 1 << 20);
    char *rbuf = malloc(65536);
    if (!ibuf || !rbuf) {
        free(ibuf); free(rbuf);
        return 0;
    }
    memcpy(ibuf, data, size);
    if (size >= 4 && !(ibuf[1] & 0x80)) { /* pad byte bit 7 set = let the fuzzer choose the volume id */
        ibuf[2] = (char)(vid >> 8);
        ibuf[3] = (char)(vid & 0xff);
    }

    size_t rbuflen = 0;
    AFPCmd fn = postauth_switch[(unsigned char)ibuf[0]];
    if (fn) {
        fn(&obj, ibuf, size, rbuf, &rbuflen);
    }
    free(ibuf);
    free(rbuf);
    chdir(start_cwd);

    if ((++iters % 20000) == 0) { /* keep the volume small; leave dot-dirs (CNID db) alone */
        const char *e = getenv("AFP_FUZZ_VOL");
        if (e) {
            char cmd[1200];
            snprintf(cmd, sizeof(cmd), "find '%s' -mindepth 1 -maxdepth 1 ! -name '.*' -exec rm -rf {} + 2>/dev/null", e);
            if (system(cmd)) {}
        }
    }
    return 0;
}
