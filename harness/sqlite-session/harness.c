/*
** libFuzzer harness for the SQLite session-extension changeset/patchset
** parser (ext/session/sqlite3session.c): sqlite3changeset_apply() plus the
** schema-free structural APIs sqlite3changeset_invert(), sqlite3changeset_
** concat() and the sqlite3changegroup_* add/output pipeline.
**
** Gap this fills (authorized security research, bug-hunt/cve goals, SLIME):
** OSS-Fuzz's sqlite3 fuzzer (test/ossfuzz.c, see projects/sqlite3/build.sh
** in google/oss-fuzz) only ever calls sqlite3_exec() with fuzzer-controlled
** SQL text against a fresh in-memory db. It never links SQLITE_ENABLE_SESSION
** and never touches any sqlite3changeset_/sqlite3changegroup_ API, so this
** entire parser has zero continuous fuzzing coverage. SQLite's own git log
** for ext/session/ shows a steady history of exactly this bug class, most
** recently 21 Nov 2026 ("Block a signed integer overflow in sessions given
** a ridiculous input", d64f3d492c) and 20 Nov 2026 (32-bit overflow in
** sqlite3changegroup_change_blob() leading to a buffer overwrite,
** 18bee1617f/291abc0c02) -- i.e. maintainers are still finding and fixing
** memory-safety bugs here by hand, not via continuous fuzzing. Changesets
** are untrusted-input-shaped in real sync/replication apps that call these
** APIs on data from a remote peer.
**
** Four of these APIs (invert/concat/changegroup add+output) take raw
** changeset bytes with NO db connection or schema at all, so this harness
** exercises those directly byte-for-byte (selector byte picks the API and
** splits the remainder as needed), plus the original db-based apply path
** (ported from SQLite's own AFL-only test/sessionfuzz.c, never wired into
** OSS-Fuzz) against a fixed schema via sqlite3_deserialize.
**
** Build (see build.sh): compiles the amalgamation (sqlite3.c, produced by
** `./configure && make sqlite3.c`) with -DSQLITE_ENABLE_SESSION
** -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_DESERIALIZE, then links
** this file with -fsanitize=fuzzer.
*/
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "sqlite3.h"

/* ---- aDbBytes[]: copied verbatim from sqlite's own test/sessionfuzz.c
   (db_reset()). A tiny serialized db with tables t1..t4 + an autoindex,
   used as the fixed schema changesets are applied against. */
#include "aDbBytes.h"

static int conflictCall(void *NotUsed, int eConflict, sqlite3_changeset_iter *p) {
  (void)NotUsed; (void)eConflict; (void)p;
  return SQLITE_CHANGESET_OMIT;
}

static sqlite3 *gDb = 0;

static void db_reset(void) {
  unsigned char *pData;
  sqlite3_int64 nData = sizeof(aDbBytes);
  if (gDb) { sqlite3_close(gDb); gDb = 0; }
  sqlite3_open_v2(":memory:", &gDb, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, "memdb");
  pData = sqlite3_malloc64(nData);
  if (!pData) { exit(1); }
  memcpy(pData, aDbBytes, nData);
  sqlite3_deserialize(gDb, 0, pData, nData, nData,
                       SQLITE_DESERIALIZE_FREEONCLOSE | SQLITE_DESERIALIZE_RESIZEABLE);
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc; (void)argv;
  sqlite3_initialize();
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1 || size > 200000) return 0; /* keep the fuzzer from timing out on huge buffers */
  uint8_t sel = data[0];
  const uint8_t *body = data + 1;
  int nBody = (int)(size - 1);

  switch (sel % 5) {
    case 0: { /* sqlite3changeset_apply against a fixed schema */
      db_reset();
      sqlite3_exec(gDb, "BEGIN", 0, 0, 0);
      sqlite3changeset_apply(gDb, nBody, (void *)body, 0, conflictCall, 0);
      sqlite3_exec(gDb, "ROLLBACK", 0, 0, 0);
      break;
    }
    case 1: { /* sqlite3changeset_invert: no db/schema needed */
      int nOut = 0; void *pOut = 0;
      int rc = sqlite3changeset_invert(nBody, (void *)body, &nOut, &pOut);
      if (rc == SQLITE_OK && pOut) sqlite3_free(pOut);
      break;
    }
    case 2: { /* sqlite3changeset_concat: split body in two at a fuzzer-chosen point */
      int split = nBody > 0 ? (int)(body[0] % (nBody > 1 ? nBody : 1)) : 0;
      const uint8_t *a = body, *b = body + split;
      int na = split, nb = nBody - split;
      int nOut = 0; void *pOut = 0;
      int rc = sqlite3changeset_concat(na, (void *)a, nb, (void *)b, &nOut, &pOut);
      if (rc == SQLITE_OK && pOut) sqlite3_free(pOut);
      break;
    }
    case 3: { /* changegroup: add the whole body as one changeset, then output */
      sqlite3_changegroup *grp = 0;
      if (sqlite3changegroup_new(&grp) == SQLITE_OK) {
        sqlite3changegroup_add(grp, nBody, (void *)body);
        int nOut = 0; void *pOut = 0;
        if (sqlite3changegroup_output(grp, &nOut, &pOut) == SQLITE_OK && pOut) {
          sqlite3_free(pOut);
        }
        sqlite3changegroup_delete(grp);
      }
      break;
    }
    default: { /* changegroup: add body twice (two changesets merged), then output */
      sqlite3_changegroup *grp = 0;
      if (sqlite3changegroup_new(&grp) == SQLITE_OK) {
        sqlite3changegroup_add(grp, nBody, (void *)body);
        sqlite3changegroup_add(grp, nBody, (void *)body);
        int nOut = 0; void *pOut = 0;
        if (sqlite3changegroup_output(grp, &nOut, &pOut) == SQLITE_OK && pOut) {
          sqlite3_free(pOut);
        }
        sqlite3changegroup_delete(grp);
      }
      break;
    }
  }
  return 0;
}
