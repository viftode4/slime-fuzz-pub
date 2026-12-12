/*
** libFuzzer harness for sqlite3changeset_apply(), the parser for the
** SQLite session extension's binary changeset/patchset format.
**
** Gap this fills (authorized security research, bug-hunt goal, SLIME):
** OSS-Fuzz's sqlite3 fuzzer (test/ossfuzz.c, see projects/sqlite3/build.sh
** in google/oss-fuzz) only ever calls sqlite3_exec() with fuzzer-controlled
** SQL text against a fresh in-memory db. It never links SQLITE_ENABLE_SESSION
** and never calls sqlite3changeset_apply()/sqlite3changeset_apply_v2(), so
** the changeset binary-format parser (ext/session/sqlite3session.c) has no
** continuous fuzzing coverage, despite SQLite's own developers maintaining
** a dedicated (non-OSS-Fuzz, AFL-only) harness for exactly this surface:
** test/sessionfuzz.c ("Usage: sessionfuzz run FILE", 2018, still in-tree).
** Changesets are untrusted-input-shaped in real apps (sync/replication
** payloads applied via sqlite3changeset_apply by the receiving side), so a
** memory-safety bug here is a real, exploitable attack surface, not just a
** local DoS footgun.
**
** This harness ports sessionfuzz.c's "run" logic (fixed schema db via
** sqlite3_deserialize of the embedded aDbBytes[] from sessionfuzz.c,
** BEGIN; sqlite3changeset_apply(db, size, data, 0, conflictCall, 0);
** ROLLBACK) to a standard LLVMFuzzerTestOneInput entry point so it runs
** continuously under libFuzzer+ASan instead of only interactively under AFL.
**
** Build (see build.sh): compiles the amalgamation (sqlite3.c, produced by
** `./configure && make sqlite3.c` from a sqlite checkout) with
** -DSQLITE_ENABLE_SESSION -DSQLITE_ENABLE_PREUPDATE_HOOK
** -DSQLITE_ENABLE_DESERIALIZE, then links this file with -fsanitize=fuzzer.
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
  db_reset();
  sqlite3_exec(gDb, "BEGIN", 0, 0, 0);
  /* sqlite3changeset_apply takes (db, nChangeset, pChangeset, xFilter, xConflict, pCtx) */
  sqlite3changeset_apply(gDb, (int)size, (void *)data, 0, conflictCall, 0);
  sqlite3_exec(gDb, "ROLLBACK", 0, 0, 0);
  return 0;
}
