# SQLite FTS5/RTREE/GEOPOLY/DBSTAT gap (cve-moat-gap)

`harness.c` is an unmodified copy of SQLite's own `test/ossfuzz.c`, the file
google/oss-fuzz's `projects/sqlite3/build.sh` compiles as the project's only
fuzz target. OSS-Fuzz's build.sh only sets:

```
-DSQLITE_MAX_LENGTH=... -DSQLITE_MAX_SQL_LENGTH=... -DSQLITE_MAX_MEMORY=...
-DSQLITE_PRINTF_PRECISION_LIMIT=... -DSQLITE_DEBUG=1 -DSQLITE_MAX_PAGE_COUNT=...
```

and runs plain `./configure --shared=0`. None of that enables FTS5, RTREE,
GEOPOLY or the dbstat virtual table — all are opt-in via `-DSQLITE_ENABLE_*`
and are compiled out of the amalgamation OSS-Fuzz actually fuzzes, even
though the code is textually present in sqlite3.c behind `#ifdef` guards
(confirmed: `grep -c ENABLE_FTS5 sqlite3.c` = 6, same for ENABLE_RTREE).
So the exact same SQL-text-fuzzing entry point OSS-Fuzz already runs never
reaches any of this code, continuously, at all.

This matters because FTS5 in particular has an unusually dense, ongoing
history of maintainer-found memory-safety bugs discovered by hand (private
reports, Tcl test review), not by fuzzing: as of this writeup (12 Dec 2026)
`git log --grep` over `ext/fts5` turns up dozens of "buffer overrun",
"OOB read/write", "use-after-free" and "integer overflow" fixes in the last
year, several explicitly "when processing corrupt records" or "a corrupt
database" (e.g. fce5d43893, 4 Dec 2026; 65be0b20fd, 29 Oct 2026; 881f4fd025,
23 Oct 2026 UAF; a0599e8b60, heap-buffer-overread). FTS5 ships enabled by
default in most real deployments (Android, Chrome, Firefox's places.sqlite,
Python's sqlite3 module via pysqlite builds) -- this is untrusted-input-shaped
in exactly the apps that matter for the bug-hunt/cve top-tier-project bar.

build.sh just adds `-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE
-DSQLITE_ENABLE_GEOPOLY -DSQLITE_ENABLE_DBSTAT_VTAB` to the same amalgamation
build OSS-Fuzz already does, and seeds the corpus with valid FTS5/RTREE/
GEOPOLY SQL (CREATE VIRTUAL TABLE ... USING fts5/rtree/geopoly, MATCH
queries including NEAR/phrase/column-filter syntax, snippet()/highlight(),
secure-delete/automerge/rank config commands) so libFuzzer's coverage-guided
mutation has a starting point for syntax a blind SQL-text fuzzer essentially
never discovers on its own.

Verified locally first (gcc+ASan, no clang on this host): confirmed FTS5/
RTREE code is actually reached (not silently erroring as "no such module")
via a throwaway direct sqlite3_exec() check showing fts5UpdateMethod,
sqlite3Fts5HashNew, rtreeCreate, rtreeInit in the call stack; then ran the
real harness clean against all seeds plus 2000 random byte strings and 2000
mutated-seed variants (bit flips, byte swaps, truncation, insertion) before
spending any CI budget.
