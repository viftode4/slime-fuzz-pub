# sqlite-dbfuzz2: raw database-FILE-byte fuzzer (not SQL-text)

Moat gap (hunt8, 13 Dec, cve-moat-gap method): OSS-Fuzz's `sqlite3` project
(`projects/sqlite3/build.sh`) builds ONLY `test/ossfuzz.c`, which mutates SQL
*text* and runs it against a fresh in-memory db. SQLite upstream ships a second,
materially different fuzzer, `test/dbfuzz2.c`, that is never built by OSS-Fuzz:
it mutates raw on-disk database FILE BYTES, opens the result with
`sqlite3_deserialize()`, and runs fixed SQL (`PRAGMA integrity_check`, scans,
UPDATE/DELETE/VACUUM/REINDEX) against whatever that corrupted structure decodes
to. This is a different input distribution: SQL-text mutation essentially never
produces a byte-valid-but-logically-corrupt B-tree/FTS5-index/R-tree-node page,
because the on-disk encoding (varints, cell pointers, position lists, node
records) isn't something a text mutator stumbles into.

This is exactly the bug class SQLite's own devs have been hand-fixing all
through Nov/Dec 2026 in `ext/fts5/fts5_index.c` and `ext/rtree/rtree.c`
("corrupt record"/"corrupt database"-triggered buffer overruns/UAF — see
`git log --oneline --since=2026-11-15 -- ext/fts5 ext/rtree`, e.g. 17ca62567f,
64146c2812, a5c32159d4, 2e39bda0a9, fce5d43893, 7bc8f5b422, 9f51a81f8b): those
were all found by a reporter who could generate structurally-corrupt pages, not
by SQL-text fuzzing. dbfuzz2.c's own doc comment literally invites FTS5/RTree
virtual tables as seed tables t1-t4. Confirmed separately from the FTS5/RTREE/
GEOPOLY/DBSTAT *compile-flag* gap (wip 48e65570, already fuzzed clean with the
SQL-text harness) — this is a different harness entry point on the SAME missing
compile flags, exercising on-disk corruption instead of query syntax.

build.sh pulls `test/dbfuzz2.c` straight from the checked-out `sqlite/sqlite`
tree (repo input), so no custom harness.c is hosted here — just seed databases:
- `seed_fts5.db`: t1 plain, t2/t3 FTS5 (detail=column + plain), t4 plain
- `seed_mixed_fts5.db`: same shape, denser FTS5 content + secure-delete/merge rows
- `seed_rtree.db`: t1 plain, t2/t3 RTree (overlapping bounding boxes), t4 plain

Dispatch (fuzz.yml):
  repo=sqlite/sqlite
  build=harness/sqlite-dbfuzz2/build.sh (curled down, see below)
  run=./dbfuzz2 -max_total_time=${MINUTES_LEFT}s corp
  corpus=sqlite-dbfuzz2
  san=address,undefined
