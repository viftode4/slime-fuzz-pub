set -eo pipefail
B=https://raw.githubusercontent.com/viftode4/slime-fuzz-pub/main/harness/sqlite-dbfuzz2
./configure --disable-tcl --disable-shared >/dev/null
make sqlite3.c >/dev/null
export CFLAGS="$CFLAGS -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_GEOPOLY -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_DESERIALIZE -DSQLITE_THREADSAFE=0 -fsanitize=fuzzer-no-link"
$CC $CFLAGS -c sqlite3.c -o sqlite3.o
nm sqlite3.o | grep -ci sancov | tee /tmp/ncov; [ "$(cat /tmp/ncov)" -gt 0 ] || { echo "FAIL: sqlite3.o not coverage-instrumented"; exit 1; }
$CC $CFLAGS -fsanitize=fuzzer -I. test/dbfuzz2.c sqlite3.o -o dbfuzz2 -lpthread -ldl -lm
mkdir -p corp
curl -sfL $B/seed_fts5.db -o corp/seed_fts5.db
curl -sfL $B/seed_mixed_fts5.db -o corp/seed_mixed_fts5.db
curl -sfL $B/seed_rtree.db -o corp/seed_rtree.db
n=$(ls corp | wc -l); echo seeds=$n; [ "$n" -ge 3 ] || { echo "FAIL: <3 seeds"; exit 1; }
