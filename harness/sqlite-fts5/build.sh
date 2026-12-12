set -eo pipefail
B=https://raw.githubusercontent.com/viftode4/slime-fuzz-pub/main/harness/sqlite-fts5
curl -sfL $B/harness.c -o /tmp/harness.c
export ASAN_OPTIONS=detect_leaks=0
./configure --disable-tcl --disable-shared >/dev/null
make sqlite3.c >/dev/null
export CFLAGS="$CFLAGS -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_GEOPOLY -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_THREADSAFE=0 -fsanitize=fuzzer-no-link"
$CC $CFLAGS -c sqlite3.c -o sqlite3.o
nm sqlite3.o | grep -ci sancov | tee /tmp/ncov; [ "$(cat /tmp/ncov)" -gt 0 ] || { echo "FAIL: sqlite3.o not coverage-instrumented"; exit 1; }
$CC $CFLAGS -fsanitize=fuzzer -I. /tmp/harness.c sqlite3.o -o sessfuzzfts5 -lpthread -ldl -lm
mkdir -p corp
cat > corp/fts5_basic <<'EOF'
CREATE VIRTUAL TABLE t1 USING fts5(a, b);
INSERT INTO t1(a,b) VALUES('hello world','foo bar baz');
INSERT INTO t1(a,b) VALUES('the quick brown fox','jumps over lazy dog');
SELECT * FROM t1 WHERE t1 MATCH 'hello';
SELECT * FROM t1 WHERE t1 MATCH 'hello NEAR/3 world';
SELECT * FROM t1 WHERE t1 MATCH '"quick brown" OR fox';
SELECT * FROM t1 WHERE t1 MATCH 'a:hello*';
INSERT INTO t1(t1) VALUES('optimize');
INSERT INTO t1(t1,rank) VALUES('merge', 4);
DELETE FROM t1 WHERE a='hello world';
SELECT snippet(t1,0,'[',']','...',8) FROM t1 WHERE t1 MATCH 'fox';
SELECT highlight(t1,1,'<','>') FROM t1 WHERE t1 MATCH 'jumps';
SELECT * FROM t1('fox NEAR brown');
EOF
cat > corp/fts5_secure_delete <<'EOF'
CREATE VIRTUAL TABLE t2 USING fts5(x, detail=column);
INSERT INTO t2 VALUES('one two three');
INSERT INTO t2(t2,rank) VALUES('secure-delete',1);
INSERT INTO t2(t2,automerge) VALUES(4);
DELETE FROM t2;
INSERT INTO t2 VALUES('four five six');
SELECT * FROM t2 WHERE t2 MATCH 'five';
PRAGMA integrity_check;
EOF
cat > corp/rtree_geopoly <<'EOF'
CREATE VIRTUAL TABLE rt USING rtree(id, minX, maxX, minY, maxY);
INSERT INTO rt VALUES(1, 0, 10, 0, 10);
INSERT INTO rt VALUES(2, 5, 15, 5, 15);
SELECT * FROM rt WHERE minX>=0 AND maxX<=20;
CREATE VIRTUAL TABLE gp USING geopoly();
INSERT INTO gp(_shape) VALUES('[[0,0],[0,1],[1,1],[1,0],[0,0]]');
SELECT * FROM gp WHERE geopoly_overlap(_shape, '[[0,0],[0,1],[1,1],[1,0],[0,0]]');
EOF
cat > corp/dbstat <<'EOF'
CREATE TABLE a(x);
INSERT INTO a VALUES(1),(2),(3);
SELECT * FROM dbstat;
EOF
printf 'x' > corp/one_byte
printf '' > corp/empty
n=$(ls corp | wc -l); echo seeds=$n; [ $n -ge 3 ] || { echo "FAIL: <3 seeds"; exit 1; }
