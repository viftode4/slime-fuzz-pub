set -eo pipefail
B=https://raw.githubusercontent.com/viftode4/slime-fuzz-pub/main/harness/sqlite-session
curl -sfL $B/harness.c -o /tmp/harness.c
curl -sfL $B/aDbBytes.h -o /tmp/aDbBytes.h
./configure --disable-tcl --disable-shared >/dev/null
make sqlite3.c >/dev/null
export CFLAGS="$CFLAGS -DSQLITE_ENABLE_SESSION -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_DESERIALIZE -DSQLITE_THREADSAFE=0 -fsanitize=fuzzer-no-link"
$CC $CFLAGS -c sqlite3.c -o sqlite3.o
nm sqlite3.o | grep -ci sancov | tee /tmp/ncov; [ "$(cat /tmp/ncov)" -gt 0 ] || { echo "FAIL: sqlite3.o not coverage-instrumented"; exit 1; }
$CC $CFLAGS -fsanitize=fuzzer -I. /tmp/harness.c sqlite3.o -o sessfuzz -lpthread -ldl -lm
mkdir -p corp
# seeds: the three changesets sqlite's own sessionfuzz "setup" mode produces,
# plus plain SQL text / empty / tiny byte strings as cheap starting points.
cat > /tmp/gen_seeds.c <<'EOF'
#define SQLITE_ENABLE_SESSION 1
#define SQLITE_ENABLE_PREUPDATE_HOOK 1
#define SQLITE_ENABLE_DESERIALIZE 1
#define SQLITE_THREADSAFE 0
#include "sqlite3.c"
static const char zFillSql[] =
  "INSERT INTO t1(a,b,c,d) VALUES\n"
  "  (1,2,3,4),\n"
  "  (2,3.5,'four',x'556677'),\n"
  "  (3,null,'xyz',15),\n"
  "  (4,'bubba',0x80000000,0.0);\n"
  "INSERT INTO t1 SELECT a+4,c,d,b FROM t1;\n"
  "INSERT INTO t1 SELECT a+8,d,b,c FROM t1;\n"
  "INSERT INTO t1 SELECT a+16,d,c,b FROM t1;\n"
  "INSERT INTO t1 SELECT a+32,b,d,c FROM t1;\n"
  "INSERT INTO t2 SELECT printf('x%dy',a),b,c FROM t1;\n"
  "INSERT INTO t3 SELECT a*1.1,b,c FROM t1;\n"
  "INSERT INTO t4 SELECT a||','||quote(b) FROM t1;\n";
static void runSql(sqlite3*db,const char*z){char*e=0;sqlite3_exec(db,z,0,0,&e);if(e)sqlite3_free(e);}
static void writeFile(const char*n,const void*d,int sz){FILE*f=fopen(n,"wb");fwrite(d,1,sz,f);fclose(f);}
static void makeChangeset(const char*zFile, sqlite3_session*pSess){
  int n=0; void*p=0; sqlite3session_changeset(pSess,&n,&p); writeFile(zFile,p,n); sqlite3_free(p);
}
int main(){
  sqlite3*db; sqlite3_session*pSess; int rc;
  sqlite3_open_v2(":memory:",&db,SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE,"memdb");
  runSql(db,"CREATE TABLE t1(a INTEGER PRIMARY KEY,b,c,d);"
            "CREATE TABLE t2(e TEXT PRIMARY KEY NOT NULL,f,g);"
            "CREATE TABLE t3(w REAL PRIMARY KEY NOT NULL,x,y);"
            "CREATE TABLE t4(z);");
  runSql(db,zFillSql);
  rc=sqlite3session_create(db,"main",&pSess); if(rc)return 1;
  rc=sqlite3session_attach(pSess,0); if(rc)return 1;
  runSql(db,"INSERT INTO t4(z) VALUES('');");
  makeChangeset("/tmp/c1.bin",pSess);
  runSql(db,"UPDATE t1 SET b=c, c=b WHERE a IN (5,7);\n"
            "DELETE FROM t2 WHERE rowid IN (8,2);\n"
            "INSERT OR IGNORE INTO t4 SELECT b FROM t1 WHERE b IS TRUE LIMIT 2;");
  makeChangeset("/tmp/c2.bin",pSess);
  runSql(db,"UPDATE t3 SET x=y, y=NULL WHERE rowid IN (1,3);");
  makeChangeset("/tmp/c3.bin",pSess);
  sqlite3session_delete(pSess);
  return 0;
}
EOF
$CC -O0 -I. /tmp/gen_seeds.c -o /tmp/gen_seeds -lpthread -ldl -lm
/tmp/gen_seeds
# harness.c's data[0] is a selector (sel%5 picks apply/invert/concat/changegroup x1/x2);
# prefix each changeset with every selector byte so the corpus deliberately seeds all
# 5 code paths with valid changeset bodies, instead of leaving it to each file's byte 0.
for c in c1 c2 c3; do
  for sel in 0 1 2 3 4; do
    { printf "$(printf '\\x%02x' $sel)"; cat /tmp/$c.bin; } > corp/${c}_sel${sel}
  done
done
printf '\x00x' > corp/one_byte
printf '' > corp/empty
n=$(ls corp | wc -l); echo seeds=$n; [ $n -ge 3 ] || { echo "FAIL: <3 seeds"; exit 1; }
