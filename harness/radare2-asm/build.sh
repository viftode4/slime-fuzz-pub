#!/bin/bash
# run inside radare2 checkout (CFLAGS/CC from fuzz.yml). builds r2 with sanitizers + asmfuzz
set -eo pipefail
H=$(dirname "$(readlink -f "$0")")
export CC=clang CXX=clang++ CFLAGS="$CFLAGS -fno-sanitize=function -fsanitize=fuzzer-no-link" LDFLAGS="$LDFLAGS -fsanitize=fuzzer-no-link"
./configure --prefix=$PWD/inst >/dev/null 2>&1 || ./configure --prefix=$PWD/inst | tail -5
make -j4 CC=clang 2>&1 | tail -3
make install >/dev/null 2>&1
export PKG_CONFIG_PATH=$PWD/inst/lib/pkgconfig LD_LIBRARY_PATH=$PWD/inst/lib
clang $CFLAGS -fsanitize=fuzzer $H/asmfuzz.c -o asmfuzz $(pkg-config --cflags --libs r_core) -Wl,-rpath,$PWD/inst/lib
ls -la asmfuzz
echo "== Laq:"; ./inst/bin/r2 -qc 'Laq' -- 2>/dev/null | head -8
echo "== asm.arch=?:"; ./inst/bin/r2 -qc 'e asm.arch=?' -- 2>/dev/null | head -8
echo "== Laq count:"; ./inst/bin/r2 -qc 'Laq' -- 2>/dev/null | wc -l
