#!/bin/bash
# run inside radare2 checkout (CFLAGS/CC from fuzz.yml). builds r2 with sanitizers + asmfuzz
set -eo pipefail
H=$(dirname "$(readlink -f "$0")")
export CC=clang CXX=clang++
./configure --prefix=$PWD/inst >/dev/null 2>&1 || ./configure --prefix=$PWD/inst | tail -5
make -j4 CC=clang 2>&1 | tail -3
make install >/dev/null 2>&1
export PKG_CONFIG_PATH=$PWD/inst/lib/pkgconfig LD_LIBRARY_PATH=$PWD/inst/lib
clang $CFLAGS -fsanitize=fuzzer $H/asmfuzz.c -o asmfuzz $(pkg-config --cflags --libs r_core) -Wl,-rpath,$PWD/inst/lib
ls -la asmfuzz
