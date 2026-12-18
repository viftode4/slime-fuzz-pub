#!/bin/bash -eu
H=$(cd "$(dirname "$0")" && pwd)
./configure --toolchain=clang --kind=static --mode=release \
  --demo=n --small=n --xml=y --object=y --charset=y --zip=n --hash=n \
  --regex=n --database=n --coroutine=n --info=n
make -j$(nproc)
LIB=$(find build -name 'libtbox.a' | head -n1)
INC=$(dirname "$(find build -name tbox.config.h | head -n1)")
$CC $CFLAGS -I src -I "$INC" -c "$H/tbox_fuzzer.c" -o fuzzer.o
$CC $CFLAGS -fsanitize=fuzzer fuzzer.o "$LIB" -lm -lpthread -o fz
