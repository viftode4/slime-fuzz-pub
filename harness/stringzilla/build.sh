#!/bin/bash -eu
H=$(cd "$(dirname "$0")" && pwd)
$CC $CFLAGS -c "$H/stringzilla_fuzzer.c" -Iinclude -Ic -o fuzzer.o
$CC $CFLAGS -fsanitize=fuzzer fuzzer.o -o fz
