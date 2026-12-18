#!/bin/bash -eu
# Run from the upstream checkout (cwd = t). Harness lives in this repo.
H=$(cd "$(dirname "$0")" && pwd)
$CC $CFLAGS -c tinyexpr.c -o tinyexpr.o
$CC $CFLAGS -c "$H/tinyexpr_fuzzer.c" -I. -o fuzzer.o
$CC $CFLAGS -fsanitize=fuzzer fuzzer.o tinyexpr.o -lm -o fz
