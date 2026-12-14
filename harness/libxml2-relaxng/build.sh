#!/bin/bash
# build.sh for harness/libxml2-relaxng, run from inside the freshly cloned
# target repo (cwd = t = GNOME/libxml2 checkout), with CC/CXX/CFLAGS/CXXFLAGS
# /LDFLAGS already exported by fuzz.yml (address,undefined, no -O1, no
# fuzzer-no-link). This repo (slime-fuzz-pub) is checked out as a sibling at
# ../h, so ../h/harness/libxml2-relaxng/relaxng.c and ./seed/*.rng are reachable.
set -eo pipefail -x

# CFLAGS/CXXFLAGS exported by fuzz.yml must gain -O1 and fuzzer-no-link
# BEFORE autogen.sh/configure runs: configure bakes the current CFLAGS into
# the generated Makefile with a hard '=' assignment, so exporting new flags
# after configure has already run does nothing (confirmed locally 14 Dec).
export CFLAGS="$CFLAGS -fsanitize=fuzzer-no-link -O1"
export CXXFLAGS="$CXXFLAGS -fsanitize=fuzzer-no-link -O1"

./autogen.sh --disable-shared --without-debug --without-http --without-python --with-zlib
make -j"$(nproc)"
echo BUILD_DONE

cp ../h/harness/libxml2-relaxng/relaxng.c fuzz/relaxng.c
$CC $CFLAGS -Iinclude -c fuzz/relaxng.c -o relaxng.o

# Non-vacuous guard: fail loudly instead of linking a harness/library that
# was never actually instrumented (this exact bug happened locally 14 Dec
# when CFLAGS was exported after configure).
test "$(nm relaxng.o | grep -ci sancov)" -gt 0
test "$(nm .libs/libxml2.a 2>/dev/null | grep -ci sancov)" -gt 0
echo SANCOV_OK

$CC $CFLAGS -fsanitize=fuzzer relaxng.o .libs/libxml2.a -Wl,-Bstatic -lz -Wl,-Bdynamic -lm -o relaxng_fuzz
echo LINK_DONE

mkdir -p corp
cp ../h/harness/libxml2-relaxng/seed/*.rng corp/ 2>/dev/null || true
echo SEEDED "$(ls corp | wc -l)"
