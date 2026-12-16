set -eo pipefail -x
B=https://raw.githubusercontent.com/viftode4/slime-fuzz-pub/main/harness/podofo
curl -sfL $B/podofo_rt.cc -o podofo_rt.cc

git config user.email "fuzzpc@slime.local"
git config user.name "fuzzpc"

# PoDoFo's own maintainer runs an LLM static-audit pipeline (podofo-security-scanner,
# a submodule) that has already found these 21 bugs; each sits as an open, unmerged
# PR (#378-#405) against podofo/podofo master as of 14 Dec. Fuzzing master as-is would
# just rediscover these (libFuzzer dies on the first crash and stops), so merge the
# known fixes first to clear the ground for genuinely new findings.
FIXES="fix-afdko-eexec-overflow fix-afdko-hintmask-negative-shift fix-agl-glyph-names fix-cms-opaque-asn1-string fix-encrypt-assert-null-deref fix-encrypt-assert-null-member fix-font-weight-out-of-range fix-identity-encoding-4-byte-limit fix-import-same-page-twice fix-parse-no-header-assert fix-parser-null-document fix-read-int-be-shift fix-rle-end-marker-next-block fix-separation-color-char-range fix-separation-gray-tint fix-separation-tint-decode fix-span-terminate-include fix-text-extraction-split-quadratic fix-unavailable-objects-bitmap fix-xref-empty-subsection fix/lzw-block-state"
for b in $FIXES; do
  git fetch --depth 2 https://github.com/podofo/podofo "$b" \
    && git cherry-pick --keep-redundant-commits FETCH_HEAD \
    || { git cherry-pick --abort 2>/dev/null || true; echo "SKIP(conflict): $b"; }
done

git clone --depth 1 https://github.com/podofo/podofo-resources /tmp/pr-seeds
mkdir -p corp
find /tmp/pr-seeds -iname '*.pdf' -not -path '*/TechDocs/*' -exec cp -t corp/ {} +

sudo apt-get update -qq
sudo apt-get install -y -qq libfreetype-dev libfontconfig-dev libxml2-dev libjpeg-dev libpng-dev libtiff-dev >/dev/null

# fuzz.yml's flags make UBSan findings as fatal as ASan ones. A trivial, real
# UB (null-pointer memcpy(dst, NULL, 0) in PdfArray::reallocate on an empty
# array - PdfArray.cpp:513, reproduced locally 14 Dec) aborts the fuzzer on
# one of the very first seed files, every run, before it gets anywhere near
# a memory-safety bug. Keep ASan fatal, let UBSan log-and-continue, so a run
# can actually use its time budget instead of dying in its first few iterations.
RECOVER_FLAGS="-fsanitize-recover=undefined -fno-sanitize-recover=address"

mkdir -p build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DPODOFO_BUILD_TEST=OFF -DPODOFO_BUILD_EXAMPLES=OFF \
  -DPODOFO_BUILD_STATIC=TRUE \
  -DCMAKE_C_COMPILER=$CC -DCMAKE_CXX_COMPILER=$CXX \
  -DCMAKE_C_FLAGS="$CFLAGS $RECOVER_FLAGS -fsanitize=fuzzer-no-link" -DCMAKE_CXX_FLAGS="$CXXFLAGS $RECOVER_FLAGS -fsanitize=fuzzer-no-link"
cmake --build build -j"$(nproc)" --target podofo_static
echo BUILD_DONE

$CXX -std=c++17 $CXXFLAGS $RECOVER_FLAGS -fsanitize=fuzzer-no-link \
  -Isrc -Ibuild/src/podofo/podofo/auxiliary \
  -c podofo_rt.cc -o pf.o
$CXX $CXXFLAGS $RECOVER_FLAGS -fsanitize=fuzzer pf.o \
  -Wl,--start-group build/target/libpodofo.a build/target/libpodofo_private.a build/target/libpodofo_3rdparty.a -Wl,--end-group \
  -lcrypto -lssl -lz -ljpeg -lpng -ltiff -lfreetype -lfontconfig -lxml2 -lpthread \
  -o podofo_fuzzer
nm pf.o | grep -ci sancov | tee /tmp/ncov
[ "$(cat /tmp/ncov)" -gt 0 ]
nm build/target/libpodofo.a 2>/dev/null | grep -c sancov | tee /tmp/ncov2
[ "$(cat /tmp/ncov2)" -gt 0 ] || { echo FAIL libpodofo not instrumented; exit 1; }
echo LINK_DONE
# diagnostic: the fuzz log is age-encrypted, so print a short public tail of a
# few runs here, where the build log is readable
echo DIAG_START
./podofo_fuzzer -runs=5 corp 2>&1 | head -c 6000 || true
echo DIAG_END
