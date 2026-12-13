set -eo pipefail
B=https://raw.githubusercontent.com/viftode4/slime-fuzz-pub/main/harness/cpython
curl -sfL $B/codec_fuzz.c -o codec_fuzz.c
# --with-address-sanitizer (not just -fsanitize=address in CFLAGS) matters here:
# it tells CPython's own configure to special-case pymalloc so ASan can see
# through the small-object allocator instead of every allocation being masked
# by pymalloc's own arenas. Same for the UBSan flag. --without-ensurepip
# skips a slow, irrelevant pip bootstrap during `make altinstall`.
./configure --prefix=$PWD/out --with-address-sanitizer \
  --with-undefined-behavior-sanitizer --without-ensurepip CC=$CC CXX=$CXX
make -j"$(nproc)" altinstall
PYCFG=$(ls out/bin/python3.*-config | head -1)
$CC $CFLAGS -DPy_BUILD_CORE_MODULE $($PYCFG --cflags) -c codec_fuzz.c \
  -o codec_fuzz.o -Wno-unused-function
$CXX $CXXFLAGS -fsanitize=fuzzer -rdynamic codec_fuzz.o -o codec_fuzz \
  $LIB_FUZZING_ENGINE $($PYCFG --ldflags --embed)
nm codec_fuzz.o | grep -ci sancov | tee /tmp/ncov
[ "$(cat /tmp/ncov)" -gt 0 ] || { echo "FAIL: codec_fuzz.o not coverage-instrumented"; exit 1; }
