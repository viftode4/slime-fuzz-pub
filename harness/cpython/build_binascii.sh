set -eo pipefail
B=https://raw.githubusercontent.com/viftode4/slime-fuzz-pub/main/harness/cpython
curl -sfL $B/binascii_fuzz.c -o binascii_fuzz.c
./configure --prefix=$PWD/out --with-address-sanitizer \
  --with-undefined-behavior-sanitizer --without-ensurepip CC=$CC CXX=$CXX
make -j"$(nproc)" altinstall
PYCFG=$(ls out/bin/python3.*-config | head -1)
$CC $CFLAGS -DPy_BUILD_CORE_MODULE $($PYCFG --cflags) -c binascii_fuzz.c \
  -o binascii_fuzz.o -Wno-unused-function
$CXX $CXXFLAGS -fsanitize=fuzzer -rdynamic binascii_fuzz.o -o binascii_fuzz \
  $LIB_FUZZING_ENGINE $($PYCFG --ldflags --embed)
nm binascii_fuzz.o | grep -ci sancov | tee /tmp/ncov
[ "$(cat /tmp/ncov)" -gt 0 ] || { echo "FAIL: binascii_fuzz.o not coverage-instrumented"; exit 1; }
