set -eo pipefail -x
B=https://raw.githubusercontent.com/viftode4/slime-fuzz-pub/main/harness/cpython
curl -sfL $B/bufops_fuzz.c -o bufops_fuzz.c
CFLAGS="$CFLAGS -fsanitize=fuzzer-no-link" LDFLAGS="$LDFLAGS" ./configure --prefix=$PWD/out --with-address-sanitizer \
  --with-undefined-behavior-sanitizer --without-ensurepip CC=$CC CXX=$CXX
make -j"$(nproc)" altinstall
echo "ALTINSTALL_DONE rc=$?"
PYCFG=$(ls out/bin/python3.*-config | head -1)
echo "PYCFG=[$PYCFG]"
$CC $CFLAGS -fsanitize=fuzzer-no-link -DPy_BUILD_CORE_MODULE $($PYCFG --cflags) -c bufops_fuzz.c \
  -o bufops_fuzz.o -Wno-unused-function
echo "COMPILE_DONE"
$CXX $CXXFLAGS -fsanitize=fuzzer -rdynamic bufops_fuzz.o -o bufops_fuzz \
  $LIB_FUZZING_ENGINE $($PYCFG --ldflags --embed)
echo "LINK_DONE"
nm bufops_fuzz.o | grep -ci sancov | tee /tmp/ncov
[ "$(cat /tmp/ncov)" -gt 0 ] || { echo "FAIL: bufops_fuzz.o not coverage-instrumented"; exit 1; }
