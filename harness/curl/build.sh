set -eo pipefail -x
B=https://raw.githubusercontent.com/viftode4/slime-fuzz-pub/main/harness/curl
curl -sfL $B/curl_multi_fuzz.c -o curl_multi_fuzz.c
cmake -S . -B bld -DCMAKE_C_COMPILER=$CC -DCMAKE_C_FLAGS="$CFLAGS -fsanitize=fuzzer-no-link" \
  -DBUILD_SHARED_LIBS=OFF -DBUILD_CURL_EXE=OFF -DCURL_USE_OPENSSL=OFF -DCURL_ENABLE_SSL=OFF \
  -DCURL_USE_LIBPSL=OFF -DCURL_USE_LIBSSH2=OFF -DUSE_LIBIDN2=OFF -DCURL_BROTLI=OFF -DCURL_ZSTD=OFF \
  -DCURL_DISABLE_LDAP=ON -DCURL_DISABLE_LDAPS=ON -DUSE_NGHTTP2=OFF -DBUILD_TESTING=OFF -DENABLE_CURL_MANUAL=OFF
cmake --build bld -j"$(nproc)"
echo BUILD_DONE
$CC $CFLAGS -fsanitize=fuzzer-no-link -Iinclude -c curl_multi_fuzz.c -o cmf.o
$CC $CFLAGS -fsanitize=fuzzer cmf.o bld/lib/libcurl.a -lpthread -lz -o curl_multi_fuzz
nm cmf.o | grep -ci sancov | tee /tmp/ncov
[ "$(cat /tmp/ncov)" -gt 0 ]
nm bld/lib/libcurl.a 2>/dev/null | grep -c sancov | tee /tmp/ncov2
[ "$(cat /tmp/ncov2)" -gt 0 ] || { echo FAIL libcurl not instrumented; exit 1; }
echo LINK_DONE
