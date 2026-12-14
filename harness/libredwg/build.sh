set -eo pipefail -x
sudo apt-get update >/dev/null 2>&1; sudo apt-get install -y autoconf automake libtool texinfo swig python3-dev libpcre2-dev gperf 2>&1 | tail -2
sh autogen.sh >/dev/null 2>&1 || true
./configure --disable-shared --disable-bindings --disable-docs >cfg.log 2>&1 || { tail -30 cfg.log; exit 1; }
free -g | head -2; make -C src -j2 CFLAGS="-O1 -g -fsanitize=address -fno-omit-frame-pointer" > mk.log 2>&1 || { tail -30 mk.log; exit 1; }; tail -3 mk.log
ls src/.libs/*.a src/*.la 2>&1 | head
cd examples
sed -i "s/{ NULL, 0, 0, 0, 0, 0, 0, NULL, 0 }/{0}/" llvmfuzz.c
clang $CFLAGS -Wno-int-conversion -DHAVE_ASAN -fsanitize=fuzzer,address,undefined -I../include -I../src -I.. -I../jsmn llvmfuzz.c ../src/.libs/libredwg.a -lm -lpcre2-8 -o ../../llvmfuzz_bin > ../lk.log 2>&1 || { ls ../src/.libs | head -20; grep -E "undefined|cannot find|error" ../lk.log | sort | uniq | head -30; exit 1; }
cd ..
ls -la ../llvmfuzz_bin
mkdir -p corp; find test/test-data -type f \( -name "*.dwg" -o -name "*.dxf" -o -name "*.json" \) -size -200k | head -150 | xargs -I{} cp {} corp/ 2>/dev/null || true
cp ../llvmfuzz_bin ./llvmfuzz
ls corp | wc -l
