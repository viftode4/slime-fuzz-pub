set -eo pipefail
B=https://raw.githubusercontent.com/viftode4/slime-fuzz-pub/main/harness/libarchive
curl -sfL $B/mut7z.cc -o /tmp/mut7z.cc
sudo apt-get install -y -qq cmake libssl-dev zlib1g-dev liblzma-dev libbz2-dev libzstd-dev liblz4-dev libxml2-dev libexpat1-dev sharutils >/dev/null
mkdir -p b && cd b
cmake .. -DCMAKE_BUILD_TYPE=Debug -DENABLE_TEST=OFF -DENABLE_OPENSSL=ON -DBUILD_SHARED_LIBS=OFF >/dev/null
make -j4 archive_static >/dev/null 2>&1
cd ..
clang++ $CXXFLAGS -fsanitize=fuzzer -Ilibarchive contrib/oss-fuzz/libarchive_7zip_fuzzer.cc /tmp/mut7z.cc b/libarchive/libarchive.a -lssl -lcrypto -lz -llzma -lbz2 -lzstd -llz4 -lxml2 -lexpat -o f7z
mkdir -p corp
find . -name '*.7z' -size -200k -exec cp {} corp/ \; 2>/dev/null || true
for u in $(find libarchive/test -name '*.7z.uu'); do uudecode -o corp/$(basename $u .uu) $u 2>/dev/null || true; done
n=$(ls corp | wc -l); echo seeds=$n; [ $n -ge 5 ] || { echo "FAIL: <5 seeds"; exit 1; }
