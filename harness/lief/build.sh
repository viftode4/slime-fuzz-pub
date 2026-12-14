set -eo pipefail
H=$(dirname "$(readlink -f "$0")")
sudo apt-get update -qq; sudo apt-get install -y -qq ninja-build >/dev/null
cmake -S . -B b -GNinja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DLIEF_PYTHON_API=OFF -DLIEF_EXAMPLES=OFF -DLIEF_C_API=OFF -DLIEF_DEX=OFF -DLIEF_ART=OFF -DLIEF_OAT=OFF -DLIEF_VDEX=OFF -DLIEF_LOGGING=OFF -DBUILD_SHARED_LIBS=OFF -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_C_FLAGS="$CFLAGS -fsanitize=fuzzer-no-link" -DCMAKE_CXX_FLAGS="$CXXFLAGS -fsanitize=fuzzer-no-link" >cm.log 2>&1 || { tail -30 cm.log; exit 1; }
cmake --build b -j3 2>&1 | tail -3
cp $H/fz.cpp fz.cpp
INC=$(find b -name "*.hpp" -path "*LIEF*" -printf "%h\n" | sed "s#/LIEF.*##" | sort -u | sed "s/^/-I/" | tr "\n" " ")
LIB=$(find b -name "libLIEF*.a" | head -1)
clang++ -std=c++17 $CXXFLAGS -fsanitize=fuzzer fz.cpp -Iinclude -Ib/include $INC $LIB -o fz 2>&1 | head -30
ls -la fz
mkdir -p corp
for f in $(find tests -type f -size -60k \( -name "*.elf" -o -name "*.exe" -o -name "*.dll" -o -name "*.macho" -o -name "*.so" -o -name "*.o" -o -name "*.bin" -o -name "*.dylib" \) 2>/dev/null | head -300); do cp "$f" corp/; done
cp /bin/true /bin/ls /usr/lib/x86_64-linux-gnu/libz.so.1 corp/ 2>/dev/null || true
ls corp | wc -l
