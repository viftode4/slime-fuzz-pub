#!/bin/bash
# run inside weechat checkout: sets up fuzz target irc-recv
set -eo pipefail
H=$(dirname "$(readlink -f "$0")")
mkdir -p tests/fuzz/plugins/irc && cp $H/irc-recv-fuzzer.cc tests/fuzz/plugins/irc/
cat >> tests/fuzz/CMakeLists.txt <<'C'

add_executable(weechat_irc_recv_fuzzer plugins/irc/irc-recv-fuzzer.cc)
target_link_libraries(weechat_irc_recv_fuzzer ${FUZZ_TARGET_LINK} coverage_config)
target_include_directories(weechat_irc_recv_fuzzer PRIVATE ${CMAKE_SOURCE_DIR})
set_target_properties(weechat_irc_recv_fuzzer PROPERTIES LINK_OPTIONS "$ENV{LIB_FUZZING_ENGINE}")
C
sudo apt-get update -qq; sudo apt-get install -y -qq cmake pkg-config libncurses-dev libgnutls28-dev libcurl4-gnutls-dev libgcrypt20-dev zlib1g-dev libzstd-dev libcjson-dev libcpputest-dev asciidoctor gettext >/dev/null
mkdir b && cd b
cmake .. -DCMAKE_BUILD_TYPE=Debug -DBUILD_FUZZERS=ON -DBUILD_TESTS=OFF -DBUILD_MAN=OFF -DBUILD_DOC=OFF -DBUILD_SCRIPTING_PLUGINS=OFF -DBUILD_PLUGIN_SCRIPT=OFF -DBUILD_PLUGIN_SPELL=OFF -DBUILD_PLUGIN_OTR=OFF -DBUILD_PLUGIN_XFER=OFF -DENABLE_NLS=OFF -DCMAKE_C_FLAGS="$CFLAGS -fsanitize=fuzzer-no-link" -DCMAKE_CXX_FLAGS="$CXXFLAGS -fsanitize=fuzzer-no-link" -DCMAKE_EXE_LINKER_FLAGS="$LDFLAGS" -DCMAKE_SHARED_LINKER_FLAGS="$LDFLAGS" 2>&1 | tail -15
make -j4 weechat_irc_recv_fuzzer irc 2>&1 | tail -25
ls tests/fuzz/weechat_irc_recv_fuzzer
