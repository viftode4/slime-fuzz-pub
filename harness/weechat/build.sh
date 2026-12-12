#!/bin/bash
# run inside weechat checkout: sets up fuzz target irc-recv
set -eo pipefail
H=$(dirname "$(readlink -f "$0")")
mkdir -p tests/fuzz/plugins/irc && cp $H/irc-recv-fuzzer.cc tests/fuzz/plugins/irc/
cat >> tests/fuzz/CMakeLists.txt <<'C'

add_executable(weechat_irc_recv_fuzzer plugins/irc/irc-recv-fuzzer.cc)
target_link_libraries(weechat_irc_recv_fuzzer ${FUZZ_TARGET_LINK} coverage_config)
set_target_properties(weechat_irc_recv_fuzzer PROPERTIES LINK_OPTIONS "$ENV{LIB_FUZZING_ENGINE}")
C
sudo apt-get update -qq; sudo apt-get install -y -qq cmake pkg-config libncurses-dev libgnutls28-dev libcurl4-gnutls-dev libgcrypt20-dev zlib1g-dev libzstd-dev libcjson-dev libcpputest-dev asciidoctor gettext >/dev/null
mkdir b && cd b
cmake .. -DCMAKE_BUILD_TYPE=Debug -DENABLE_FUZZ=ON -DENABLE_TESTS=ON -DENABLE_MAN=OFF -DENABLE_DOC=OFF -DENABLE_PYTHON=OFF -DENABLE_PERL=OFF -DENABLE_RUBY=OFF -DENABLE_LUA=OFF -DENABLE_TCL=OFF -DENABLE_GUILE=OFF -DENABLE_PHP=OFF -DENABLE_JAVASCRIPT=OFF -DENABLE_SPELL=OFF -DENABLE_ENCHANT=OFF -DENABLE_CJSON=ON -DENABLE_LOGGER=ON -DENABLE_TRIGGER=ON -DENABLE_FIFO=OFF -DENABLE_EXEC=OFF -DENABLE_SCRIPT=OFF -DENABLE_XFER=OFF -DENABLE_BUFLIST=OFF -DENABLE_FSET=OFF -DENABLE_TYPING=ON -DENABLE_ALIAS=ON -DENABLE_CHARSET=ON -DENABLE_RELAY=ON -DCMAKE_C_FLAGS="$CFLAGS -fsanitize-coverage=trace-pc-guard" -DCMAKE_CXX_FLAGS="$CXXFLAGS -fsanitize-coverage=trace-pc-guard" -DCMAKE_EXE_LINKER_FLAGS="$LDFLAGS" -DCMAKE_SHARED_LINKER_FLAGS="$LDFLAGS" 2>&1 | tail -15
make -j4 weechat_irc_recv_fuzzer irc 2>&1 | tail -15
ls tests/fuzz/weechat_irc_recv_fuzzer
