set -e
sudo apt-get update -qq && sudo apt-get install -y -qq autoconf automake libssl-dev libnl-3-dev libnl-genl-3-dev libnfnetlink-dev libmnl-dev libipset-dev libnftnl-dev libglib2.0-dev libsnmp-dev >/dev/null
git clone -q --depth 1 https://github.com/acassen/keepalived
cd keepalived && ./build_setup >/dev/null 2>&1
CC=clang CFLAGS="-g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer" LDFLAGS="-fsanitize=address,undefined" ./configure --disable-snmp >/dev/null 2>&1 || { tail -20 config.log; exit 1; }
make -j4 >/dev/null 2>&1 || make 2>&1 | tail -20
cd ..
ls keepalived/keepalived/keepalived
