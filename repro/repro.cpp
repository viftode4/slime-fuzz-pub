#include <LIEF/LIEF.hpp>
#include <sstream>
#include <fstream>
#include <iterator>
int main(int c,char**v){std::ifstream f(v[1],std::ios::binary);std::vector<uint8_t> d((std::istreambuf_iterator<char>(f)),{});
 auto b=LIEF::Parser::parse(std::move(d)); auto*e=dynamic_cast<LIEF::ELF::Binary*>(b.get()); if(!e){puts("notelf");return 1;}
 std::ostringstream os; e->write(os); puts("ok"); }
