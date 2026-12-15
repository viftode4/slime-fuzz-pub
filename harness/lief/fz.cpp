#include <LIEF/LIEF.hpp>
#include <sstream>
extern "C" int LLVMFuzzerTestOneInput(const uint8_t*d,size_t n){
 try{
  std::vector<uint8_t> v(d,d+n);
  auto b=LIEF::Parser::parse(std::move(v));
  if(!b) return 0;
  b->format(); b->entrypoint();
  for(auto&s:b->sections()) (void)s.name();
  for(auto&s:b->symbols()) (void)s.name();
  for(auto&r:b->relocations()) (void)r.address();
  b->imported_functions(); b->exported_functions();
  { std::ostringstream os; os<<*b; }
  if(auto*e=dynamic_cast<LIEF::ELF::Binary*>(b.get())){
    for(auto&x:e->segments()) (void)x.virtual_address();
    for(auto&x:e->dynamic_entries()) (void)x.tag();
    for(auto&x:e->notes()) (void)x.name();
    for(auto&x:e->dynamic_symbols()) (void)x.name();
    for(auto&x:e->dynamic_relocations()) (void)x.address();
    /* ELF write()/rebuild disabled: both GHSA-fg6v-7w69-xjxm (segment content<physical_size
       subspan OOB in Builder::build_sections) and GHSA-q536-9r6g-4p3v (heap-buffer-overflow in
       DataHandler::make_hole via add_section<-ExeLayout::relocate<-build_exe_lib<-write) are
       unfixed upstream (main 8b03810, both GHSA still triage/0 comments as of 15 Dec). A per-bug
       predicate only re-finds the same crash; disabling the whole write path until LIEF fixes
       either keeps the parse/traversal side fuzzing productive without rediscovering known bugs. */
  } else if(auto*m=dynamic_cast<LIEF::MachO::Binary*>(b.get())){
    std::ostringstream os; m->write(os);
  } else if(auto*p=dynamic_cast<LIEF::PE::Binary*>(b.get())){
    for(auto&x:p->imports()) (void)x.name();
    p->has_exports(); p->resources();
    for(auto&x:p->signatures()) (void)x.version();
    std::ostringstream os; p->write(os);
  }
 }catch(...){}
 return 0;}
