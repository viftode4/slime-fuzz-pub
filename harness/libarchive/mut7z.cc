// libFuzzer custom mutator for 7z: mutate body, then re-fix NextHeaderCRC and StartHeaderCRC
#include <stdint.h>
#include <stddef.h>
#include <string.h>
extern "C" size_t LLVMFuzzerMutate(uint8_t*, size_t, size_t);
static uint32_t crc32(const uint8_t*p,size_t n){uint32_t c=~0u;for(size_t i=0;i<n;i++){c^=p[i];for(int k=0;k<8;k++)c=(c>>1)^(0xEDB88320u&-(c&1));}return ~c;}
static uint64_t rd64(const uint8_t*p){uint64_t v=0;for(int i=7;i>=0;i--)v=v<<8|p[i];return v;}
static void wr32(uint8_t*p,uint32_t v){for(int i=0;i<4;i++)p[i]=v>>(8*i);}
static void wr64(uint8_t*p,uint64_t v){for(int i=0;i<8;i++)p[i]=v>>(8*i);}
extern "C" size_t LLVMFuzzerCustomMutator(uint8_t*d,size_t n,size_t max,unsigned seed){
  if(n<32||memcmp(d,"7z\xBC\xAF\x27\x1C",6)) return LLVMFuzzerMutate(d,n,max);
  uint64_t off=rd64(d+12), sz=rd64(d+20);
  size_t hs=0,he=0; if(off<n&&sz<=n&&32+off+sz<=n){hs=32+off;he=hs+sz;}
  // mutate: 3/4 inside header region (if known), else anywhere after 32
  size_t lo=32, hi=n;
  if(he&&(seed&3)){lo=hs;hi=he;}
  size_t rn=hi-lo; if(!rn) return n;
  uint8_t*tail=new uint8_t[n-hi+1]; memcpy(tail,d+hi,n-hi); size_t tl=n-hi;
  size_t room=(max>lo+tl)?max-lo-tl:0; if(room<rn) room=rn;
  size_t newr=LLVMFuzzerMutate(d+lo,rn,room);
  if(newr==0) newr=rn;
  memcpy(d+lo+newr,tail,tl); delete[] tail;
  n=lo+newr+tl;
  if(he){ size_t nsz=(lo==hs)?newr:sz; if(hs+nsz<=n){ wr64(d+20,nsz); wr32(d+28,crc32(d+hs,nsz)); } }
  wr32(d+8,crc32(d+12,20));
  return n;
}
