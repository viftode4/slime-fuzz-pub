/* bufops_fuzz.c — multi-call state-machine harness: bytearray/memoryview/BytesIO/array/
 * zlib/bz2/lzma decompressobj objects mutated and read through shared buffers.
 * Input = byte program; each 4-byte op: [opcode, objA, objB, arg]. Targets buffer-export
 * resize/UAF classes that single-shot OSS-Fuzz harnesses do not reach. Python exceptions are cleared. */
#include <Python.h>
#include <stdint.h>
#include <string.h>
#define NO 6
static PyObject *mods[8];
static const char *MN[] = {"io","array","zlib","bz2","lzma","struct"};
static PyObject *sl(long a,long b){PyObject*x=PyLong_FromLong(a),*y=b>=0?PyLong_FromLong(b):(Py_INCREF(Py_None),Py_None);PyObject*r=PySlice_New(x,y,NULL);Py_DECREF(x);Py_DECREF(y);return r;}
static PyObject *call(PyObject *o, const char *m, PyObject *a, PyObject *b){
  if(!o) return NULL;
  PyObject *f=PyObject_GetAttrString(o,m); if(!f) return NULL;
  PyObject *r = a? (b? PyObject_CallFunctionObjArgs(f,a,b,NULL):PyObject_CallFunctionObjArgs(f,a,NULL)) : PyObject_CallNoArgs(f);
  Py_DECREF(f); return r;
}
int LLVMFuzzerInitialize(int*c,char***v){
  Py_Initialize();
  for(int i=0;i<6;i++){mods[i]=PyImport_ImportModule(MN[i]); if(!mods[i]){PyErr_Clear(); if(i<2||i==5) abort();}}
  return 0;
}
int LLVMFuzzerTestOneInput(const uint8_t*d,size_t n){
  PyObject *slot[NO]={0}; PyObject *mv[NO]={0};
  if(n<4||n>600) return 0;
  /* trailing bytes are payload pool */
  size_t nops=n/4; if(nops>64) nops=64;
  const uint8_t*pay=d+nops*4; size_t pl=n-nops*4;
  for(size_t i=0;i<nops;i++){
    unsigned op=d[i*4]%16, a=d[i*4+1]%NO, b=d[i*4+2]%NO, arg=d[i*4+3];
    PyObject *r=NULL,*t=NULL,*u=NULL;
    for(int q=0;q<NO;q++) if(slot[q]){Py_ssize_t z=PyObject_Size(slot[q]); if(z<0) PyErr_Clear(); else if(z>8192){Py_XDECREF(mv[q]); mv[q]=NULL; Py_DECREF(slot[q]); slot[q]=NULL;}}
    size_t off=pl? arg%pl:0, len=pl? (pl-off):0;
    switch(op){
    case 0: Py_XDECREF(slot[a]); slot[a]=PyByteArray_FromStringAndSize((const char*)pay+off,len); break;
    case 1: Py_XDECREF(slot[a]); t=PyBytes_FromStringAndSize((const char*)pay+off,len); slot[a]=call(mods[0],"BytesIO",t,NULL); Py_XDECREF(t); break;
    case 2: if(slot[a]){Py_XDECREF(mv[a]); mv[a]=PyMemoryView_FromObject(slot[a]);} break;
    case 3: if(slot[a]){t=PyLong_FromLong(arg); r=call(slot[a],"truncate",t,NULL); Py_XDECREF(t);} break;
    case 4: if(slot[a]){t=PyBytes_FromStringAndSize((const char*)pay+off,len); r=call(slot[a],"extend",t,NULL); if(!r){PyErr_Clear(); r=call(slot[a],"write",t,NULL);} Py_XDECREF(t);} break;
    case 5: if(slot[a]){t=PyLong_FromLong((long)arg-64); r=call(slot[a],"read",t,NULL); if(!r){PyErr_Clear(); r=call(slot[a],"pop",t,NULL);} Py_XDECREF(t);} break;
    case 6: if(slot[a]) r=call(slot[a],"clear",NULL,NULL); break;
    case 7: if(mv[a]&&mv[b]){ PyObject*k=sl(arg%16,-1); if(PyObject_SetItem(mv[a],k,mv[b])<0) PyErr_Clear(); Py_DECREF(k); } break;
    case 8: if(slot[a]&&slot[b]){ PyObject*k=sl(arg%8,arg%24); if(PyObject_SetItem(slot[a],k,slot[b])<0) PyErr_Clear(); Py_DECREF(k); } break;
    case 9: if(slot[a]){t=PyBytes_FromStringAndSize((const char*)pay+off,len); r=call(mods[2],"decompressobj",NULL,NULL); if(r){u=call(r,"decompress",t,NULL); Py_XDECREF(u);} Py_XDECREF(t);} break;
    case 10: if(slot[a]){ r=call(mods[3],"BZ2Decompressor",NULL,NULL); if(r){t=PyBytes_FromStringAndSize((const char*)pay+off,len); u=call(r,"decompress",t,NULL); Py_XDECREF(u); Py_XDECREF(t);} } break;
    case 11: if(slot[a]){ r=call(mods[4],"LZMADecompressor",NULL,NULL); if(r){t=PyBytes_FromStringAndSize((const char*)pay+off,len); u=call(r,"decompress",t,NULL); Py_XDECREF(u); Py_XDECREF(t);} } break;
    case 12: if(slot[a]){ t=PyBytes_FromStringAndSize("x",1); r=call(mods[1],"array",t,NULL); Py_XDECREF(t);} break; /* typecode error mostly */
    case 13: if(slot[a]){ t=PyUnicode_FromStringAndSize("BHIQ",4); u=PyUnicode_Substring(t,arg%4,arg%4+1); Py_XDECREF(t); t=u; Py_XDECREF(slot[b]); slot[b]=call(mods[1],"array",t,NULL); Py_XDECREF(t); if(slot[b]){ PyObject*x=call(slot[b],"frombytes",slot[a],NULL); Py_XDECREF(x);} } break;
    case 14: if(slot[a]) { t=PyBytes_FromStringAndSize((const char*)pay+off,len); r=call(mods[5],"unpack_from",t,slot[a]); Py_XDECREF(t);} break;
    case 15: if(slot[a]&&mv[b]){ PyObject*x=call(mv[b],"tolist",NULL,NULL); Py_XDECREF(x); x=call(mv[b],"release",NULL,NULL); Py_XDECREF(x);} break;
    }
    Py_XDECREF(r); if(PyErr_Occurred()) PyErr_Clear();
  }
  for(int i=0;i<NO;i++){Py_XDECREF(mv[i]);Py_XDECREF(slot[i]);}
  PyErr_Clear(); return 0;
}
