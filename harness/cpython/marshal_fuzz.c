/* marshal_fuzz.c — multi-step harness for Python/marshal.c and Modules/_pickle.c.
 * Zero OSS-Fuzz coverage for either (checked 14 Dec 2026). Not a trust boundary
 * per docs, but crashes (gh-148653 class) get fixed; used to find FLAG_REF /
 * cycle / refcount bugs. data[0]&3 mode: 0 marshal.loads, 1 loads->dumps->loads
 * (versions 0..4 via data[1]), 2 pickle.loads (restricted: no globals), 3 pickle roundtrip.
 */
#include <Python.h>
#include <stdint.h>
#include <stddef.h>
static PyObject *marshal_m, *pickle_m;
int LLVMFuzzerInitialize(int *a, char ***b){ (void)a;(void)b; Py_Initialize();
  marshal_m=PyImport_ImportModule("marshal"); pickle_m=PyImport_ImportModule("_pickle");
  return (marshal_m&&pickle_m)?0:(PyErr_Print(),abort(),1);}
static PyObject *call(PyObject *m,const char*n,PyObject*arg,PyObject*arg2){
  PyObject*f=PyObject_GetAttrString(m,n); if(!f)return NULL;
  PyObject*r= arg2?PyObject_CallFunctionObjArgs(f,arg,arg2,NULL):PyObject_CallFunctionObjArgs(f,arg,NULL);
  Py_DECREF(f); return r;}
int LLVMFuzzerTestOneInput(const uint8_t*d,size_t n){
  if(n<3||n>4096)return 0;
  int mode=d[0]&3, ver=d[1]%5;
  PyObject*b=PyBytes_FromStringAndSize((const char*)d+2,n-2); if(!b)return 0;
  PyObject*o;
  if(mode<2) o=call(marshal_m,"loads",b,NULL); else {
    /* pickle: reject GLOBAL/STACK_GLOBAL/REDUCE-ish opcodes to avoid arbitrary code */
    for(size_t i=2;i<n;i++){uint8_t c=d[i]; if(c=='c'||c==0x93||c=='R'||c=='i'||c=='o'||c==0x81||c==0x92||c=='b'||c==0x80+8+0)goto out;}
    o=call(pickle_m,"loads",b,NULL);}
  if(!o){PyErr_Clear();goto out;}
  if(mode==1){PyObject*v=PyLong_FromLong(ver);PyObject*e=call(marshal_m,"dumps",o,v);Py_DECREF(v);
    if(e){PyObject*o2=call(marshal_m,"loads",e,NULL);Py_XDECREF(o2);Py_DECREF(e);}
    PyErr_Clear();}
  else if(mode==3){PyObject*v=PyLong_FromLong(ver);PyObject*e=call(pickle_m,"dumps",o,v);Py_DECREF(v);
    if(e){PyObject*o2=call(pickle_m,"loads",e,NULL);Py_XDECREF(o2);Py_DECREF(e);}
    PyErr_Clear();}
  Py_DECREF(o);
 out: Py_DECREF(b); PyErr_Clear(); return 0;}
