/* binascii_fuzz.c — libFuzzer harness for CPython's binascii C decoders.
 *
 * Same gap class as codec_fuzz.c: CPython's OSS-Fuzz corpus
 * (Modules/_xxtestfuzz/fuzz_tests.txt) never touches the binascii module.
 * a2b_base64/a2b_uu/a2b_hqx/a2b_qp/unhexlify all parse attacker-controlled
 * bytes by design (e.g. email/MIME, uuencoded attachments, hex blobs) and
 * are not documented as unsafe-by-design the way pickle/marshal are, so a
 * memory-safety bug here is CVE-eligible the same way. data[0] selects
 * which binascii function to call (so libFuzzer doesn't need to discover
 * function names, only input bytes); data[1] is a per-function flag byte
 * (e.g. a2b_base64's strict_mode); the remainder is the payload.
 */
#include <Python.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* a2b_hqx/rledecode_hqx were removed in 3.11 (PEP 594 binhex removal);
   not included here since this targets current main. */
static const char *FUNCS[] = {
    "a2b_base64", "a2b_uu", "a2b_qp", "unhexlify",
};
#define NFUNCS (sizeof(FUNCS) / sizeof(FUNCS[0]))

static PyObject *binascii_mod = NULL;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    Py_Initialize();
    binascii_mod = PyImport_ImportModule("binascii");
    if (binascii_mod == NULL) {
        PyErr_Print();
        abort();
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    const char *fname = FUNCS[data[0] % NFUNCS];
    unsigned char flag = data[1];
    const char *payload = (const char *)data + 2;
    Py_ssize_t plen = (Py_ssize_t)(size - 2);

    PyObject *func = PyObject_GetAttrString(binascii_mod, fname);
    if (func == NULL) {
        PyErr_Clear();
        return 0;
    }

    PyObject *input_bytes = PyBytes_FromStringAndSize(payload, plen);
    if (input_bytes == NULL) {
        PyErr_Clear();
        Py_DECREF(func);
        return 0;
    }

    PyObject *result = NULL;
    if (strcmp(fname, "a2b_base64") == 0) {
        /* exercise both strict_mode=True/False */
        result = PyObject_CallFunction(func, "Oi", input_bytes, (int)(flag & 1));
    } else {
        result = PyObject_CallFunctionObjArgs(func, input_bytes, NULL);
    }

    if (result == NULL) {
        /* binascii.Error, ValueError, etc. are all expected on malformed
           untrusted input; only a crash/ASan report below this point is
           interesting. */
        PyErr_Clear();
    } else {
        Py_DECREF(result);
    }

    Py_DECREF(input_bytes);
    Py_DECREF(func);
    return 0;
}
