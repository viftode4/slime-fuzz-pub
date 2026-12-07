/* codec_fuzz.c — libFuzzer harness for CPython's C codec encode/decode paths.
 *
 * Gap this fills: CPython's own OSS-Fuzz corpus (Modules/_xxtestfuzz/fuzzer.c,
 * fuzz_tests.txt) has exactly ONE unicode-adjacent target, fuzz_builtin_unicode,
 * which only calls PyUnicode_FromStringAndSize(data, size) — i.e. one UTF-8
 * decode call with default strict error handling. It never calls
 * PyUnicode_Decode/PyUnicode_AsEncodedString with any other codec name or
 * error handler, so the many other C codec implementations in
 * Modules/_codecsmodule.c / Objects/unicodeobject.c (utf-16/32 variants,
 * utf-7, latin-1, charmap codecs, unicode_escape, raw_unicode_escape, idna,
 * punycode, base64/hex/quopri/uu "codecs", mbcs) and the non-default error
 * handlers (replace/ignore/backslashreplace/surrogateescape/surrogatepass/
 * xmlcharrefreplace) have zero coverage from CPython's official fuzzing.
 * Checked 7 Dec 2026 against upstream python/cpython main via GitHub
 * commit search for "oss-fuzz codec"/"clusterfuzz" + the fuzz_tests.txt file
 * itself (cve-moat-gap check) — no hit. These decode paths ARE meant to be
 * safe on arbitrary untrusted bytes (unlike pickle/marshal, which Python's own
 * docs say are not a security boundary), so a memory-safety bug here is
 * CVE-eligible and reportable via security@python.org.
 *
 * data[0] selects the codec name (mod table size); data[1] selects the error
 * handler; the remainder is the payload. Decodes bytes->str, then round-trips
 * str->bytes with the same codec/handler to also exercise the encode side.
 */
#include <Python.h>
#include <stddef.h>
#include <stdint.h>

static const char *CODECS[] = {
    "utf-8", "utf-16", "utf-16-le", "utf-16-be",
    "utf-32", "utf-32-le", "utf-32-be", "utf-7",
    "ascii", "latin-1", "cp1252", "cp437", "cp500",
    "unicode_escape", "raw_unicode_escape",
    "idna", "punycode",
    "base64_codec", "hex_codec", "quopri_codec", "uu_codec",
    "mbcs", "utf-8-sig",
};
#define NCODECS (sizeof(CODECS) / sizeof(CODECS[0]))

static const char *HANDLERS[] = {
    "strict", "replace", "ignore", "backslashreplace",
    "surrogateescape", "surrogatepass", "xmlcharrefreplace",
    "namereplace",
};
#define NHANDLERS (sizeof(HANDLERS) / sizeof(HANDLERS[0]))

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    Py_Initialize();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    const char *enc = CODECS[data[0] % NCODECS];
    const char *handler = HANDLERS[data[1] % NHANDLERS];
    const char *payload = (const char *)data + 2;
    Py_ssize_t plen = (Py_ssize_t)(size - 2);

    PyObject *s = PyUnicode_Decode(payload, plen, enc, handler);
    if (s == NULL) {
        PyErr_Clear();
    } else {
        PyObject *b = PyUnicode_AsEncodedString(s, enc, handler);
        if (b == NULL) {
            PyErr_Clear();
        }
        Py_XDECREF(b);
        Py_DECREF(s);
    }

    /* Also exercise codecs.decode()/encode() at the Python level, which
     * goes through _codecs module lookup rather than the C API directly. */
    PyObject *bytes_obj = PyBytes_FromStringAndSize(payload, plen);
    if (bytes_obj != NULL) {
        PyObject *codecs_mod = PyImport_ImportModule("codecs");
        if (codecs_mod != NULL) {
            PyObject *r = PyObject_CallMethod(codecs_mod, "decode", "Oss",
                                               bytes_obj, enc, handler);
            if (r == NULL) {
                PyErr_Clear();
            }
            Py_XDECREF(r);
            Py_DECREF(codecs_mod);
        } else {
            PyErr_Clear();
        }
        Py_DECREF(bytes_obj);
    } else {
        PyErr_Clear();
    }

    return 0;
}
