#include <tbox/tbox.h>
#include <stdint.h>
#include <stddef.h>

/* Known upstream leak in tb_xml_reader_load (unmatched end tag at document
   level drops the document node). Turn LeakSanitizer off so the run keeps
   going and finds crashes; the leak is kept as a separate finding. */
const char *__asan_default_options(void) { return "detect_leaks=0"; }

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        if (!tb_init(tb_null, tb_native_allocator())) return 0;
        g_init = 1;
    }
    if (size < 1 || size > (1 << 20)) return 0;

    tb_byte_t mode = data[0];
    data++; size--;

    if (mode & 1) {
        /* XML pull reader */
        tb_stream_ref_t stream = tb_stream_init_from_data((tb_byte_t const *)data, (tb_size_t)size);
        if (stream) {
            tb_xml_reader_ref_t reader = tb_xml_reader_init();
            if (reader) {
                if (tb_xml_reader_open(reader, stream, tb_true)) {
                    tb_xml_node_ref_t node = tb_xml_reader_load(reader);
                    if (node) tb_xml_node_exit(node);
                }
                tb_xml_reader_exit(reader); /* owns and frees the stream */
            } else tb_stream_exit(stream);
        }
    } else {
        /* object auto-detect: json / xml plist / binary plist / xml */
        tb_object_ref_t obj = tb_object_read_from_data((tb_byte_t const *)data, (tb_size_t)size);
        if (obj) tb_object_exit(obj);
    }
    return 0;
}
