// Made by SLIME. Stateful chunked harness for json-c's resumable tokener.
// The upstream fuzz/tokener_parse_ex_fuzzer.cc feeds the whole buffer in one
// json_tokener_parse_ex() call. This harness splits the input into chunks whose
// sizes come from the input itself and reuses ONE tokener across calls, which is
// the path a real streaming caller takes (json_tokener_continue state).
#include <stdint.h>
#include <stddef.h>
#include <json.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 2)
		return 0;
	json_tokener *tok = json_tokener_new();
	json_object *obj = NULL;
	size_t pos = 0;
	while (pos < size) {
		size_t n = 1 + (data[pos] % 23);   /* chunk length 1..23 from input */
		pos++;
		if (n > size - pos)
			n = size - pos;
		obj = json_tokener_parse_ex(tok, (const char *)data + pos, (int)n);
		pos += n;
		if (tok->err != json_tokener_continue)
			break;
	}
	if (tok->err == json_tokener_continue) {
		/* end of input: flush a trailing top-level number, as a streaming caller does */
		obj = json_tokener_parse_ex(tok, "", 0);
	}
	if (obj && tok->err == json_tokener_success) {
		if (json_object_is_type(obj, json_type_object)) {
			json_object_object_foreach(obj, key, val) {
				(void)key;
				(void)json_object_get_type(val);
				(void)json_object_get_string(val);
			}
		}
		(void)json_object_to_json_string_ext(obj, JSON_C_TO_STRING_PRETTY | JSON_C_TO_STRING_SPACED);
	}
	json_object_put(obj);
	json_tokener_free(tok);
	return 0;
}
