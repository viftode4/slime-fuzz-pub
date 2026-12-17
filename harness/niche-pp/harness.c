#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "picohttpparser.h"
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > 65536) return 0;
  const char *method, *path, *msg;
  int minor_version, status;
  size_t method_len, path_len, msg_len, num_headers;
  struct phr_header headers[64];

  num_headers = 64;
  phr_parse_request((const char *)data, size, &method, &method_len, &path, &path_len,
                    &minor_version, headers, &num_headers, 0);

  num_headers = 64;
  phr_parse_response((const char *)data, size, &minor_version, &status, &msg, &msg_len,
                     headers, &num_headers, 0);

  struct phr_chunked_decoder dec;
  memset(&dec, 0, sizeof(dec));
  dec.consume_trailer = 1;
  char *buf = malloc(size);
  if (!buf) return 0;
  memcpy(buf, data, size);
  size_t bufsz = size;
  phr_decode_chunked(&dec, buf, &bufsz);
  free(buf);
  return 0;
}
