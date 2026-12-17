#include <stdint.h>
#include <stddef.h>
#define CGLTF_IMPLEMENTATION
#include "cgltf.h"
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  cgltf_options opts = {0};
  cgltf_data *out = NULL;
  cgltf_result r = cgltf_parse(&opts, data, size, &out);
  if (r == cgltf_result_success) {
    cgltf_validate(out);
    cgltf_free(out);
  }
  return 0;
}
