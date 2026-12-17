#include <stdint.h>
#include <stddef.h>
#include "ufbx.h"
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ufbx_load_opts opts = { 0 };
  opts.allow_missing_vertex_position = 1;
  opts.allow_empty_faces = 1;
  opts.generate_missing_normals = 1;
  opts.load_external_files = 0;
  opts.ignore_missing_external_files = 1;
  opts.max_skinning_bones_per_vertex = 0;
  ufbx_error err;
  ufbx_scene *scene = ufbx_load_memory(data, size, &opts, &err);
  if (scene) {
    ufbx_free_scene(scene);
  }
  return 0;
}
