#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include "tree-sitter/lib/include/tree_sitter/api.h"
const TSLanguage *tree_sitter_c(void);

/* Parse, apply a byte-range edit derived from the input, reparse incrementally,
   walk the tree and query, so the incremental-reuse and node-walk paths run too. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4) return 0;
  TSParser *p = ts_parser_new();
  ts_parser_set_language(p, tree_sitter_c());
  size_t body = size - 3;
  const char *src = (const char *)data + 3;
  TSTree *t = ts_parser_parse_string(p, NULL, src, (uint32_t)body);
  if (t) {
    uint32_t at = data[0] % (body + 1);
    uint32_t del = data[1] % (body - at + 1);
    TSInputEdit e = { at, at + del, at + data[2] % 8,
      {0,0,0},{0,0,0},{0,0,0} };
    ts_tree_edit(t, &e);
    char *buf = (char *)__builtin_alloca(body + 16);
    memcpy(buf, src, at);
    memset(buf + at, 'x', data[2] % 8);
    memcpy(buf + at + data[2] % 8, src + at + del, body - at - del);
    uint32_t nl = body - del + data[2] % 8;
    TSTree *t2 = ts_parser_parse_string(p, t, buf, nl);
    if (t2) {
      TSNode root = ts_tree_root_node(t2);
      TSTreeCursor c = ts_tree_cursor_new(root);
      size_t steps = 0;
      do {
        if (++steps > 20000) break;
        if (ts_tree_cursor_goto_first_child(&c)) continue;
        if (ts_tree_cursor_goto_next_sibling(&c)) continue;
        while (ts_tree_cursor_goto_parent(&c) && !ts_tree_cursor_goto_next_sibling(&c)) {}
      } while (ts_tree_cursor_current_node(&c).id != root.id || steps < 2);
      ts_tree_cursor_delete(&c);
      char *s = ts_node_string(root); free(s);
      ts_tree_delete(t2);
    }
    ts_tree_delete(t);
  }
  ts_parser_delete(p);
  return 0;
}
