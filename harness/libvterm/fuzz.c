// cve: libvterm stream fuzzer. input[0..2]=rows,cols,chunk; rest = byte stream fed in chunks with resizes, scrollback, reflow, then cell walk + selection/output.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "vterm.h"
static void out(const char *s, size_t l, void *u) { (void)s;(void)l;(void)u; }
static int sb_push(int cols, const VTermScreenCell *c, void *u) { (void)cols;(void)c;(void)u; return 1; }
static int sb_pop(int cols, VTermScreenCell *c, void *u) { (void)u; for (int i=0;i<cols;i++) memset(&c[i],0,sizeof *c); return 1; }
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
	if (n < 5 || n > 8192) return 0;
	int rows = 1 + d[0] % 60, cols = 1 + d[1] % 200, chunk = 1 + d[2] % 64;
	VTerm *vt = vterm_new(rows, cols);
	vterm_set_utf8(vt, d[3] & 1);
	vterm_output_set_callback(vt, out, NULL);
	VTermScreen *sc = vterm_obtain_screen(vt);
	static const VTermScreenCallbacks cb = { .sb_pushline = sb_push, .sb_popline = sb_pop };
	vterm_screen_set_callbacks(sc, &cb, NULL);
	vterm_screen_enable_altscreen(sc, d[3] & 2);
	vterm_screen_enable_reflow(sc, d[3] & 4);
	vterm_screen_set_damage_merge(sc, (VTermDamageSize)((d[3] >> 3) & 3));
	vterm_screen_reset(sc, 1);
	d += 4; n -= 4;
	for (size_t i = 0; i < n; i += chunk) {
		size_t l = n - i < (size_t)chunk ? n - i : (size_t)chunk;
		vterm_input_write(vt, (const char *)d + i, l);
		if ((d[i] & 0xF0) == 0xF0) vterm_set_size(vt, 1 + d[i] % 40, 1 + (d[i] >> 1) % 100);
		if (d[i] == 0xFE) vterm_screen_flush_damage(sc);
	}
	vterm_screen_flush_damage(sc);
	VTermScreenCell cell; VTermPos p; int r, c2;
	vterm_get_size(vt, &r, &c2);
	for (p.row = 0; p.row < r; p.row++) for (p.col = 0; p.col < c2; p.col++) vterm_screen_get_cell(sc, p, &cell);
	char buf[4096]; VTermRect rect = {0, r, 0, c2};
	vterm_screen_get_text(sc, buf, sizeof buf, rect);
	vterm_keyboard_unichar(vt, d[0], VTERM_MOD_NONE);
	vterm_mouse_move(vt, 1, 1, VTERM_MOD_NONE);
	vterm_free(vt);
	return 0;
}
