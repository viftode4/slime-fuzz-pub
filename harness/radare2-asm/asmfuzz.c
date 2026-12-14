// all-arch disassembler/anal/esil fuzz for radare2 (upstream fuzz_anal covers 7 arches only)
#include <r_core.h>
static RCore *core; static char **arches; static int narch;
int LLVMFuzzerInitialize(int *c, char ***v) {
	r_sys_clearenv (); r_sandbox_enable (true); r_sandbox_grain (R_SANDBOX_GRAIN_NONE); r_log_set_quiet (true);
	core = r_core_new ();
	r_core_cmd0 (core, "e scr.interactive=false"); r_core_cmd0 (core, "e scr.color=0"); r_core_cmd0 (core, "e cfg.sandbox=true");
	char *l = r_core_cmd_str (core, "Laq");
	fprintf (stderr, "Laq raw: %.300s\n", l? l: "(null)");
	char *p = l, *e;
	while (p && *p) {
		e = strchr (p, '\n'); if (e) *e = 0;
		char *s = r_str_trim_dup (p);
		if (s && *s && !strchr (s, ' ')) { arches = realloc (arches, sizeof (char*) * (narch + 1)); arches[narch++] = s; } else free (s);
		if (!e) break; p = e + 1;
	}
	free (l);
	fprintf (stderr, "asmfuzz: %d arches\n", narch);
	return 0;
}
int LLVMFuzzerTestOneInput(const ut8 *d, size_t len) {
	if (len < 4 || !narch) return 0;
	static const int bits[] = {8, 16, 32, 64};
	const char *arch = arches[d[0] % narch];
	int b = bits[d[1] & 3];
	r_core_cmdf (core, "e asm.arch=%s", arch);
	r_core_cmdf (core, "e asm.bits=%d", b);
	r_core_cmdf (core, "e cfg.bigendian=%d", d[2] & 1);
	r_core_cmdf (core, "e asm.cpu=%s", (d[2] & 2) ? "" : "");
	r_core_cmd0 (core, "o-*");
	r_core_cmdf (core, "o malloc://%d", (int)(len - 3));
	r_io_write_at (core->io, 0, d + 3, len - 3);
	r_core_cmd0 (core, "s 0");
	r_core_cmd0 (core, "pd 24");
	r_core_cmd0 (core, "ao 12");
	r_core_cmd0 (core, "aoe 6");
	r_core_cmd0 (core, "pi 8");
	r_core_cmd0 (core, "pda 8");
	r_core_cmd0 (core, "pdj 6");
	return 0;
}
