// SLIME: fuzz WeeChat IRC protocol receive path (irc_server_msgq -> irc_protocol_recv_command) via fake server
extern "C"
{
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <locale.h>
#include "src/core/weechat.h"
#include "src/core/core-config.h"
#include "src/core/core-hook.h"
#include "src/core/core-input.h"
#include "src/core/core-plugin.h"
#include "src/core/core-string.h"
#include "src/gui/gui-buffer.h"
#include "src/gui/gui-main.h"
extern void gui_main_init (void);
}
static struct t_gui_buffer *srv_buf = NULL;
static void fz_gui_init () { gui_main_init (); }
extern "C" int LLVMFuzzerInitialize (int *argc, char ***argv)
{
    (void)argc; (void)argv;
    setenv ("LC_ALL", "C", 1); setenv ("TZ", "", 1);
    char dir[] = "/tmp/wcfuzzXXXXXX"; mkdtemp (dir);
    char a0[] = "weechat", a1[] = "--dir"; char *av[] = { a0, a1, dir, NULL };
    weechat_init_gettext ();
    weechat_init (3, av, &fz_gui_init);
    plugin_auto_load (NULL, 0, 1, 0, 0, NULL);
    input_data (gui_buffer_search_main (), "/mute /server add fz fake:127.0.0.1 -nicks=nick1,nick2,nick3", NULL, 0, 0);
    input_data (gui_buffer_search_main (), "/connect fz", NULL, 0, 0);
    srv_buf = gui_buffer_search_by_full_name ("irc.server.fz");
    return 0;
}
extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
    if (!srv_buf || size == 0 || size > 3000) return 0;
    char *msg = (char *)malloc (size + 1);
    size_t n = 0;
    for (size_t i = 0; i < size; i++) { char c = data[i]; if (c == '\r' || c == '\n' || c == '"' || c == '\\' || c == '\0') continue; msg[n++] = c; }
    msg[n] = 0;
    if (n) {
        char *cmd = (char *)malloc (n + 128);
        snprintf (cmd, n + 128, "/command -buffer irc.server.fz irc /server fakerecv \"%s\"", msg);
        input_data (srv_buf, cmd, NULL, 0, 0);
        free (cmd);
    }
    free (msg);
    return 0;
}
