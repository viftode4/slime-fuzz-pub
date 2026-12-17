/*
 * Multi-call dav2d harness (hunt8, 17 Dec 2026).
 *
 * The in-tree tests/libfuzzer/dav2d_fuzzer.c feeds one IVF-style stream into
 * one decoder with n_threads=1, no flush, no reopen. This harness keeps one
 * decoder alive across a fuzzer-scripted sequence of operations:
 *   - send a chunk of arbitrary size (so OBUs and frames split at any byte),
 *   - flush mid-stream (possibly with a partially received frame queued),
 *   - drain the output queue (get_picture until EAGAIN/EOF),
 *   - close and reopen with new settings while a picture is still referenced,
 *   - settings (frame threads, max_frame_delay, film grain, operating point,
 *     all_layers, output invisible frames) come from the first input bytes.
 *
 * Input format (all bytes are fuzzer-chosen):
 *   byte 0      mode: bits 0-1 n_threads-1, bits 2-3 max_frame_delay,
 *               bit 4 apply_grain, bit 5 all_layers, bit 6 output_invisible
 *   byte 1      operating_point (& 31)
 *   then ops until input ends. op = byte; kind = op & 7:
 *     0..3  send chunk: u16le length, then that many bytes of data
 *     4     flush
 *     5     send NULL (drain) + get all pictures
 *     6     close and reopen; new n_threads from op>>3
 *     7     send chunk: length = op>>3 bytes (0..31)
 * Pictures are unreferenced on the next op, and one picture is kept across
 * flush/reopen and unreferenced after close, as in the in-tree harness.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <dav2d/dav2d.h>

typedef struct {
    const uint8_t *p;
    size_t n;
} Cur;

static int take8(Cur *c, uint8_t *out) {
    if (!c->n) return 0;
    *out = *c->p++;
    c->n--;
    return 1;
}

static int take16(Cur *c, unsigned *out) {
    uint8_t a, b;
    if (!take8(c, &a) || !take8(c, &b)) return 0;
    *out = a | ((unsigned)b << 8);
    return 1;
}

static void drain(Dav2dContext *ctx, Dav2dPicture *held) {
    Dav2dPicture pic = { 0 };
    int err;
    while ((err = dav2d_get_picture(ctx, &pic)) == 0) {
        // keep the most recent picture alive across later ops
        dav2d_picture_unref(held);
        *held = pic;
        memset(&pic, 0, sizeof(pic));
    }
}

static void send_chunk(Dav2dContext *ctx, const uint8_t *d, size_t n, Dav2dPicture *held) {
    Dav2dData buf;
    if (!n) return;
    uint8_t *p = dav2d_data_create(&buf, n);
    if (!p) return;
    memcpy(p, d, n); // exact-size heap copy so reads past the end are caught
    int err;
    do {
        err = dav2d_send_data(ctx, &buf);
        if (!err || err == DAV2D_ERR(EAGAIN)) drain(ctx, held);
    } while (err == DAV2D_ERR(EAGAIN) && buf.sz > 0);
    if (buf.sz > 0) dav2d_data_unref(&buf);
}

static int open_ctx(Dav2dContext **ctx, uint8_t mode, uint8_t op_point, unsigned nt) {
    Dav2dSettings s;
    dav2d_default_settings(&s);
    s.n_threads = nt;
    s.max_frame_delay = (mode >> 2) & 3;
    s.apply_grain = (mode >> 4) & 1;
    s.all_layers = (mode >> 5) & 1;
    s.output_invisible_frames = (mode >> 6) & 1;
    s.operating_point = op_point & 31;
    s.frame_size_limit = 4096 * 2160;
    return dav2d_open(ctx, &s);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Cur c = { data, size };
    Dav2dContext *ctx = NULL;
    Dav2dPicture held = { 0 };
    uint8_t mode, op_point;
    unsigned nt;

    if (!take8(&c, &mode) || !take8(&c, &op_point)) return 0;
    nt = 1 + (mode & 3);
    if (open_ctx(&ctx, mode, op_point, nt) < 0) return 0;

    uint8_t op;
    while (take8(&c, &op)) {
        switch (op & 7) {
        case 0: case 1: case 2: case 3: {
            unsigned len;
            if (!take16(&c, &len)) goto done;
            if (len > c.n) len = (unsigned)c.n;
            send_chunk(ctx, c.p, len, &held);
            c.p += len; c.n -= len;
            break;
        }
        case 4:
            dav2d_flush(ctx);
            break;
        case 5:
            dav2d_send_data(ctx, NULL);
            drain(ctx, &held);
            break;
        case 6:
            dav2d_close(&ctx);
            nt = 1 + ((op >> 3) & 3);
            if (open_ctx(&ctx, mode, op_point, nt) < 0) goto done;
            break;
        case 7: {
            size_t len = op >> 3;
            if (len > c.n) len = c.n;
            send_chunk(ctx, c.p, len, &held);
            c.p += len; c.n -= len;
            break;
        }
        }
    }
done:
    // drain the decoder, as the in-tree harness does
    dav2d_send_data(ctx, NULL);
    drain(ctx, &held);
    dav2d_close(&ctx);
    dav2d_picture_unref(&held);
    return 0;
}
