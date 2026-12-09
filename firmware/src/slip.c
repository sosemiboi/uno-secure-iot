/* SLIP framing (RFC 1055): END = 0xC0 ends a packet; 0xC0 and 0xDB inside
 * a packet are sent as 0xDB 0xDC and 0xDB 0xDD. Receiving side only;
 * sending is in plat_avr.c (it streams straight to the UART). */
#include "net.h"

#define END     0xC0
#define ESC     0xDB
#define ESC_END 0xDC
#define ESC_ESC 0xDD

static uint16_t pos;
static uint8_t esc, overflow;

uint16_t slip_rx(uint8_t b, uint8_t *buf, uint16_t cap)
{
    if (b == END) {
        uint16_t n = pos;
        uint8_t bad = overflow || esc;
        pos = 0; esc = 0; overflow = 0;
        if (bad) { g_stats.bad++; return 0; }
        return n;                              /* 0 for empty frames: ignored */
    }
    if (esc) {
        esc = 0;
        if (b == ESC_END) b = END;
        else if (b == ESC_ESC) b = ESC;
        else { overflow = 1; return 0; }       /* protocol error: drop this frame */
    } else if (b == ESC) {
        esc = 1;
        return 0;
    }
    if (pos < cap) buf[pos++] = b;
    else overflow = 1;                         /* too long: drop this frame */
    return 0;
}
