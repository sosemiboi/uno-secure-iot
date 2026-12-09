/* PC implementation of plat.h for the unit tests: deterministic, with
 * hooks so a test can inject the "random" ephemeral key of a trace and
 * look at frames the firmware sent early. */
#include <string.h>
#include "plat.h"
#include "plat_host.h"

const uint8_t *host_inject;          /* next plat_random(n) returns these bytes */
uint8_t host_inject_len;
uint32_t host_seq_stored, host_seq_writes;
uint8_t host_frame[256];
uint16_t host_frame_len, host_frames;
static uint8_t led;
static uint32_t ctr;

uint8_t plat_random(uint8_t *out, uint8_t n)
{
    uint8_t i;
    if (host_inject && host_inject_len == n) {
        memcpy(out, host_inject, n);
        host_inject = 0;
        return 1;
    }
    for (i = 0; i < n; i++) out[i] = (uint8_t)(0x5A ^ (ctr++ * 37));
    return 0;
}

void plat_alive(void) {}
int16_t plat_temp_c10(void) { return 231; }
uint16_t plat_vcc_mv(void) { return 5012; }
uint8_t plat_led_get(void) { return led; }
void plat_led_set(uint8_t on) { led = on; }
uint32_t plat_seq_load(void) { return host_seq_stored; }
int8_t plat_seq_store(uint32_t v) { host_seq_stored = v; host_seq_writes++; return 0; }
void plat_send_frame(const uint8_t *p, uint16_t len)
{
    if (len > sizeof host_frame) len = sizeof host_frame;
    memcpy(host_frame, p, len);
    host_frame_len = len;
    host_frames++;
}
uint32_t host_ms;                    /* test clock: every reading advances it by 100 ms */
uint32_t plat_millis(void) { return host_ms += 100; }
uint16_t plat_stack_peak(void) { return 0; }
uint16_t plat_static_ram(void) { return 0; }
