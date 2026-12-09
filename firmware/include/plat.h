/* Platform interface: the only things the protocol code needs from the
 * hardware. plat_avr.c implements it for the Uno; tests/plat_host.c
 * implements it for the PC unit tests. */
#ifndef PLAT_H
#define PLAT_H

#include <stdint.h>

/* Fill out[0..n) with random bytes. Returns 1 if a hardware entropy
 * source contributed, 0 if only the fallback pool was available. */
uint8_t plat_random(uint8_t *out, uint8_t n);

/* Called regularly by long computations (P-256): feeds the watchdog. */
void plat_alive(void);
void plat_init(void);                  /* hardware set-up, once at boot */
int16_t plat_getc(void);               /* next received byte, or -1 */

/* Sensors and the LED. */
#define PLAT_NO_SENSOR (-32768)
int16_t  plat_temp_c10(void);   /* tenths of a degree C, PLAT_NO_SENSOR if unavailable */
uint16_t plat_vcc_mv(void);     /* supply voltage in millivolts, 0 = unknown */
uint8_t  plat_led_get(void);
void     plat_led_set(uint8_t on);

/* Persistent OSCORE sender-sequence reservation (EEPROM on the Uno).
 * load: highest reserved value from the previous boot (0 if none).
 * store: returns 0 on success, -1 if the write limit was reached. */
uint32_t plat_seq_load(void);
int8_t   plat_seq_store(uint32_t reserved);

/* Send a frame (an IPv4 packet) out of the SLIP link right now. */
void plat_send_frame(const uint8_t *p, uint16_t len);

/* Milliseconds since boot (wraps after ~49 days). */
uint32_t plat_millis(void);

/* Peak stack use in bytes, measured by stack painting (0 on the PC). */
uint16_t plat_stack_peak(void);
uint16_t plat_static_ram(void);
#ifdef WDT_PROBE
uint32_t plat_max_gap(void);           /* test build: longest watchdog-feed gap */
#endif

#endif
