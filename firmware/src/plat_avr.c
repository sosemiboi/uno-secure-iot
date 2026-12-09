/* Arduino Uno (ATmega328P @ 16 MHz) platform layer.
 *
 * UART   115200 baud (U2X), interrupt-driven receive into a ring buffer
 * Timer1 free-running at 16 MHz: cycle timing, millis(), entropy samples
 * WDT    interrupt + reset mode, 64 ms: entropy (its RC oscillator jitters
 *        against the crystal) and a hang detector
 * ADC    internal temperature sensor and 1.1 V bandgap (-> supply voltage)
 * EEPROM OSCORE sequence-number reservation and a random seed, behind a
 *        per-boot write limit
 * Every hardware wait has a timeout, because the QEMU emulator does not
 * implement the ADC, EEPROM or watchdog. */
#include <avr/io.h>
#include <avr/interrupt.h>
#include <avr/eeprom.h>
#include <avr/wdt.h>
#include <util/atomic.h>
#include <string.h>
#include "config.h"
#include "plat.h"
#include "crypto.h"

/* ------------------------------------------------ stack painting */
extern uint8_t __heap_start;           /* first byte after .data/.bss */

void paint_stack(void) __attribute__((naked, used, section(".init3")));
void paint_stack(void)
{
    uint8_t *p;
    MCUSR = 0;                         /* a watchdog reset leaves the WDT on: */
    wdt_disable();                     /* switch it off before anything else */
    for (p = &__heap_start; p < (uint8_t *)SP - 4; p++) *p = 0xAA;
}

uint16_t plat_stack_peak(void)
{
    const uint8_t *p = &__heap_start;
    while (p <= (const uint8_t *)RAMEND && *p == 0xAA) p++;
    return (uint16_t)((const uint8_t *)RAMEND + 1 - p);
}

uint16_t plat_static_ram(void) { return (uint16_t)(&__heap_start - (uint8_t *)RAMSTART); }

/* ------------------------------------------------ entropy pool */
static volatile uint8_t pool[16];
static volatile uint8_t pidx;
static volatile uint16_t wdt_samples;
static uint8_t seed[16];
static uint32_t rng_ctr;

/* ------------------------------------------------ UART */
static volatile uint8_t rx_buf[RX_RING];
static volatile uint8_t rx_head, rx_tail;

ISR(USART_RX_vect)
{
    uint8_t b = UDR0, next = (uint8_t)((rx_head + 1) & (RX_RING - 1));
    pool[pidx++ & 15] ^= TCNT1L;       /* arrival time: jitter from the host */
    if (next != rx_tail) { rx_buf[rx_head] = b; rx_head = next; }
}

int16_t plat_getc(void)
{
    uint8_t b;
    if (rx_head == rx_tail) return -1;
    b = rx_buf[rx_tail];
    rx_tail = (uint8_t)((rx_tail + 1) & (RX_RING - 1));
    return b;
}

static void tx(uint8_t b)
{
    while (!(UCSR0A & (1 << UDRE0))) ;
    UDR0 = b;
}

void plat_send_frame(const uint8_t *p, uint16_t len)
{
    tx(0xC0);                          /* flush any line noise first */
    while (len--) {
        uint8_t b = *p++;
        if (b == 0xC0) { tx(0xDB); tx(0xDC); }
        else if (b == 0xDB) { tx(0xDB); tx(0xDD); }
        else tx(b);
    }
    tx(0xC0);
}

/* ------------------------------------------------ Timer1 / time */
static volatile uint32_t t1_ovf;
ISR(TIMER1_OVF_vect) { t1_ovf++; }

uint32_t plat_millis(void)
{
    uint32_t o;
    ATOMIC_BLOCK(ATOMIC_RESTORESTATE) { o = t1_ovf; }
    return o * 4 + (o * 96) / 1000;    /* one overflow = 65536 / 16 MHz = 4.096 ms */
}

/* ------------------------------------------------ watchdog */
static volatile uint8_t alive;

ISR(WDT_vect)
{
    pool[pidx++ & 15] ^= TCNT1L;       /* RC oscillator vs crystal: real jitter */
    wdt_samples++;
    if (alive) {                       /* main code is still making progress: */
        alive = 0;                     /* re-arm the interrupt so no reset happens */
        WDTCSR |= (1 << WDIE);
    }
}

#ifndef WDT_PROBE
void plat_alive(void) { alive = 1; }
#else
/* Test build only (host/watchdog_check.py): record the longest time, in
 * Timer1 ticks, between two calls, i.e. how close the code comes to
 * letting the watchdog bite. */
static uint32_t probe_max, last_o;
static uint16_t last_t;
static uint8_t probe_on, probe_started;   /* probe_on: set once the watchdog is armed */
void plat_alive(void)
{
    alive = 1;
    /* Before plat_init arms the watchdog (and enables interrupts) there
     * is nothing to measure. */
    if (probe_on) {
        uint32_t o, gap, dov;
        uint16_t t;
        do { o = t1_ovf; t = TCNT1; } while (o != t1_ovf);
        /* The gap is the 16-bit counter difference. QEMU's TCNT1 is not
         * exact: it can show the counter wrapped before the overflow
         * interrupt has run, and consecutive readings can step back by a
         * few hundred ticks. Combining it with the overflow count would
         * then add a false 65536, so: a difference of 0xC000 or more is
         * such a small backward step and counts as 0; anything up to
         * 49151 ticks (about 290 ms of real-chip time, 4.5 watchdog
         * periods) is measured exactly; three or more counted overflows
         * mean a gap longer than the counter can show, recorded as a
         * lower bound that still fails the check. */
        dov = o - last_o;
        gap = (uint16_t)(t - last_t);
        if (gap >= 0xC000) gap = 0;
        if (dov >= 3) gap = (dov - 1) << 16;
        if (probe_started && gap > probe_max) probe_max = gap;
        last_o = o; last_t = t; probe_started = 1;
    }
}
uint32_t plat_max_gap(void) { return probe_max; }
#endif

/* ------------------------------------------------ EEPROM */
#define EE_MAGIC ((uint32_t *)0)
#define EE_SEQ   ((uint32_t *)4)
#define EE_SEED  ((uint8_t *)8)
#define MAGIC    0x31495355UL          /* "USI1" */
static uint8_t nv_writes;

static int8_t nv_ok(void) { return nv_writes < NV_MAX_WRITES; }

/* Note: only eeprom_*_block is used. avr-libc's eeprom_read_dword returns
 * its value by storing into the register file's data-memory alias
 * (address 0x16 = r22), which QEMU's AVR model does not emulate. */
static uint32_t ee_get32(const void *a)
{
    uint32_t v;
    eeprom_read_block(&v, a, 4);
    return v;
}

static void ee_put32(void *a, uint32_t v)
{
    eeprom_update_block(&v, a, 4);
}

uint32_t plat_seq_load(void)
{
    if (ee_get32(EE_MAGIC) != MAGIC) return 0;
    return ee_get32(EE_SEQ);
}

int8_t plat_seq_store(uint32_t v)
{
    if (!nv_ok()) return -1;
    nv_writes++;
    if (ee_get32(EE_MAGIC) != MAGIC) ee_put32(EE_MAGIC, MAGIC);
    ee_put32(EE_SEQ, v);
    return 0;
}

/* ------------------------------------------------ random */
uint8_t plat_random(uint8_t *out, uint8_t n)
{
    sha256_ctx s;
    uint8_t d[32], i, t[16];
    while (n) {
        uint8_t k = n > 16 ? 16 : n;
        ATOMIC_BLOCK(ATOMIC_RESTORESTATE) { for (i = 0; i < 16; i++) t[i] = pool[i]; }
        sha256_init(&s);
        sha256_update(&s, t, 16);
        sha256_update(&s, seed, 16);
        sha256_update(&s, (const uint8_t *)&rng_ctr, 4);
        sha256_byte(&s, TCNT1L);
        sha256_final(&s, d);
        rng_ctr++;
        memcpy(out, d, k);             /* first half out ...                   */
        memcpy(seed, d + 16, 16);      /* ... second half becomes the new seed */
        out += k;
        n = (uint8_t)(n - k);
    }
    wipe(d, 32);
    return wdt_samples >= 32;          /* enough watchdog jitter collected? */
}

/* ------------------------------------------------ ADC sensors */
static uint16_t adc_read(uint8_t admux)
{
    uint16_t to;
    uint8_t ms;
    /* Changing the reference (AVcc <-> internal 1.1 V) recharges the 100 nF
     * capacitor on the Uno's AREF pin, which takes milliseconds; the bandgap
     * channel also needs time to settle after it is selected. Wait 10 ms
     * whenever the input or the reference changes, feeding the watchdog. */
    if (ADMUX != admux || !(ADCSRA & (1 << ADEN))) {
        ADMUX = admux;
        ADCSRA = (1 << ADEN) | 7;      /* 16 MHz / 128 = 125 kHz ADC clock */
        for (ms = 0; ms < 10; ms++) {
            for (to = 0; to < 4000; to++) __asm__ volatile("nop");   /* ~1 ms */
            plat_alive();
        }
    }
    ADCSRA |= (1 << ADSC);
    for (to = 0; to < 60000 && (ADCSRA & (1 << ADSC)); to++) ;
    ADCSRA |= (1 << ADSC);             /* first result after a mux change is discarded */
    for (to = 0; to < 60000 && (ADCSRA & (1 << ADSC)); to++) ;
    return ADC;
}

int16_t plat_temp_c10(void)
{
    /* internal sensor, 1.1 V reference: T = (ADC - 324.31) / 1.22 (AVR122) */
    int32_t a = adc_read((1 << REFS1) | (1 << REFS0) | 8);
    if (a == 0) return PLAT_NO_SENSOR;   /* no ADC (e.g. the QEMU emulator) */
    return (int16_t)((a * 1000 - 324310L) / 122);
}

uint16_t plat_vcc_mv(void)
{
    /* measure the 1.1 V bandgap against AVcc: Vcc = 1.1 * 1023 / ADC */
    uint16_t a = adc_read((1 << REFS0) | 0x0E);
    return a ? (uint16_t)(1125300UL / a) : 0;
}

/* ------------------------------------------------ LED (pin 13 = PB5) */
static uint8_t led_state;               /* shadow copy: QEMU does not keep PORTB */
uint8_t plat_led_get(void) { return led_state; }
void plat_led_set(uint8_t on)
{
    led_state = on ? 1 : 0;
    if (on) PORTB |= (1 << PB5); else PORTB &= (uint8_t)~(1 << PB5);
}

/* ------------------------------------------------ init */
void plat_init(void)
{
    uint8_t i, d[32];
    sha256_ctx s;

    DDRB |= (1 << DDB5);

    UCSR0A = (1 << U2X0);
    UBRR0 = 16;                        /* 16 MHz / (8 * 17) = 117647 baud, 2.1% from 115200 */
    UCSR0B = (1 << RXEN0) | (1 << TXEN0) | (1 << RXCIE0);
    UCSR0C = (3 << UCSZ00);            /* 8N1 */

    TCCR1A = 0;
    TCCR1B = (1 << CS10);              /* no prescaler */
    TIMSK1 = (1 << TOIE1);

    /* random seed: mix the stored seed with fresh state, store a new one */
    eeprom_read_block(seed, EE_SEED, 16);
    sha256_init(&s);
    sha256_update(&s, seed, 16);
    for (i = 0; i < 4; i++) sha256_byte(&s, (uint8_t)plat_vcc_mv());   /* ADC noise */
    sha256_byte(&s, TCNT1L);
    sha256_final(&s, d);
    memcpy(seed, d, 16);
    if (nv_ok()) { nv_writes++; eeprom_update_block(d + 16, EE_SEED, 16); }
    wipe(d, 32);

    cli();
    wdt_reset();
    WDTCSR = (1 << WDCE) | (1 << WDE);
    WDTCSR = (1 << WDIE) | (1 << WDE) | (1 << WDP1);   /* 64 ms, interrupt then reset */
    sei();
#ifdef WDT_PROBE
    probe_on = 1;
#endif

    tx(0xC0);
}
