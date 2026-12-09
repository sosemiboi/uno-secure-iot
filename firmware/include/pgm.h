/* Constants in flash (AVR) or ordinary memory (PC unit tests).
 * On the AVR, flash and RAM are separate address spaces, so data placed
 * in flash with FLASH must be read with the RD* macros. */
#ifndef PGM_H
#define PGM_H

#include <stdint.h>
#include <string.h>

#ifdef __AVR__
#include <avr/pgmspace.h>
#define FLASH            PROGMEM
#define RD8(p)           pgm_read_byte(p)
#define RD16(p)          pgm_read_word(p)
#define RD32(p)          pgm_read_dword(p)
#define MEMCPY_F(d, s, n) memcpy_P((d), (s), (n))
#define FSTR(s)          PSTR(s)
#define STRCMP_F(a, b)   strcmp_P((a), (b))
#else
#define FLASH
#define RD8(p)           (*(const uint8_t *)(p))
#define RD16(p)          (*(const uint16_t *)(p))
#define RD32(p)          (*(const uint32_t *)(p))
#define MEMCPY_F(d, s, n) memcpy((d), (s), (n))
#define FSTR(s)          (s)
#define STRCMP_F(a, b)   strcmp((a), (b))
#endif

#endif
