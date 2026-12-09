#ifndef PLAT_HOST_H
#define PLAT_HOST_H
#include <stdint.h>
#include <stdio.h>

extern const uint8_t *host_inject;
extern uint8_t host_inject_len;
extern uint32_t host_seq_stored, host_seq_writes, host_ms;
extern uint8_t host_frame[256];
extern uint16_t host_frame_len, host_frames;

/* tiny test framework */
static int t_pass __attribute__((unused)), t_fail __attribute__((unused));
#define CHECK(name, cond) do { if (cond) { t_pass++; printf("  PASS  %s\n", name); } \
                               else { t_fail++; printf("  FAIL  %s   (%s:%d)\n", name, __FILE__, __LINE__); } } while (0)
#define SECTION(s) printf("\n[%s]\n", s)
#define SUMMARY() (printf("\n%d passed, %d failed\n", t_pass, t_fail), t_fail ? 1 : 0)

static inline void unhex(const char *h, uint8_t *out, int *n)
{
    int k = 0;
    while (h[0] && h[1]) {
        unsigned v;
        if (h[0] == ' ') { h++; continue; }
        sscanf(h, "%2x", &v);
        out[k++] = (uint8_t)v;
        h += 2;
    }
    if (n) *n = k;
}
#endif
