#include <string.h>
#include "cbor.h"

uint8_t cbor_head(uint8_t *out, uint8_t major, uint16_t val)
{
    major <<= 5;
    if (val < 24) { out[0] = (uint8_t)(major | val); return 1; }
    if (val < 256) { out[0] = major | 24; out[1] = (uint8_t)val; return 2; }
    out[0] = major | 25; out[1] = (uint8_t)(val >> 8); out[2] = (uint8_t)val;
    return 3;
}

int8_t cbor_get_head(cbor_rd *r, uint8_t *major, uint16_t *val)
{
    uint8_t ib, ai;
    if (r->p >= r->end) return -1;
    ib = *r->p++;
    *major = ib >> 5;
    ai = ib & 31;
    if (ai < 24) { *val = ai; return 0; }
    if (ai == 24) {
        if (r->end - r->p < 1) return -1;
        *val = *r->p++;
        return 0;
    }
    if (ai == 25) {
        if (r->end - r->p < 2) return -1;
        *val = (uint16_t)((r->p[0] << 8) | r->p[1]);
        r->p += 2;
        return 0;
    }
    return -1;                     /* 32/64-bit values, indefinite length: unsupported */
}

int8_t cbor_get_int(cbor_rd *r, int16_t *v)
{
    uint8_t m;
    uint16_t x;
    if (cbor_get_head(r, &m, &x) || x > 0x7FFF) return -1;
    if (m == CB_UINT) { *v = (int16_t)x; return 0; }
    if (m == CB_NINT) { *v = (int16_t)(-1 - (int16_t)x); return 0; }
    return -1;
}

int8_t cbor_get_bstr(cbor_rd *r, const uint8_t **ptr, uint16_t *len)
{
    uint8_t m;
    uint16_t x;
    if (cbor_get_head(r, &m, &x) || m != CB_BSTR) return -1;
    if ((uint16_t)(r->end - r->p) < x) return -1;
    *ptr = r->p;
    *len = x;
    r->p += x;
    return 0;
}

static int8_t skip_n(cbor_rd *r, uint16_t n, uint8_t depth);

static int8_t skip_one(cbor_rd *r, uint8_t depth)
{
    uint8_t m;
    uint16_t x;
    if (depth > 4 || cbor_get_head(r, &m, &x)) return -1;
    switch (m) {
    case CB_UINT: case CB_NINT: case CB_SIMPLE:
        return 0;
    case CB_BSTR: case CB_TSTR:
        if ((uint16_t)(r->end - r->p) < x) return -1;
        r->p += x;
        return 0;
    case CB_ARRAY:
        return skip_n(r, x, depth + 1);
    case CB_MAP:
        if (x > 0x7FFF) return -1;
        return skip_n(r, (uint16_t)(2 * x), depth + 1);
    default:                       /* tags */
        return skip_one(r, depth + 1);
    }
}

static int8_t skip_n(cbor_rd *r, uint16_t n, uint8_t depth)
{
    while (n--) if (skip_one(r, depth)) return -1;
    return 0;
}

int8_t cbor_skip(cbor_rd *r) { return skip_one(r, 0); }

int8_t cbor_get_id(cbor_rd *r, uint8_t *id, uint8_t *len, uint8_t max)
{
    uint8_t b;
    const uint8_t *p;
    uint16_t n;
    if (r->p >= r->end) return -1;
    b = *r->p;
    if (b <= 0x17 || (b >= 0x20 && b <= 0x37)) {   /* one-byte int -24..23 */
        if (max < 1) return -1;
        id[0] = b;
        *len = 1;
        r->p++;
        return 0;
    }
    if (cbor_get_bstr(r, &p, &n) || n > max) return -1;
    memcpy(id, p, n);
    *len = (uint8_t)n;
    return 0;
}

uint8_t cbor_put_id(uint8_t *out, const uint8_t *id, uint8_t len)
{
    uint8_t h;
    if (len == 1 && (id[0] <= 0x17 || (id[0] >= 0x20 && id[0] <= 0x37))) {
        out[0] = id[0];
        return 1;
    }
    h = cbor_head(out, CB_BSTR, len);
    memcpy(out + h, id, len);
    return (uint8_t)(h + len);
}
