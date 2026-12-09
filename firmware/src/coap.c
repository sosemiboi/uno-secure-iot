/* CoAP server (RFC 7252) with OSCORE (RFC 8613), EDHOC over CoAP
 * (RFC 9528 Appendix A) and the combined EDHOC + OSCORE request
 * (RFC 9668), plus the device's resources.
 *
 *   /temp  /vcc  /led   protected: only reachable through OSCORE
 *   /info  /stats       public
 *   /.well-known/core   public resource list
 *   /.well-known/edhoc  EDHOC message_1 -> message_2
 */
#include <string.h>
#include "net.h"
#include "oscore.h"
#include "edhoc.h"
#include "keys.h"
#include "cbor.h"
#include "crypto.h"
#include "pgm.h"
#include "plat.h"

#define CON 0
#define NON 1
#define ACK 2
#define RST 3

#define OPT_URI_PATH  11
#define OPT_CF        12
#define OPT_OSCORE     9
#define OPT_EDHOC     21
#define OPT_ECHO     252

#define C_CHANGED   0x44   /* 2.04 */
#define C_CONTENT   0x45   /* 2.05 */
#define C_BAD_REQ   0x80   /* 4.00 */
#define C_UNAUTH    0x81   /* 4.01 */
#define C_BAD_OPT   0x82   /* 4.02 */
#define C_NOT_FOUND 0x84   /* 4.04 */
#define C_NOT_ALLOW 0x85   /* 4.05 */
#define C_SERVER    0xA0   /* 5.00 */

#define CF_NONE 0xFF

static osc_ctx ctx_psk, ctx_edhoc;
static uint8_t scratch[SCRATCH_MAX];
static uint16_t next_mid, last_mid;
static uint8_t have_last;

typedef struct {
    uint8_t code;
    char path[24];
    uint8_t path_len, path_bad;
    const uint8_t *osc; uint8_t osc_len, has_osc, has_edhoc;
    const uint8_t *echo; uint8_t echo_len;
    uint8_t *pl; uint16_t pl_len;
} req_t;

static uint16_t get16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }

osc_ctx *osc_lookup(const uint8_t *kid, uint8_t kid_len)
{
    if (ctx_psk.in_use && kid_len == ctx_psk.rid_len && !memcmp(kid, ctx_psk.rid, kid_len)) return &ctx_psk;
    if (ctx_edhoc.in_use && kid_len == ctx_edhoc.rid_len && !memcmp(kid, ctx_edhoc.rid, kid_len)) return &ctx_edhoc;
    return 0;
}

void coap_init(void)
{
    uint8_t secret[16], salt[8], sid[OSC_ID_MAX] = {0}, rid[OSC_ID_MAX] = {0};
    MEMCPY_F(secret, OSC_PSK_SECRET, 16);
    MEMCPY_F(salt, OSC_PSK_SALT, OSC_PSK_SALT_LEN);
    MEMCPY_F(sid, OSC_PSK_SID, OSC_PSK_SID_LEN);
    MEMCPY_F(rid, OSC_PSK_RID, OSC_PSK_RID_LEN);
    osc_derive(&ctx_psk, secret, 16, salt, OSC_PSK_SALT_LEN, sid, OSC_PSK_SID_LEN, rid, OSC_PSK_RID_LEN);
    wipe(secret, 16);
    ctx_psk.persist = 1;
    ctx_psk.ssn = ctx_psk.ssn_reserved = plat_seq_load();
    ctx_psk.rw_valid = 0;          /* after any boot: replay window needs Echo (B.1.2) */
    plat_random((uint8_t *)&next_mid, 2);
}

/* ------------------------------------------------------------ options */
static int8_t parse_opts(uint8_t *p, const uint8_t *end, req_t *q)
{
    uint16_t num = 0;
    while (p < end && *p != 0xFF) {
        uint16_t d = *p >> 4, l = *p & 15;
        p++;
        /* extended delta / length: 13 -> +1 byte (13..268), 14 -> +2 bytes
         * (269..65535; larger values do not fit 16 bits and are invalid) */
        if (d == 13) { if (p >= end) return -1; d = (uint16_t)(13 + *p++); }
        else if (d == 14) { if (end - p < 2 || get16(p) > 0xFFFF - 269) return -1; d = (uint16_t)(269 + get16(p)); p += 2; }
        else if (d == 15) return -1;
        if (l == 13) { if (p >= end) return -1; l = (uint16_t)(13 + *p++); }
        else if (l == 14) { if (end - p < 2 || get16(p) > 0xFFFF - 269) return -1; l = (uint16_t)(269 + get16(p)); p += 2; }
        else if (l == 15) return -1;
        if ((uint16_t)(end - p) < l) return -1;
        if (d > (uint16_t)(0xFFFF - num)) return -1;   /* option number above 65535 */
        num = (uint16_t)(num + d);
        switch (num) {
        case OPT_URI_PATH:
            if ((uint16_t)(q->path_len + l + 1) >= (uint16_t)sizeof q->path ||
                memchr(p, '/', l) || memchr(p, 0, l)) { q->path_bad = 1; break; }
            if (q->path_len) q->path[q->path_len++] = '/';
            memcpy(q->path + q->path_len, p, l);
            q->path_len = (uint8_t)(q->path_len + l);
            q->path[q->path_len] = 0;
            break;
        case OPT_OSCORE:                           /* RFC 8613 2: 0..255 bytes */
            if (l > 255) return -1;
            q->osc = p; q->osc_len = (uint8_t)l; q->has_osc = 1;
            break;
        case OPT_EDHOC:  q->has_edhoc = 1; break;
        case OPT_ECHO:                             /* RFC 9175 2.2.1: 1..40 bytes */
            if (l < 1 || l > 40) return -1;
            q->echo = p; q->echo_len = (uint8_t)l;
            break;
        case 3: case 7: case 12: case 14: case 15: case 17: case 35: case 39: case 60:
            break;                                 /* known, nothing to do */
        default:
            if (num & 1) return -2;                /* unknown critical option */
        }
        p += l;
    }
    if (p < end) {                                 /* payload marker */
        p++;
        if (p == end) return -1;                   /* marker with no payload is an error */
    }
    q->pl = p;
    q->pl_len = (uint16_t)(end - p);
    return 0;
}

static uint8_t put_opt(uint8_t *o, uint16_t *last, uint16_t num, const uint8_t *v, uint8_t l)
{
    uint16_t d = (uint16_t)(num - *last);
    uint8_t n = 1;
    *last = num;
    if (d < 13) o[0] = (uint8_t)(d << 4);
    else if (d < 269) { o[0] = 13 << 4; o[n++] = (uint8_t)(d - 13); }
    else { o[0] = 14 << 4; o[n++] = (uint8_t)((d - 269) >> 8); o[n++] = (uint8_t)(d - 269); }
    o[0] |= l;                                     /* our option values are < 13 bytes */
    memcpy(o + n, v, l);
    return (uint8_t)(n + l);
}

/* Time spent on the pending session's message_1, in ms. last_edhoc_ms in
 * /stats is set only when message_3 completes, so rejected or abandoned
 * attempts never overwrite the last real handshake time. */
static uint32_t m1_ms;

/* ------------------------------------------------------------ resources */
/* Text writers for the scratch buffer. Each appends at o[n] and returns the
 * new length; nothing is ever written at or beyond SCRATCH_MAX. */
static uint8_t put_c(char *o, uint8_t n, char c)
{
    if (n < SCRATCH_MAX) o[n++] = c;
    return n;
}

static uint8_t put_u(char *o, uint8_t n, uint32_t v)
{
    char t[10];
    uint8_t k = 0;
    do { t[k++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (k) n = put_c(o, n, t[--k]);
    return n;
}

/* s is a string in flash (FSTR) */
static uint8_t put_s(char *o, uint8_t n, const char *s)
{
    char c;
    while ((c = (char)RD8(s)) != 0) { n = put_c(o, n, c); s++; }
    return n;
}

static uint8_t is(const req_t *q, const char *s) { return !q->path_bad && !STRCMP_F(q->path, s); }

/* Fills scratch with the payload; returns the response code. */
static uint8_t handle(const req_t *q, uint8_t secure, uint8_t *len, uint8_t *cf)
{
    char *o = (char *)scratch;
    uint8_t n = 0;
    *cf = 0;                                       /* text/plain */
    *len = 0;

    if (is(q, FSTR("temp")) || is(q, FSTR("vcc")) || is(q, FSTR("led"))) {
        if (!secure) { *cf = CF_NONE; return C_UNAUTH; }   /* protected resources */
        if (is(q, FSTR("led")) && q->code == 3) {                 /* PUT /led "0"/"1" */
            if (q->pl_len != 1 || (q->pl[0] != '0' && q->pl[0] != '1')) { *cf = CF_NONE; return C_BAD_REQ; }
            plat_led_set(q->pl[0] == '1');
            *cf = CF_NONE;
            return C_CHANGED;
        }
        if (q->code != 1) { *cf = CF_NONE; return C_NOT_ALLOW; }
        if (is(q, FSTR("temp"))) {
            int16_t t = plat_temp_c10();
            if (t == PLAT_NO_SENSOR) { n = put_s(o, 0, FSTR("n/a")); goto done; }
            if (t < 0) { n = put_c(o, n, '-'); t = (int16_t)-t; }
            n = put_u(o, n, (uint16_t)t / 10);
            n = put_c(o, n, '.');
            n = put_u(o, n, (uint16_t)t % 10);
        } else if (is(q, FSTR("vcc"))) {
            uint16_t v = plat_vcc_mv();
            n = v ? put_u(o, 0, v) : put_s(o, 0, FSTR("n/a"));
        } else {
            n = put_c(o, 0, plat_led_get() ? '1' : '0');
        }
    } else if (is(q, FSTR("info"))) {
        if (q->code != 1) { *cf = CF_NONE; return C_NOT_ALLOW; }
        n = put_s(o, 0, FSTR("uno-secure-iot " FW_VERSION " ATmega328P 2KB"));
    } else if (is(q, FSTR("stats"))) {
        if (q->code != 1) { *cf = CF_NONE; return C_NOT_ALLOW; }
        n = put_s(o, 0, FSTR("rx="));        n = put_u(o, n, g_stats.rx);
        n = put_s(o, n, FSTR(" bad="));      n = put_u(o, n, g_stats.bad);
        n = put_s(o, n, FSTR(" osc="));      n = put_u(o, n, g_stats.osc_ok);
        n = put_c(o, n, '/');                n = put_u(o, n, g_stats.osc_fail);
        n = put_s(o, n, FSTR(" edhoc="));    n = put_u(o, n, g_stats.edhoc_ok);
        n = put_c(o, n, '/');                n = put_u(o, n, g_stats.edhoc_fail);
        n = put_s(o, n, FSTR(" ms="));       n = put_u(o, n, g_stats.last_edhoc_ms);
        n = put_s(o, n, FSTR(" stack="));    n = put_u(o, n, plat_stack_peak());
        n = put_s(o, n, FSTR(" static="));   n = put_u(o, n, plat_static_ram());
#ifdef WDT_PROBE
        n = put_s(o, n, FSTR(" gap="));      n = put_u(o, n, plat_max_gap());
#endif
    } else if (is(q, FSTR(".well-known/core"))) {
        if (q->code != 1) { *cf = CF_NONE; return C_NOT_ALLOW; }
        n = put_s(o, 0, FSTR("</temp>,</vcc>,</led>,</info>,</stats>,</.well-known/edhoc>"));
        *cf = 40;                                  /* application/link-format */
    } else {
        *cf = CF_NONE;
        return C_NOT_FOUND;
    }
done:
    *len = n;
    return C_CONTENT;
}

/* ------------------------------------------------------------ responses */
static void send_empty_ack(uint16_t mid)
{
    const uint8_t a[4] = {0x60, 0x00, (uint8_t)(mid >> 8), (uint8_t)mid};
    net_send_early(a, 4);
}

/* Header + token at msg. type: ACK when piggy-backed, CON for a separate
 * response after an early empty ACK, NON for NON requests. */
static uint8_t put_header(uint8_t *msg, uint8_t rtype, uint8_t code, uint16_t mid,
                          const uint8_t *tok, uint8_t tkl)
{
    if (rtype != ACK) mid = next_mid++;
    msg[0] = (uint8_t)(0x40 | (rtype << 4) | tkl);
    msg[1] = code;
    msg[2] = (uint8_t)(mid >> 8);
    msg[3] = (uint8_t)mid;
    memcpy(msg + 4, tok, tkl);
    return (uint8_t)(4 + tkl);
}

uint16_t coap_input(uint8_t *msg, uint16_t len, uint16_t cap)
{
    uint8_t type, tkl, code, tok[8], rtype, rcode, cf, plen = 0, early = 0;
    uint16_t mid, n, lastopt = 0;
    int8_t e;
    req_t q;

    if (len < 4) return 0;
    type = (msg[0] >> 4) & 3;
    tkl = msg[0] & 15;
    code = msg[1];
    mid = get16(msg + 2);
    if ((msg[0] >> 6) != 1 || tkl > 8 || len < 4u + tkl) return 0;
    g_stats.coap++;

    if (code == 0) {                               /* empty message: CoAP ping -> RST */
        if (type != CON) return 0;
        msg[0] = 0x70; msg[1] = 0;
        return 4;
    }
    if (code >= 0x20 || type == ACK || type == RST) return 0;   /* not a request */
    if (type == CON && have_last && mid == last_mid) {          /* duplicate */
        send_empty_ack(mid);
        return 0;
    }
    last_mid = mid;
    have_last = (type == CON);
    memcpy(tok, msg + 4, tkl);
    rtype = type == CON ? ACK : NON;

    memset(&q, 0, sizeof q);
    q.code = code;
    e = parse_opts(msg + 4 + tkl, msg + len, &q);
    if (e) {
        n = put_header(msg, rtype, e == -2 ? C_BAD_OPT : C_BAD_REQ, mid, tok, tkl);
        return n;
    }

    if (q.has_osc) {
        /* ------------------------------------------------ OSCORE request */
        osc_req r;
        req_t in;
        uint8_t *pl = q.pl, opt[6], opt_len, *pt, rc;
        uint16_t pl_len = q.pl_len, pt_len;

        if (osc_parse_option(q.osc, q.osc_len, &r)) {
            g_stats.osc_fail++;
            return put_header(msg, rtype, C_BAD_OPT, mid, tok, tkl);
        }
        if (q.has_edhoc) {                         /* RFC 9668: message_3 || OSCORE payload */
            cbor_rd cr;
            uint16_t m3len;
            uint32_t t0;
            cr.p = pl; cr.end = pl + pl_len;
            if (cbor_skip(&cr) || !edhoc_pending(r.kid, r.kid_len)) {
                g_stats.edhoc_fail++;
                return put_header(msg, rtype, C_BAD_REQ, mid, tok, tkl);
            }
            m3len = (uint16_t)(cr.p - pl);
            if (type == CON) { send_empty_ack(mid); early = 1; rtype = CON; }
            t0 = plat_millis();
            if (edhoc_message_3(pl, m3len, &ctx_edhoc)) {
                g_stats.edhoc_fail++;
                return put_header(msg, rtype, C_BAD_REQ, mid, tok, tkl);
            }
            /* only a completed handshake updates the figure */
            g_stats.last_edhoc_ms = m1_ms + (plat_millis() - t0);
            g_stats.edhoc_ok++;
            pl += m3len;
            pl_len = (uint16_t)(pl_len - m3len);
        }

        rc = osc_unprotect(&r, pl, &pl_len);
        if (rc >= 0x80) {
            g_stats.osc_fail++;
            return put_header(msg, rtype, rc, mid, tok, tkl);
        }
        g_stats.osc_ok++;

        /* inner request: code | options | 0xFF payload */
        memset(&in, 0, sizeof in);
        in.code = pl_len ? pl[0] : 0;               /* unprotect guarantees >= 1 byte */
        if (pl_len < 1 || parse_opts(pl + 1, pl + pl_len, &in)) {
            in.path_bad = 1;
            in.code = 1;
        }
        if (rc == OSC_NEED_ECHO) {
            if (in.echo && in.echo_len == 8 && !ct_diff(in.echo, r.ctx->echo, 8)) osc_accept_echo(&r);
        }

        if (r.own_piv) {                           /* still unverified freshness: 4.01 + Echo */
            rcode = C_UNAUTH;
            cf = CF_NONE;
            plen = 0;
        } else {
            rcode = handle(&in, 1, &plen, &cf);
        }

        /* Build the plaintext at a safe offset, encrypt, then slide it into place. */
        n = (uint16_t)(4 + tkl + 1 + 6 + 1);        /* header, token, OSCORE option (max), 0xFF */
        if ((uint16_t)(n + 1 + 3 + 10 + plen + 8) > cap) return put_header(msg, rtype, C_SERVER, mid, tok, tkl);
        pt = msg + n;
        pt_len = 0;
        pt[pt_len++] = rcode;
        lastopt = 0;
        if (cf != CF_NONE) pt_len += put_opt(pt + pt_len, &lastopt, OPT_CF, &cf, cf ? 1 : 0);
        if (r.own_piv) pt_len += put_opt(pt + pt_len, &lastopt, OPT_ECHO, r.ctx->echo, 8);
        if (plen) { pt[pt_len++] = 0xFF; memcpy(pt + pt_len, scratch, plen); pt_len += plen; }

        if (osc_protect_response(&r, pt, &pt_len, opt, &opt_len))
            return put_header(msg, rtype, C_SERVER, mid, tok, tkl);

        n = put_header(msg, rtype, C_CHANGED, mid, tok, tkl);   /* outer code 2.04 */
        lastopt = 0;
        n += put_opt(msg + n, &lastopt, OPT_OSCORE, opt, opt_len);
        msg[n++] = 0xFF;
        memmove(msg + n, pt, pt_len);
        (void)early;
        return (uint16_t)(n + pt_len);
    }

    /* ---------------------------------------------------- plain request */
    if (is(&q, FSTR(".well-known/edhoc"))) {
        uint32_t t0;
        if (q.code != 2) return put_header(msg, rtype, C_NOT_ALLOW, mid, tok, tkl);
        if (q.pl_len < 2 || q.pl[0] != 0xF5)        /* A.2: message_1 is prefixed with CBOR true */
            return put_header(msg, rtype, C_BAD_REQ, mid, tok, tkl);
        if (type == CON) { send_empty_ack(mid); early = 1; rtype = CON; }
        t0 = plat_millis();
        if (edhoc_message_1(q.pl + 1, (uint16_t)(q.pl_len - 1), scratch, &plen)) {
            g_stats.edhoc_fail++;
            rcode = C_BAD_REQ;
        } else {
            rcode = C_CHANGED;
            m1_ms = plat_millis() - t0;       /* added to message_3's time on success */
        }
        cf = CF_NONE;
    } else {
        rcode = handle(&q, 0, &plen, &cf);
    }

    n = put_header(msg, rtype, rcode, mid, tok, tkl);
    if (cf != CF_NONE) n += put_opt(msg + n, &lastopt, OPT_CF, &cf, cf ? 1 : 0);
    if (plen) {
        if ((uint16_t)(n + 1 + plen) > cap) return put_header(msg, rtype, C_SERVER, mid, tok, tkl);
        msg[n++] = 0xFF;
        memcpy(msg + n, scratch, plen);
        n += plen;
    }
    (void)early;
    return n;
}
