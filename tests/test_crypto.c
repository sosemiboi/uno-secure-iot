/* Unit tests of the firmware's crypto, OSCORE and EDHOC code against the
 * official test vectors:
 *   FIPS 197 C.1 (AES-128), RFC 3610 #1-#6 (AES-CCM), FIPS 180 (SHA-256),
 *   RFC 4231 test 2 (HMAC), RFC 5869 test 1 (HKDF), RFC 8613 C.1/C.4/C.7/C.8
 *   (OSCORE), RFC 9529 Section 3 (P-256 and a whole EDHOC session). */
#include <string.h>
#include "plat_host.h"
#include "crypto.h"
#include "p256.h"
#include "oscore.h"
#include "edhoc.h"
#include "vectors/ccm.h"
#include "vectors/trace.h"

/* coap.c is not linked here: one context for the OSCORE tests */
static osc_ctx test_ctx;
osc_ctx *osc_lookup(const uint8_t *kid, uint8_t kid_len)
{
    if (test_ctx.in_use && kid_len == test_ctx.rid_len && !memcmp(kid, test_ctx.rid, kid_len)) return &test_ctx;
    return 0;
}

static int eqhex(const uint8_t *a, const char *h)
{
    uint8_t b[128];
    int n;
    unhex(h, b, &n);
    return !memcmp(a, b, n);
}

static void t_aes(void)
{
    uint8_t k[16], in[16], out[16], i;
    SECTION("AES-128  FIPS 197 Appendix C.1");
    for (i = 0; i < 16; i++) { k[i] = i; in[i] = (uint8_t)(i * 0x11); }
    aes128_encrypt(k, in, out);
    CHECK("encrypt 00112233.. under 00010203..", eqhex(out, "69c4e0d86a7b0430d8cdb78070b4c55a"));
}

static void t_ccm(void)
{
    uint8_t buf[48], tag[8], i;
    char name[64];
    SECTION("AES-CCM  RFC 3610 Packet Vectors #1-#6 (M=8, L=2)");
    for (i = 0; i < 6; i++) {
        const ccm_vec *v = &CCM_VEC[i];
        uint8_t mlen = (uint8_t)(v->len - v->hdr);
        memcpy(buf, v->in + v->hdr, mlen);
        ccm_encrypt(v->key, v->nonce, v->in, v->hdr, buf, mlen, tag);
        sprintf(name, "vector #%d encrypt + tag", i + 1);
        CHECK(name, !memcmp(buf, v->out + v->hdr, mlen) && !memcmp(tag, v->out + v->hdr + mlen, 8));
        sprintf(name, "vector #%d decrypt + verify", i + 1);
        CHECK(name, ccm_decrypt(v->key, v->nonce, v->in, v->hdr, buf, mlen, tag) == 0 &&
                    !memcmp(buf, v->in + v->hdr, mlen));
    }
    memcpy(buf, CCM_VEC[0].out + 8, 23);
    memcpy(tag, CCM_VEC[0].out + 31, 8);
    buf[3] ^= 1;
    CHECK("flipped ciphertext bit is rejected", ccm_decrypt(CCM_VEC[0].key, CCM_VEC[0].nonce, CCM_VEC[0].in, 8, buf, 23, tag) == -1);
    CHECK("rejected plaintext is wiped", buf[0] == 0 && buf[10] == 0);
}

static void t_sha(void)
{
    uint8_t d[32], m[200];
    hmac_ctx h;
    sha256_ctx s;
    int i;
    SECTION("SHA-256 / HMAC / HKDF");
    sha256((const uint8_t *)"abc", 3, d);
    CHECK("SHA-256(\"abc\")", eqhex(d, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    sha256((const uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, d);
    CHECK("SHA-256 two-block message", eqhex(d, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    sha256_init(&s);
    for (i = 0; i < 200; i++) { m[i] = (uint8_t)'a'; sha256_byte(&s, 'a'); }
    sha256_final(&s, d);
    { uint8_t d2[32]; sha256(m, 200, d2); CHECK("byte-wise == one-shot (200 bytes)", !memcmp(d, d2, 32)); }
    hmac_init(&h, (const uint8_t *)"Jefe", 4);
    hmac_update(&h, (const uint8_t *)"what do ya want for nothing?", 28);
    hmac_final(&h, d);
    CHECK("HMAC  RFC 4231 test case 2", eqhex(d, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    {
        uint8_t ikm[22], salt[13], prk[32];
        memset(ikm, 0x0b, 22);
        for (i = 0; i < 13; i++) salt[i] = (uint8_t)i;
        hkdf_extract(salt, 13, ikm, 22, prk);
        CHECK("HKDF-Extract  RFC 5869 test 1 PRK", eqhex(prk, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"));
        hkdf_expand_begin(&h, prk);
        for (i = 0; i < 10; i++) hmac_byte(&h, (uint8_t)(0xf0 + i));
        hkdf_expand_end(&h, d, 32);
        CHECK("HKDF-Expand   RFC 5869 test 1 OKM[0..31]", eqhex(d, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"));
    }
}

static void t_p256(void)
{
    uint8_t x[32], y[32];
    SECTION("P-256  RFC 9529 Section 3");
    CHECK("Y is a valid scalar", p256_scalar_ok(T_Y));
    memset(x, 0, 32);
    CHECK("0 is not a valid scalar", !p256_scalar_ok(x));
    p256_mul(x, T_Y, 0, 0, 0);
    CHECK("G_Y = Y * G", !memcmp(x, T_G_Y, 32));
    CHECK("decompress G_X", p256_decompress(y, T_G_X) == 0);
    p256_mul(x, T_Y, T_G_X, y, 0);
    CHECK("G_XY = Y * G_X (ECDH shared secret)", !memcmp(x, T_G_XY, 32));
    memset(x, 0xFF, 32);
    CHECK("x = 2^256-1 is rejected by decompress", p256_decompress(y, x) != 0);
}

static void t_oscore(void)
{
    uint8_t secret[16], salt[8] = {0x9e, 0x7c, 0xa9, 0x22, 0x23, 0x78, 0x63, 0x40}, sid = 0x01, i;
    uint8_t opt[6], opt_len, buf[64];
    uint16_t len;
    osc_req r;
    int n;

    SECTION("OSCORE  RFC 8613 Appendix C");
    for (i = 0; i < 16; i++) secret[i] = (uint8_t)(i + 1);
    memset(&test_ctx, 0, sizeof test_ctx);
    osc_derive(&test_ctx, secret, 16, salt, 8, &sid, 1, 0, 0);       /* C.1.2 server */
    CHECK("C.1.2 server Sender Key", eqhex(test_ctx.skey, "ffb14e093c94c9cac9471648b4f98710"));
    CHECK("C.1.2 server Recipient Key", eqhex(test_ctx.rkey, "f0910ed7295e6ad4b54fc793154302ff"));
    CHECK("C.1.2 Common IV", eqhex(test_ctx.civ, "4622d4dd6d944168eefb54987c"));

    test_ctx.rw_valid = 1;
    CHECK("C.4 OSCORE option 0x0914 parses", osc_parse_option((const uint8_t *)"\x09\x14", 2, &r) == 0 && r.seq == 20);
    unhex("612f1092f1776f1c1668b3825e", buf, &n);
    len = (uint16_t)n;
    CHECK("C.4 request decrypts", osc_unprotect(&r, buf, &len) == 0);
    CHECK("C.4 plaintext = GET Uri-Path \"tv1\"", len == 5 && eqhex(buf, "01b3747631"));

    unhex("45ff48656c6c6f20576f726c6421", buf, &n);
    len = (uint16_t)n;
    osc_protect_response(&r, buf, &len, opt, &opt_len);
    CHECK("C.7 response ciphertext (request's nonce)", len == 22 && opt_len == 0 &&
          eqhex(buf, "dbaad1e9a7e7b2a813d3c31524378303cdafae119106"));

    unhex("45ff48656c6c6f20576f726c6421", buf, &n);
    len = (uint16_t)n;
    r.own_piv = 1;
    test_ctx.ssn = 0;
    osc_protect_response(&r, buf, &len, opt, &opt_len);
    CHECK("C.8 response with own Partial IV: option 0x0100", opt_len == 2 && opt[0] == 1 && opt[1] == 0);
    CHECK("C.8 response ciphertext", eqhex(buf, "4d4c13669384b67354b2b6175ff4b8658c666a6cf88e"));

    osc_parse_option((const uint8_t *)"\x09\x14", 2, &r);
    unhex("612f1092f1776f1c1668b3825e", buf, &n);
    len = (uint16_t)n;
    CHECK("replayed C.4 request is rejected (4.01)", osc_unprotect(&r, buf, &len) == 0x81);
    osc_parse_option((const uint8_t *)"\x09\x15", 2, &r);
    unhex("612f1092f1776f1c1668b3825e", buf, &n);
    len = (uint16_t)n;
    CHECK("wrong Partial IV fails authentication (4.00)", osc_unprotect(&r, buf, &len) == 0x80);
    osc_parse_option((const uint8_t *)"\x09\x15", 2, &r);
    CHECK("...and does not move the replay window", test_ctx.rw_top == 20);
    CHECK("kid context flag is refused", osc_parse_option((const uint8_t *)"\x19\x14\x00", 3, &r) == -1);
    CHECK("request without kid is refused", osc_parse_option((const uint8_t *)"\x01\x14", 2, &r) == -1);

    /* B.1.2: after a reboot the window is invalid -> Echo challenge */
    test_ctx.rw_valid = 0;
    osc_parse_option((const uint8_t *)"\x09\x14", 2, &r);
    unhex("612f1092f1776f1c1668b3825e", buf, &n);
    len = (uint16_t)n;
    CHECK("after reboot: authentic request -> needs Echo", osc_unprotect(&r, buf, &len) == OSC_NEED_ECHO && r.own_piv && test_ctx.echo_set);
    osc_accept_echo(&r);
    CHECK("Echo accepted: window valid again", test_ctx.rw_valid && test_ctx.rw_top == 20 && !r.own_piv);
}

static void t_edhoc(void)
{
    uint8_t out[160], olen, m3[64], buf[64];
    osc_ctx ctx, want;
    int8_t rc;

    SECTION("EDHOC Responder  RFC 9529 Section 3 (method 3, suite 2)");
    host_inject = T_Y;                       /* the trace's ephemeral key */
    host_inject_len = 32;
    rc = (int8_t)edhoc_message_1(T_MESSAGE_1, sizeof T_MESSAGE_1, out, &olen);
    CHECK("message_1 accepted", rc == 0);
    CHECK("message_2 == trace, byte for byte", olen == sizeof T_MESSAGE_2 && !memcmp(out, T_MESSAGE_2, olen));
    CHECK("session waits for message_3 with C_R = 0x27", edhoc_pending((const uint8_t *)"\x27", 1));

    memcpy(m3, T_MESSAGE_3, sizeof T_MESSAGE_3);
    rc = edhoc_message_3(m3, sizeof T_MESSAGE_3, &ctx);
    CHECK("message_3 verified (MAC_3 / Initiator authenticated)", rc == 0);
    memset(&want, 0, sizeof want);
    osc_derive(&want, T_OSC_SECRET, 16, T_OSC_SALT, 8, (const uint8_t *)"\x37", 1, (const uint8_t *)"\x27", 1);
    CHECK("OSCORE keys == keys from trace Master Secret/Salt", !memcmp(ctx.skey, want.skey, 16) &&
          !memcmp(ctx.rkey, want.rkey, 16) && !memcmp(ctx.civ, want.civ, 13));
    CHECK("message_3 replay after success is refused", edhoc_message_3(m3, sizeof T_MESSAGE_3, &ctx) == -1);

    host_inject = T_Y; host_inject_len = 32;
    edhoc_message_1(T_MESSAGE_1, sizeof T_MESSAGE_1, out, &olen);
    memcpy(m3, T_MESSAGE_3, sizeof T_MESSAGE_3);
    m3[10] ^= 0x01;
    CHECK("tampered message_3 is refused", edhoc_message_3(m3, sizeof T_MESSAGE_3, &ctx) == -1);

    memcpy(buf, T_MESSAGE_1, sizeof T_MESSAGE_1);
    buf[3] = 0x03;                           /* selected suite 3 */
    CHECK("unsupported suite -> error message ERR_CODE 2, SUITES_R 2",
          edhoc_message_1(buf, sizeof T_MESSAGE_1, out, &olen) == 1 && olen == 2 && out[0] == 2 && out[1] == 2);
    memcpy(buf, T_MESSAGE_1, sizeof T_MESSAGE_1);
    buf[8] ^= 0x55;                          /* G_X no longer on the curve (most likely) */
    rc = (int8_t)edhoc_message_1(buf, sizeof T_MESSAGE_1, out, &olen);
    CHECK("G_X not on the curve -> error message", rc == 1 && out[0] == 1);
    CHECK("truncated message_1 -> error message", edhoc_message_1(T_MESSAGE_1, 10, out, &olen) == 1);
}

int main(void)
{
    t_aes();
    t_ccm();
    t_sha();
    t_p256();
    t_oscore();
    t_edhoc();
    return SUMMARY();
}
