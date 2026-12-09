/* Main loop: bytes from the UART -> SLIP frames -> IPv4 -> UDP -> CoAP
 * (-> OSCORE / EDHOC) -> reply in the same buffer -> SLIP out. */
#include <stdint.h>
#include "config.h"
#include "net.h"
#include "plat.h"

static uint8_t pkt[PKT_MAX];

int main(void)
{
    plat_init();
    coap_init();
    for (;;) {
        int16_t c;
        uint16_t n;
        plat_alive();
        c = plat_getc();
        if (c < 0) continue;
        n = slip_rx((uint8_t)c, pkt, PKT_MAX);
        if (!n) continue;
        n = net_input(pkt, n);
        if (n) plat_send_frame(pkt, n);
    }
}
