#include "guard.h"
#include "http.h"
#include <string.h>
#include "hw.h"
#include "inform.h"
#include "lag.h"
#include "loops.h"
#include "net.h"
#include "settings.h"
#include "switch.h"
#include "tls.h"

// The bootloader's timer interrupt calls 0x100B, where Netgear's firmware has its own, unless a flag of the bootloader is
// set. That can happen between its jump to 0x1000 and our switching the interrupts off, and after our jump back to it.
void bootloader_tick(void) __interrupt(1) __naked
{
    __asm
        ret
    __endasm;
}

// Is there memory as far as this firmware's data goes (the Makefile's --xram-size), and is each byte its own? Netgear's
// firmware uses it up to 0x7FC1; what is behind that, nobody has tried on a real switch.
#define MEMORY_TOP 0x7FBF
static bool memory(void)
{
    static const __code uint16_t at[] = {MEMORY_TOP, MEMORY_TOP - 0x4000, MEMORY_TOP - 0x2000, MEMORY_TOP - 0x6000, MEMORY_TOP - 0x7000, MEMORY_TOP - 0x7800};
    __idata uint8_t *old = (__idata uint8_t *)0xF0;      // where the stack does not get to
    uint8_t i;
    bool ok = true;
    for (i = 0; i < sizeof at / sizeof *at; i++) old[i] = *(__xdata uint8_t *)at[i];
    for (i = 0; i < sizeof at / sizeof *at; i++) *(__xdata uint8_t *)at[i] = 0xA5 ^ i;
    for (i = 0; i < sizeof at / sizeof *at; i++)
        if (*(__xdata uint8_t *)at[i] != (0xA5 ^ i)) ok = false;
    for (i = 0; i < sizeof at / sizeof *at; i++) *(__xdata uint8_t *)at[i] = old[i];
    return ok;
}

void main(void)
{
    uint8_t i;
    bool known;
    time_start();
    guard_start();                           // first: whatever goes wrong after this is counted
    put_text("\n\ngs105e-unifi " VERSION "\n");
    if (!memory()) {
        put_text("the memory is not what this firmware needs: back to the bootloader\n");
        restart_to_bootloader();
    }
    known = switch_start();
    flash_read(FLASH_MAC, my_mac, 6);
    put_text("mac ");
    for (i = 0; i < 6; i++) put_hex(my_mac[i]);
    put_char('\n');
    if (!known) {
        put_text("not an RTL8367N: back to the bootloader\n");
        restart_to_bootloader();
    }
    settings_load();
    memset(everyone, 255, 6);
    network_start();
    network_apply(&settings.network);
    net_start();
#ifdef WEB
    http_start();
#endif
    for (;;) {
        time_poll();
        net_poll();
#ifdef WEB
        http_poll();
#endif
        tls_poll();
        inform_poll();
        button_poll();
        guard_poll();
        loops_poll();
        lag_poll();
    }
}
