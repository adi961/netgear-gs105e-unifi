// UniFi's "Loop Protection". The chip has a loop detection of its own (Realtek calls it RLDP), but on the real switch it saw
// nothing with a cable from one port to another. So this processor looks: a packet of its own leaves every protected port
// each second, and if it comes in again, there is a loop between the two. Such a port is switched off, and stays off until
// somebody switches it on again in UniFi, as UniFi says there, or until a restart.
// The first broadcast in a loop never ends, and with its copies the wire is so full that hardly anything else gets
// through. When a port brings in so many, all protected ones are kept from the others for a moment, as it can run in both
// directions. That ends it, and our packets arrive.
#include <string.h>
#include "hw.h"
#include "inform.h"
#include "loops.h"
#include "net.h"
#include "network.h"
#include "stp.h"
#include "switch.h"

#ifndef STORM                      // tests/unifi.py cannot send that many
#define STORM 10000                // broadcasts a second
#endif
#define QUIET 3                    // seconds
#define AGAIN 60                   // a storm that ends when the port is quiet, and is back so soon after it: a loop, too
#define STP_FIRST 5                // so long a loop is spanning tree's to end, where it is on
#define UPLINK 40                  // while it lasts, and until the next inform after it, the controller seems to be behind any port
#define LET_BE 60                  // one that does not end comes from somebody who sends that much: no loop

__xdata uint8_t loops_off, loops_quiet;
static __xdata uint8_t watched, uplink, suspects;      // `uplink` counts from 1; 0 while it is not known
static __xdata uint32_t first_back, last_back;           // when our packets came in again, at ports with spanning tree
static __xdata uint32_t next, quiet_until, suspect_until, let_be_until, uplink_from;
static __xdata uint32_t heard[PORTS];          // broadcasts
static __xdata bool fresh;                     // `heard` is older than a second
static __xdata uint8_t secret[4];              // so nobody else can make up such a packet

// An address that switches pass on, except those that know what it is for, and nobody uses it. With another switch of this
// kind in between, which keeps the packet, only the storm tells.
static const __code uint8_t head[] = {
    0x01, 0x80, 0xC2, 0, 0, 0x22, 0, 0, 0, 0, 0, 0,
    0x88, 0x99, 0x04, 0x00, 0x00, 0xA0, 0, 0,          // the chip's tag, as for LLDP: out of one port, which comes last
    LOOPS_TYPE >> 8, LOOPS_TYPE & 255,
};

void loops_watch(uint8_t ports) __banked
{
    loops_off &= ports;
    if (ports == watched) return;
    watched = ports;
    fresh = true;
    memcpy(secret, entropy, 4);
    reg_write(0x0822, ports ? 0x0080 : 0);     // our packets go to this processor and no further
    next = uptime + 2;
}

static void quiet(uint8_t ports) __reentrant
{
    if (ports == loops_quiet) return;
    loops_quiet = ports;
    network_paths();
}

// There is a loop through these ports: one of them is enough, and the other one still leads everywhere. A loop at the
// way to the controller alone is somewhere else in the network.
static void found(uint8_t ports) __reentrant
{
    uint8_t p;
    ports &= watched & ~loops_off;
    if (uplink) ports &= ~(1 << (uplink - 1));
    else if (!(ports & (ports - 1))) return;
    for (p = PORTS; p--;)
        if (ports >> p & 1) {
            loops_off |= 1 << p;
            put_text("loop: port off ");
            put_hex(p + 1);
            put_char('\n');
            network_ports();
            quiet(0);
            return;
        }
}

static void ask(uint8_t port) __reentrant
{
    __xdata uint8_t *f = tx_frame;
    memcpy(f, head, sizeof head);
    memcpy(f + 6, my_mac, 6);
    f[19] = 1 << port;
    memcpy(f + 22, secret, 4);
    f[26] = port;
    frame_send_far(27);
}

void loops_in(void) __banked __reentrant
{
    uint8_t from = rx_frame[18];
    if (memcmp(rx_frame + 7, my_mac + 1, 5) || memcmp(rx_frame + 14, secret, 4) || rx_port >= PORTS || from >= PORTS) return;
    if (loops_off & (1 << rx_port | 1 << from)) return;        // sent before that one was switched off
    if (STP_STATE(rx_port) != FORWARDING || STP_STATE(from) != FORWARDING) return;     // spanning tree keeps it open
    if (stp_ports >> rx_port & stp_ports >> from & 1) {        // it speaks every 2 seconds only, and is about to close one of them
        if (uptime - last_back > 2) first_back = uptime;
        last_back = uptime;
        if (uptime - first_back < STP_FIRST) return;
    }
    found(1 << rx_port | 1 << from);
}

void loops_poll(void) __banked
{
    uint8_t p, stormy = 0;
    if (uptime >= uplink_from) uplink = inform_uplink;
    if (!watched && !loops_quiet || uptime < next) return;
    next = uptime + 1;
    for (p = 0; p < PORTS; p++) {
        uint32_t n = port_count(p, MIB_IN_BROADCAST);
        if (n - heard[p] > STORM && !fresh) stormy |= 1 << p;
        heard[p] = n;
    }
    fresh = false;
    stormy &= watched & ~loops_off;
    if (!loops_quiet) {
        if (stormy && uptime >= let_be_until) {
            put_text("loop: storm at ports ");
            put_hex(stormy);
            put_char('\n');
            if (uptime >= suspect_until) suspects = 0;
            suspects |= stormy;
            quiet(watched & ~loops_off);
            quiet_until = uptime + QUIET;
            uplink_from = uptime + UPLINK;
        }
    } else if (uptime >= quiet_until) {
        if (stormy & loops_quiet) let_be_until = uptime + LET_BE;
        else if (uptime < suspect_until) found(suspects);
        else suspect_until = uptime + AGAIN;
        quiet(0);
    }
    for (p = 0; p < PORTS; p++)
        if (watched & ~loops_off & 1 << p && reg_read(0x1352 + p) & 0x10) ask(p);
}

void loops_forgive(uint8_t port) __banked
{
    if (port >= PORTS) return;
    loops_off &= ~(1 << port);
    network_ports();
    next = uptime + 2;
}
