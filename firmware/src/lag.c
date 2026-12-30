// Link aggregation of some of the ports, with LACP (IEEE 802.1AX), which UniFi's switches expect. A member carries
// traffic once the other side agrees that it is one; until then it is blocked, or two cables would be a loop. If there is
// nobody who speaks LACP at any member, one of them works like any other port, so a single cable is never cut off.
// The chip cannot bundle port 5 with others. As a member it stands by, which LACP provides for: the other side hears that it
// is not in sync and does not use it, until no other member has a partner.
#include <string.h>
#include "hw.h"
#include "lag.h"
#include "net.h"
#include "network.h"
#include "switch.h"

#define INFO 15                    // system priority and address, key, port priority and number, state
#define KEY 8
#define SAME 10                    // system and key: what the members have in common
#define STATE 14
enum { ACTIVE = 1, SHORT = 2, AGGREGATABLE = 4, IN_SYNC = 8, CARRIES = 0x30, DEFAULTED = 0x40, EXPIRED = 0x80 };
#define LIFETIME 90                // seconds: we ask for a packet every 30
#define ALONE_AFTER 6              // seconds of silence at all members until one of them is used without LACP

__xdata uint8_t lag_members, lag_active, lag_blocked;

typedef struct {
    uint8_t partner[INFO];
    uint8_t state;                 // ours, as last sent
    uint32_t until, next;          // when the partner is given up, and when it hears from us again
} member_t;
static __xdata member_t member[LAG_PORTS];
static __xdata uint32_t next, silent_since;

void lag_set(uint8_t members) __banked
{
    if (members == lag_members) return;
    lag_members = members;
    lag_active = 0;
    lag_blocked = members;
    memset(member, 0, sizeof member);
    next = 0;
    silent_since = uptime;
    reg_write(0x08D0, 0);
    reg_write(0x08CF, 0x007E);                 // which of them by the addresses and TCP or UDP ports of a packet
    reg_write(0x0802, members ? 0x0080 : 0);   // LACP goes to this processor, or passes as if we were not there
}

static __xdata uint8_t *__xdata at;

static void two(uint8_t high, uint8_t low)
{
    *at++ = high;
    *at++ = low;
}

static void say(uint8_t port) __reentrant
{
    __xdata uint8_t *f = tx_frame;
    memset(f, 0, 8 + 124);
    f[0] = 0x01; f[1] = 0x80; f[2] = 0xC2; f[5] = 0x02;
    memcpy(f + 6, my_mac, 6);
    at = f + 12;
    two(0x88, 0x99);                           // the chip's tag, as for LLDP: out of this port
    two(0x04, 0x00);
    two(0x00, 0xA0);
    two(0, 1 << port);
    two(0x88, 0x09);
    two(1, 1);
    two(1, 20);                                // we
    two(0x80, 0);
    memcpy(at, my_mac, 6);
    at += 6;
    two(0, 1);
    two(0x80, 0);
    two(0, port + 1);
    *at = member[port].state;
    at += 4;
    two(2, 20);                                // the partner, as we know it
    memcpy(at, member[port].partner, INFO);
    at += INFO + 3;
    two(3, 16);
    frame_send_far(8 + 124);
}

void lag_in(uint16_t len) __banked __reentrant
{
    __xdata uint8_t *p = rx_frame + 14;
    __xdata member_t *m = &member[rx_port];
    if (rx_port >= LAG_PORTS || !(lag_members >> rx_port & 1)) return;
    if (len < 14 + 58 || p[0] != 1 || p[2] != 1 || p[3] != 20 || p[22] != 2 || p[23] != 20) return;
    if (!memcmp(p + 6, my_mac, 6)) return;     // a loop
    memcpy(m->partner, p + 4, INFO);
    m->until = uptime + LIFETIME;
    if (memcmp(p + 26, my_mac, 6) || p[24 + STATE] != m->state) m->next = 0;      // it does not know us as we are
    next = 0;
}

void lag_poll(void) __banked __reentrant
{
    uint8_t p, bit, first = 255, up = 0, known = 0, active = 0, blocked;
    if (!lag_members || uptime < next) return;
    next = uptime + 1;
    for (p = 0; p < LAG_PORTS; p++) {
        __xdata member_t *m = &member[p];
        uint8_t state = ACTIVE | AGGREGATABLE;
        bit = 1 << p;
        if (!(lag_members & bit)) continue;
        if (reg_read(0x1352 + p) & 0x10) up |= bit;
        if (!(up & bit) || m->until <= uptime) {
            m->until = 0;
            memset(m->partner, 0, INFO);
            state |= DEFAULTED;
        } else {
            known |= bit;
            if (m->partner[STATE] & AGGREGATABLE && (bit & BUNDLED || first == 255)) {
                if (first == 255) first = p;
                if (!memcmp(m->partner, member[first].partner, SAME)) {      // all to the same other side
                    state |= IN_SYNC;
                    if (m->partner[STATE] & IN_SYNC) {
                        state |= CARRIES;
                        active |= bit;
                    }
                }
            }
        }
        if (state != m->state) m->next = 0;
        m->state = state;
        if (up & bit && uptime >= m->next) {
            m->next = uptime + (m->partner[STATE] & IN_SYNC && state & CARRIES && !(m->partner[STATE] & SHORT) ? 30 : 1);
            say(p);
        }
    }
    if (known) silent_since = uptime;
    blocked = lag_members & ~active;
    if (!known && uptime - silent_since >= ALONE_AFTER) blocked &= ~(up & -up);       // the lowest one that is connected
    if (active == lag_active && blocked == lag_blocked) return;
    lag_active = active;
    lag_blocked = blocked;
    put_text("lag: ports ");
    put_hex(active);
    put_text(", blocked ");
    put_hex(blocked);
    put_char('\n');
    reg_write(0x08D0, active & (active - 1) ? active : 0);       // one alone, as port 5 always is, is an ordinary port
    network_paths();
}
