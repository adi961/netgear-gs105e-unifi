#include <string.h>
#include "sfr.h"      // before net.h: its IP register gives way to our IP offset
#include "hw.h"
#include "lag.h"
#include "loops.h"
#include "net.h"
#include "network.h"
#include "settings.h"
#include "stp.h"
#include "text.h"

#define ALL_PORTS 0x1F
#define CPU 0x80
#define ADDRESSES (old_chip ? 0x0840 : 0x1040)     // what a port may learn: all, as after a reset

static __xdata uint16_t used[VLANS];   // the VLANs that are in the chip now
static __xdata uint8_t phy_now[PORTS]; // what each port was last told: link, 0x40 with flow control, 0x80 off

static void entry(uint16_t id, uint8_t members, uint8_t untagged)
{
    uint8_t guard = 0;
    reg_write(0x0510, (uint16_t)untagged << 8 | members);
    reg_write(0x0511, members ? 0x4000 : 0);      // addresses are learned for each VLAN by itself
    reg_write(0x0512, 0);
    reg_write(0x0501, id);
    reg_write(0x0500, 0x000B);                    // write, VLAN table
    while (reg_read(0x0502) & 0x2000 && ++guard) {}
}

// Untagged frames that come in on `port` belong to VLAN `id`.
static void native(uint8_t port, uint8_t slot, uint16_t id)
{
    uint16_t reg = 0x0700 + (port >> 1), v;
    reg_write(0x0728 + (slot << 2), 0x00BF);
    reg_write(0x0729 + (slot << 2), 0);
    reg_write(0x072A + (slot << 2), 0);
    reg_write(0x072B + (slot << 2), id);
    v = reg_read(reg);
    reg_write(reg, port & 1 ? (v & 0x00FF) | (uint16_t)slot << 8 : (v & 0xFF00) | slot);
}

// What network_apply() changes for VLANs, as it was at the start: the ports' native VLANs, the check of what comes in,
// tags on the way out, and the slots of native(). Switching VLANs off is not enough: with these left as they were the
// real chip lost what this processor sent or was sent, until a restart.
#define KEPT 36
static __xdata uint16_t kept[KEPT];

static uint16_t kept_at(uint8_t i)
{
    if (i < 4) return 0x0700 + i;
    if (i < 6) return 0x07A9 - 4 + i;
    if (i < 12) return 0x000E + ((uint16_t)(i == 11 ? CPU_PORT : i - 6) << 5);
    return 0x0728 - 12 + i;
}

void network_start(void)
{
    static __xdata uint8_t k;
    uint16_t id;
    for (k = 0; k < KEPT; k++) kept[k] = reg_read(kept_at(k));
    reg_clear(0x07A8, 1);
    for (id = 0; id < 4096; id++) {
        entry(id, 0, 0);
        time_poll();
    }
    memset(used, 0, sizeof used);
    memset(phy_now, 0x80, PORTS);      // switch_start() left them down
    // While spanning tree is off here, its packets go through, or the switches around would not see a loop
    reg_write(0x0800, 0);
    reg_write(0x080E, 0x0080);         // LLDP goes to this processor and no further
}

// Speed, duplex, flow control, on and off: only where something changed, because the link goes down for it
static void phy(uint8_t p, uint8_t link, bool pause, bool off)
{
    static const __code uint16_t only[] = {0, 0x0020, 0x0080, 0};     // 10 and 100 half duplex; full is the bit above
    uint16_t base = 0x2000 + ((uint16_t)p << 5), offer = pause ? 0x0C00 : 0;
    uint8_t want = off ? 0x80 : link | (pause ? 0x40 : 0), speed = link & 3;
    if (want == phy_now[p]) return;
    phy_now[p] = want;
    reg_write(base, 0x1940);
    if (off) return;
    if (!link) {
        reg_write(base + 4, 0x01E1 | offer);
        reg_write(base + 9, 0x0200);
        reg_write(base, 0x1340);
    } else {               // offer nothing else, but negotiate: who gets no answer takes half duplex, and packets break
        reg_write(base + 4, 0x0001 | offer | (link & LINK_FULL ? only[speed] << 1 : only[speed]));
        reg_write(base + 9, speed != 3 ? 0 : link & LINK_FULL ? 0x0200 : 0x0100);
        reg_write(base, 0x1340);
    }
}

// The limits for each port use the four meters Netgear's firmware uses for it.
static void storms(uint8_t p, const __xdata port_t *port)
{
    static const __code uint8_t kind[4] = {STORM_BROADCAST, STORM_MULTICAST, STORM_MULTICAST, STORM_UNICAST};
    static const __code uint16_t enable[4] = {0x0A40, 0x0A41, 0x0A43, 0x0A42}, which[4] = {0x0A44, 0x0A4C, 0x0A5C, 0x0A54};
    uint8_t i, bit = 1 << p;
    for (i = 0; i < 4; i++) {
        uint8_t meter = 12 + (p << 2) + i;
        uint16_t reg = which[i] + (p >> 1), v, frames;
        if (!(port->storms >> kind[i] & 1)) {
            reg_clear(enable[i], bit);
            continue;
        }
        frames = port->storm[kind[i]];
        if (old_chip) frames = (frames >> 2) + !!(frames & 3);       // it counts 8 kbit/s only: as if a frame had 250 bytes
        else if (frames > 0x1FFF) frames = 0x1FFF;        // the most a meter counts in frames
        reg_write(0x1400 + (meter << 1), frames);
        reg_write(0x1401 + (meter << 1), 0);
        if (!old_chip) reg_set(0x1440 + (meter >> 4), 1U << (meter & 15));      // frames, not bits
        v = reg_read(reg);
        reg_write(reg, p & 1 ? (v & 0x00FF) | (uint16_t)meter << 8 : (v & 0xFF00) | meter);
        reg_set(enable[i], bit);
    }
}

void network_ports(void) __banked __reentrant
{
    const __xdata network_t *n = &settings.network;
    uint8_t p;
    for (p = 0; p < PORTS; p++) phy(p, n->port[p].link & LINK, n->pause >> p & 1, (n->off | loops_off) >> p & 1);
}

void network_paths(void) __banked __reentrant
{
    const __xdata network_t *n = &settings.network;
    uint8_t p, blocked = lag_blocked | loops_quiet, mirror = n->mirror_to ? 1 << (n->mirror_to - 1) : 0;
    for (p = 0; p < PORTS; p++) {
        uint8_t bit = 1 << p, to = CPU | (0x3F & ~blocked);
        if (n->isolated & bit) to &= ~(n->isolated & ~mirror);
        if (mirror & bit) to = 0;                 // shows what another port does, and nothing else
        if (blocked & bit) to = CPU;
        reg_write(0x08A2 + p, to);
        reg_write(0x0A20 + p, blocked & bit ? 0 : ADDRESSES);
    }
    reg_write(0x0A38, 0);
    reg_write(0x0A36, ALL_PORTS | CPU);           // forget where addresses were
}

static __xdata uint16_t in_vlan;        // the VLAN this processor was put in last, 0 for none
static __xdata bool placed;

void network_apply(const __xdata network_t *n) __reentrant
{
    uint16_t now = n->count ? n->management : 0;
    uint8_t v, k, p, protected = 0, members = 0;
    if (n->count) {
        for (v = 0; v < n->count; v++) {
            uint8_t cpu = n->vlan[v].id == n->management ? CPU : 0;
            entry(n->vlan[v].id, n->vlan[v].members | cpu, n->vlan[v].untagged | cpu);
        }
        for (p = 0; p < PORTS; p++) {
            native(p, p, n->port[p].native);
            reg_clear(0x000E + ((uint16_t)p << 5), 0x0030);      // tags as the table says
        }
        native(CPU_PORT, PORTS, n->management);
        reg_clear(0x000E + (CPU_PORT << 5), 0x0030);
        reg_write(0x07AA, 0);
        reg_write(0x07A9, ALL_PORTS | CPU);       // a port may only send into VLANs it is in
        reg_set(0x07A8, 1);
    } else {
        reg_clear(0x07A8, 1);
        for (k = 0; k < KEPT; k++) reg_write(kept_at(k), kept[k]);
    }
    for (v = 0; v < VLANS; v++) {
        for (k = 0; k < n->count; k++)
            if (n->vlan[k].id == used[v]) break;
        if (used[v] && k == n->count) entry(used[v], 0, 0);
    }
    for (v = 0; v < VLANS; v++) used[v] = v < n->count ? n->vlan[v].id : 0;

    reg_write(0x121C, 0);
    for (p = 0; p < PORTS; p++) {
        uint8_t bit = 1 << p;
        uint32_t limit = n->port[p].limit >> 3;
        if (!limit && n->port[p].limit) limit = 1;
        if (!limit || limit > 0x1FFFF) limit = 0x1FFFF;            // no limit
        reg_write(0x038C + (p << 1), limit);
        reg_write(0x038D + (p << 1), limit >> 16);
        storms(p, &n->port[p]);
        if (n->port[p].link & LOOP_PROTECTION && !(n->off & bit)) protected |= bit;
        if (n->port[p].link & AGGREGATED) members |= bit;
    }
    reg_write(0x12FB, n->mirror_to ? 1 << (n->mirror_from - 1) : 0);
    if (n->mirror_to) reg_write(0x121C, 0x0E00 | (n->mirror_to - 1) << 4 | (n->mirror_from - 1));      // both directions

    lag_set(members);
    stp_set();
    network_paths();
    loops_watch(protected);
    network_ports();
    if (placed && in_vlan != now) net_moved();
    placed = true;
    in_vlan = now;
    net_address(n->ip, n->netmask, n->gateway);

    put_text("network: VLANs ");
    put_hex(n->count);
    put_text(", ports off ");
    put_hex(n->off);
    put_char('\n');
}

void network_leave(void)
{
    static __xdata uint8_t address[12];
    bool have = get32(my_ip) != 0;
    memcpy(address, my_ip, 4);
    memcpy(address + 4, my_netmask, 4);
    memcpy(address + 8, my_gateway, 4);
    network_defaults(&settings.network);       // not saved
    lights(LIGHTS_NORMAL);
    network_apply(&settings.network);
    visit_bootloader(have ? address : 0);
}
