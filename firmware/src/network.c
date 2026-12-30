#include <string.h>
#include "sfr.h"      // before net.h: its IP register gives way to our IP offset
#include "hw.h"
#include "net.h"
#include "network.h"
#include "settings.h"
#include "text.h"

#define ALL_PORTS 0x1F
#define CPU 0x80

void network_defaults(__xdata network_t *n)
{
    static const __code char name[] = "gs105e";
    uint8_t p;
    memset(n, 0, sizeof *n);
    n->management = 1;
    for (p = 0; p < PORTS; p++) n->port[p].native = 1;
    memcpy(n->name, name, sizeof name);
}

// --- reading ---

static const __xdata uint8_t *__xdata at;

static bool word(const __code char *w)
{
    const __xdata uint8_t *p = at;
    while (*w)
        if (*p++ != (uint8_t)*w++) return false;
    at = p;
    return true;
}

static bool last(const __code char *w) { return word(w) && (!*at || *at == '\n'); }

static uint32_t number(void)       // 9999999 for more than that
{
    uint32_t v = 0;
    while (*at >= '0' && *at <= '9') {
        v = v * 10 + (*at++ - '0');
        if (v > 9999999UL) v = 9999999UL;
    }
    return v;
}

static uint16_t small(void)        // 65535 for more than that
{
    uint32_t v = number();
    return v > 65535UL ? 65535U : (uint16_t)v;
}

static void name(__xdata uint8_t *to)
{
    uint8_t i = 0;
    while (i < NAME - 1 && ((*at >= '0' && *at <= '9') || (*at >= 'a' && *at <= 'z') || (*at >= 'A' && *at <= 'Z') || *at == '-')) to[i++] = *at++;
    if (i) to[i] = 0;
}

static bool cannot(const __code char *what)
{
    put_text("network: cannot do ");
    put_text(what);
    put_char('\n');
    return false;
}

static __xdata uint16_t speed;
static __xdata uint8_t by_hand, half, percent;     // ports without autonegotiation, half duplex, storm limits in percent
static __xdata uint8_t rate[PORTS];

static bool port_line(__xdata network_t *n, uint8_t p)
{
    __xdata port_t *port = &n->port[p];
    uint8_t bit = 1 << p;
    if (word(".pvid=")) port->native = small();
    else if (last(".status=disabled")) n->off |= bit;
    else if (last(".isolation=enabled")) n->isolated |= bit;
    else if (last(".flowctrl=enabled")) n->pause |= bit;
    else if (last(".autoneg=disabled")) by_hand |= bit;
    else if (last(".duplex=disabled")) half |= bit;
    else if (word(".speed=")) {
        speed = small();
        rate[p] = (rate[p] & 0xF0) | (speed == 10 ? 1 : speed == 100 ? 2 : speed == 1000 ? 3 : 0);
    } else if (word(".egress_rate_limit_kbps=")) port->limit = number();
    else if (last(".opmode=mirror")) {
        if (n->mirror_to) return cannot("two mirrors");
        n->mirror_to = p + 1;
    } else if (last(".opmode=aggregate")) return cannot("aggregation");
    else if (word(".mirror_port=")) {
        speed = small();
        rate[p] = (rate[p] & 0x0F) | (speed > PORTS ? 0xF0 : (uint8_t)speed << 4);       // 15: "this mirror" cannot be done
    }
    else if (last(".stormctrl.type=level")) percent |= bit;
    else if (word(".stormctrl.bcast=")) {
        port->storms |= 1 << STORM_BROADCAST;
        port->storm[STORM_BROADCAST] = small();
    } else if (word(".stormctrl.mcast=")) {
        port->storms |= 1 << STORM_MULTICAST;
        port->storm[STORM_MULTICAST] = small();
    } else if (word(".stormctrl.ucast=")) {
        port->storms |= 1 << STORM_UNICAST;
        port->storm[STORM_UNICAST] = small();
    }
    return true;
}

bool network_parse(const __xdata uint8_t *config, __xdata network_t *n)
{
    static __xdata uint16_t id[VLANS];
    static __xdata uint8_t usual[VLANS], special[VLANS], tagged[VLANS], untagged[VLANS], off[VLANS];
    uint8_t v, p, bit;
    uint16_t i;
    memset(id, 0, sizeof id);
    memset(usual, 0, VLANS);           // 0 not in it, 1 tagged, 2 untagged
    memset(special, 0, VLANS);         // ports that differ
    memset(tagged, 0, VLANS);
    memset(untagged, 0, VLANS);
    memset(off, 0, VLANS);
    memset(rate, 0, PORTS);
    by_hand = half = percent = 0;
    network_defaults(n);

    at = config;
    while (*at) {
        if (word("switch.vlan.")) {
            i = small();
            if (!i || i > VLANS) return cannot("more than 32 VLANs");
            v = i - 1;
            if (word(".id=")) id[v] = small();
            else if (last(".status=disabled")) off[v] = 1;
            else if (word(".mode=")) usual[v] = last("tagged") ? 1 : last("untagged") ? 2 : 0;
            else if (word(".port.")) {
                i = small() - 1;
                p = i < PORTS ? i : PORTS;          // port 257 is not port 1
                if (p < PORTS && word(".mode=")) {
                    bit = 1 << p;
                    special[v] |= bit;
                    if (last("tagged")) tagged[v] |= bit;
                    else if (last("untagged")) untagged[v] |= bit;
                }
            }
        } else if (word("switch.port.")) {
            i = small() - 1;
            if (i < PORTS && !port_line(n, (uint8_t)i)) return false;
        } else if (word("switch.managementvlan=")) n->management = small();
        else if (word("netconf.1.ip=")) parse_ip(at, n->ip);
        else if (word("netconf.1.netmask=")) parse_ip(at, n->netmask);
        else if (word("route.1.gateway=")) parse_ip(at, n->gateway);
        else if (word("resolv.host.1.name=")) name(n->name);
        while (*at && *at++ != '\n') {}
        time_poll();
    }

    if (get32(n->ip) && !get32(n->netmask)) return cannot("an address without a netmask");
    for (p = 0; p < PORTS; p++) {
        bit = 1 << p;
        if (by_hand & bit) {
            if (!(rate[p] & 15)) return cannot("this speed");
            n->port[p].link = (rate[p] & 15) | (half & bit ? 0 : LINK_FULL);
        }
        if (percent & bit && n->port[p].storms) return cannot("storm control in percent");
        if (n->port[p].native - 1 > 4093) return cannot("this native VLAN");
    }
    if (n->mirror_to) {
        n->mirror_from = rate[n->mirror_to - 1] >> 4;
        if (!n->mirror_from || n->mirror_from > PORTS || n->mirror_from == n->mirror_to) return cannot("this mirror");
    }
    for (v = 0; v < VLANS; v++) {
        __xdata vlan_t *e = &n->vlan[n->count];
        if (!id[v] || off[v]) continue;
        if (id[v] > 4094) return cannot("this VLAN");
        e->id = id[v];
        e->untagged = untagged[v] | (usual[v] == 2 ? ALL_PORTS & ~special[v] : 0);
        e->members = e->untagged | tagged[v] | (usual[v] == 1 ? ALL_PORTS & ~special[v] : 0);
        n->count++;
    }
    if (!n->count) return true;
    for (v = 0; v < n->count; v++)
        if (n->vlan[v].id == n->management) return true;
    return cannot("without the management VLAN");
}

// --- writing ---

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
    // Without spanning tree here, its packets go through, or the switches around would not see a loop
    reg_write(0x0800, 0);
    reg_write(0x080E, 0x0080);         // LLDP goes to this processor and no further
}

// Speed, duplex, flow control, on and off: only where something changed, because the link goes down for it
static void phy(uint8_t p, uint8_t link, bool pause, bool off)
{
    static const __code uint16_t forced[] = {0, 0x0000, 0x2000};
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
    } else if (speed == 3) {               // gigabit cannot be had without negotiating: offer nothing else
        reg_write(base + 4, 0x0001 | offer);
        reg_write(base + 9, link & LINK_FULL ? 0x0200 : 0x0100);
        reg_write(base, 0x1340);
    } else reg_write(base, forced[speed] | (link & LINK_FULL ? 0x0100 : 0));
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

static __xdata uint16_t in_vlan;        // the VLAN this processor was put in last, 0 for none
static __xdata bool placed;

void network_apply(const __xdata network_t *n) __reentrant
{
    uint16_t now = n->count ? n->management : 0;
    uint8_t v, k, p, mirror = n->mirror_to ? 1 << (n->mirror_to - 1) : 0;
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
        uint8_t bit = 1 << p, to = CPU | 0x3F;    // whom it may send to
        uint32_t limit = n->port[p].limit >> 3;
        if (n->isolated & bit) to &= ~(n->isolated & ~mirror);
        if (mirror & bit) to = 0;                 // shows what another port does, and nothing else
        reg_write(0x08A2 + p, to);
        if (!limit && n->port[p].limit) limit = 1;
        if (!limit || limit > 0x1FFFF) limit = 0x1FFFF;            // no limit
        reg_write(0x038C + (p << 1), limit);
        reg_write(0x038D + (p << 1), limit >> 16);
        storms(p, &n->port[p]);
    }
    reg_write(0x12FB, n->mirror_to ? 1 << (n->mirror_from - 1) : 0);
    if (n->mirror_to) reg_write(0x121C, 0x0E00 | (n->mirror_to - 1) << 4 | (n->mirror_from - 1));      // both directions

    reg_write(0x0A38, 0);
    reg_write(0x0A36, ALL_PORTS | CPU);           // forget where addresses were
    for (p = 0; p < PORTS; p++) phy(p, n->port[p].link, n->pause >> p & 1, n->off >> p & 1);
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
