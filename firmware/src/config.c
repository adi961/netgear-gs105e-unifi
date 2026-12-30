// Reads the controller's system_cfg. In a file of its own because network.c's bank is full.
#include <string.h>
#include "hw.h"
#include "network.h"
#include "stp.h"
#include "switch.h"
#include "text.h"

#define ALL_PORTS 0x1F

void network_defaults(__xdata network_t *n) __banked
{
    static const __code char name[] = "gs105e";
    uint8_t p;
    memset(n, 0, sizeof *n);
    n->management = 1;
    n->stp = STP_OFF;
    for (p = 0; p < PORTS; p++) n->port[p].native = 1;
    memcpy(n->name, name, sizeof name);
}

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

static bool is_set(const __xdata uint8_t *ip) { return ip[0] | ip[1] | ip[2] | ip[3]; }

// Of the whole config: half of its VLANs, or half an address, would lead packets where they must not go, or cut the switch off
static bool cannot(const __code char *what)
{
    put_text("network: cannot do ");
    put_text(what);
    put_char('\n');
    return false;
}

// Of one port, which then goes without it
static void left_out(__xdata network_t *n, uint8_t p, const __code char *what)
{
    n->port[p].link |= LEFT_OUT;
    put_text("network: port ");
    put_hex(p + 1);
    put_text(" goes without ");
    put_text(what);
    put_char('\n');
}

static __xdata uint16_t speed;
static __xdata uint8_t by_hand, half, percent;     // ports without autonegotiation, half duplex, storm limits in percent
static __xdata uint8_t rate[PORTS];

// Behind the config that is being read, which the caller keeps in tx_buffer: nothing is sent meanwhile
typedef struct {
    uint16_t id[VLANS];
    uint8_t usual[VLANS];          // 0 not in it, 1 tagged, 2 untagged
    uint8_t special[VLANS];        // ports that differ
    uint8_t tagged[VLANS], untagged[VLANS], off[VLANS];
} table_t;
#define table (*(__xdata table_t *)(tx_buffer + sizeof(network_t)))
_Static_assert(sizeof(network_t) + sizeof(table_t) <= FRAME_MAX, "does not fit into tx_buffer");

static void port_line(__xdata network_t *n, uint8_t p)
{
    __xdata port_t *port = &n->port[p];
    uint8_t bit = 1 << p;
    if (word(".pvid=")) port->native = small();
    else if (last(".status=disabled")) n->off |= bit;
    else if (last(".isolation=enabled")) n->isolated |= bit;
    else if (last(".flowctrl=enabled")) n->pause |= bit;
    else if (last(".keepalive=enabled")) port->link |= LOOP_PROTECTION;
    else if (last(".stp.port_mode=disabled")) port->link |= NO_STP;
    else if (last(".autoneg=disabled")) by_hand |= bit;
    else if (last(".duplex=disabled")) half |= bit;
    else if (word(".speed=")) {
        speed = small();
        rate[p] = (rate[p] & 0xF0) | (speed == 10 ? 1 : speed == 100 ? 2 : speed == 1000 ? 3 : 0);
    } else if (word(".egress_rate_limit_kbps=")) port->limit = number();
    else if (last(".opmode=mirror")) {
        if (n->mirror_to) left_out(n, p, "a second mirror");
        else n->mirror_to = p + 1;
    } else if (last(".opmode=aggregate")) left_out(n, p, "aggregation");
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
}

bool network_parse(const __xdata uint8_t *config, __xdata network_t *n) __banked
{
    uint8_t v, p, bit;
    uint16_t i;
    memset(&table, 0, sizeof table);
    memset(rate, 0, PORTS);
    by_hand = half = percent = 0;
    network_defaults(n);

    at = config;
    while (*at) {
        if (word("switch.vlan.")) {
            i = small();
            if (!i || i > VLANS) return cannot("more than 32 VLANs");
            v = i - 1;
            if (word(".id=")) table.id[v] = small();
            else if (last(".status=disabled")) table.off[v] = 1;
            else if (word(".mode=")) table.usual[v] = last("tagged") ? 1 : last("untagged") ? 2 : 0;
            else if (word(".port.")) {
                i = small() - 1;
                p = i < PORTS ? i : PORTS;          // port 257 is not port 1
                if (p < PORTS && word(".mode=")) {
                    bit = 1 << p;
                    table.special[v] |= bit;
                    if (last("tagged")) table.tagged[v] |= bit;
                    else if (last("untagged")) table.untagged[v] |= bit;
                }
            }
        } else if (word("switch.port.")) {
            i = small() - 1;
            if (i < PORTS) port_line(n, (uint8_t)i);
        } else if (word("switch.stp.version=")) n->stp = last("rstp") ? STP_RAPID : last("stp") ? STP_OLD : STP_OFF;
        else if (word("switch.stp.priority=")) n->stp_priority = small() >> 12;
        else if (word("switch.managementvlan=")) n->management = small();
        else if (word("netconf.1.ip=")) parse_ip(at, n->ip);
        else if (word("netconf.1.netmask=")) parse_ip(at, n->netmask);
        else if (word("route.1.gateway=")) parse_ip(at, n->gateway);
        else if (word("resolv.host.1.name=")) name(n->name);
        while (*at && *at++ != '\n') {}
        time_poll();
    }

    if (is_set(n->ip) && !is_set(n->netmask)) return cannot("an address without a netmask");
    for (p = 0; p < PORTS; p++) {
        bit = 1 << p;
        if (by_hand & bit) {
            if (!(rate[p] & 15)) left_out(n, p, "this speed");
            else n->port[p].link |= (rate[p] & 15) | (half & bit ? 0 : LINK_FULL);
        }
        if (percent & bit && n->port[p].storms) {
            n->port[p].storms = 0;
            left_out(n, p, "storm control in percent");
        }
        if (n->port[p].native - 1 > 4093) return cannot("this native VLAN");
    }
    if (n->mirror_to) {
        n->mirror_from = rate[n->mirror_to - 1] >> 4;
        if (!n->mirror_from || n->mirror_from > PORTS || n->mirror_from == n->mirror_to) {
            left_out(n, n->mirror_to - 1, "this mirror");
            n->mirror_from = n->mirror_to = 0;
        }
    }
    for (v = 0; v < VLANS; v++) {
        __xdata vlan_t *e = &n->vlan[n->count];
        if (!table.id[v] || table.off[v]) continue;
        if (table.id[v] > 4094) return cannot("this VLAN");
        e->id = table.id[v];
        e->untagged = table.untagged[v] | (table.usual[v] == 2 ? ALL_PORTS & ~table.special[v] : 0);
        e->members = e->untagged | table.tagged[v] | (table.usual[v] == 1 ? ALL_PORTS & ~table.special[v] : 0);
        n->count++;
    }
    if (!n->count) return true;
    for (v = 0; v < n->count; v++)
        if (n->vlan[v].id == n->management) return true;
    return cannot("without the management VLAN");
}
