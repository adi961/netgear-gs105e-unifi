#include <string.h>
#include "sfr.h"      // before net.h
#include "hw.h"
#include "neighbors.h"
#include "net.h"
#include "settings.h"
#include "switch.h"
#include "text.h"

// --- learned addresses ---

#define HOSTS 64
#define UPLINK_HOSTS 16       // the controller looks for devices at the other ports, and an uplink may have hundreds

typedef struct {
    uint8_t mac[6];
    uint16_t vlan;
    uint8_t port;
    bool here;
    uint32_t since;
} host_t;

static __xdata host_t hosts[HOSTS];
static __xdata uint8_t hosts_n;

static void host(const __xdata uint8_t *mac, uint16_t vlan, uint8_t port)
{
    __xdata host_t *h = hosts;
    uint8_t i;
    if (mac[0] == (my_mac[0] ^ 2) && !memcmp(mac + 1, my_mac + 1, 5)) return;      // see frame_send_far()
    for (i = 0; i < hosts_n; i++, h++)
        if (h->mac[5] == mac[5] && h->vlan == vlan && !memcmp(h->mac, mac, 6)) break;
    if (i == HOSTS) return;
    if (i == hosts_n) hosts_n++;
    else if (h->port == port) {
        h->here = true;
        return;
    }
    memcpy(h->mac, mac, 6);
    h->vlan = vlan;
    h->port = port;
    h->here = true;
    h->since = uptime;
}

void hosts_scan(uint8_t uplink)
{
    static __xdata uint8_t mac[6];
    uint16_t at = 0, status, v;
    uint8_t i, port, guard, at_uplink = 0;
    for (i = 0; i < hosts_n; i++) hosts[i].here = false;
    for (;;) {
        reg_write(0x0501, at);
        reg_write(0x0500, 0x0034);           // read the next entry for one device, from there on
        guard = 0;
        while ((status = reg_read(0x0502)) & 0x2000 && ++guard) {}
        if (!(status & 0x1000)) break;
        if (old_chip) v = status & 0x0FFF;   // 2048 entries, and 64 more behind them
        else v = (status & 0x07FF) | (status & 0x4000) >> 3 | (status & 0x0800) << 1;
        if (v < at) break;                   // begins again
        at = v + 1;
        time_poll();
        v = reg_read(0x0524);
        port = v >> 8 & 7;
        if (reg_read(0x0523) & 0x8000) port |= 8;
        if (port < PORTS && (port != uplink || at_uplink++ < UPLINK_HOSTS)) {
            for (i = 0; i < 3; i++) {
                v = reg_read(0x0522 - i);
                mac[i << 1] = v >> 8;
                mac[(i << 1) + 1] = v;
            }
            v = reg_read(0x0523) & 0x0FFF;
            if (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) host(mac, v ? v : 1, port);    // else learned from a broken packet
        }
        if (at_uplink == 255) at_uplink--;
        if (at > (old_chip ? 0x083F : 0x103F)) break;
    }
    for (i = 0; i < hosts_n;) {
        if (hosts[i].here) i++;
        else if (i != --hosts_n) memcpy(&hosts[i], &hosts[hosts_n], sizeof *hosts);
    }
}

void hosts_out(uint8_t port)
{
    uint8_t i;
    bool first = true;
    for (i = 0; i < hosts_n; i++) {
        if (hosts[i].port != port) continue;
        out_text(first ? "{\"mac\":\"" : ",{\"mac\":\"");
        first = false;
        out_mac(hosts[i].mac);
        out_text("\",\"static\":false,\"age\":0,\"vlan\":");
        out_number(hosts[i].vlan);
        out_text(",\"uptime\":");
        out_number(uptime - hosts[i].since);
        out_char('}');
    }
}

// --- LLDP ---

#define EVERY 30              // seconds
#define ID 32

typedef struct {
    uint8_t chassis[6];
    uint8_t port[ID];         // text
    uint32_t until;           // 0: nobody
} neighbor_t;

static __xdata neighbor_t neighbors[PORTS];
static const __code uint8_t lldp_mac[6] = {0x01, 0x80, 0xC2, 0, 0, 0x0E};

static __xdata uint8_t *__xdata tlv;

static void begin(uint8_t type, uint8_t len)
{
    *tlv++ = type << 1;
    *tlv++ = len;
}

static void text(uint8_t type, const char *s)
{
    begin(type, strlen(s));
    while (*s) *tlv++ = *s++;
}

static void lldp_send(uint8_t port)
{
    memcpy(tx_frame, lldp_mac, 6);
    memcpy(tx_frame + 6, my_mac, 6);
    tx_frame[6] ^= 2;                        // see frame_send_far()
    // The chip's tag: out of this port whatever the tables say, no VLAN tag added, nothing learned from it
    put16(tx_frame + 12, 0x8899);
    put16(tx_frame + 14, 0x0400);
    put16(tx_frame + 16, 0x00A0);
    put16(tx_frame + 18, 1 << port);
    put16(tx_frame + 20, 0x88CC);
    tlv = tx_frame + 22;
    begin(1, 7);
    *tlv++ = 4;                              // a MAC address
    memcpy(tlv, my_mac, 6);
    tlv += 6;
    begin(2, 7);
    *tlv++ = 7;                              // of our own making
    memcpy(tlv, "Port ", 5);
    tlv[5] = '1' + port;
    tlv += 6;
    begin(3, 2);
    put16(tlv, EVERY * 4);
    tlv += 2;
    text(4, "Port");
    text(5, (const char *)settings.network.name);
    text(6, "gs105e-unifi " VERSION);
    begin(7, 4);
    put16(tlv, 4);                           // can be a bridge,
    put16(tlv + 2, 4);                       // and is one
    tlv += 4;
    begin(0, 0);
    frame_send(tlv - tx_frame);
}

void lldp_poll(void)
{
    static __xdata uint32_t next;
    static __xdata link_t link;
    static __xdata uint8_t port;
    if (uptime < next) return;
    port_link(port, &link);
    if (link.up) lldp_send(port);
    if (++port < PORTS) return;
    port = 0;
    next = uptime + EVERY;
}

void lldp_in(uint16_t len)
{
    __xdata uint8_t *p = rx_frame + 14;
    static __xdata neighbor_t n;
    uint8_t seen = 0;
    len -= 14;
    if (rx_port >= PORTS) return;
    while (len >= 2 && seen < 7) {
        uint8_t type = *p >> 1, size = p[1], i;
        if (*p & 1 || size > len - 2) return;       // none of these is longer than 255
        p += 2;
        len -= size + 2;
        if (!type) break;
        if (type == 1 && size == 7 && *p == 4) {
            memcpy(n.chassis, p + 1, 6);
            seen |= 1;
        }
        if (type == 2 && size > 1) {
            if (*p == 3 && size == 7) {
                out_start(n.port, ID);
                out_mac(p + 1);
                out_char(0);
            } else {
                for (i = 0; i < size - 1 && i < ID - 1; i++) {
                    uint8_t c = p[i + 1];
                    n.port[i] = c < ' ' || c > '~' || c == '"' || c == '\\' ? '_' : c;
                }
                n.port[i] = 0;
            }
            seen |= 2;
        }
        if (type == 3 && size >= 2) {
            uint16_t ttl = get16(p);
            n.until = ttl ? uptime + ttl : 0;
            seen |= 4;
        }
        p += size;
    }
    if (seen == 7) memcpy(&neighbors[rx_port], &n, sizeof n);
}

void lldp_out(void)
{
    static __xdata link_t link;
    uint8_t p;
    bool first = true;
    for (p = 0; p < PORTS; p++) {
        port_link(p, &link);
        if (!link.up || neighbors[p].until <= uptime) {
            neighbors[p].until = 0;
            continue;
        }
        out_text(first ? "{\"local_port_name\":\"eth0\",\"is_wired\":true,\"local_port_idx\":" : ",{\"local_port_name\":\"eth0\",\"is_wired\":true,\"local_port_idx\":");
        first = false;
        out_number(p + 1);
        out_text(",\"chassis_id\":\"");
        out_mac(neighbors[p].chassis);
        out_text("\",\"port_id\":\"");
        out_text((const char *)neighbors[p].port);
        out_text("\"}");
    }
}
