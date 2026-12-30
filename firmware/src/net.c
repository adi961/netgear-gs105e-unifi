#include <string.h>
#include "sfr.h"      // before net.h: its IP register gives way to our IP offset
#include "client.h"
#include "discover.h"
#include "dns.h"
#include "guard.h"
#include "hw.h"
#include "inform.h"
#include "lag.h"
#include "loops.h"
#include "neighbors.h"
#include "net.h"
#include "settings.h"
#include "stp.h"
#include "switch.h"
#include "tls.h"

__xdata uint8_t my_mac[6];
__xdata uint8_t my_ip[4];
__xdata uint8_t my_netmask[4];
__xdata uint8_t my_gateway[4];
__xdata bool from_dhcp;
__xdata uint8_t dhcp_controller[4], entropy[8];

// Offsets in a packet without IP options; ones with options are not taken.
#define ETH_TYPE 12
#define IP_LEN (IP + 2)
#define IP_FRAGMENT (IP + 6)
#define IP_PROTO (IP + 9)
#define IP_DST (IP + 16)

uint16_t get16(const __xdata uint8_t *p) { return (uint16_t)p[0] << 8 | p[1]; }

uint32_t get32(const __xdata uint8_t *p)
{
    return (uint32_t)get16(p) << 16 | get16(p + 2);
}

void put16(__xdata uint8_t *p, uint16_t v)
{
    p[0] = v >> 8;
    p[1] = v;
}

void put32(__xdata uint8_t *p, uint32_t v)
{
    put16(p, v >> 16);
    put16(p + 2, v);
}

static bool same(const __xdata uint8_t *a, const __xdata uint8_t *b, uint8_t n)
{
    while (n--)
        if (*a++ != *b++) return false;
    return true;
}

static bool all(const __xdata uint8_t *p, uint8_t value, uint8_t n)
{
    while (n--)
        if (*p++ != value) return false;
    return true;
}

// --- sending ---

static __xdata uint8_t ip_id;

static void ethernet(const __xdata uint8_t *to, uint16_t type)
{
    memcpy(tx_frame, to, 6);
    memcpy(tx_frame + 6, my_mac, 6);
    put16(tx_frame + ETH_TYPE, type);
}

void send_ip(const __xdata uint8_t *mac, const __xdata uint8_t *ip, uint8_t proto, uint16_t len)
{
    ethernet(mac, 0x0800);
    tx_frame[IP] = 0x45;
    tx_frame[IP + 1] = 0;
    put16(tx_frame + IP_LEN, len + 20);
    put16(tx_frame + IP + 4, ip_id++);
    put16(tx_frame + IP_FRAGMENT, 0x4000);
    tx_frame[IP + 8] = 64;
    tx_frame[IP_PROTO] = proto;
    put16(tx_frame + IP + 10, 0);            // the chip's to fill in
    memcpy(tx_frame + IP_SRC, my_ip, 4);
    memcpy(tx_frame + IP_DST, ip, 4);
    frame_send(len + L4);
}

// --- ARP ---

__xdata uint8_t everyone[6];

void arp_send(uint8_t op, const __xdata uint8_t *mac, const __xdata uint8_t *ip)
{
    __xdata uint8_t *a = tx_frame + 14;
    ethernet(mac, 0x0806);
    put16(a, 1);
    put16(a + 2, 0x0800);
    a[4] = 6;
    a[5] = 4;
    put16(a + 6, op);
    memcpy(a + 8, my_mac, 6);
    memcpy(a + 14, my_ip, 4);
    if (op == 1) memset(a + 18, 0, 6);
    else memcpy(a + 18, mac, 6);
    memcpy(a + 24, ip, 4);
    frame_send(42);
}

static void arp_in(uint16_t len)
{
    __xdata uint8_t *a = rx_frame + 14;
    if (len < 42 || get16(a) != 1 || get16(a + 2) != 0x0800 || all(my_ip, 0, 4)) return;
    if (get16(a + 6) == 2) {
        client_arp(a + 8, a + 14);
        dns_arp(a + 8, a + 14);
    }
    if (get16(a + 6) != 1) return;
    if (same(a + 24, my_ip, 4)) arp_send(2, a + 8, a + 14);
}

// --- ping ---

static uint16_t checksum(const __xdata uint8_t *p, uint16_t len)
{
    uint32_t sum = 0;
    while (len > 1) {
        sum += get16(p);
        p += 2;
        len -= 2;
    }
    if (len) sum += (uint16_t)*p << 8;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return ~(uint16_t)sum;
}

static void icmp_in(uint16_t len)
{
    if (len < 8 || rx_frame[L4] != 8 || len > FRAME_MAX - L4 || !same(rx_frame + IP_DST, my_ip, 4)) return;
    memcpy(tx_frame + L4, rx_frame + L4, len);
    tx_frame[L4] = 0;
    put16(tx_frame + L4 + 2, 0);
    put16(tx_frame + L4 + 2, checksum(tx_frame + L4, len));
    send_ip(rx_frame + 6, rx_frame + IP_SRC, 1, len);
}

// --- DHCP ---

enum { DHCP_LOOKING, DHCP_ASKED, DHCP_BOUND, DHCP_RENEWING, DHCP_NOT };
#define FALLBACK_AFTER 15       // seconds of looking without an answer until the address on the label is used
static const __code uint8_t label_ip[4] = {192, 168, 0, 239};

static __xdata uint8_t dhcp_state, dhcp_tries;
static __xdata uint32_t dhcp_next, dhcp_id, dhcp_ends, dhcp_since;      // the last: when the looking began
static __xdata uint8_t dhcp_offer[4], dhcp_server[4];

#define BOOTP (L4 + 8)
#define OPTIONS (BOOTP + 240)

void net_hop(const __xdata uint8_t *ip, __xdata uint8_t *hop)
{
    uint8_t i;
    const __xdata uint8_t *to = ip;
    for (i = 0; i < 4; i++)
        if ((ip[i] ^ my_ip[i]) & my_netmask[i]) to = my_gateway;
    memcpy(hop, to, 4);
}

// Asks from the beginning. An address that was set, or that a DHCP server gave, is dropped; the one on the label stays
// until there is a better one.
static void dhcp_look(void)
{
    if (from_dhcp || dhcp_state == DHCP_NOT) {
        memset(my_ip, 0, 4);
        memset(my_gateway, 0, 4);
    }
    from_dhcp = false;
    dhcp_state = DHCP_LOOKING;
    dhcp_tries = 0;
    dhcp_next = uptime + 2;
    dhcp_since = uptime;
}

void net_moved(void)
{
    if (dhcp_state != DHCP_NOT) dhcp_look();
}

void net_address(const __xdata uint8_t *ip, const __xdata uint8_t *netmask, const __xdata uint8_t *gateway)
{
    if (!get32(ip)) {
        if (dhcp_state == DHCP_NOT) dhcp_look();
        return;
    }
    dhcp_state = DHCP_NOT;
    from_dhcp = false;
    memcpy(my_ip, ip, 4);
    memcpy(my_netmask, netmask, 4);
    memcpy(my_gateway, gateway, 4);
    arp_send(1, everyone, my_ip);
}

static void dhcp_send(uint8_t type)
{
    uint8_t n = strlen((const char *)settings.network.name);
    __xdata uint8_t *o = tx_frame + OPTIONS;
    memset(tx_frame + L4, 0, 8 + 240);
    put16(tx_frame + L4, 68);
    put16(tx_frame + L4 + 2, 67);
    tx_frame[BOOTP] = 1;
    tx_frame[BOOTP + 1] = 1;
    tx_frame[BOOTP + 2] = 6;
    put32(tx_frame + BOOTP + 4, dhcp_id);
    tx_frame[BOOTP + 10] = 0x80;             // answer to everyone
    if (dhcp_state == DHCP_RENEWING) memcpy(tx_frame + BOOTP + 12, my_ip, 4);
    memcpy(tx_frame + BOOTP + 28, my_mac, 6);
    put32(tx_frame + BOOTP + 236, 0x63825363UL);
    *o++ = 53; *o++ = 1; *o++ = type;
    if (type == 3 && dhcp_state != DHCP_RENEWING) {
        *o++ = 50; *o++ = 4; memcpy(o, dhcp_offer, 4); o += 4;
        *o++ = 54; *o++ = 4; memcpy(o, dhcp_server, 4); o += 4;
    }
    *o++ = 12; *o++ = n;
    memcpy(o, settings.network.name, n);
    o += n;
    *o++ = 60; *o++ = 4; *o++ = 'u'; *o++ = 'b'; *o++ = 'n'; *o++ = 't';
    *o++ = 55; *o++ = 4; *o++ = 1; *o++ = 3; *o++ = 6; *o++ = 43;
    *o++ = 255;
    put16(tx_frame + L4 + 4, (uint16_t)(o - (tx_frame + L4)));
    send_ip(everyone, everyone, 17, (uint16_t)(o - (tx_frame + L4)));
}

static void dhcp_ask(void)
{
    if (dhcp_state == DHCP_BOUND || dhcp_state == DHCP_RENEWING) {
        if (uptime >= dhcp_ends) {
            put_text("dhcp: lease over\n");
            dhcp_look();
        } else {
            dhcp_state = DHCP_RENEWING;
            dhcp_send(3);
            dhcp_next = uptime + 60;
            return;
        }
    }
    dhcp_state = DHCP_LOOKING;
    dhcp_id++;
    dhcp_send(1);
    if (dhcp_tries < 5) dhcp_tries++;
    dhcp_next = uptime + (1 << dhcp_tries);  // 2, 4, .. 32 seconds
}

static void dhcp_in(uint16_t len)
{
    __xdata uint8_t *o = rx_frame + OPTIONS;
    __xdata uint8_t *end = rx_frame + L4 + len;
    static __xdata uint8_t type, mask[4], router[4], server[4], controller[4], dns[4];
    static __xdata uint32_t lease;
    if (len < 8 + 240 + 3 || rx_frame[BOOTP] != 2 || get32(rx_frame + BOOTP + 4) != dhcp_id || !same(rx_frame + BOOTP + 28, my_mac, 6) ||
        get32(rx_frame + BOOTP + 236) != 0x63825363UL)
        return;
    type = 0;
    lease = 3600;
    memset(router, 0, 4);
    memset(server, 0, 4);
    memset(controller, 0, 4);
    memset(dns, 0, 4);
    memset(mask, 255, 3);
    mask[3] = 0;
    while (o < end && *o != 255) {
        uint8_t n;
        if (!*o) { o++; continue; }
        if (o + 1 >= end) return;
        n = o[1];
        if (n >= (uint16_t)(end - o) - 1) return;
        if (*o == 53 && n == 1) type = o[2];
        if (n >= 4) {
            if (*o == 1) memcpy(mask, o + 2, 4);
            if (*o == 6) memcpy(dns, o + 2, 4);
            if (*o == 3) memcpy(router, o + 2, 4);
            if (*o == 51) lease = get32(o + 2);
            if (*o == 54) memcpy(server, o + 2, 4);
            if (*o == 43 && n >= 6 && o[2] == 1 && o[3] == 4) memcpy(controller, o + 4, 4);
        }
        o += n + 2;
    }
    if (type == 2 && dhcp_state == DHCP_LOOKING) {
        memcpy(dhcp_offer, rx_frame + BOOTP + 16, 4);
        memcpy(dhcp_server, server, 4);
        dhcp_state = DHCP_ASKED;
        dhcp_send(3);
        dhcp_next = uptime + 4;
    } else if (type == 5 && (dhcp_state == DHCP_ASKED || dhcp_state == DHCP_RENEWING)) {
        uint8_t i;
        memcpy(my_ip, rx_frame + BOOTP + 16, 4);
        memcpy(my_netmask, mask, 4);
        memcpy(my_gateway, router, 4);
        memcpy(dhcp_controller, controller, 4);
        if (lease < 120) lease = 120;
        if (lease > 0x7FFFFFFFUL) lease = 0x7FFFFFFFUL;
        dhcp_ends = uptime + lease;
        dhcp_next = uptime + (lease >> 1);
        dhcp_tries = 0;
        if (dhcp_state == DHCP_ASKED) {
            put_text("dhcp: address ");
            for (i = 0; i < 4; i++) put_hex(my_ip[i]);
            put_char('\n');
        }
        dhcp_state = DHCP_BOUND;
        from_dhcp = true;
        dns_start(dns);
        arp_send(1, everyone, my_ip);
    } else if (type == 6 && dhcp_state != DHCP_BOUND && dhcp_state != DHCP_NOT) {
        dhcp_look();
    }
}

// --- TCP ---

#define HTTP 80
#define TLS 22                  // where UniFi's controllers connect to, not SSH
enum { TCP_LISTEN, TCP_SYN_SEEN, TCP_OPEN };
#define PATIENCE 10             // seconds a connection may stay quiet
#define PATIENCE_TLS 60         // there the switch has to calculate in between

// One connection for each of the two servers. The one that is worked on is in `tcp`, the other one waits.
typedef struct {
    uint16_t server;            // our port
    uint8_t state, mac[6], ip[4], tries;
    uint16_t port, mss, sent_at, left, segment, window;
    uint32_t seq, ack, heard;   // our next byte that is not confirmed; theirs that is expected
    bool fin_sent, got_data, answered, close;
    const __xdata uint8_t *data;
} tcp_t;
static __xdata tcp_t tcp, waiting;

static void tcp_use(uint16_t server)
{
    __xdata uint8_t *a = (__xdata uint8_t *)&tcp, *b = (__xdata uint8_t *)&waiting;
    uint8_t n, v;
    if (tcp.server == server) return;
    for (n = sizeof tcp; n--;) {
        v = *a;
        *a++ = *b;
        *b++ = v;
    }
}

static void tcp_send(uint8_t flags, uint16_t len)
{
    __xdata uint8_t *t = tx_frame + L4;
    uint8_t header = 20;
    put16(t, tcp.server);
    put16(t + 2, tcp.port);
    put32(t + 4, tcp.seq);
    put32(t + 8, tcp.ack);
    if (flags & SYN) {
        t[20] = 2;
        t[21] = 4;
        put16(t + 22, MSS);
        header = 24;
    }
    t[12] = header << 2;
    t[13] = flags;
    put16(t + 14, MSS);
    put32(t + 16, 0);
    if (len) memcpy(t + header, tcp.data, len);
    send_ip(tcp.mac, tcp.ip, 6, len + header);
}

// Send, or send again, what comes next.
static void tcp_push(void)
{
    tcp.sent_at = ticks;
    if (tcp.state == TCP_SYN_SEEN) {
        tcp_send(SYN | ACK, 0);
        return;
    }
    tcp.segment = tcp.left < tcp.mss ? tcp.left : tcp.mss;
    if (tcp.segment > tcp.window) tcp.segment = tcp.window ? tcp.window : 1;
    tcp.fin_sent = tcp.close && tcp.segment == tcp.left;
    tcp_send(tcp.fin_sent ? ACK | PSH | FIN : tcp.segment == tcp.left ? ACK | PSH : ACK, tcp.segment);
}

static void say(const __xdata uint8_t *data, uint16_t len, bool close)
{
    if (tcp.state != TCP_OPEN || tcp.answered) return;
    tcp.answered = true;
    tcp.close = close;
    tcp.data = data;
    tcp.left = len;
    tcp.tries = 0;
    tcp_push();
}

static void drop(void)
{
    if (tcp.state != TCP_LISTEN) tcp_send(RST | ACK, 0);
    tcp.state = TCP_LISTEN;
}

#ifdef WEB
void tcp_answer(const __xdata uint8_t *data, uint16_t len)
{
    tcp_use(HTTP);
    say(data, len, true);
}

bool tcp_idle(void)
{
    tcp_use(HTTP);
    return tcp.state == TCP_LISTEN;
}
#endif

void tls_say(const __xdata uint8_t *data, uint16_t len, bool close) __banked
{
    tcp_use(TLS);
    if (tcp.answered && !tcp.fin_sent) drop();       // something is still under way, and there is no room for more
    say(data, len, close);
}

bool tls_connected(void) __banked
{
    tcp_use(TLS);
    return tcp.state != TCP_LISTEN;
}

void tls_drop(void) __banked
{
    tcp_use(TLS);
    drop();
}

void tls_peer(__xdata uint8_t *ip) __banked
{
    tcp_use(TLS);
    memcpy(ip, tcp.ip, 4);
}

void tcp_refuse(uint16_t len)
{
    // An answer to somebody who is not our connection, so its numbers go through the frame, not our state
    __xdata uint8_t *t = tx_frame + L4;
    if (rx_frame[L4 + 13] & RST) return;
    put16(t, get16(rx_frame + L4 + 2));
    put16(t + 2, get16(rx_frame + L4));
    memcpy(t + 4, rx_frame + L4 + 8, 4);
    put32(t + 8, get32(rx_frame + L4 + 4) + len + ((rx_frame[L4 + 13] & (SYN | FIN)) ? 1 : 0));
    t[12] = 0x50;
    t[13] = RST | ACK;
    put32(t + 14, 0);
    put16(t + 18, 0);
    send_ip(rx_frame + 6, rx_frame + IP_SRC, 6, 20);
}

static void tcp_in(uint16_t len)
{
    __xdata uint8_t *t = rx_frame + L4;
    uint8_t header = t[12] >> 2 & 0x3C, flags = t[13], i;
    uint32_t seq, ack;
    uint16_t data;
    bool ours;
    if (len < 20 || header < 20 || header > len || !same(rx_frame + IP_DST, my_ip, 4)) return;
    data = len - header;
#ifdef WEB
    if (get16(t + 2) == HTTP) tcp_use(HTTP);
#endif
    if (get16(t + 2) == TLS) tcp_use(TLS);
    ours = tcp.state != TCP_LISTEN && get16(t) == tcp.port && same(rx_frame + IP_SRC, tcp.ip, 4);
    if (client_local && get16(t + 2) == client_local) {
        client_in(len);
        return;
    }
    if (get16(t + 2) != tcp.server) {
        tcp_refuse(data);
        return;
    }
    seq = get32(t + 4);
    ack = get32(t + 8);

    if ((flags & (SYN | ACK | RST)) == SYN) {
        if (ours && tcp.state == TCP_SYN_SEEN && tcp.ack == seq + 1) {       // the same again: another number would not fit the first answer
            tcp_push();
            return;
        }
        // Browsers open connections ahead and say nothing on them. Such a one gives way after half a second; before that
        // its request may be on the way. A busy one does not, and the caller tries again after a second.
        if (!ours && tcp.state != TCP_LISTEN && (tcp.got_data || (uint16_t)(ticks - tcp.sent_at) < TICKS_PER_SECOND / 2)) return;
        if (tcp.server == TLS && !tls_ready) {
            tcp_refuse(data);
            return;
        }
        memcpy(tcp.mac, rx_frame + 6, 6);
        memcpy(tcp.ip, rx_frame + IP_SRC, 4);
        tcp.port = get16(t);
        tcp.ack = seq + 1;
        tcp.seq = (uint32_t)ticks << 16 ^ uptime << 8 ^ tcp.port;
        tcp.window = get16(t + 14);
        tcp.mss = 536;
        for (i = 20; i + 3 < header && t[i];) {
            if (t[i] == 1) { i++; continue; }
            if (t[i] == 2) tcp.mss = get16(t + i + 2);
            if (t[i + 1] < 2 || t[i + 1] > 40) break;    // more than a header holds: `i` would wrap, and this never end
            i += t[i + 1];
        }
        if (tcp.mss > MSS) tcp.mss = MSS;
        if (tcp.mss < 64) tcp.mss = 64;
        tcp.state = TCP_SYN_SEEN;
        tcp.got_data = tcp.answered = tcp.fin_sent = false;
        tcp.left = tcp.segment = 0;
        tcp.tries = 0;
        tcp.heard = uptime;
        tcp_push();
        return;
    }
    if (!ours) {
        // Their side of the connection that was over for us before it was for them
        if (tcp.state == TCP_LISTEN && flags & FIN && get16(t) == tcp.port && same(rx_frame + IP_SRC, tcp.ip, 4)) {
            tcp.ack = seq + data + 1;
            tcp_send(ACK, 0);
        } else tcp_refuse(data);
        return;
    }
    if (flags & RST) {
        if (seq == tcp.ack) tcp.state = TCP_LISTEN;
        return;
    }
    if (!(flags & ACK)) return;
    tcp.heard = uptime;
    tcp.window = get16(t + 14);

    if (tcp.state == TCP_SYN_SEEN) {
        if (ack != tcp.seq + 1) return;
        tcp.seq++;
        tcp.state = TCP_OPEN;
        guard_connected();
        if (tcp.server == TLS) tls_open();
#ifdef WEB
        else http_open();
#endif
    } else if (tcp.answered && ack != tcp.seq) {
        uint32_t confirmed = ack - tcp.seq;
        if (confirmed > (uint32_t)tcp.segment + tcp.fin_sent) return;       // never sent
        tcp.tries = 0;
        if (confirmed > tcp.segment) {       // our end of it is done
            tcp.seq = ack;
            tcp.state = TCP_LISTEN;
            if (flags & FIN || data) {
                tcp.ack = seq + data + (flags & FIN ? 1 : 0);
                tcp_send(ACK, 0);
            }
            return;
        }
        tcp.seq = ack;
        tcp.data += (uint16_t)confirmed;
        tcp.left -= (uint16_t)confirmed;
        if (tcp.left || tcp.close) tcp_push();
        else tcp.answered = false;
    }

    if (seq != tcp.ack) {
        if (data || flags & FIN) tcp_send(ACK, 0);      // seen already, or one before it was lost
        return;
    }
    if (data) {
        tcp.ack += data;
        tcp.got_data = true;
        if (tcp.server == TLS) tls_data(t + header, data);
#ifdef WEB
        else if (!tcp.answered) http_data(t + header, data);
#endif
    }
    if (flags & FIN) {
        tcp.ack++;
        if (!tcp.answered) {                 // they left, and nothing is on its way to them
            say(0, 0, true);
            return;
        }
    }
    if ((data || flags & FIN) && !(tcp.answered && tcp.sent_at == ticks)) tcp_send(ACK, 0);
}

static void tcp_poll(void)
{
    if (tcp.state == TCP_LISTEN) return;
    if (uptime - tcp.heard > (tcp.server == TLS ? PATIENCE_TLS : PATIENCE) || tcp.tries > 6) {
        drop();
        return;
    }
    if ((tcp.state == TCP_SYN_SEEN || tcp.answered) && (uint16_t)(ticks - tcp.sent_at) > ((uint16_t)TICKS_PER_SECOND / 2) << tcp.tries) {
        tcp.tries++;
        tcp_push();
    }
}

// --- all of it ---

static void ip_in(uint16_t len)
{
    uint16_t total = get16(rx_frame + IP_LEN);
    if (len < L4 || rx_frame[IP] != 0x45 || total < 20 || total > len - IP || get16(rx_frame + IP_FRAGMENT) & 0x3FFF) return;
    total -= 20;
    if (rx_frame[IP_PROTO] == 17) {
        if (total >= 8 && get16(rx_frame + L4) == 53) dns_in(total);
        discover_in(total);
        inform_wake(total);
        if (total >= 8 && get16(rx_frame + L4 + 2) == 68 && get16(rx_frame + L4) == 67) dhcp_in(total);
        return;
    }
    if (all(my_ip, 0, 4)) return;
    if (rx_frame[IP_PROTO] == 1) icmp_in(total);
    if (rx_frame[IP_PROTO] == 6) tcp_in(total);
}

void net_start(void)
{
    // A flash without an address in it, or with one that is for many: answers to that would go to all or none
    if (my_mac[0] & 1 || all(my_mac, 0, 6)) {
        static const __code uint8_t spare[6] = {0x02, 'G', 'S', '1', '0', '5'};
        uint8_t i;
        for (i = 0; i < 6; i++) my_mac[i] = spare[i];
        put_text("mac: none in the flash, using 02:47:53:31:30:35\n");
    }
    tcp.server = TLS;
#ifdef WEB
    waiting.server = HTTP;
#endif
    dhcp_id = get32(my_mac + 2);
    dhcp_next = 2;                           // the ports need a moment to come up
}

void net_poll(void)
{
    static const __xdata uint8_t to_switches[6] = {0x01, 0x80, 0xC2};
    uint8_t budget = 8;
    while (budget--) {
        uint16_t len = frame_receive();
        time_poll();
        if (!len) break;
        entropy[len & 7] ^= TL0;
        entropy[TL0 & 7] += rx_frame[len - 1] ^ TH0;
        if (get16(rx_frame + ETH_TYPE) == 0x8100 && len > 22) {
            // From our own VLAN a frame should come without its tag; if the chip left it on, it goes here. So does the one of
            // what switches say to each other, whichever VLAN it is
            uint8_t i;
            if (!same(rx_frame, to_switches, 5) && (!settings.network.count || (get16(rx_frame + 14) & 0x0FFF) != settings.network.management)) continue;
            for (i = 12; i--;) rx_frame[i + 4] = rx_frame[i];
            rx_frame += 4;
            len -= 4;
        }
        if (same(rx_frame, to_switches, 6)) stp_in(len);
        if (get16(rx_frame + ETH_TYPE) == 0x88CC) lldp_in(len);
        if (get16(rx_frame + ETH_TYPE) == 0x8809) lag_in(len);
        if (get16(rx_frame + ETH_TYPE) == LOOPS_TYPE && len >= 19) loops_in();
        if (rx_port < PORTS && STP_STATE(rx_port) != FORWARDING) continue;        // the chip passes on what comes in on a closed port, too
        if (!(rx_frame[0] & 1) && !same(rx_frame, my_mac, 6)) continue;
        if (get16(rx_frame + ETH_TYPE) == 0x0806) arp_in(len);
        if (get16(rx_frame + ETH_TYPE) == 0x0800) ip_in(len);
        time_poll();
    }
    tcp_poll();
    if (waiting.state != TCP_LISTEN) {
        tcp_use(waiting.server);
        tcp_poll();
    }
    client_poll();
    dns_poll();
    discover_poll();
    lldp_poll();
    stp_poll();
    lights_poll();                           // here, so blinking goes on while a packet is encrypted
    if (dhcp_state != DHCP_NOT && uptime >= dhcp_next) dhcp_ask();
    if (all(my_ip, 0, 4) && uptime - dhcp_since >= FALLBACK_AFTER && dhcp_state == DHCP_LOOKING) {
        uint8_t i;
        for (i = 0; i < 4; i++) my_ip[i] = label_ip[i];
        memset(my_netmask, 255, 3);
        my_netmask[3] = 0;
        put_text("no dhcp server: 192.168.0.239\n");
        arp_send(1, everyone, my_ip);
    }
}
