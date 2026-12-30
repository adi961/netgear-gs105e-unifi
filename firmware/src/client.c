#include <string.h>
#include "client.h"
#include "guard.h"
#include "hw.h"
#include "inform.h"
#include "net.h"
#include "switch.h"

__xdata uint8_t client_state, client_port_in;
__xdata uint16_t client_local;

static __xdata uint8_t to_ip[4], hop[4], to_mac[6], tries;
static __xdata uint16_t to_port, left, segment, mss, window, sent_at;
static __xdata uint32_t seq, expected, deadline;
static const __xdata uint8_t *__xdata data;

#define WINDOW 2920

static void send(uint8_t flags, uint16_t len)
{
    __xdata uint8_t *t = tx_frame + L4;
    uint8_t header = 20;
    put16(t, client_local);
    put16(t + 2, to_port);
    put32(t + 4, seq);
    put32(t + 8, expected);
    if (flags & SYN) {
        t[20] = 2;
        t[21] = 4;
        put16(t + 22, MSS);
        header = 24;
    }
    t[12] = header << 2;
    t[13] = flags;
    put16(t + 14, WINDOW);
    put32(t + 16, 0);
    if (len) memcpy(t + header, data, len);
    send_ip(to_mac, to_ip, 6, len + header);
}

static void push(void)
{
    sent_at = ticks;
    if (client_state == CLIENT_ARP) arp_send(1, everyone, hop);
    else if (client_state == CLIENT_SYN) send(SYN, 0);
    else {
        segment = left < mss ? left : mss;
        if (segment > window) segment = window ? window : 1;
        send(segment == left ? ACK | PSH : ACK, segment);
    }
}

static void enter(uint8_t state)
{
    client_state = state;
    tries = 0;
    if (state < CLIENT_RECEIVE) push();
}

void client_start(const __xdata uint8_t *ip, uint16_t port, const __xdata uint8_t *d, uint16_t len)
{
    memcpy(to_ip, ip, 4);
    net_hop(ip, hop);
    to_port = port;
    data = d;
    left = len;
    client_local = 0xC000 | ((client_local + 1 + ticks) & 0x3FFF);
    seq = get32(entropy);
    expected = 0;
    mss = 536;
    deadline = uptime + 45;
    enter(CLIENT_ARP);
}

void client_poll(void)
{
    if (client_state == CLIENT_IDLE || client_state >= CLIENT_DONE) return;
    if (uptime >= deadline || tries > 6) {
        if (client_state > CLIENT_SYN) send(RST | ACK, 0);
        client_state = CLIENT_FAILED;
        return;
    }
    if (client_state != CLIENT_RECEIVE && (uint16_t)(ticks - sent_at) > (uint16_t)TICKS_PER_SECOND << (tries > 3 ? 3 : tries)) {
        tries++;
        push();
    }
}

void client_arp(const __xdata uint8_t *mac, const __xdata uint8_t *ip)
{
    if (client_state != CLIENT_ARP || memcmp(ip, hop, 4)) return;
    memcpy(to_mac, mac, 6);
    client_port_in = rx_port;
    enter(CLIENT_SYN);
}

void client_in(uint16_t len)
{
    __xdata uint8_t *t = rx_frame + L4;
    uint8_t header = t[12] >> 2 & 0x3C, flags = t[13], i;
    uint32_t their = get32(t + 4), confirmed = get32(t + 8) - seq;
    uint16_t n = len - header;
    if (client_state < CLIENT_SYN || client_state > CLIENT_RECEIVE || get16(t) != to_port || memcmp(rx_frame + IP_SRC, to_ip, 4)) {
        tcp_refuse(n);
        return;
    }
    if (client_state == CLIENT_SYN) {
        if (!(flags & ACK) || confirmed != 1) return;
        if (flags & RST) client_state = CLIENT_FAILED;
        if ((flags & (SYN | RST)) != SYN) return;
        for (i = 20; i + 3 < header && t[i];) {
            if (t[i] == 1) { i++; continue; }
            if (t[i] == 2) mss = get16(t + i + 2);
            if (t[i + 1] < 2 || t[i + 1] > 40) break;    // more than a header holds: `i` would wrap, and this never end
            i += t[i + 1];
        }
        if (mss > MSS) mss = MSS;
        if (mss < 64) mss = 64;
        window = get16(t + 14);
        seq++;
        expected = their + 1;
        guard_connected();
        enter(CLIENT_SEND);
        return;
    }
    if (flags & RST) {
        if (their == expected) client_state = CLIENT_FAILED;
        return;
    }
    if (!(flags & ACK) || flags & SYN) return;
    window = get16(t + 14);
    if (client_state == CLIENT_SEND) {
        if (!confirmed || confirmed > segment) return;
        seq += confirmed;
        data += (uint16_t)confirmed;
        left -= (uint16_t)confirmed;
        enter(left ? CLIENT_SEND : CLIENT_RECEIVE);
        if (left) return;
    }
    if (!n && !(flags & FIN)) return;
    if (their != expected) {
        send(ACK, 0);
        return;
    }
    if (n) inform_data(t + header, n);
    expected += n;
    if (flags & FIN) {
        expected++;
        send(FIN | ACK, 0);
        client_state = CLIENT_DONE;
    } else send(ACK, 0);
}
