#include <string.h>
#include "client.h"
#include "gcm.h"
#include "guard.h"
#include "hw.h"
#include "discover.h"
#include "dns.h"
#include "inform.h"
#include "loops.h"
#include "neighbors.h"
#include "net.h"
#include "settings.h"
#include "stp.h"
#include "switch.h"
#include "text.h"
#include "tls.h"

#define PACKET 512                       // room for the HTTP header before it
#define HEAD 40
#define PLAIN 10240                      // 64 devices and all the rest are about 9 KB
#define PORT 8080
_Static_assert(PACKET + HEAD + PLAIN + GCM_TAG <= INFORM_FIRST, "an inform is longer than what is kept for it");

__xdata uint8_t inform_buffer[INFORM_SIZE + 1];
#define buffer inform_buffer
static __xdata uint32_t next, sequence;
static __xdata bool busy, locating;

// A new network config is on trial until the controller has answered through it. If that does not happen, the old one
// comes back, and the new one is tried again after 10 minutes, 20, 40, .. 21 hours: perhaps only the controller was away.
#ifndef TRIAL                            // tests/unifi.py has less patience
#define TRIAL 150                        // seconds
#define PAUSE 600
#endif
#define PAUSES 7                         // doublings
static __xdata network_t before;
#define wanted (*(__xdata network_t *)tx_buffer)     // only while a config is read, and nothing is sent then
static __xdata uint8_t before_version[17], failed_version[17];
#define trial settings_frozen            // so nothing of it reaches the flash, whoever asks for a save
static __xdata uint8_t failures;
static __xdata uint32_t trial_ends, failed_until;
__xdata uint8_t inform_result, inform_uplink;

static const __code uint8_t default_key[16] = {0xBA, 0x86, 0xF2, 0xBB, 0xE1, 0x07, 0xC7, 0xC5, 0x7E, 0xB5, 0xF2, 0x69, 0x07, 0x75, 0xC7, 0x12};
static __xdata uint8_t key[16];          // the one the last packet went out with

void inform_soon(void) { next = uptime; }

void inform_controller(__xdata uint8_t *ip)
{
    const __xdata uint8_t *from = settings.controller;
    if (!get32(from)) from = dhcp_controller;
    if (!get32(from)) from = dns_controller;
    if (!get32(from)) from = found_controller;
    if (!get32(from)) from = my_gateway;
    memcpy(ip, from, 4);
}

// --- what we say ---

static void field(const char *name)
{
    out_text(",\"");
    out_text(name);
    out_text("\":");
}

static void number(const char *name, uint32_t v) { field(name); out_number(v); }
static void flag(const char *name, bool v) { field(name); out_text(v ? "true" : "false"); }

static void text(const char *name, const char *v)
{
    field(name);
    out_char('"');
    out_text(v);
    out_char('"');
}

static void ip_field(const char *name, const __xdata uint8_t *ip)
{
    field(name);
    out_char('"');
    out_ip(ip);
    out_char('"');
}

static void port_row(uint8_t p)
{
    static __xdata link_t link;
    static __xdata uint16_t big[4];
    static __xdata uint32_t in_multicast, in_broadcast, out_multicast, out_broadcast;
    port_link(p, &link);
    out_text(p ? ",{\"port_idx\":" : "{\"port_idx\":");
    out_number(p + 1);
    out_text(",\"media\":\"GE\",\"speed_caps\":1048623,\"port_poe\":false,\"poe_caps\":0,\"jumbo\":false");
    text("op_mode", settings.network.mirror_to == p + 1 ? "mirror" : "switch");
    flag("autoneg", !(settings.network.port[p].link & LINK));
    flag("flowctrl_rx", link.pause_in);
    flag("flowctrl_tx", link.pause_out);
    flag("enable", !(settings.network.off >> p & 1));
    if (loops_off >> p & 1) out_text(",\"error_disabled\":true,\"error_disabled_reason\":1");     // UniFi warns of the loop
    flag("is_uplink", p + 1 == inform_uplink);
    flag("up", link.up);
    number("speed", link.speed);
    flag("full_duplex", link.full_duplex);
    text("stp_state", !link.up ? "disabled" : STP_STATE(p) == FORWARDING ? "forwarding" : STP_STATE(p) == LEARNING ? "learning" : "discarding");
    port_counter(p, MIB_IN_OCTETS, 4, big);
    field("rx_bytes");
    out_big(big);
    port_counter(p, MIB_OUT_OCTETS, 4, big);
    field("tx_bytes");
    out_big(big);
    in_multicast = port_count(p, MIB_IN_MULTICAST);
    in_broadcast = port_count(p, MIB_IN_BROADCAST);
    out_multicast = port_count(p, MIB_OUT_MULTICAST);
    out_broadcast = port_count(p, MIB_OUT_BROADCAST);
    number("rx_multicast", in_multicast);
    number("rx_broadcast", in_broadcast);
    number("tx_multicast", out_multicast);
    number("tx_broadcast", out_broadcast);
    number("rx_packets", port_count(p, MIB_IN_UNICAST) + in_multicast + in_broadcast);
    number("tx_packets", port_count(p, MIB_OUT_UNICAST) + out_multicast + out_broadcast);
    number("rx_errors", port_count(p, MIB_IN_CRC) + port_count(p, MIB_IN_FRAGMENTS) + port_count(p, MIB_IN_JABBERS) + port_count(p, MIB_IN_UNDERSIZE));
    number("tx_errors", port_count(p, MIB_OUT_LATE) + port_count(p, MIB_OUT_COLLISIONS));
    number("rx_dropped", port_count(p, MIB_IN_DROPPED));
    number("tx_dropped", port_count(p, MIB_OUT_DROPPED));
    out_text(",\"mac_table\":[");
    hosts_out(p);
    out_text("]}");
    time_poll();
}

static void say(void)
{
    static __xdata uint8_t controller[4];
    uint8_t i;
    inform_controller(controller);
    out_text("{\"mac\":\"");
    out_mac(my_mac);
    out_text("\",\"serial\":\"");
    for (i = 0; i < 6; i++) {
        out_char("0123456789ABCDEF"[my_mac[i] >> 4]);
        out_char("0123456789ABCDEF"[my_mac[i] & 15]);
    }
    out_text("\",\"model\":\"" MODEL "\",\"model_display\":\"" MODEL_DISPLAY "\",\"version\":\"" MODEL_VERSION "\"");
    text("hostname", (const char *)settings.network.name);
    ip_field("ip", my_ip);
    // A controller that finds itself in the network of a pending device adopts it over SSH, which this one does not have.
    // Without the netmask it cannot tell, and hands over the key in an answer to this.
    if (settings.adopted) ip_field("netmask", my_netmask);
    ip_field("gateway_ip", my_gateway);
    out_text(",\"inform_url\":\"http://");
    out_ip(controller);
    out_text(":8080/inform\"");
    flag("default", !settings.adopted);
    number("state", settings.adopted ? 2 : 1);
    field("cfgversion");
    out_char('"');
    out_text((const char *)settings.cfgversion);
    out_char('"');
    number("uptime", uptime);
    flag("locating", locating);
    out_text(",\"discovery_response\":false,\"bootrom_version\":\"unknown\",\"inform_min_interval\":15,\"uplink\":\"eth0\",\"isolated\":false,"
             "\"internet\":true,\"has_fan\":false,\"has_temperature\":false,\"has_speaker\":false,\"has_eth1\":false,\"overheating\":false,"
             "\"total_max_power\":0,\"hw_caps\":0,\"fw_caps\":2,\"fw2_caps\":0,\"lldp_table\":[");
    lldp_out();
    out_text("],\"ssh_session_table\":[],"
             "\"switch_caps\":{\"feature_caps\":1048684,\"vlan_caps\":6,\"max_mirror_sessions\":1},\"sys_stats\":{\"mem_total\":49152,\"mem_used\":36000,"
             "\"mem_buffer\":0},\"system-stats\":{\"mem\":\"73.2\",\"uptime\":\"");
    out_number(uptime);
    out_text("\"},\"if_table\":[{\"name\":\"eth0\",\"up\":true,\"full_duplex\":true,\"speed\":1000,\"num_port\":5");
    ip_field("ip", my_ip);
    if (settings.adopted) ip_field("netmask", my_netmask);
    field("mac");
    out_char('"');
    out_mac(my_mac);
    out_text("\"}],\"port_table\":[");
    for (i = 0; i < PORTS; i++) port_row(i);
    out_text("]}");
}

static __xdata uint8_t asked[4];         // where the last packet went

static void send(void)
{
    __xdata uint8_t *h = buffer + PACKET;
    uint16_t len, head;
    inform_controller(asked);
    if (!get32(asked)) return;
    if (settings.adopted) memcpy(key, settings.key, 16);
    else memcpy(key, default_key, 16);

    hosts_scan(inform_uplink - 1);
    out_start(h + HEAD, PLAIN);
    say();
    len = out - (h + HEAD);
    if (out_full) {
        put_text("inform: does not fit\n");
        return;
    }
    memset(h, 0, HEAD);
    memcpy(h, "TNBU", 4);
    memcpy(h + 8, my_mac, 6);
    h[15] = 9;                           // encrypted, AES-GCM
    memcpy(h + 16, entropy, 4);          // an IV that no other packet has had, in this start or another
    memcpy(h + 20, start_number, 4);
    put32(h + 24, uptime);
    put32(h + 28, ++sequence);
    h[35] = 1;
    put16(h + 38, len + GCM_TAG);
    gcm_start(key, h + 16, 16, h, HEAD);
    gcm_seal(h + HEAD, len);
    len += HEAD + GCM_TAG;

    out_start(buffer, PACKET);
    out_text("POST /inform HTTP/1.0\r\nHost: ");
    out_ip(asked);
    out_text(":8080\r\nUser-Agent: AirControl Agent v1.0\r\nContent-Type: application/x-binary\r\nConnection: close\r\nContent-Length: ");
    out_number(len);
    out_text("\r\n\r\n");
    head = out - buffer;
    h -= head;
    memmove(h, buffer, head);
    client_start(asked, PORT, h, head + len, buffer, settings.adopted ? INFORM_SIZE : INFORM_FIRST - 1);
    busy = true;
}

// --- what we hear ---

static __xdata uint8_t *__xdata heard;   // JSON

// The value of a name in the outermost object, or null.
static __xdata uint8_t *find(const __code char *name)
{
    __xdata uint8_t *p = heard;
    uint8_t depth = 0;
    bool is_name = false;
    for (; *p; p++) {
        if (*p == '"') {
            __xdata uint8_t *q = ++p;
            const __code char *n = name;
            while (*p && *p != '"') {
                if (*p == '\\' && p[1]) p++;
                p++;
            }
            if (!*p) return 0;
            if (depth != 1 || !is_name) continue;
            is_name = false;
            while (*n && *q == (uint8_t)*n) q++, n++;
            if (*n || q != p) continue;
            do p++; while (*p == ' ' || *p == ':');
            return p;
        }
        if (*p == '{' || *p == '[') depth++;
        if (*p == '}' || *p == ']') depth--;
        if (*p == '{' || *p == ',') is_name = depth == 1;
    }
    return 0;
}

// Ends a string value and resolves its escapes, in place. After this nothing behind it can be found any more.
static __xdata uint8_t *string(__xdata uint8_t *p)
{
    __xdata uint8_t *from, *to, *start;
    if (!p || *p != '"') return 0;
    start = to = from = p + 1;
    while (*from && *from != '"') {
        uint8_t c = *from++;
        if (c == '\\') {
            if (!*from) return 0;
            c = *from++;
            if (c == 'n') c = '\n';
            else if (c == 't') c = '\t';
            else if (c == 'r') c = '\r';
            else if (c == 'u') {
                static __xdata uint8_t pair[2];
                if (!parse_hex(from, pair, 2)) return 0;
                c = pair[0] ? '?' : pair[1];
                from += 4;
            }
        }
        *to++ = c;
    }
    *to = 0;
    return start;
}

static bool is(const __xdata uint8_t *s, const __code char *word)
{
    if (!s) return false;
    while (*word)
        if (*s++ != (uint8_t)*word++) return false;
    return !*s;
}

// The value in a text of name=value lines; it ends at the line's end.
static __xdata uint8_t *line(__xdata uint8_t *s, const __code char *name)
{
    while (s && *s) {
        const __code char *n = name;
        while (*n && *s == (uint8_t)*n) s++, n++;
        if (!*n && *s == '=') return s + 1;
        while (*s && *s++ != '\n') {}
    }
    return 0;
}

// Copies up to the line's end; false, and nothing copied, when it is empty or too long.
static bool take(const __xdata uint8_t *from, __xdata uint8_t *to, uint8_t size)
{
    uint8_t n;
    if (!from) return false;
    for (n = 0; from[n] && from[n] != '\n'; n++)
        if (n == size - 1) return false;
    if (!n) return false;
    memcpy(to, from, n);
    to[n] = 0;
    return true;
}

// Numbers as text: is a greater than b?
static bool later(const __xdata uint8_t *a, const __xdata uint8_t *b)
{
    uint8_t la = strlen((const char *)a), lb = strlen((const char *)b);
    if (la != lb) return la > lb;
    return strcmp((const char *)a, (const char *)b) > 0;
}

// `version` cannot be had: leave it alone for a while, longer each time.
static void failed(const __xdata uint8_t *version)
{
    if (strcmp((const char *)version, (const char *)failed_version)) failures = 0;
    memcpy(failed_version, version, sizeof failed_version);
    failed_until = uptime + ((uint32_t)PAUSE << failures);
    if (failures < PAUSES) failures++;
}

// Does the text begin with 16 bytes in hexadecimal, and nothing else behind them on its line?
static bool parse_key(const __xdata uint8_t *s, __xdata uint8_t *to)
{
    return s && parse_hex(s, to, 16) && (!s[32] || s[32] == '\n');
}

static void adopted(const __xdata uint8_t *new_key)
{
    memcpy(settings.key, new_key, 16);
    settings.adopted = true;
    settings_save();
    put_text("inform: adopted\n");
}

bool inform_adopt(__xdata uint8_t *words, const __xdata uint8_t *from) __banked
{
    static __xdata uint8_t *__xdata type, *__xdata word, *__xdata url;
    static __xdata uint8_t new_key[16], address[4];
    heard = words;
    type = find("type");
    word = find("authkey");
    url = find("url");
    if (!is(string(type), "adopt") || !parse_key(string(word), new_key)) return false;
    url = string(url);
    memcpy(settings.controller, from, 4);
    if (url && !memcmp(url, "http://", 7) && parse_ip(url + 7, address) && get32(address)) memcpy(settings.controller, address, 4);    // else it is a name
    // An inform that is under way has the key every new device has. Its answer must not count any more.
    busy = false;
    client_state = CLIENT_IDLE;
    next = uptime;
    adopted(new_key);
    return true;
}

static void obey(void)
{
    static __xdata uint8_t *__xdata type, *__xdata mgmt, *__xdata config, *__xdata command, *__xdata time, *__xdata interval, *__xdata port;
    static __xdata uint8_t now[16], version[17], new_key[16];
    __xdata uint8_t *p;
    heard = buffer;
    type = find("_type");
    mgmt = find("mgmt_cfg");
    config = find("system_cfg");
    command = find("cmd");
    port = find("port");
    time = find("server_time_in_utc");
    interval = find("interval");
    if (interval) {
        uint8_t seconds = 0;
        while (*interval >= '0' && *interval <= '9' && seconds < 12) seconds = seconds * 10 + (*interval++ - '0');
        if (locating) seconds = 5;       // somebody is about to switch it off again
        if (seconds >= 5) next = uptime + seconds;
    }
    type = string(type);
    if (!type || is(type, "noop")) return;
    put_text("inform: told to ");
    for (p = type; *p >= ' ' && *p < 127 && p < type + 20; p++) put_char(*p);
    put_char('\n');
    mgmt = string(mgmt);

    if (!settings.adopted) {
        // The default key is public, so all that counts here is being given another one
        if (!is(type, "setparam")) return;
        if (!parse_key(line(mgmt, "authkey"), new_key)) return;
        if (!settings.controller[0]) inform_controller(settings.controller);     // stay with the one that adopted
        take(line(mgmt, "cfgversion"), settings.cfgversion, sizeof settings.cfgversion);
        adopted(new_key);
        next = uptime + 1;
        return;
    }

    // Each of its messages once: one that was recorded and is played back is not newer
    if (!take(string(time), now, sizeof now) || !later(now, settings.server_time)) {
        put_text("inform: old message\n");
        return;
    }
    memcpy(settings.server_time, now, sizeof now);

    if (is(type, "setparam")) {
        bool sent = config != 0;
        config = string(config);
#ifdef SHOW_CONFIG                       // for the lab: it holds the site's password hashes
        put_text("mgmt_cfg:\n");
        for (p = mgmt; p && *p; p++) put_char(*p);
        put_text("system_cfg:\n");
        for (p = config; p && *p; p++) put_char(*p);
        put_text("system_cfg ends\n");
#endif
        p = line(mgmt, "led_enabled");
        if (p) settings.dark = *p == 'f';
        if (!take(line(mgmt, "cfgversion"), version, sizeof version) || !strcmp((const char *)version, (const char *)settings.cfgversion)) return;
        if (!strcmp((const char *)version, (const char *)failed_version) && uptime < failed_until) return;
        if (sent && !config) {                   // not a config that was read and found nothing to do
            failed(version);
            return;
        }
        if (config) {
            if (!network_parse(config, &wanted)) {       // the controller goes on showing it as not applied
                failed(version);
                return;
            }
            memcpy(&before, &settings.network, sizeof before);
            memcpy(before_version, settings.cfgversion, sizeof before_version);
            memcpy(&settings.network, &wanted, sizeof wanted);
            network_apply(&settings.network);
            trial = true;
            trial_ends = uptime + TRIAL;
        }
        memcpy(settings.cfgversion, version, sizeof version);
        if (!trial) settings_save();
        next = uptime + 1;
    } else if (is(type, "setdefault")) {
        settings_forget_adoption();
        settings_save();
        network_apply(&settings.network);
        next = uptime + 5;
    } else if (is(type, "reboot")) {
        settings_save();
        restart();
    } else if (is(type, "cmd")) {
        command = string(command);
        if (is(command, "set-locate")) locating = true;
        if (is(command, "unset-locate")) locating = false;
        if (is(command, "port-recovery") && port) loops_forgive(*port - '1');
        next = uptime + 1;               // there may be more
    }                                    // an "upgrade" would be Ubiquiti's firmware: not for this switch
}

static void result(uint8_t r)
{
    if (r == INFORM_FAILED || r == INFORM_REFUSED) discover_failed(asked);
    static const __code char *const __code words[] = {"", "no answer", "waiting for adoption", "connected", "refused"};
    if (r == inform_result) return;
    inform_result = r;
    put_text("inform: ");
    put_text(words[r]);
    put_char('\n');
}

static void unreadable(void)
{
    put_text("inform: unreadable answer\n");
    result(INFORM_REFUSED);
}

static void hear(void)
{
    __xdata uint8_t *h = buffer;
    uint16_t len;
    buffer[client_got] = 0;
    if (client_got < 12 || memcmp(h, "HTTP/1.", 7)) {
        result(INFORM_FAILED);
        return;
    }
    if (h[9] == '4' && h[10] == '0' && h[11] == '4') {
        result(settings.adopted ? INFORM_REFUSED : INFORM_PENDING);
        return;
    }
    if (h[9] != '2') {
        result(INFORM_REFUSED);
        return;
    }
    while (*h && !(h[0] == '\r' && h[1] == '\n' && h[2] == '\r' && h[3] == '\n')) h++;
    if (!*h) return;
    h += 4;
    len = client_got - (uint16_t)(h - buffer);
    if (len < HEAD + GCM_TAG || memcmp(h, "TNBU", 4) || get16(h + 14) != 9 || get16(h + 36) || get16(h + 38) != len - HEAD) {
        unreadable();
        return;
    }
    len -= HEAD + GCM_TAG;
    gcm_start(key, h + 16, 16, h, HEAD);
    if (!gcm_open(h + HEAD, len)) {
        unreadable();
        return;
    }
    memmove(buffer, h + HEAD, len);
    buffer[len] = 0;
    result(settings.adopted ? INFORM_CONNECTED : INFORM_PENDING);
    if (trial) {
        trial = false;
        settings_save();
        put_text("inform: the new network works\n");
    }
    obey();
}

// Lights that are switched off come back for a while when something is plugged in.
#define SHOW (20 * TICKS_PER_SECOND / 8)

void lights_poll(void)
{
    static __xdata uint8_t links, last, show, p, up;
    static __xdata link_t link;
    if ((uint8_t)ticks >> 3 != last) {   // every 8 ticks
        last = (uint8_t)ticks >> 3;
        if (show) show--;
        up = 0;
        for (p = 0; p < PORTS; p++) {
            port_link(p, &link);
            if (link.up) up |= 1 << p;
        }
        if (up & ~links) show = SHOW;
        links = up;
    }
    lights(button_long ? LIGHTS_ON : locating ? (ticks & 32 ? LIGHTS_ON : LIGHTS_OFF) : settings.dark && !show ? LIGHTS_OFF : LIGHTS_NORMAL);
}

void inform_poll(void)
{
    if (trial && !busy && uptime >= trial_ends) {
        put_text("inform: no controller through the new network, back to the old one\n");
        trial = false;
        failed(settings.cfgversion);
        memcpy(&settings.network, &before, sizeof before);
        memcpy(settings.cfgversion, before_version, sizeof before_version);
        network_apply(&settings.network);
        next = uptime + 3;
    }
    if (busy) {
        if (client_state < CLIENT_DONE) return;
        busy = false;
        next = uptime + (trial || locating ? 5 : settings.adopted ? 28 : 10);
        if (client_state == CLIENT_DONE) {
            inform_uplink = client_port_in + 1;      // not before: somebody else may have the controller's address, too
            hear();
        } else result(INFORM_FAILED);
        client_state = CLIENT_IDLE;
    } else if (get32(my_ip) && uptime >= next && !tls_busy) {
        next = uptime + 15;
        send();
    }
}
