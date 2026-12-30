#include <string.h>
#include "client.h"
#include "gcm.h"
#include "guard.h"
#include "hw.h"
#include "discover.h"
#include "dns.h"
#include "inform.h"
#include "lag.h"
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
#define WAKE_PORT 3478
#define PLAIN_FIRST 5120                 // before the adoption, without the devices
_Static_assert(PACKET + HEAD + PLAIN + GCM_TAG <= INFORM_SIZE && PACKET + HEAD + PLAIN_FIRST + GCM_TAG <= INFORM_FIRST, "an inform is longer than what is kept for it");

__xdata uint8_t inform_buffer[INFORM_SIZE];
#define buffer inform_buffer
static __xdata uint32_t next, sent_at, sequence;
static __xdata bool busy, locating, woken;    // woken: there is a reason not to wait for `next`

// A new network config is on trial until the controller has answered through it. If that does not happen, the old one
// comes back, and the new one is tried again after 10 minutes, 20, 40, .. 21 hours: perhaps only the controller was away.
#ifndef TRIAL                            // tests/unifi.py has less patience
#define TRIAL 150                        // seconds
#define PAUSE 600
#endif
#define PAUSES 7                         // doublings
static __xdata network_t before;
static __xdata uint8_t before_version[17], failed_version[17];
#define trial settings_frozen            // so nothing of it reaches the flash, whoever asks for a save
static __xdata uint8_t failures;
static __xdata uint32_t trial_ends, failed_until;
__xdata uint8_t inform_result, inform_uplink;

static const __code uint8_t default_key[16] = {0xBA, 0x86, 0xF2, 0xBB, 0xE1, 0x07, 0xC7, 0xC5, 0x7E, 0xB5, 0xF2, 0x69, 0x07, 0x75, 0xC7, 0x12};
static __xdata uint8_t key[16];          // the one the last packet went out with

void inform_soon(void) { next = uptime; }

// The controller has something for us. It sends 20 bytes that begin with 8888 to the address and port in our informs; UniFi's
// own find out theirs by STUN, for the case of a NAT between. Anybody can send that, so all it does is an inform, one a second at most.
void inform_wake(uint16_t len)
{
    const __xdata uint8_t *u = rx_frame + L4;
    if (len >= 28 && get16(u + 2) == WAKE_PORT && get32(u + 8) == 0x88880000UL && settings.adopted) woken = true;
}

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

// The lowest member speaks for all of them
static void lag_out(uint8_t p) __reentrant
{
    static __xdata link_t link;
    uint8_t i;
    out_text(",\"lag_idx\":1");
    if (lag_members & ((1 << p) - 1)) return;
    out_text(",\"lacp_state\":[");
    for (i = p; i < LAG_PORTS; i++) {
        if (!(lag_members >> i & 1)) continue;
        port_link(i, &link);
        out_text(i == p ? "{\"member_port\":" : ",{\"member_port\":");
        out_number(i + 1);
        flag("active", lag_active >> i & 1);
        number("speed", link.speed);
        out_char('}');
    }
    out_char(']');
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
    text("op_mode", settings.network.mirror_to == p + 1 ? "mirror" : lag_members >> p & 1 ? "aggregate" : "switch");
    if (lag_members >> p & 1) lag_out(p);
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
    if (settings.adopted) hosts_out(p);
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
    ip_field("connect_request_ip", my_ip);
    number("connect_request_port", WAKE_PORT);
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
             "\"switch_caps\":{\"feature_caps\":");
    out_text("1056876");
    out_text(",\"vlan_caps\":6,\"max_mirror_sessions\":1,\"max_aggregate_sessions\":1,\"max_lag_ports\":4},\"sys_stats\":{\"mem_total\":49152,\"mem_used\":36000,"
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

enum { STATUS, HEADERS, PACKET_HEAD, CONTENT, TAG, WHOLE, BROKEN };    // how far the answer has come
static __xdata uint8_t phase, collected;

static void send(void)
{
    __xdata uint8_t *h = buffer + PACKET;
    uint16_t len, head;
    inform_controller(asked);
    if (!get32(asked)) return;
    if (settings.adopted) memcpy(key, settings.key, 16);
    else memcpy(key, default_key, 16);

    hosts_scan(inform_uplink - 1);
    out_start(h + HEAD, settings.adopted ? PLAIN : PLAIN_FIRST);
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
    client_start(asked, PORT, h, head + len);
    phase = STATUS;
    collected = 0;
    busy = true;
}

// --- what we hear ---

static __xdata uint8_t *__xdata heard;   // JSON, all of it in memory: the message that comes by TLS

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

// Is the text 16 bytes in hexadecimal?
static bool parse_key(const __xdata uint8_t *s, __xdata uint8_t *to)
{
    return s && parse_hex(s, to, 16) && !s[32];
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

// The answer to an inform can be longer than there is memory. So it is taken apart as it comes, a character at a time, and
// only what counts is kept. That is believed when the last byte has come and the tag is right, not before: obey().
enum { TYPE, CMD, PORT_NUMBER, TIME, INTERVAL, WORDS, MGMT = WORDS, SYSTEM, NAMES, NOTHING = NAMES };
static const __code char *const __code names[NAMES] = {"_type", "cmd", "port", "server_time_in_utc", "interval", "mgmt_cfg", "system_cfg"};
#define WORD 24
#define LINE 128                         // of what is longer, the rest is left out
typedef struct {
    uint8_t depth, field, escape, digits, wide, name_len, line_len;
    bool in_string, is_name, naming, has_config, config_ok, bad;
    uint8_t word_len[WORDS], word[WORDS][WORD];              // as texts; empty when too long
    uint8_t authkey[33], cfgversion[17], led;
    uint8_t name[WORD], line[LINE];
} told_t;
#define told (*(__xdata told_t *)(inform_buffer + sizeof(reading_t)))
_Static_assert(sizeof(reading_t) + sizeof(told_t) <= INFORM_FIRST, "does not fit into the buffer");

// Behind the = of a line that begins with this name, or null
static const __xdata uint8_t *line_of(const __code char *name)
{
    const __xdata uint8_t *s = told.line;
    while (*name)
        if (*s++ != (uint8_t)*name++) return 0;
    return *s == '=' ? s + 1 : 0;
}

static void take(const __xdata uint8_t *from, __xdata uint8_t *to, uint8_t size)
{
    if (from && strlen((const char *)from) < size) strcpy((char *)to, (const char *)from);
}

static void line_ends(void)
{
    const __xdata uint8_t *value;
    told.line[told.line_len] = 0;
    told.line_len = 0;
#ifdef SHOW_CONFIG                       // for the lab: it holds the site's password hashes
    for (value = told.line; *value; value++) put_char(*value);
    put_char('\n');
#endif
    if (told.field == SYSTEM) {
        network_read_line(told.line);
        return;
    }
    take(line_of("authkey"), told.authkey, sizeof told.authkey);
    take(line_of("cfgversion"), told.cfgversion, sizeof told.cfgversion);
    value = line_of("led_enabled");
    if (value) told.led = *value;
}

// A character of a value in the outermost object
static void value_goes_on(uint8_t c)
{
    if (told.field < WORDS) {
        __xdata uint8_t *n = &told.word_len[told.field];
        if (*n < WORD - 1) told.word[told.field][(*n)++] = c;
        else told.word[told.field][0] = 0;
    } else if (told.field != NOTHING) {
        if (c == '\n') line_ends();
        else if (told.line_len < LINE - 1) told.line[told.line_len++] = c;
    }
}

static void string_ends(void)
{
    told.in_string = false;
    if (!told.naming) {
        if (told.depth == 1 && (told.field == MGMT || told.field == SYSTEM)) line_ends();
        return;
    }
    told.naming = told.is_name = false;
    told.name[told.name_len] = 0;
    for (told.field = 0; told.field < NAMES && !is(told.name, names[told.field]); told.field++) {}
    if (told.field == SYSTEM) told.has_config = true;
}

static void string_goes_on(uint8_t c)
{
    if (told.escape == 1) {
        told.escape = 0;
        if (c == 'n') c = '\n';
        else if (c == 't') c = '\t';
        else if (c == 'r') c = '\r';
        else if (c == 'u') {
            told.escape = 2;
            told.digits = told.wide = 0;
            return;
        }
    } else if (told.escape) {            // four digits
        if (c >= '0' && c <= '9') c -= '0';
        else if ((c | 32) >= 'a' && (c | 32) <= 'f') c = (c | 32) - ('a' - 10);
        else told.bad = true;
        if (told.escape < 4) told.wide |= c;
        told.digits = told.digits << 4 | c & 15;
        if (++told.escape < 6) return;
        told.escape = 0;
        c = told.wide ? '?' : told.digits;
    } else if (c == '\\') {
        told.escape = 1;
        return;
    } else if (c == '"') {
        string_ends();
        return;
    }
    if (told.naming) {
        if (told.name_len < WORD - 1) told.name[told.name_len++] = c;
    } else if (told.depth == 1) value_goes_on(c);
}

static void character(uint8_t c)
{
    if (told.in_string) {
        string_goes_on(c);
        return;
    }
    if (c == '"') {
        told.in_string = true;
        told.naming = told.depth == 1 && told.is_name;
        told.name_len = 0;
        if (told.depth == 1 && !told.naming && told.field == SYSTEM) {
            network_read_start();
            told.config_ok = true;
        }
    } else if (c == '{' || c == '[') {
        told.depth++;
        told.is_name = told.depth == 1;
    } else if (c == '}' || c == ']') {
        told.depth--;
        if (told.depth == 1) told.field = NOTHING;
    } else if (c == ',') told.is_name = told.depth == 1;
    else if (c > ' ' && c != ':' && told.depth == 1 && told.field < WORDS) value_goes_on(c);      // a number
}

static __xdata uint8_t status[12];       // HTTP/1.1 200
static __xdata uint8_t piece[HEAD];       // what comes next, until there is enough of it to be worked on
static __xdata uint16_t content;         // bytes of the packet's text, and of those the ones still to come
static __xdata uint16_t missing;

static void piece_is_full(void)
{
    uint8_t i, n = collected;
    collected = 0;
    if (phase == PACKET_HEAD) {
        phase = BROKEN;
        content = get16(piece + 38);
        if (memcmp(piece, "TNBU", 4) || get16(piece + 14) != 9 || get16(piece + 36) || content < GCM_TAG) return;
        content -= GCM_TAG;
        missing = content;
        gcm_start(key, piece + 16, 16, piece, HEAD);
        memset(&told, 0, sizeof told);
        told.field = NOTHING;
        phase = missing ? CONTENT : TAG;
    } else if (phase == CONTENT) {
        gcm_piece(piece, n);
        for (i = 0; i < n; i++) character(piece[i]);
        missing -= n;
        if (!missing) phase = TAG;
        time_poll();
    } else phase = gcm_right(piece, content) ? WHOLE : BROKEN;
}

void inform_data(__xdata uint8_t *data, uint16_t len)
{
    while (len--) {
        uint8_t c = *data++;
        if (phase == STATUS) {
            status[collected++] = c;
            if (collected < sizeof status) continue;
            phase = HEADERS;
            collected = 0;
        } else if (phase == HEADERS) {   // until there is an empty line
            if (c == (collected & 1 ? '\n' : '\r')) collected++;
            else collected = c == '\r';
            if (collected < 4) continue;
            phase = PACKET_HEAD;
            collected = 0;
        } else if (phase >= WHOLE) {     // and something behind it
            phase = BROKEN;
            return;
        } else {
            piece[collected++] = c;
            if (collected == (phase == PACKET_HEAD ? HEAD : phase == CONTENT && missing < 16 ? (uint8_t)missing : 16)) piece_is_full();
        }
    }
}

static void obey(void)
{
    static __xdata uint8_t new_key[16];
    const __xdata uint8_t *type = told.word[TYPE], *now = told.word[TIME], *version = told.cfgversion, *p = told.word[INTERVAL];
    if (told.bad) told.config_ok = false;
    if (*p) {
        uint8_t seconds = 0;
        while (*p >= '0' && *p <= '9' && seconds < 12) seconds = seconds * 10 + (*p++ - '0');
        if (locating) seconds = 5;       // somebody is about to switch it off again
        if (seconds >= 5) next = uptime + seconds;
    }
    if (!*type || is(type, "noop")) return;
    put_text("inform: told to ");
    for (p = type; *p >= ' ' && *p < 127; p++) put_char(*p);
    put_char('\n');

    if (!settings.adopted) {
        // The default key is public, so all that counts here is being given another one
        if (!is(type, "setparam")) return;
        if (!parse_key(told.authkey, new_key)) return;
        if (!settings.controller[0]) inform_controller(settings.controller);     // stay with the one that adopted
        if (*version) memcpy(settings.cfgversion, version, sizeof settings.cfgversion);
        adopted(new_key);
        next = uptime + 1;
        return;
    }

    // Each of its messages once: one that was recorded and is played back is not newer
    if (!*now || strlen((const char *)now) >= sizeof settings.server_time || !later(now, settings.server_time)) {
        put_text("inform: old message\n");
        return;
    }
    memcpy(settings.server_time, now, sizeof settings.server_time);

    if (is(type, "setparam")) {
        if (told.led) settings.dark = told.led == 'f';
        if (!*version || !strcmp((const char *)version, (const char *)settings.cfgversion)) return;
        if (!strcmp((const char *)version, (const char *)failed_version) && uptime < failed_until) return;
        if (told.has_config) {
            if (!told.config_ok || !network_read_end()) {        // the controller goes on showing it as not applied
                failed(version);
                return;
            }
            memcpy(&before, &settings.network, sizeof before);
            memcpy(before_version, settings.cfgversion, sizeof before_version);
            memcpy(&settings.network, &reading.network, sizeof reading.network);
            network_apply(&settings.network);
            trial = true;
            trial_ends = uptime + TRIAL;
        }
        memcpy(settings.cfgversion, version, sizeof settings.cfgversion);
        if (!trial) settings_save();
        woken = true;
    } else if (is(type, "setdefault")) {
        settings_forget_adoption();
        settings_save();
        network_apply(&settings.network);
        next = uptime + 5;
    } else if (is(type, "reboot")) {
        settings_save();
        restart();
    } else if (is(type, "cmd")) {
        if (is(told.word[CMD], "set-locate")) locating = true;
        if (is(told.word[CMD], "unset-locate")) locating = false;
        if (is(told.word[CMD], "port-recovery") && *told.word[PORT_NUMBER]) loops_forgive(*told.word[PORT_NUMBER] - '1');
        woken = true;                    // there may be more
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
    if (phase == STATUS || memcmp(status, "HTTP/1.", 7)) {
        result(INFORM_FAILED);
        return;
    }
    if (status[9] == '4' && status[10] == '0' && status[11] == '4') {
        result(settings.adopted ? INFORM_REFUSED : INFORM_PENDING);
        return;
    }
    if (status[9] != '2') {
        result(INFORM_REFUSED);
        return;
    }
    if (phase == HEADERS) return;
    if (phase != WHOLE) {
        unreadable();
        return;
    }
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
        return;
    }
    if (woken && uptime != sent_at) {           // while an inform was under way, too: its answer may be older than this
        woken = false;
        next = uptime;
    }
    if (get32(my_ip) && uptime >= next && !tls_busy) {
        next = uptime + 15;
        sent_at = uptime;
        send();
    }
}
