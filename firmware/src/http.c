#include <string.h>
#include "http.h"
#include "hw.h"
#include "inform.h"
#include "net.h"
#include "page.h"
#include "settings.h"
#include "stp.h"
#include "switch.h"
#include "text.h"

// GET /             the page
// GET /status       the ports as JSON
// POST /restart     POST /bootloader     POST /defaults
// POST /password                         X-Password: the new one in base64, or empty for the one on the label
// The POSTs need the header "X-GS105E: 1", which a page of another site cannot send, and a Host that is an IP address, which
// a name that such a site points at the switch is not. Everything needs the password, as basic authentication for the
// user root. Until one is set it is the last six characters of the serial number on the label; a switch that has no
// serial number in its flash lets everybody look, and set a password, but do nothing else before that.

#ifdef PROBE
void probe_out(void);
#endif

#define REQUEST_MAX 2048
#define ANSWER_MAX 4096

static __xdata uint8_t request[REQUEST_MAX + 1];
static __xdata uint16_t request_len;
static __xdata uint8_t answer[ANSWER_MAX];
static __xdata uint8_t todo;            // after the answer has gone: 1 restart, 2 to the bootloader
static __xdata uint32_t todo_since;
static __xdata uint8_t label[PASSWORD]; // the password on the label, or empty

#define SERIAL 21                       // bytes behind the MAC address, as Netgear's firmware reads them
#define LABEL 6
static __xdata uint8_t serial[SERIAL + 1];     // or empty

void http_start(void)
{
    uint8_t n;
    flash_read(FLASH_MAC + 6, serial, SERIAL);
    for (n = 0; n < SERIAL && serial[n] > ' ' && serial[n] < 127; n++) {}
    if (n < SERIAL && serial[n] && serial[n] != 0xFF) n = 0;      // something else than a text
    serial[n] = 0;
    if (n >= LABEL) memcpy(label, serial + n - LABEL, LABEL);
}

static const __xdata uint8_t *password(void) { return settings.password[0] ? settings.password : label; }

static void status(void)
{
    static __xdata link_t link;
    static __xdata uint16_t counter[4];
    static __xdata uint8_t controller[4];
    static const __code char *const __code words[] = {"starting", "no answer", "waiting for adoption", "connected", "refused"};
    uint8_t i;
    out_text("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n\r\n{\"mac\":\"");
    out_mac(my_mac);
    out_text("\",\"serial\":\"");
    for (i = 0; serial[i]; i++) out_char(serial[i] == '"' || serial[i] == '\\' ? '?' : serial[i]);
    out_text("\",\"version\":\"" VERSION "\",\"ip\":\"");
    out_ip(my_ip);
    out_text(from_dhcp ? "\",\"dhcp\":true" : "\",\"dhcp\":false");
    out_text(",\"controller\":\"");
    inform_controller(controller);
    out_ip(controller);
    out_text("\",\"unifi\":\"");
    out_text(words[inform_result]);
    out_text(settings.adopted ? "\",\"adopted\":true" : "\",\"adopted\":false");
    out_text(password()[0] ? ",\"password\":true" : ",\"password\":false");
    out_text(settings.password[0] ? ",\"own_password\":true" : ",\"own_password\":false");
    out_text(",\"uptime\":");
    out_number(uptime);
    out_text(",\"ports\":[");
    for (i = 0; i < PORTS; i++) {
        port_link(i, &link);
        out_text(i ? ",{\"up\":" : "{\"up\":");
        out_text(link.up ? "true" : "false");
        if (settings.network.port[i].link & LEFT_OUT) out_text(",\"left_out\":true");
        if (link.up && STP_STATE(i) != FORWARDING) out_text(",\"closed\":true");
        out_text(settings.network.off >> i & 1 ? ",\"off\":true,\"speed\":" : ",\"off\":false,\"speed\":");
        out_number(link.speed);
        port_counter(i, MIB_IN_OCTETS, 4, counter);
        out_text(",\"rx\":");
        out_big(counter);
        port_counter(i, MIB_OUT_OCTETS, 4, counter);
        out_text(",\"tx\":");
        out_big(counter);
        out_text("}");
        time_poll();
    }
    out_text("]}");
}

static bool starts(const __xdata uint8_t *p, const __code char *with)
{
    while (*with)
        if (*p++ != *with++) return false;
    return true;
}

// What follows this in the request, or null. `line` is in lower case and begins with the line feed before it.
static const __xdata uint8_t *has(const __code char *line)
{
    const __xdata uint8_t *p;
    for (p = request; *p; p++) {
        const __xdata uint8_t *q = p;
        const __code char *l = line;
        while (*l) {
            uint8_t c = *q++;
            if (c >= 'A' && c <= 'Z') c += 32;
            if (c != (uint8_t)*l) break;
            l++;
        }
        if (!*l) return q;
    }
    return 0;
}

// Up to the first character that is not base64; false if there is more than fits.
static bool base64(const __xdata uint8_t *from, __xdata uint8_t *to, uint8_t size)
{
    uint16_t bits = 0;
    uint8_t have = 0, c;
    for (;; from++) {
        c = *from;
        if (c >= 'A' && c <= 'Z') c -= 'A';
        else if (c >= 'a' && c <= 'z') c -= 'a' - 26;
        else if (c >= '0' && c <= '9') c += 52 - '0';
        else if (c == '+') c = 62;
        else if (c == '/') c = 63;
        else break;
        bits = bits << 6 | c;
        have += 6;
        if (have < 8) continue;
        have -= 8;
        if (!--size) return false;
        *to++ = bits >> have;
    }
    *to = 0;
    return true;
}

static __xdata uint32_t closed_until;

// Has the request the password? One guess in two seconds.
static bool allowed(void)
{
    static __xdata uint8_t given[80], padded[PASSWORD];
    const __xdata uint8_t *p, *right = password();
    uint8_t i, wrong = 0;
    if (!right[0]) return true;
    p = has("\nauthorization: basic ");
    if (!p) return false;
    if (uptime < closed_until) return false;
    memset(padded, 0, PASSWORD);
    if (base64(p, given, sizeof given)) {
        if (starts(given, "root:")) {
            p = given + 5;
            if (strlen((const char *)p) < PASSWORD) strcpy((char *)padded, (const char *)p);
        }
    }
    for (i = 0; i < PASSWORD; i++) wrong |= padded[i] ^ right[i];
    if (!wrong) return true;
    closed_until = uptime + 2;
    return false;
}

static void saved(void)
{
    out_text(settings_save() ? "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nSaved." : "HTTP/1.0 500 Internal Server Error\r\n\r\nThe flash did not take it.");
}

static void set_password(void)
{
    static __xdata uint8_t given[PASSWORD];
    const __xdata uint8_t *p = has("\nx-password: ");
    memset(given, 0, PASSWORD);
    if (!p || !base64(p, given, PASSWORD)) {
        out_text("HTTP/1.0 400 Bad Request\r\n\r\nThat is too long.");
        return;
    }
    if (!given[0] && !label[0]) {
        out_text("HTTP/1.0 400 Bad Request\r\n\r\nThis switch needs a password.");
        return;
    }
    memset(settings.password, 0, PASSWORD);
    strcpy((char *)settings.password, (const char *)given);
    saved();
}

// May this request change things? Says why not.
static bool trusted(void)
{
    static __xdata uint8_t ip[4];
    const __xdata uint8_t *host = has("\nhost: ");
    if (!has("\nx-gs105e: 1")) out_text("HTTP/1.0 403 Forbidden\r\n\r\nheader missing");
    else if (!host || !parse_ip(host, ip)) out_text("HTTP/1.0 403 Forbidden\r\n\r\nOpen this page by the switch's IP address, not by a name.");
    else if (!password()[0] && !starts(request, "POST /password ")) out_text("HTTP/1.0 403 Forbidden\r\n\r\nSet a password first.");
    else return true;
    return false;
}

static void handle(void)
{
    out_start(answer, ANSWER_MAX);
    if (!allowed()) {
        out_text("HTTP/1.0 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"GS105Ev2\", charset=\"UTF-8\"\r\nContent-Type: text/plain\r\n\r\nThe user name or the password is wrong or missing. The user name is root. Until another password is set, it is the last six characters of the serial number on the label.");
        tcp_answer(answer, out - answer);
        return;
    }
    if (starts(request, "GET / ")) page_out();
#ifdef PROBE
    else if (starts(request, "GET /probe ")) probe_out();
#endif
    else if (starts(request, "GET /status ")) status();
    else if (starts(request, "POST /restart ") || starts(request, "POST /bootloader ") || starts(request, "POST /defaults ")) {
        if (trusted()) {
            if (request[6] == 'd') settings_defaults();
            todo = request[6] == 'b' ? 2 : 1;
            todo_since = uptime;
            out_text("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nRestarting.");
        }
    } else if (starts(request, "POST /password ")) {
        if (!trusted()) {}
        else if (settings_frozen) out_text("HTTP/1.0 409 Conflict\r\n\r\nThe controller's new network settings are on trial. Try again in three minutes.");
        else set_password();
    } else out_text("HTTP/1.0 404 Not Found\r\n\r\nnot found");
    tcp_answer(answer, out - answer);
}

void http_open(void)
{
    request_len = 0;
}

void http_data(const __xdata uint8_t *data, uint16_t len)
{
    const __xdata uint8_t *end;
    if (len > REQUEST_MAX - request_len) {
        out_start(answer, ANSWER_MAX);
        out_text("HTTP/1.0 431 Request Header Fields Too Large\r\n\r\n");
        tcp_answer(answer, out - answer);
        return;
    }
    memcpy(request + request_len, data, len);
    request_len += len;
    request[request_len] = 0;
    end = has("\r\n\r\n");
    if (!end) return;
    request[end - request] = 0;              // what follows the headers is not searched for headers
    handle();
}

void http_poll(void)
{
    if (!todo || (!tcp_idle() && uptime - todo_since < 3)) return;
    put_text("restart asked for\n");
    if (todo == 1) restart();
    network_leave();
}
