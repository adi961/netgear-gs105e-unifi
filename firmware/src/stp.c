// Spanning tree: IEEE 802.1D-2004, so RSTP, and STP with those who know nothing else or when UniFi says so. Of several ways
// to the same place one is used and the others wait, closed, until it is gone.
// Every port keeps the best that was said there: who is root, how far away, and who says so. The port with the best of all
// leads to the root. Where nobody says anything better than we would, we lead to it for the others. The rest is closed.
// The standard's state machines, whose words are used here, do little at a time and wait for each other; here all of it is
// looked at again when something has changed.
#include <string.h>
#include "hw.h"
#include "lag.h"
#include "net.h"
#include "settings.h"
#include "stp.h"
#include "switch.h"

#define NONE 255
#define HELLO 2                    // seconds, as all that follow: how often we speak
#define MAX_AGE 20
#define DELAY 15                   // in each state on the way to forwarding, when nobody agrees to go faster
#define EDGE_AFTER 3               // a port where nobody has spoken for that long leads to no switch
#define MOST 6                     // packets a second at one port

#define VECTOR 22                  // what is compared, lower is better:
#define COST 8                     // behind the root's priority and address: the way from there
#define BRIDGE 12                  // priority and address of who says so
#define PORT 20                    // and its port

enum { UNUSED, ALTERNATE, ROOT, DESIGNATED, BACKUP };      // as in the packets, but a backup calls itself alternate there
enum { CHANGE = 1, PROPOSAL = 2, IS_LEARNING = 0x10, IS_FORWARDING = 0x20, AGREEMENT = 0x40, HEARD_CHANGE = 0x80 };

typedef struct { uint8_t age, max_age, hello, delay; } times_t;

typedef struct {
    uint8_t vector[VECTOR];
    times_t times;
    uint8_t known;                 // seconds until what somebody else said there is forgotten; 0: the vector is ours
    uint8_t wait;                  // until the next state
    uint8_t change;                // how much longer to tell of a change
    uint8_t quiet;                 // since somebody spoke there
    uint8_t was_root, was_backup;  // seconds that this still matters
    uint8_t role, state, sent;
    bool up, full_duplex, edge, old;           // `old`: they speak STP there
    bool proposed, agree, agreed, heard_change, say;
} tree_t;

__xdata uint16_t stp_closed;
static __xdata tree_t tree[PORTS], *__xdata t;
__xdata uint8_t stp_ports;
static __xdata uint8_t mode, priority, root;  // `mode`: 0, STP_OLD or STP_RAPID; `root`: the port that leads there
static __xdata uint8_t best[VECTOR];           // ours: the root, how far it is from here, and us
static __xdata times_t times;
static __xdata uint8_t last_look;
static __xdata bool turn;
static __xdata uint32_t last_second;

// Ports that are bundled are one here: the lowest one stands for them.
static uint8_t group(uint8_t p) __reentrant
{
    uint8_t bit = 1 << p;
    if (!(lag_members & bit)) return bit;
    return lag_members & (bit - 1) ? 0 : lag_members & ~lag_blocked;
}

static void chip(void) __reentrant
{
    uint16_t now = 0;
    uint8_t p, q;
    for (p = 0; p < PORTS; p++) {
        q = p;
        if (lag_members >> p & 1)
            for (q = 0; !(lag_members >> q & 1); q++) {}
        if (stp_ports >> q & 1) now |= (uint16_t)(3 ^ tree[q].state) << (p << 1);
    }
    if (now == stp_closed) return;
    stp_closed = now;
    reg_write(0x0A00, ~now);
}

static void forget_addresses(uint8_t ports) __reentrant
{
    reg_write(0x0A38, 0);
    reg_write(0x0A36, ports);
}

// Ways have changed: the other ports' addresses may be elsewhere now, and the switches behind them hear of it.
static void changed(uint8_t from, bool there_too) __reentrant
{
    uint8_t p, ports = 0;
    for (p = 0; p < PORTS; p++) {
        __xdata tree_t *o = &tree[p];
        if (!o->up || o->edge || o->role != ROOT && o->role != DESIGNATED) continue;
        if (p != from) ports |= group(p);
        else if (!there_too) continue;
        if (!o->change) {
            o->change = o->old ? MAX_AGE + DELAY : HELLO + 1;
            o->say = true;
        }
    }
    if (ports) forget_addresses(ports);
}

static void enter(uint8_t p, uint8_t state) __reentrant
{
    t = &tree[p];
    if (t->state == state) return;
    t->state = state;
    t->wait = times.delay;
    if (state == DISCARDING) {
        t->agreed = false;
        forget_addresses(group(p));
    }
    t->say = true;
    chip();
    put_text("stp: port ");
    put_hex(p + 1);
    put_text(state == FORWARDING ? " open\n" : state == LEARNING ? " learns\n" : " closed\n");
    if (state == FORWARDING && !t->edge) changed(p, true);
}

static void our_vector(uint8_t p)
{
    best[PORT] = 0x80;
    best[PORT + 1] = p + 1;
}

// Who is root, and what that makes of each port
static void roles(void)
{
    static const __code uint32_t costs[] = {2000000, 200000, 20000, 20000};      // for 10, 100, 1000 Mbit/s
    static __xdata uint8_t way[VECTOR];
    static __xdata uint8_t p, i;
    static __xdata uint32_t cost;
    memset(best, 0, VECTOR);
    best[0] = best[BRIDGE] = priority;
    memcpy(best + 2, my_mac, 6);
    memcpy(best + BRIDGE + 2, my_mac, 6);
    memcpy(way, best, VECTOR);
    times.age = 0;
    times.max_age = MAX_AGE;
    times.hello = HELLO;
    times.delay = DELAY;
    root = NONE;
    for (p = 0; p < PORTS; p++) {
        t = &tree[p];
        if (!t->up || !t->known || !memcmp(t->vector + BRIDGE + 2, my_mac, 6)) continue;
        // `best` serves for this port's sum first, and the winner's is put back behind the loop
        memcpy(best, t->vector, VECTOR);
        cost = costs[reg_read(0x1352 + p) & 3];
        for (i = 4; i--;) {
            cost += best[COST + i];
            best[COST + i] = cost;
            cost >>= 8;
        }
        if (memcmp(best, way, VECTOR) >= 0) continue;
        memcpy(way, best, VECTOR);
        root = p;
        memcpy(&times, &t->times, sizeof times);
        times.age++;
    }
    memcpy(best, way, BRIDGE);
    best[BRIDGE] = priority;
    best[BRIDGE + 1] = 0;
    memcpy(best + BRIDGE + 2, my_mac, 6);
    for (p = 0; p < PORTS; p++) {
        uint8_t role;
        bool worse, other;
        t = &tree[p];
        if (!t->up) continue;
        our_vector(p);
        other = memcmp(best, t->vector, VECTOR) != 0;
        worse = memcmp(best, t->vector, VECTOR) > 0;
        if (p == root) role = ROOT;
        else if (!t->known || !worse) {
            role = DESIGNATED;
            if (t->known || other) {
                if (t->known || worse) t->agreed = false;
                t->known = 0;
                memcpy(t->vector, best, VECTOR);
                t->say = true;
            }
        } else role = memcmp(t->vector + BRIDGE + 2, my_mac, 6) ? ALTERNATE : BACKUP;
        if (role != t->role) {
            t->role = role;
            t->wait = times.delay;
            t->agree = t->agreed = false;
        }
        if (role == ROOT) t->was_root = times.delay;
        if (role == BACKUP) t->was_backup = 2 * HELLO;
    }
}

// What has to be closed is closed before anything opens.
static void settle(void) __reentrant
{
    uint8_t p;
    bool fast;
    roles();
    for (p = 0; p < PORTS; p++)
        if (tree[p].role == ALTERNATE || tree[p].role == BACKUP) enter(p, DISCARDING);
    if (root != NONE) {
        fast = mode == STP_RAPID && !tree[root].was_backup;
        for (p = 0; p < PORTS; p++) {
            t = &tree[p];
            if (t->role != DESIGNATED || t->edge) continue;
            // Another way to the root, or the one there asks whether it can open: below us nothing may lead back to it
            if (fast && tree[root].state != FORWARDING && t->was_root || tree[root].proposed && !t->agreed) enter(p, DISCARDING);
        }
        if (fast) enter(root, FORWARDING);
    }
    for (p = 0; p < PORTS; p++) {
        t = &tree[p];
        if (t->proposed) {                     // one that is closed can always agree
            t->proposed = false;
            if (t->role == ROOT || t->role == ALTERNATE) t->agree = t->say = true;
        }
        if (t->role == DESIGNATED && (t->agreed || t->edge)) enter(p, FORWARDING);
    }
}

static const __code uint8_t head[] = {
    0x01, 0x80, 0xC2, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0x88, 0x99, 0x04, 0x00, 0x00, 0xA0, 0, 0,  // the chip's tag, as for LLDP: out of one port, which comes last
    0, 0, 0x42, 0x42, 0x03,                    // length; LLC
};
#define BODY 25                    // in what we send
#define FLAGS 4                    // in there
#define SAID 5
#define TIMES 27

static void say(uint8_t p)
{
    __xdata uint8_t *f = tx_frame, *b = f + BODY;
    uint8_t flags, ports = group(p);
    t = &tree[p];
    t->say = false;
    if (t->old && t->role != DESIGNATED && (t->role != ROOT || !t->change)) return;
    t->sent++;
    memset(f, 0, 72);
    memcpy(f, head, sizeof head);
    memcpy(f + 6, my_mac, 6);
    f[19] = ports & -ports;
    if (t->old && t->role == ROOT) {           // tells the root of the change
        f[21] = 7;
        b[3] = 0x80;
        frame_send_far(72);
        return;
    }
    flags = t->change ? CHANGE : 0;
    if (t->old) {
        f[21] = 38;
        if (t->heard_change) flags |= HEARD_CHANGE;
    } else {
        f[21] = 39;
        b[2] = b[3] = 2;
        flags |= (t->role == BACKUP ? ALTERNATE : t->role) << 2;
        if (t->state >= LEARNING) flags |= IS_LEARNING;
        if (t->state == FORWARDING) flags |= IS_FORWARDING;
        else if (t->role == DESIGNATED) flags |= PROPOSAL;
        if (t->agree) flags |= AGREEMENT;
    }
    t->heard_change = false;
    b[FLAGS] = flags;
    our_vector(p);
    memcpy(b + SAID, best, VECTOR);
    b[TIMES] = times.age;
    b[TIMES + 2] = times.max_age;
    b[TIMES + 4] = times.hello;
    b[TIMES + 6] = times.delay;
    frame_send_far(72);
}

static uint8_t within(uint8_t v, uint8_t least, uint8_t most) { return v < least ? least : v > most ? most : v; }

// Which ports have a link, and what they are to start with
static void look(void) __reentrant
{
    uint8_t p, i, ports, up = 0;
    bool news = false;
    for (p = 0; p < PORTS; p++)
        if (reg_read(0x1352 + p) & 0x10) up |= 1 << p;
    for (p = 0; p < PORTS; p++) {
        ports = stp_ports >> p & 1 ? group(p) & up : 0;
        t = &tree[p];
        if (t->up == !!ports) continue;
        news = true;
        memset(t, 0, sizeof *t);
        t->state = DISCARDING;
        if (!ports) {
            forget_addresses(1 << p);
            continue;
        }
        t->up = true;
        t->old = mode == STP_OLD;
        for (i = 0; !(ports >> i & 1); i++) {}
        t->full_duplex = reg_read(0x1352 + i) >> 2 & 1;
        t->wait = DELAY;
    }
    if (news) {
        chip();
        settle();
    }
}

void stp_set(void) __banked
{
    __xdata network_t *n = &settings.network;
    uint8_t p, ports = 0, now = n->stp == STP_OFF ? 0 : n->stp;
    if (now)
        for (p = 0; p < PORTS; p++)
            if (!(n->port[p].link & NO_STP) && n->mirror_to != p + 1) ports |= 1 << p;
    if (now == mode && ports == stp_ports && n->stp_priority << 4 == priority) return;
    mode = now;
    stp_ports = ports;
    priority = n->stp_priority << 4;
    memset(tree, 0, sizeof tree);
    for (p = 0; p < PORTS; p++) tree[p].state = DISCARDING;
    reg_write(0x0800, mode ? 0x0080 : 0);      // its packets go to this processor and no further, or pass: see network_start()
    chip();
}

void stp_in(uint16_t len) __banked __reentrant
{
    __xdata uint8_t *b = rx_frame + 17;
    uint8_t p = rx_port, flags, role;
    signed char than;
    bool same;
    if (!mode || p >= PORTS || len < 21) return;
    if (lag_members & ~lag_blocked & 1 << p)
        for (p = 0; !(lag_members >> p & 1); p++) {}
    if (!(stp_ports >> p & 1) || !(group(p) >> rx_port & 1)) return;
    if (rx_frame[14] != 0x42 || rx_frame[15] != 0x42 || b[0] || b[1]) return;
    if (!tree[p].up) look();
    t = &tree[p];
    if (!t->up) return;
    if (b[3] == 0x80) {                        // STP: a change further down
        t->old = true;
        t->quiet = 0;
        if (t->role != DESIGNATED) return;
        t->heard_change = t->say = true;
        changed(p, true);
        return;
    }
    if (b[3] != 0 && (b[3] != 2 || b[2] < 2) || len < 17 + 35 || b[TIMES] >= b[TIMES + 2]) return;
    flags = b[FLAGS];
    role = b[3] ? flags >> 2 & 3 : DESIGNATED;
    t->quiet = 0;
    t->edge = false;
    t->old = mode == STP_OLD || !b[3];
    than = memcmp(b + SAID, t->vector, VECTOR);
    if (role == DESIGNATED) {
        same = t->known && !memcmp(b + SAID + BRIDGE + 2, t->vector + BRIDGE + 2, 6) && b[SAID + PORT + 1] == t->vector[PORT + 1];
        if (!memcmp(b + SAID + BRIDGE + 2, my_mac, 6) && b[SAID + PORT + 1] == p + 1) {
            enter(p, DISCARDING);              // our own, back at the same port
            t->wait = DELAY;
            return;
        }
        if (than < 0 || same) {
            if (than) {
                memcpy(t->vector, b + SAID, VECTOR);
                t->agree = t->agreed = false;
            }
            t->times.age = b[TIMES];
            t->times.max_age = within(b[TIMES + 2], 6, 40);
            t->times.hello = within(b[TIMES + 4], 1, 10);
            t->times.delay = within(b[TIMES + 6], 4, 30);
            t->known = 3 * t->times.hello;
            t->proposed = flags & PROPOSAL && !t->old && t->full_duplex;
        } else if (than > 0) {                 // it does not hear us, or not yet
            if (b[3] && flags & IS_LEARNING && t->role == DESIGNATED) {
                enter(p, DISCARDING);
                t->wait = DELAY;
            }
            t->say = true;
        }
    } else if (role != UNUSED && flags & AGREEMENT && t->role == DESIGNATED && than >= 0 && !t->old && t->full_duplex
               && !memcmp(b + SAID, best, COST)) t->agreed = true;
    settle();
    t = &tree[p];
    if (t->role == ROOT && flags & HEARD_CHANGE && t->old) t->change = 0;
    if (flags & CHANGE && t->state == FORWARDING) changed(p, false);
}

static void second(void) __reentrant
{
    uint8_t p;
    turn = !turn;                              // HELLO
    for (p = 0; p < PORTS; p++) {
        t = &tree[p];
        if (!t->up) continue;
        t->sent = 0;
        if (t->quiet < 255) t->quiet++;
        if (t->known && !--t->known) memset(t->vector, 255, VECTOR);
        if (t->was_root) t->was_root--;
        if (t->was_backup) t->was_backup--;
        if (turn && (t->role == DESIGNATED || t->role == ROOT && t->change)) t->say = true;
        if (t->change) t->change--;
        if (t->role != ROOT && t->role != DESIGNATED || t->state == FORWARDING) continue;
        if (t->role == DESIGNATED && !t->old && t->quiet >= EDGE_AFTER) t->edge = true;
        else if (t->wait) t->wait--;
        else enter(p, t->state + 1);
    }
    settle();
}

void stp_poll(void) __banked
{
    uint8_t p;
    if (!mode) return;
    if ((uint8_t)ticks >> 4 != last_look) {    // five times a second
        last_look = (uint8_t)ticks >> 4;
        look();
    }
    if (uptime != last_second) {
        last_second = uptime;
        second();
    }
    for (p = 0; p < PORTS; p++)
        if (tree[p].say && tree[p].up && tree[p].sent < MOST) say(p);
}
