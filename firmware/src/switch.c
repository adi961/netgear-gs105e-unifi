#include "hw.h"
#include "sfr.h"
#include "switch.h"

// What Netgear's 1.6.0.25 writes when it starts, in its order; docs/startup.md says what was left out.
static const __code uint16_t settings[][2] = {
    {0x1B26, 0x0003}, {0x1B00, 0x14F4}, {0x1B03, 0x0087}, {0x1B01, 0x0001},      // lights
    {0x13C4, 0x00F5}, {0x13C3, 0x0000}, {0x1350, 0x0002}, {0x13A5, 0x0000},
};

// Only for the newer chip: Netgear's firmware leaves the older one as it comes out of its reset.
static const __code uint16_t new_chip_settings[][2] = {
    {0x1D32, 0x0004}, {0x1D3F, 0x0100},
    {0x13EB, 0x15BB}, {0x1303, 0x06D6}, {0x1304, 0x0700}, {0x13E2, 0x003F}, {0x13F9, 0x0090},
    {0x121E, 0x03CA}, {0x1233, 0x0352}, {0x1237, 0x00A0}, {0x123A, 0x0030}, {0x1239, 0x0084}, {0x0301, 0x1000},
    {0x13C4, 0x1076},
};

static const __code uint16_t nic_settings[][2] = {
    {0x1A46, 0x00FF}, {0x1A47, 0x0002},      // received packets: 0x300 units of 8 bytes
    {0x1A44, 0x00FE}, {0x1A45, 0x0003},      // packets to send: from there to 0x3fe
    {0x1A48, 0x0004}, {0x1A17, 0x0000}, {0x1A5C, 0x0001}, {0x1A16, 0x0001}, {0x1A15, 0x0003},
    {0x121A, 0x00B9}, {0x1219, 0x0080},      // port 7 is this processor, and all it gets has the tag
};

#define RX_RING 0x1800         // bytes
#define TX_FIRST 0x300         // units
#define HEADER 8

static __xdata uint8_t rx_header[HEADER];
static __xdata uint8_t rx_buffer[FRAME_MAX + 16];
__xdata uint8_t tx_buffer[HEADER + FRAME_MAX + 8];
__xdata uint8_t *__xdata rx_frame;
__xdata uint8_t rx_port;
__xdata bool old_chip;
static __xdata uint8_t tx_sequence;

static void write_all(const __code uint16_t (*list)[2], uint8_t n)
{
    while (n--) {
        reg_write((*list)[0], (*list)[1]);
        list++;
    }
}

static void pause(uint8_t t)
{
    uint16_t from = ticks;
    while ((uint16_t)(ticks - from) <= t) time_poll();
}

static void nic_start(void)
{
    uint8_t guard = 0;
    reg_set(0x1322, 0x20);
    while ((reg_read(0x1322) & 0x20) && ++guard) {}
    write_all(nic_settings, sizeof nic_settings / sizeof *nic_settings);
}

bool switch_start(void)
{
    uint8_t p;
    uint16_t id;
    reg_write(0x13C2, 0x0249);           // makes the ID readable
    id = reg_read(0x1300);
    reg_write(0x13C2, 0);
    put_text("chip ");
    put_hex(id >> 8);
    put_hex(id);
    put_char('\n');
    old_chip = id == 0x6000;
    if (!old_chip && id != 0x6367 && id != 0x0276 && id != 0x0597) return false;      // Netgear's code treats these three alike
    // Bits 4 to 6 choose the processor's clock; Netgear's code knows five. All times here are for 62.5 MHz.
    if ((reg_read(0x1336) & 0x70) != 0x40) put_text("the clock is not 62.5 MHz: time will run wrong\n");

    write_all(settings, sizeof settings / sizeof *settings);
    if (old_chip) PIN_OUTPUT &= ~2;      // the reset button
    else {
        write_all(new_chip_settings, sizeof new_chip_settings / sizeof *new_chip_settings);
        reg_set(0x1D25, 0x0002);
        reg_set(0x09DA, 0x0004);
    }
    nic_start();

    for (p = 0; p < PORTS; p++) reg_write(0x08A2 + p, 0x00BF);      // may send to ports 0 to 5 and 7
    reg_write(0x0A00, 0xFFFF);                                      // spanning tree: all open

    // The front ports' own circuits: down, a moment, then network_apply() brings them up
    reg_write(0x1D15, 0x0A69);
    for (p = 0; p < PORTS; p++) {
        reg_write(0x2000 + ((uint16_t)p << 5), 0x1940);
        if (!old_chip) reg_write(0x2014 + ((uint16_t)p << 5), 0);
    }
    pause(2);
    return true;
}

void port_link(uint8_t port, __xdata link_t *out)
{
    static const __code uint16_t speeds[] = {10, 100, 1000, 0};
    uint16_t v = reg_read(0x1352 + port);
    out->up = v >> 4 & 1;
    out->full_duplex = v >> 2 & 1;
    out->pause_in = v >> 5 & 1;
    out->pause_out = v >> 6 & 1;
    out->speed = out->up ? speeds[v & 3] : 0;
}

// Both lights of every port
void lights(uint8_t how)
{
    static __xdata uint8_t now;
    if (how == now) return;
    now = how;
    reg_write(0x1B08, 0x0155 * how);
    reg_write(0x1B0A, 0x0155 * how);
}

void port_counter(uint8_t port, uint8_t word, uint8_t words, __xdata uint16_t *out)
{
    uint8_t guard = 0, i;
    uint16_t at = (uint16_t)port * 0x7C + word;
    reg_write(0x1004, at >> 2);
    while ((reg_read(0x1005) & 1) && ++guard) {}
    at &= 3;
    for (i = 0; i < words; i++) out[i] = reg_read(0x1000 + at + i);
}

uint32_t port_count(uint8_t port, uint8_t word) __banked
{
    static __xdata uint16_t v[2];
    port_counter(port, word, 2, v);
    return (uint32_t)v[1] << 16 | v[0];
}

static bool dma(uint16_t ram, uint16_t ring, uint8_t units)
{
    uint16_t guard = 0;
    NIC_RAM_L = ram;
    NIC_RAM_H = ram >> 8;
    NIC_RING_L = ring;
    NIC_RING_H = ring >> 8;
    NIC_UNITS = units;
    while (NIC_UNITS)
        if (!++guard) return false;
    return true;
}

static uint16_t byte_pair(uint16_t low) { return reg_read(low + 1) << 8 | (reg_read(low) & 0xFF); }

uint16_t frame_receive(void)
{
    uint16_t len, at;
    uint8_t i;
    if (!byte_pair(0x1A04)) return 0;
    at = byte_pair(0x1A50) << 3;
    if (at >= RX_RING) at = 0;
    len = 0;
    if (dma((uint16_t)rx_header, at, 1)) {
        len = (uint16_t)rx_header[6] << 8 | rx_header[7];
        at += HEADER;
        if (at >= RX_RING) at -= RX_RING;
        if (rx_header[1] & 1 || len < 14 || len > sizeof rx_buffer - 8 || !dma((uint16_t)rx_buffer, at, (len + 7) >> 3)) len = 0;
    }
    reg_write(0x1A0E, 0x80);
    reg_write(0x1A0C, 1);                // done with it
    if (!len) return 0;
    rx_frame = rx_buffer;
    if (rx_buffer[12] == 0x88 && rx_buffer[13] == 0x99) {     // the chip's tag, 8 bytes behind the addresses
        if (len < 22) return 0;
        rx_port = rx_buffer[19] & 0x0F;
        for (i = 12; i--;) rx_buffer[i + 8] = rx_buffer[i];
        rx_frame += 8;
        len -= 8;
    }
    return len;
}

void frame_send(uint16_t len)
{
    uint16_t at, guard = 0;
    uint8_t units;
    if (len < 60) {
        while (len < 60) tx_frame[len++] = 0;
    }
    units = (len + HEADER + 7) >> 3;
    while (byte_pair(0x1A08) < units) {
        time_poll();
        if (++guard > 5000) {            // nothing leaves any more
            put_text("nic restart\n");
            nic_start();
            return;
        }
    }
    tx_buffer[0] = tx_sequence++;
    tx_buffer[1] = 7;                    // checksums: Ethernet, IP, TCP and UDP
    tx_buffer[2] = tx_buffer[3] = 0;
    tx_buffer[4] = tx_buffer[5] = 0xFF;
    tx_buffer[6] = len >> 8;
    tx_buffer[7] = len;
    at = byte_pair(0x1A52);
    if (at < TX_FIRST) at = TX_FIRST;
    if (dma((uint16_t)tx_buffer, at << 3 | 0x8000, units)) reg_write(0x1A0D, 1);
}

// For what switches say to each other, at one port. Not from our own address: with a cable back to another port, the chip
// would learn there that we are behind it, and what is for us would leave by that port.
void frame_send_far(uint16_t len) __banked
{
    tx_frame[6] ^= 2;
    frame_send(len);
}
