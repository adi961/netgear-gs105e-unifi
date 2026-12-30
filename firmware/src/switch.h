// The switch part of the chip, and packets between it and this processor.
#ifndef SWITCH_H
#define SWITCH_H

#include <stdbool.h>
#include <stdint.h>

#define FRAME_MAX 1536
#define CPU_PORT 7

typedef struct {
    bool up, full_duplex;
    bool pause_in, pause_out;  // flow control
    uint16_t speed;            // Mbit/s
} link_t;

extern __xdata bool old_chip;  // the one in switches without -VB: Realtek's RTL8367B generation
bool switch_start(void);       // false: not the chip this firmware is for, and nothing was changed
void port_link(uint8_t port, __xdata link_t *out);
void port_counter(uint8_t port, uint8_t word, uint8_t words, __xdata uint16_t *out);     // 2 or 4 words, lowest first
uint32_t port_count(uint8_t port, uint8_t word) __banked;
enum { LIGHTS_NORMAL, LIGHTS_OFF = 2, LIGHTS_ON };
void lights(uint8_t how);
#define MIB_IN_OCTETS 0        // 4 words; the others have 2
#define MIB_IN_CRC 4
#define MIB_IN_FRAGMENTS 12
#define MIB_IN_JABBERS 14
#define MIB_IN_UNICAST 16
#define MIB_IN_DROPPED 18
#define MIB_IN_MULTICAST 20
#define MIB_IN_BROADCAST 22
#define MIB_IN_UNDERSIZE 36
#define MIB_OUT_LATE 70
#define MIB_OUT_COLLISIONS 74  // gave up after 16
#define MIB_OUT_DROPPED 78
#define MIB_OUT_UNICAST 82
#define MIB_OUT_MULTICAST 84
#define MIB_OUT_BROADCAST 86
#define MIB_OUT_OCTETS 60

extern __xdata uint8_t *__xdata rx_frame;   // the last packet, from its Ethernet header on, without the chip's tag
extern __xdata uint8_t tx_buffer[];         // put the next one at tx_frame
#define tx_frame (tx_buffer + 8)
extern __xdata uint8_t rx_port;
uint16_t frame_receive(void);          // its length, 0 for none
void frame_send_far(uint16_t len) __banked;      // from our address with 2 more or less in its first byte
void frame_send(uint16_t len);         // the chip fills in the IP, TCP and UDP checksums

#endif
