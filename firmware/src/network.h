// VLANs, ports and our own address: read from the controller's system_cfg, and put into the chip.
#ifndef NETWORK_H
#define NETWORK_H

#include <stdbool.h>
#include <stdint.h>
#include "switch.h"

#define VLANS 32
#define NAME 24                    // bytes, with the zero at the end

typedef struct {
    uint16_t id;
    uint8_t members, untagged;     // a bit for each port, port 1 lowest
} vlan_t;

#define LINK_FULL 4                // with 1, 2, 3 for 10, 100, 1000 Mbit/s; 0 is autonegotiation
#define LINK 7
#define LOOP_PROTECTION 8          // beside them in `link`, so the settings of older versions still fit
#define AGGREGATED 16
#define NO_STP 64                  // spanning tree is off at this port
#define LEFT_OUT 32                // something the controller wants of this port cannot be done, and the rest was applied
enum { STORM_BROADCAST, STORM_MULTICAST, STORM_UNICAST, STORMS };

typedef struct {
    uint16_t native;               // VLAN of frames without a tag
    uint8_t link;
    uint8_t storms;                // a bit for each kind that has a limit
    uint16_t storm[STORMS];        // frames a second
    uint32_t limit;                // kbit/s out of this port, 0 for none
} port_t;

typedef struct {
    uint8_t count;                 // 0: no VLANs, every frame passes as it is, like in an unmanaged switch
    uint16_t management;           // the VLAN this processor is in
    vlan_t vlan[VLANS];
    port_t port[PORTS];
    uint8_t off, isolated, pause;  // a bit for each port: switched off, kept from other isolated ones, flow control
    uint8_t mirror_from : 4;               // port numbers from 1, or 0
    uint8_t stp_priority : 4;              // times 4096. Where older versions wrote zeros, as is the next one
    uint8_t mirror_to : 4;
    uint8_t stp : 4;                       // STP_OFF, ..
    uint8_t ip[4], netmask[4], gateway[4]; // ip all zero: DHCP
    uint8_t name[NAME];
} network_t;

void network_defaults(__xdata network_t *n) __banked;

// A config is read line by line, as it comes from the controller, into `reading`: start, each line with a zero at its end,
// and end, which says false when it is not something this switch can do. `reading` shares inform_buffer with other things.
typedef struct {
    network_t network;             // the result, after the end
    uint16_t id[VLANS];
    uint8_t usual[VLANS];          // 0 not in it, 1 tagged, 2 untagged
    uint8_t special[VLANS];        // ports that differ
    uint8_t tagged[VLANS], untagged[VLANS], off[VLANS];
    uint8_t by_hand, half, percent, second_lag;       // ports without autonegotiation, half duplex, storm limits in percent
    uint8_t rate[PORTS];
    bool too_many;                 // VLANs
} reading_t;
#define reading (*(__xdata reading_t *)inform_buffer)
void network_read_start(void) __banked;
void network_read_line(const __xdata uint8_t *line) __banked;
bool network_read_end(void) __banked;
void network_start(void);          // once, before the first network_apply()
void network_apply(const __xdata network_t *n) __reentrant;
void network_ports(void) __banked __reentrant; // speed, and on or off, for the ports where that has changed
void network_paths(void) __banked __reentrant; // who may send to whom
void network_leave(void);          // to the bootloader, with the ports as it expects them

#endif
