#ifndef STP_H
#define STP_H

#include <stdint.h>

enum { STP_NEVER_SET, STP_OLD, STP_RAPID, STP_OFF };       // network_t.stp; the first is in settings of older versions
enum { DISCARDING = 1, LEARNING, FORWARDING }; // as the chip has it, two bits for each port
extern __xdata uint16_t stp_closed;            // all of them, inverted: 0 while everything is open
extern __xdata uint8_t stp_ports;             // where it is on, a bit for each
#define STP_STATE(port) (3 & ~(uint8_t)(stp_closed >> ((port) << 1)))
void stp_set(void) __banked;                   // network_apply(), behind lag_set()
void stp_poll(void) __banked;
void stp_in(uint16_t len) __banked __reentrant;            // a packet to 01:80:C2:00:00:00 is in rx_frame

#endif
