#ifndef LOOPS_H
#define LOOPS_H

#include <stdint.h>

#define LOOPS_TYPE 0x9000                     // of our own packets: loopback
extern __xdata uint8_t loops_off;             // a bit for each port that is off because of a loop
extern __xdata uint8_t loops_quiet;           // and for each that is kept from the others while we look for one
void loops_watch(uint8_t ports) __banked;     // network_apply(): which ports UniFi wants protected
void loops_poll(void) __banked;
void loops_in(void) __banked __reentrant;     // one of our packets may be in rx_frame
void loops_forgive(uint8_t port) __banked;    // on again, on UniFi's "port-recovery"

#endif
