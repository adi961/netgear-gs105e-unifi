#ifndef LAG_H
#define LAG_H

#include <stdint.h>

#define LAG_PORTS 5
#define BUNDLED 0x0F                           // those the chip can bundle: port 5 only stands by for them
extern __xdata uint8_t lag_members, lag_active, lag_blocked;      // a bit for each port; see lag.c
void lag_set(uint8_t members) __banked;        // network_apply(), before network_paths()
void lag_poll(void) __banked __reentrant;
void lag_in(uint16_t len) __banked __reentrant;            // an LACP packet is in rx_frame

#endif
