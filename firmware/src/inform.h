// The UniFi side: tells the controller about the switch every half minute and does what the answers say.
#ifndef INFORM_H
#define INFORM_H

#include <stdbool.h>
#include <stdint.h>

#define MODEL "USMINI"
#define MODEL_DISPLAY "USW Flex Mini"
#define MODEL_VERSION "2.1.6.762"

enum { INFORM_NOTHING, INFORM_FAILED, INFORM_PENDING, INFORM_CONNECTED, INFORM_REFUSED };
extern __xdata uint8_t inform_result;
extern __xdata uint8_t inform_uplink;     // the port that leads to the controller, from 1; 0 until it has answered
void inform_poll(void);
void lights_poll(void);
void inform_controller(__xdata uint8_t *ip);     // the address in use
void inform_soon(void);
void inform_wake(uint16_t len);          // a UDP packet, in rx_frame

// What the controller says when it does not wait for an inform but connects to us (tls.c). It came from the address `from`.
bool inform_adopt(__xdata uint8_t *words, const __xdata uint8_t *from) __banked;

// Holds an inform until it has been sent, then what is read from the answer. Until a controller has adopted the switch, an
// inform is short, and the part from INFORM_FIRST on is lent.h's.
#define INFORM_FIRST 5688
#define INFORM_SIZE 12684
extern __xdata uint8_t inform_buffer[INFORM_SIZE];

void inform_data(__xdata uint8_t *data, uint16_t len);     // the next part of the answer

#endif
