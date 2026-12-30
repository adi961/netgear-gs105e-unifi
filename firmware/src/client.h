// One outgoing TCP connection: sends a request, and hands the answer to inform_data() as it comes.
#ifndef CLIENT_H
#define CLIENT_H

#include <stdint.h>

enum { CLIENT_IDLE, CLIENT_ARP, CLIENT_SYN, CLIENT_SEND, CLIENT_RECEIVE, CLIENT_DONE, CLIENT_FAILED };
extern __xdata uint8_t client_state;
extern __xdata uint8_t client_port_in;        // the switch port the other side is behind
extern __xdata uint16_t client_local;         // our TCP port

// `data` may be written to as soon as the answer begins: by then all of it has arrived over there.
void client_start(const __xdata uint8_t *ip, uint16_t port, const __xdata uint8_t *data, uint16_t len);
void client_poll(void);
void client_arp(const __xdata uint8_t *mac, const __xdata uint8_t *ip);
void client_in(uint16_t len);

#endif
