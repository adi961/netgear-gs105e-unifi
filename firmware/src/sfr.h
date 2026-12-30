// Special function registers of the RTL8367N's 8051. From RTLPlayground (MIT) and what Netgear's firmware does.
#ifndef SFR_H
#define SFR_H

#include <8051.h>
#include <stdint.h>

// Switch registers, 16 bits each
__sfr __at(0xA0) REG_GO;       // 1 reads, 3 writes
__sfr __at(0xA1) REG_BUSY;
__sfr __at(0xA2) REG_ADDR_H;
__sfr __at(0xA3) REG_ADDR_L;
__sfr __at(0xA4) REG_OUT_H;
__sfr __at(0xA5) REG_OUT_L;
__sfr __at(0xA6) REG_IN_H;
__sfr __at(0xA7) REG_IN_L;

// Pins of the older chip
__sfr __at(0x93) PIN_OUTPUT;   // a bit each, 0 is an input
__sfr __at(0x95) PIN_IN;

// Packets: moves 8-byte units between RAM and the switch
__sfr __at(0xB3) NIC_RAM_L;
__sfr __at(0xB4) NIC_RAM_H;
__sfr __at(0xB5) NIC_RING_L;
__sfr __at(0xB6) NIC_RING_H;
__sfr __at(0xB7) NIC_UNITS;    // write starts, 0 when done

// Flash
__sbit __at(0x80) FL_BUSY;
__sbit __at(0x82) FL_GO;
__sfr __at(0x9A) FL_MODE;
__sfr __at(0x9D) FL_DUMMY;
__sfr __at(0x9E) FL_CONF;
__sfr __at(0xA9) FL_ADDR0;
__sfr __at(0xAA) FL_ADDR1;
__sfr __at(0xAB) FL_ADDR2;
__sfr __at(0xAC) FL_DATA0;
__sfr __at(0xAD) FL_DATA1;
__sfr __at(0xAE) FL_DATA2;
__sfr __at(0xAF) FL_DATA3;
__sfr __at(0xB1) FL_CMD_READ;
__sfr __at(0xB2) FL_CMD;

#endif
