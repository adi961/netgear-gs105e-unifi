# What only the real switch can show

The emulator models forwarding, VLANs, mirroring, isolation, the address table, link and flash. The rest of what the
firmware writes to the chip is only checked for the right value in the right register.

| What | Where it comes from | How to see it on the switch |
|---|---|---|
| The ports come up with these start values | Netgear's writes, `docs/startup.md` | a link at each port |
| Its own frames lose their VLAN tag inside a VLAN | the emulator; if the chip leaves it on, `net_poll()` takes it off | ping it after adopting |
| Only one VLAN reaches the processor | the VLAN table's bit 7 | no answer from another VLAN |
| Egress limit, 8 kbit/s steps at `0x038C` | Realtek's driver for the RTL8367C | iperf3 with a limit of 50 Mbit/s |
| Storm control in frames, meters 12 to 31 | register numbers from Realtek's driver, meters as Netgear uses them | a broadcast flood with a limit of 100 |
| 10 and 100 Mbit/s as the only speed offered | standard PHY registers | speed and duplex at the other end, and no receive errors |
| Spanning tree: closed ports, `0x0A00`, and its packets, `0x0800` | Realtek's driver | a cable from one port to another: one of them is closed |
| Loop protection | the chip's own detection, `0x18E0` to `0x18F1`, saw nothing on the old chip with a cable from port 2 to 3; our own packets do | the same with spanning tree off |
| Flow control | the pause bits in what the port offers | `ethtool` at the other end |
| The mirror port shows copies only | bit 11 of `0x121C`, Realtek's driver | tcpdump there: no broadcasts of others |
| Lights by force, `0x1B08` and `0x1B0A` | Realtek's driver; 2 is off, 3 is on | locate |
| LLDP leaves by one port, without a VLAN tag | the chip's `0x8899` tag, as Linux uses it for this chip family | tcpdump at two ports |
| Which port a packet came in at | the same tag, if bits 1 and 2 of `0x121A` are 0; with Netgear's `0x00BB` only packets to everybody or to a group have it | a cable from port 2 to 3: answers to our ARP seemed to come from the port of whatever came before |
| A closed port (`0x0A00`) | does not forward, but this processor still gets the packets to everybody that come in there | the same cable |
| LLDP packets reach the processor | `0x080E` | the topology in UniFi |
| Error counters | names from Linux's driver for this chip family | rarely: they count damaged frames |
| Coming back from the bootloader without an upload | the emulator; Netgear's firmware enters it the same way | the reset button for 15 seconds, then switch off and on |
| The reset button | Netgear's firmware reads pin 1 | hold it for 5 seconds |
| Random numbers from when packets come | the timer; the emulator's says nothing about the real one | not at all |

## Two kinds of GS105Ev2

Netgear's page shows the bootloader version; one that ends in `-VB` is the second kind. The two have different
bootloaders, and Netgear's firmware tells them apart by the chip's number in register `0x1300`: it sets up `0x6367`,
`0x0276` and `0x0597` in one way, and everything else in another. The switch this firmware was written for says
`V1.4.0.5-VB`. One without `-VB` has chip number `0x6000`, Realtek's RTL8367B generation. On any other number the
firmware goes back to the bootloader. What is different on `0x6000`:

- Netgear's firmware has no start values for it beyond the lights, so most of `docs/startup.md` is left out.
- The reset button is bit 1 of the processor's own port at SFR `0x95`, with its direction at `0x93`.
- The address table has 2048 entries and 64 more, instead of 4096 and 64, and its address is put together differently.
- The meters for storm control count bits only, in steps of 8 kbit/s; `0x1440` does nothing. UniFi's limit in frames is
  converted as if each had 250 bytes.

Both bootloaders take their address for the upload page from the registers `0x1723` to `0x1728` when the firmware hands
over to them: IP, netmask, gateway. The `-VB` one has no other source then, and sits at 0.0.0.0 without them. Started
with a spoiled header or by ESC instead, both say `Get information IP and MAC form flash` and are at 192.168.0.239 in the
emulator, with a DHCP server or without. Which address the real switch's flash gives them is not known: try the one it
had under Netgear's firmware, then 192.168.0.239.

## First installation

1. Connect a serial adapter first (3.3 V, 57600 8N1, only ground, RX and TX), and see the bootloader's text when the
   switch is plugged in. ESC in its first second must stop it at `loader start`. That is the way in when all else fails,
   so it is tried before anything is changed.
2. Keep Netgear's 1.6.0.25 image at hand, and a backup of its settings.
3. Connect one computer and nothing else, in the same network as the switch. In Netgear's page: Firmware, Enter Loader
   Mode. The bootloader keeps the address and shows its own page there, which takes the image without a login.
4. Look at the serial text, link and ping. If there is no network at all, three ways lead back to the bootloader's
   upload page:
   - hold the reset button for 15 seconds: at the address the switch had, else 192.168.0.239
   - switch it off and on five times, so the sixth start finds five that failed. A start fails when it ends within 20
     seconds, or when this build has never had a connection. The address is the one from the flash, see above.
   - ESC on the serial line, with the same address.
5. If neither the switch nor the bootloader answers, only a flash programmer helps.
6. Then adopt it, and only then connect the rest.

The firmware writes only what is its own: `flash_program_byte()` and `flash_erase_sector()` refuse everything but its
settings, its start log and the checksum in its header. The tests look at the whole flash after every run.

## Seen on the real switch, with this firmware

A build with `EXTRA=-DPROBE` answers `GET /probe` with what it measured. On a switch marked VB:

- The flash has 2 MB. MAC address and serial number are at `0x1FC000`, and `0xFC000` is empty. A flash of 1 MB, like the
  one the dump in `vendor/` came from, shows the same sector at both addresses.
- `TF0 = 0` does not clear timer 0's overflow flag; the emulator clears it. Time is kept by the timer's high byte.
- With negotiating switched off for a fixed speed, the other end took half duplex and the switch full: receive errors, and
  an address of zeros in the table. So the switch offers one speed only. 100 Mbit/s then carried 94, 10 carried 9, without
  errors. This was seen on a switch without `-VB`.
- Register `0x1336` reads `0x0041`: the clock is 62.5 MHz, and the timer counts a twelfth of it, as in the emulator.
- Timer 2's reload value is `0xFFDF`, and a byte on the serial line takes 870 counts of timer 0. That is 57600 baud, not
  the 38400 often named for this bootloader. No adapter was connected to see it.
- The page's "Install other firmware" leads to the bootloader at the switch's own address, and an upload there works.
- UniFi OS Server asks for devices on UDP port 10001 about every ten seconds. The switch takes it for its controller 9
  seconds after the start, and is adopted by it.
- Switching VLANs off in `0x07A8` is not enough. With the native VLANs, the check of what comes in (`0x07A9`) and the
  ports' tag rules left as they were, no DHCP answer reached the switch until it was restarted; the emulator shows
  nothing of it. Which of them does it was not looked for: all go back to what they were at the start.
- Chip number `0x6367`. Settings are written and read back; a restart keeps them, and so does an update: the switch was
  connected to its controller again 10 seconds after the start.
- Forgetting it in UniFi: it is back at "waiting for adoption" by itself, without a restart.
- It announces itself every ten seconds, first about 60 seconds after the start. A TLS connection to port 22 takes 10
  seconds. After *Adopt* in UniFi OS Server it was connected, had closed port 22 and announced itself no more. Which of
  the two ways that adoption took was not seen.
- Restart from UniFi: it is connected again by itself, still adopted.
- Locate from UniFi blinks the port lights, also when they are switched off.
- The port lights go off and on by force through `0x1B08` and `0x1B0A`. **The power light does not**: it stayed on with
  every light output of the chip forced off and on (`0x1B08` to `0x1B0D`), also with the unused ones enabled (`0x1B24`,
  `0x1B25`). Netgear's firmware shows no sign of controlling it either. The chip's other pins were not tried.

On a switch without `-VB`, chip number `0x6000`:

- It starts, gets an address by DHCP, is found by a Network application 10.6.109 and adopted. Restart, locate, the list
  of devices at each port, and an update that keeps the adoption work.
- 941 Mbit/s in both directions between two ports, with the data's checksums right. An egress limit of 50 Mbit/s gave 48.
- A native VLAN, isolation, and switching a port off and on do what they should.
- The reset button, held for 5 seconds, brings back the defaults.
- Storm control: of 20000 broadcasts a second, a limit of 100 let 400 through with 64 bytes each and 18 with 1400, for
  multicast the same. With `0x1440` set and 100 in the meter it was 1600 and 74, so the bit does nothing here.
- With a cable from port 2 to 3, spanning tree closes port 3 before anything goes round. The chip learns addresses also
  from packets that go to this processor only: our own was learned at port 2, and nothing for this processor arrived any
  more. So these packets have another sender.
- The same without spanning tree: loop protection switches port 3 off, after 2 seconds of storm at most.
- Not tried: port 4, storm control for unknown unicast, and the mirror port.

## Seen on the real switch, with Netgear's firmware

- Enter Loader Mode: the bootloader answered at the switch's address from the same network, and not through a router.
- Its page took Netgear's 1.6.0.25 as `POST /httpupg.cgi?cmd=fw_upgrade`, a form with the file as `fileField`, the same
  request the tests send. 26 seconds later the new firmware ran.
- The serial number is in the flash behind the MAC address, at `0xFC006`, up to 21 characters: Netgear's firmware reads
  it there, and its page showed the one on the label. Not every switch has one: in the dump in `vendor/`, from a switch with
  1 MB, there is a MAC address and nothing behind it.
