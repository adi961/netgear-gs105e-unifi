# UniFi firmware for the Netgear GS105Ev2

Replacement firmware that turns a **Netgear GS105Ev2** into a switch your **UniFi** controller adopts and manages like a
USW Flex Mini. No bridge, no container, no cloud: the switch speaks UniFi's protocol itself.

> [!WARNING]
> **Use at your own risk.** This firmware comes without any warranty. No responsibility is taken for any damage to
> devices, networks or data.

## Features

- Up to 32 networks; native and tagged VLANs for each port; management VLAN
- Port off, speed and duplex, flow control, isolation, egress limit, storm control, one mirror port
- Spanning tree, RSTP and STP: of several ways to the same place one is used and the others wait. Off at single ports,
  priority as in UniFi
- Loop protection: a port with a loop behind it is switched off, UniFi warns, and its button "Re-enable" brings it back
- Aggregation with LACP: one group, of ports 1 to 4; port 5 can only stand by for them
- Of a setting it cannot do for a port only that is left out, and its page says so. With impossible VLANs or addresses
  the whole config is refused
- Traffic, errors, link state, and the devices at each port (up to 64, 16 of them at the uplink)
- DHCP or a fixed address, name, locate, restart, forget; LLDP in both directions
- Port lights off; they still come on for locate, and for 20 seconds when something is plugged in. The power light
  cannot be switched off
- A config that cuts the switch off from its controller is undone after 150 seconds
- What is changed in UniFi arrives within about a second: the controller wakes the switch as it does with its own
- A small web page with port state, controller address, password, and a way back to Netgear's firmware

Not supported: IGMP snooping (a Flex Mini has none either), firmware updates from UniFi (the command is ignored), SSH,
HTTPS for the page or for reporting to the controller. Jumbo frames always pass, whatever the controller says.

## Is my switch supported?

It has to be a **GS105Ev2**. Other models, also similar ones such as the GS105E v1 or GS108E, are not supported.

There are two kinds with different chips and bootloaders, and both are supported. Netgear's page shows the bootloader
version: `V1.4.0.5-VB` is the newer kind, `V1.4.0.5` the older. Storm control is only approximate on the older one: its
chip counts bits, not frames. On a chip it does not know the firmware goes back to the bootloader.

## Installing

Get the image, `gs105e-unifi-<version>.bin`, from the
[releases](https://github.com/adi961/netgear-gs105e-unifi/releases), or [build it](#building) yourself.

1. Download Netgear's own firmware 1.6.0.25 and save a backup of your settings, so you can go back.
2. Connect one computer and nothing else, in the same network as the switch.
3. In Netgear's page: *Firmware* → *Enter Loader Mode*. The bootloader's page appears at the same address. It is reachable
   only from the same network, not through a router.
4. Upload the image.
5. The switch asks for an address by DHCP. Without a DHCP server it is at `192.168.0.239`.

Read [docs/hardware.md](docs/hardware.md#first-installation) before you start: it lists the ways back if something fails.

**Updating** and **going back to Netgear's firmware** work the same way: the button *Install other firmware* on the
switch's page leads to the bootloader. Without an upload, switching off and on leads back to where you were. An update
keeps the adoption and all settings.

## Adoption

A controller **on the same network** shows the switch about a minute after it starts, as *USW Flex Mini*, and there is
nothing to set up: neither with UniFi OS nor with a self-hosted Network application. The switch announces itself as a
Flex Mini does, and on *Adopt* the controller connects to it. How that works, and how well it is protected, is in
[docs/adoption.md](docs/adoption.md).

The switch also looks for a controller itself and reports to it, which works with one in another network, too. It looks
in this order:

1. the address the DHCP server names (option 43)
2. the name `unifi`
3. whoever asks for UniFi devices on the same network (UDP port 10001), as UniFi OS Server does every ten seconds
4. the gateway

For a self-hosted Network application in another network use one of the first two.

UniFi names devices after its own list of models, which has no Netgear switch in it, so it always says *USW Flex Mini* at
first. Rename it in the device's settings in UniFi, to *Netgear GS105Ev2* for example. The picture stays the Flex Mini's.

## The switch's page

**The user name is `root`, and the password is the last six characters of the serial number on the label**, until you set
another password.

Some switches have no serial number stored in them, only on the label: the page then asks you to set a
password, and allows nothing else before that. Do so at once, because whoever comes first sets it. Holding the reset button
for 5 seconds clears it.

The page has no HTTPS: the password is sent, and kept in the switch, unencrypted. Keep the switch in a network you trust.
To change anything, open the page by the switch's IP address, not by a name.

The reset button:

| Hold it for | |
|---|---|
| 5 seconds, until all lights come on | forgets everything: controller, VLANs, ports, address, password |
| 15 seconds | leads to Netgear's bootloader and forgets nothing |

## Building

You need Linux, Git, Python 3, make, and SDCC 4.6.0 with a few patches. RTLPlayground has a script that builds that
compiler:

    git clone https://github.com/RTLPlayground/firmware.git /tmp/rtlplayground
    /tmp/rtlplayground/sdcc/build.sh "$PWD/toolchain"

    make -C firmware                builds firmware/build/gs105e-unifi.bin

An SDCC in another place can be given with `make SDCC=...`; it needs the patches, too.

For the emulator and the tests you also need Go and Python's `cryptography`:

    emulator/setup.sh               builds the emulator
    make -C firmware emulate        runs the firmware on http://127.0.0.1:8080
    make -C firmware test           all tests, 6 minutes with 20 processors
    python3 tests/lab.py up         a real controller in Docker, with the emulated switch

These also need three files in `vendor/` that are Netgear's and therefore not in this repository:

- `GS105Ev2_V1.6.0.25.bin`, from Netgear's download page
- `GS105Ev2_loader_V1.4.0.5-VB.bin`, from Netgear's 1.5.0.4 download
- `fullflash.bin`, the flash dump in [libc0607/Realtek_switch_hacking](https://github.com/libc0607/Realtek_switch_hacking)

## How it is put together

| | |
|---|---|
| `firmware/src/` | the firmware, C for the 8051 inside the switch chip (RTL8367N) |
| `tools/image.py` | builds and checks update images |
| `emulator/` | support for this switch in the [rtl51](https://github.com/brennoo/rtl51) emulator |
| `tests/` | the tests, and a lab with a real controller |
| [docs/image-format.md](docs/image-format.md) | update image, flash layout, bootloader |
| [docs/adoption.md](docs/adoption.md) | how a controller adopts the switch, and what protects it |
| [docs/startup.md](docs/startup.md) | how the chip is set up |
| [docs/hardware.md](docs/hardware.md) | what a real switch showed, first installation, ways back |
| [docs/compiler.md](docs/compiler.md) | compiler problems and how they are avoided |

Reports from other switches are welcome, above all with the other bootloader. Please leave out serial number, MAC address
and passwords.

## Licence

[MIT](LICENSE).

## Credits and trademarks

This builds on the work of [RTLPlayground](https://github.com/RTLPlayground/firmware),
[rtl51](https://github.com/brennoo/rtl51) and
[Realtek_switch_hacking](https://github.com/libc0607/Realtek_switch_hacking). See
[THIRD-PARTY.md](THIRD-PARTY.md) for the licences of what was taken over.

Not affiliated with or endorsed by Netgear or Ubiquiti. Netgear, UniFi and Ubiquiti are trademarks of their owners.
