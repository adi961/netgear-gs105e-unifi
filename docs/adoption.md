# How a controller adopts the switch

There are two ways, and a switch without a controller offers both at the same time. Whichever comes first wins.

**The switch reports to a controller it knows of.** It sends informs with the key that every new UniFi device has, and the
controller's answer hands over another key when somebody clicks *Adopt*. For this the switch has to know the controller's
address.

**The controller connects to the switch.** This is how a USW Flex Mini in the same network is adopted, and it needs
nothing to be set up:

1. The switch announces itself every ten seconds: a broadcast to UDP port 10001, `02 06`, with its MAC address, IP
   address, name, model, version, and that it has no controller.
2. The controller shows it. On *Adopt* it connects to TCP port 22 and speaks TLS there, not SSH.
3. When the handshake is done it writes one JSON object, `{"type":"adopt","url":"http://...:8080/inform","authkey":"..."}`
   with some more in it, and hangs up.
4. The switch keeps key and address and sends its first inform with that key.

`firmware/src/discover.c` has the announcement, `firmware/src/tls.c` the rest.

A controller that connects in vain gives up on the switch, and does not take its informs with the common key any more
either. So the switch announces itself, and takes connections, only when it has everything ready for one. After a
connection that led to nothing it needs about 25 seconds to be ready again.

An adopted switch does not take connections on port 22, and, unlike a USW Flex Mini, does not announce itself. If it did,
a controller that is told to forget it could connect to it again before it knows that it is forgotten.

## TLS on an 8051

TLS 1.2 with one cipher suite, `ECDHE-ECDSA-AES128-GCM-SHA256`, and one curve, P-256. That is what a Flex Mini uses, and
Java and OpenSSL offer both. The controller wants a certificate for the name `ui.com` and does not check who signed it.
The switch makes a key and signs such a certificate itself at each start, in memory; nothing of it is in the flash, in the
image, or taken from a Ubiquiti device.

A point of the curve times a number is the slow part. A connection needs three such calculations and an inverse, of which
all but one do not depend on the other side, so they are made beforehand:

| | cycles | at 62.5 MHz |
|---|---|---|
| after the start: key, certificate, and the numbers for one connection | 720 million | 46 s |
| after a connection: the numbers for the next | 360 million | 23 s |
| while the controller waits: the shared secret, hashes, one signature | 130 million | 8 to 9 s, and up to 14 s when the page is loaded all the time |

`python3 tests/crypto.py speed` counts them. **These are estimates.** The emulator counts the processor's cycles as if
every byte of code came at once; the real chip fetches code in its banks from the flash, and how much that costs was not
measured by itself. The arithmetic that takes most of the time is in the common code, which the chip runs from memory. A controller
waits for about 30 seconds.

On a real switch the first announcement came about 60 seconds after the start, and `openssl s_client` had its connection
after 10 seconds, twice in a row. So it is somewhat slower than the estimate, and fast enough.

In between, the switch looks at the network about every 12 ms, so the page, DHCP and ping go on. An inform and a
connection can overlap: the memory for TLS lies behind the part of the inform's buffer that is needed before an adoption. Until then informs leave out the devices at the ports.

The arithmetic takes longer for some numbers than for others. Each secret number is used for one calculation while
somebody can watch, or for none; the certificate's key is used in multiplications only that take the same time or very
nearly so.

## Where the random numbers come from

The chip has no known source of random numbers. `random.c` hashes these together, and what it gives out cannot be worked
back to what it keeps:

- what a timer that runs at 5.2 MHz shows when a packet arrives, and that packet's last byte
- how long the flash takes to note a start, by the same timer
- what the memory holds when the power comes on, as far as nothing has overwritten it
- the number of the start, so no two starts are alike even if all else is
- the MAC address and the serial number, so no two switches are alike

Only the first three are secret, and nobody has measured how much is in them. It is likely to be tens of bits, not the 128
that the key sizes suggest: a computer on the same network sees most packets, too, and can guess when they arrived.
So this protects against somebody who listens to the network, not against somebody who puts much work into one adoption.

What it would give them is the switch's key for informs. The other way of adoption hides that key less: it is encrypted
with one that is public. And whoever can connect to a switch that has no controller can adopt it, as with UniFi's own
devices. Adopt it in a network you trust.
