# What is set up at start, and what is not

`settings` and `nic_settings` in `firmware/src/switch.c` are writes that Netgear's 1.6.0.25 makes when it starts, read
from an emulator trace. What most of them mean is not known.

- Where Netgear's code reads a register, changes bits and writes it back, so does ours, but only for `0x1322`, `0x1D25`,
  `0x09DA` and `0x07A8`. The values in the two tables are written whole.
- Left out: the write of 0 to `0x1D21`, and the change of `0x1D15` from `0x0A69` to `0x0A6E` later on.
- The emulator has no analogue parts. That the ports come up on the real chip with only these writes is not tested.
- The older chip, number `0x6000`, gets only the first eight writes of `settings`, those Netgear's code makes there, too.
- The reset button is pin 1, low when pressed: bit 1 of `0x1D19`, on the older chip of SFR `0x95`. Of the 16 pins there it is the only one that makes
  Netgear's firmware restart and rewrite its settings.
