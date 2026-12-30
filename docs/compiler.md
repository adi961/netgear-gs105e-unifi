# The compiler's bug

SDCC 4.6.0 for the 8051 miscompiles this with its default options:

```c
void f(uint16_t len) {
    if (len < 60) while (len < 60) b[len++] = 0;
    use(len);           // gets the value len had before the loop
}
```

It showed as short packets that were padded but sent with their old length. `--nogcse` avoids it, and the Makefile sets
it for every file. Other options were not searched for the same fault; when something behaves impossibly, read the
`.asm` file next to the object in `firmware/build`.

One more, with `--nogcse` too:

```c
bool f(__xdata uint8_t *words, const __xdata uint8_t *from) {
    static __xdata uint8_t address[4];
    if (g(words, address)) from = address;
    memcpy(to, from, 4);    // always copies `address`
}
```

So a parameter is not given another value under a condition; copy what it points to instead.

# Start values

`static __xdata uint8_t a = 5;` outside a function does not work: the compiler's startup code writes such values with
`movx @r0`, whose high byte this chip takes from another register than it thinks. All `__xdata` begins as zero, so
choose what zero means.

# Fast memory

The compiler keeps intermediate results in the 128 bytes that can be reached fastest, each function in its own, and they
are full. When the linker says `Could not get .. consecutive bytes in internal RAM`, take a big expression apart, or mark a
function that need not be fast `__reentrant`: it keeps them on the stack. The stack begins behind these bytes and must
not be past `0xA0` when `field.asm`, `block.asm` and `cipher.asm` work there; the last two look at it, and `build/firmware.mem` says where
the stack begins.
