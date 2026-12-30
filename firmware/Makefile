# make            builds build/gs105e-unifi.bin, an update image for the bootloader's page
# make emulate    runs it in the emulator (emulator/setup.sh first); with WEB=1 B=build-web, on http://127.0.0.1:8080
# make test       all of tests/
# make WEB=1 B=build-web        the same with a web page on port 80, for looking into the switch. It is not needed for UniFi
ROOT := ..
SDCC ?= $(ROOT)/toolchain/bin/sdcc
AS := $(dir $(SDCC))sdas8051
B ?= build
VERSION ?= $(shell git describe --always --dirty 2>/dev/null || echo dev)

# hw.c, start.asm, the rest of COMMON and the compiler's library go to common code, 0x1000 to 0x3ffd. The rest goes to flash bank 3:
# LOW into the 4 KB before the image header that sits at 0x5000, BANKED behind it. Nothing in LOW runs before the guard
# has counted the start. BANK4 is what comes after bank 3 in the flash. Between banks only functions marked __banked can be
# called, and common code called from bank 4 must not call bank 3.
COMMON := main hw gcm text
LOW := neighbors
FAR := config lag loops stp tls p256 sha256 random
ASM := start field block cipher
BANKED := switch net client guard settings inform network dns discover
# --nogcse: with it on, SDCC 4.6.0 takes a parameter's old value after a loop that changed it (docs/compiler.md)
FLAGS := -mmcs51 --nogcse --model-large --std-c23 --opt-code-size --Werror -DVERSION='"$(VERSION)"' $(if $(WEB),-DWEB) $(EXTRA)
ifdef WEB
BANKED += http probe
FAR += page
endif
HEADERS := $(wildcard src/*.h)

all: $(B)/gs105e-unifi.bin

$(B):
	mkdir -p $@

# Changes only when the version does; these two have it in them
$(B)/version: FORCE | $(B)
	@echo '$(VERSION)' | cmp -s - $@ || echo '$(VERSION)' > $@
$(B)/main.rel $(B)/http.rel: $(B)/version
FORCE:

$(COMMON:%=$(B)/%.rel): $(B)/%.rel: src/%.c $(HEADERS) Makefile | $(B)
	$(SDCC) $(FLAGS) -c $< -o $@

$(BANKED:%=$(B)/%.rel): $(B)/%.rel: src/%.c $(HEADERS) Makefile | $(B)
	$(SDCC) $(FLAGS) --codeseg BANK3 --constseg BANK3 -c $< -o $@

$(LOW:%=$(B)/%.rel): $(B)/%.rel: src/%.c $(HEADERS) Makefile | $(B)
	$(SDCC) $(FLAGS) --codeseg BANK3LOW --constseg BANK3LOW -c $< -o $@

$(FAR:%=$(B)/%.rel): $(B)/%.rel: src/%.c $(HEADERS) Makefile | $(B)
	$(SDCC) $(FLAGS) --codeseg BANK4 --constseg BANK4 -c $< -o $@

$(ASM:%=$(B)/%.rel): $(B)/%.rel: src/%.asm | $(B)
	$(AS) -plosgff -o $@ $<

# --xram-size: Netgear's firmware uses the memory up to 0x7FC1; main.c looks whether it is there
# The banks' addresses have the bank's number in front, which is where a __banked call finds it
$(B)/firmware.ihx: $(COMMON:%=$(B)/%.rel) $(ASM:%=$(B)/%.rel) $(BANKED:%=$(B)/%.rel) $(LOW:%=$(B)/%.rel) $(FAR:%=$(B)/%.rel)
	$(SDCC) $(FLAGS) --code-loc 0x1000 --xram-loc 0x0001 --xram-size 0x7FBF -Wl-bBANK3=0x35014 -Wl-bBANK3LOW=0x34000 -Wl-bBANK4=0x44000 -Wl-r -o $@ $^

$(B)/gs105e-unifi.bin: $(B)/firmware.ihx $(ROOT)/tools/image.py
	python3 $(ROOT)/tools/image.py build $< $@

emulate: $(B)/gs105e-unifi.bin
	python3 $(ROOT)/tools/image.py flash $< $(ROOT)/vendor/fullflash.bin $(B)/flash.bin --mac 02:00:00:00:01:05
	cat $(B)/flash.bin $(B)/flash.bin > $(B)/flash2.bin   # see tests/emulator.py
	$(ROOT)/.cache/rtl51-gs105e boot $(B)/flash2.bin

clean:
	rm -rf $(B) build-web

test: $(B)/gs105e-unifi.bin
	$(MAKE) WEB=1 B=build-web
	python3 $(ROOT)/tests/all.py

.PHONY: all clean emulate test FORCE
