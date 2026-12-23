CC ?= gcc
CFLAGS = -std=c99 -O2 -Wall -Wextra -Werror -pedantic -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
LDFLAGS = -pie -Wl,-z,relro,-z,now
ROOT ?= ../../..
PYTHON ?= /usr/bin/python3
OUT ?= build

all: $(OUT)/kos-boot

$(OUT)/kos-boot: kos-boot.c splash.c splash.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) kos-boot.c splash.c -o $@ $(LDFLAGS)

# Prove the whole OS (kos/coreproof.py), and only if it passes write the manifest for the core and the
# interpreter (PYTHON=/abs/python3) as they are now. Do this when building the signed pre-boot image;
# the manifest then lives inside that image, not beside the files it vouches for. On x86-64 kos-core is
# built first, so the manifest covers it.
seal:
	@mkdir -p $(OUT)
	@test "$$(uname -m)" != x86_64 || $(MAKE) -C ../native
	cd $(ROOT) && python3 -m kos.coreproof seal $(abspath $(OUT)) --python "$$(realpath $(PYTHON))"

clean:
	rm -rf $(OUT)
.PHONY: all seal clean
