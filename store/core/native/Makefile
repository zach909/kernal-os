# kos-core: x86-64 assembly, needs only GNU binutils (as, ld). No compiler, no libraries.
AS ?= as
LD ?= ld
OUT ?= ../../../kos/corebin

all: $(OUT)/kos-core

$(OUT)/kos-core: kos-core.s launch.s sha256.s hmac.s scrypt.s check.s keys.s messages.s asks.s services.s draw.s pointer.s font.s input.s secret.s devices.s tty.s ask.s live.s audit.s throttle.s admin.s actions.s layouts.s terminal.s chars.s printable.s linux.inc
	@mkdir -p $(OUT)
	$(AS) --64 --fatal-warnings -o $@.o kos-core.s
	$(LD) -m elf_x86_64 -pie --no-dynamic-linker -z noexecstack -z separate-code -z relro -z now \
	    --build-id=none --fatal-warnings -o $@.new $@.o
	@rm -f $@.o
	mv $@.new $@

clean:
	rm -f $(OUT)/kos-core $(OUT)/kos-core.o $(OUT)/kos-core.new
.PHONY: all clean
