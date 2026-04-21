
# We override some of the variables that we get from the Buildroot
# infrastructure here. Specifically, we don't want to use the provided
# CFLAGS since these assume that the build target isn't firmware-like
# (i.e. we want nostdlib, nostartfiles, etc).

SANCTUM_SM_SIZE ?= 0x1ff000
BOOTROM_FAST_BOOT ?= 0
BOOTROM_FAST_BOOT_I_KNOW_WHAT_I_AM_DOING ?= 0

override CFLAGS := \
	-mcmodel=medany \
	-nostdlib -nostartfiles -fno-common -std=gnu11 \
	-static \
	-fPIC \
	-O2 -Wall \
	-DSANCTUM_SM_SIZE=$(SANCTUM_SM_SIZE) \
	-DBOOTROM_FAST_BOOT=$(BOOTROM_FAST_BOOT) \
	-DBOOTROM_FAST_BOOT_I_KNOW_WHAT_I_AM_DOING=$(BOOTROM_FAST_BOOT_I_KNOW_WHAT_I_AM_DOING)
O ?=.

# ^ consider taking out -g -Og and putting in -O2

bootloaders=\
	$(O)/bootrom.elf \
	$(O)/bootrom.bin

.PHONY: all
all: $(bootloaders)

.PHONY: clean
clean:
	rm -f $(bootloaders)

bootrom_sources = \
	./bootloader.S \
	./bootloader.c \
	./ed25519/*.c \
	./sha3/*.c

%.elf: $(bootrom_sources) bootloader.lds
	$(CC) $(CFLAGS) -I./ -L . -T bootloader.lds -o $@ $(bootrom_sources)

%.bin: %.elf
	$(OBJCOPY) -O binary --only-section=.text $< $@;
