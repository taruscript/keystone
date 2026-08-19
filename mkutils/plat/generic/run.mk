######################
## QEMU run targets ##
######################

KEYSTONE_PORT   ?= 9821
QEMU_DBG_PORT   ?= $(shell echo $$(( $(KEYSTONE_PORT) + 1)) )
QEMU_DEBUG      := -gdb tcp::$(QEMU_DBG_PORT) -S

# Forwarded so the host can drive the untrusted-rop demo (vuln-server
# listens on 17777 inside the guest) and any other userspace TCP server
# we want to exploit from the outside.
DAEMON_PORT     ?= 17777
# Phase 10: UDP forward for keystone-watch.  The orchestration sends
# "freeze <pid>" datagrams here right after the exploit so the SM's
# preserve ring is locked before the busy-loop overwrites the attack
# samples.  SSH-dispatched commands are too slow (~50-200 ms) compared
# to the K=64 ring rotation window (~6 ms in QEMU).
WATCH_PORT      ?= 17778

QEMU_MEM        ?= 2G
QEMU_SMP        ?= 4


QEMU_CTR_FLAGS ?= smstateen=true,smcsrind=true,sscsrind=true,smctr=true,ssctr=true,sscofpmf=true,sstc=false
QEMU_USE_BOOTROM ?= 1

QEMU_MACHINE := virt
ifeq ($(QEMU_USE_BOOTROM),1)
QEMU_MACHINE := virt,rom=$(BUILDROOT_BUILDDIR)/images/bootrom.bin
endif

QEMU_FLAGS := -m $(QEMU_MEM) -smp $(QEMU_SMP) -nographic \
                -machine $(QEMU_MACHINE) \
                -cpu rv$(KEYSTONE_BITS),$(QEMU_CTR_FLAGS) \
                -bios $(BUILDROOT_BUILDDIR)/images/fw_jump.elf \
                -kernel $(BUILDROOT_BUILDDIR)/images/Image \
                -drive file=$(BUILDROOT_BUILDDIR)/images/rootfs.ext2,format=raw,if=none,id=hd0 \
                -device virtio-blk-device,drive=hd0 \
                -append "console=ttyS0 ro root=/dev/vda" \
                -netdev user,id=net0,net=192.168.100.1/24,dhcpstart=192.168.100.128,hostfwd=tcp:127.0.0.1:$(KEYSTONE_PORT)-:22,hostfwd=tcp:127.0.0.1:$(DAEMON_PORT)-:$(DAEMON_PORT),hostfwd=udp:127.0.0.1:$(WATCH_PORT)-:$(WATCH_PORT) \
                -device virtio-net-device,netdev=net0 \
                -device virtio-rng-pci \

ifneq ($(KEYSTONE_DEBUG),)
        QEMU_FLAGS += $(QEMU_DEBUG)
endif

run:
	$(call log,info,Starting QEMU)
	$(BUILDROOT_BUILDDIR)/host/bin/qemu-system-riscv$(KEYSTONE_BITS) $(QEMU_FLAGS)

# Same as `run` but tees the serial console (kernel + SM sbi_printf
# output) to /tmp/qemu.log so you can grep "[SM]" / "[host]" later
# instead of scrolling the terminal back.  Override the path with
# QEMU_LOGFILE=...
QEMU_LOGFILE ?= /tmp/qemu.log
run-log:
	$(call log,info,Starting QEMU (logging to $(QEMU_LOGFILE)))
	$(BUILDROOT_BUILDDIR)/host/bin/qemu-system-riscv$(KEYSTONE_BITS) $(QEMU_FLAGS) 2>&1 | tee $(QEMU_LOGFILE)

debug-connect:
	$(call log,info,Connecting to QEMU)
	$(BUILDROOT_BUILDDIR)/host/bin/riscv$(KEYSTONE_BITS)-buildroot-linux-gnu-gdb \
                -iex "set KEYSTONE=$(KEYSTONE)" \
                -x $(KEYSTONE)/scripts/gdb/generic.cfg
