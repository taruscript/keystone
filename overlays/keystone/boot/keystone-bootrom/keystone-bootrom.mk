################################################################################
#
# bootrom
#
################################################################################

ifeq ($(KEYSTONE_BOOTROM),)
$(error KEYSTONE_BOOTROM directory not defined)
else
include $(KEYSTONE)/mkutils/pkg-keystone.mk
endif

KEYSTONE_BOOTROM_SM_SIZE ?= 0x1ff000
KEYSTONE_BOOTROM_FAST_BOOT ?= 0
KEYSTONE_BOOTROM_FAST_BOOT_I_KNOW_WHAT_I_AM_DOING ?= 0

define KEYSTONE_BOOTROM_BUILD_CMDS
	$(if $(filter 1,$(KEYSTONE_BOOTROM_FAST_BOOT)),echo "WARNING: BOOTROM_FAST_BOOT=1 disables real SM measurement/signing; attestation is invalid.";)
	$(MAKE) $(TARGET_CONFIGURE_OPTS) -C $(@D) \
		SANCTUM_SM_SIZE=$(KEYSTONE_BOOTROM_SM_SIZE) \
		BOOTROM_FAST_BOOT=$(KEYSTONE_BOOTROM_FAST_BOOT) \
		BOOTROM_FAST_BOOT_I_KNOW_WHAT_I_AM_DOING=$(KEYSTONE_BOOTROM_FAST_BOOT_I_KNOW_WHAT_I_AM_DOING) \
		all
endef

KEYSTONE_BOOTROM_INSTALL_IMAGES = YES
define KEYSTONE_BOOTROM_INSTALL_IMAGES_CMDS
	$(INSTALL) -m 0644 -D $(@D)/bootrom.bin $(BINARIES_DIR)/bootrom.bin
	$(INSTALL) -m 0644 -D $(@D)/bootrom.elf $(BINARIES_DIR)/bootrom.elf
endef

$(eval $(keystone-package))
$(eval $(generic-package))
