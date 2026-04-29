################################################################################
#
# SM
#
################################################################################

ifeq ($(KEYSTONE_SM),)
$(error KEYSTONE_SM directory not defined)
else
include $(KEYSTONE)/mkutils/pkg-keystone.mk
endif

# Make the SM depend on the SDK since it contains the shared headers which
# specifiy the communication protocol between the host <> kernel <> sm <>
# runtime <> eapp. Consumer firmwares then depend on this target, and thus
# inherit these shared headers as well
KEYSTONE_SM_DEPENDENCIES += host-keystone-sdk
$(KEYSTONE_SM_CONFIGURE): host-keystone-sdk-install

ifeq ($(KEYSTONE_PLATFORM),mpfs)
HSS_DEPENDENCIES += keystone-sm
$(HSS_TARGET_CONFIGURE): keystone-sm-install

# Point HSS at the SM
HSS_MAKE_OPTS += KEYSTONE_SM=$(KEYSTONE_SM_BUILDDIR)

# Make keystone-sm dircleans also trigger hss-dircleans
keystone-sm-dirclean: hss-dirclean
else
OPENSBI_DEPENDENCIES += keystone-sm
$(OPENSBI_TARGET_CONFIGURE): keystone-sm-install

# Point OpenSBI at the correct location of the SM sources
OPENSBI_MAKE_ENV += PLATFORM_DIR=$(KEYSTONE_SM_BUILDDIR)/plat/

# Forward KEYSTONE_PLATFORM so the SM's plat/$(PLATFORM)/objects.mk picks
# the right carray entry (e.g. carray-platform_override_modules-y += generic)
# and pulls sm_init into the firmware link.  Without this, OpenSBI runs
# but sm_init is never referenced, leaving the firmware ~360 KiB lighter
# and the Keystone hooks dead.
OPENSBI_MAKE_ENV += KEYSTONE_PLATFORM=$(KEYSTONE_PLATFORM)

# For abi issue
OPENSBI_MAKE_ENV += PLATFORM_RISCV_TOOLCHAIN_DEFAULT=1

# Make keystone-sm dircleans also trigger opensbi-dirclean
keystone-sm-dirclean: opensbi-dirclean
endif

$(eval $(keystone-package))
$(eval $(generic-package))
