# Here, we just include the config.mk from the standard generic implementation
include $(src_dir)/platform/$(PLATFORM)/config.mk

# We do need to make sure to include headers for the SM
ifeq ($(KEYSTONE_SM),)
$(error KEYSTONE_SM not defined for SM)
endif

ifeq ($(KEYSTONE_SDK_DIR),)
$(error KEYSTONE_SDK_DIR not defined)
endif

KEYSTONE_ENABLE_CTR ?= 1

platform-cflags-y = -I$(KEYSTONE_SM)/src -I$(src_dir)/platform/$(PLATFORM)/include \
                        -I$(KEYSTONE_SDK_DIR)/include/shared \
                        -DKEYSTONE_SMM_SIZE=0x200000UL

ifeq ($(KEYSTONE_ENABLE_CTR),1)
platform-cflags-y += -DKEYSTONE_ENABLE_CTR=1
endif

# Phase 2-5 / Step C: simulated CTR tamper SBI for ALERT_* flag demos.
# Off by default; production builds must keep this disabled.
KEYSTONE_DEBUG_TAMPER_SIM ?= 0
ifeq ($(KEYSTONE_DEBUG_TAMPER_SIM),1)
platform-cflags-y += -DKEYSTONE_DEBUG_TAMPER_SIM=1
endif
