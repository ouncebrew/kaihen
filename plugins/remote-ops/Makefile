# SPDX-License-Identifier: MIT
ifeq ($(strip $(DEVKITPRO)),)
$(error Please set DEVKITPRO in your environment)
endif

# The plugin authenticates with a per-deployment HMAC key that is not tracked.
# Copy the example once before building:
#   cp source/remote_ops_key_private.h.example source/remote_ops_key_private.h
ifeq ($(wildcard source/remote_ops_key_private.h),)
$(error missing source/remote_ops_key_private.h - copy source/remote_ops_key_private.h.example and set your own key)
endif

# One source, several instances. Each instance needs its own port so they can run
# side by side: 28902 (original), 28903 (stage0 sibling), 28904 (BIS/staging).
TARGET ?= remote-ops
PLUGIN_PORT ?= 28902
BUILD := build
PREFIX := $(DEVKITPRO)/devkitA64/bin/aarch64-none-elf-
include $(DEVKITPRO)/libounce/switch2_cpu.mk
ARCH := $(SWITCH2_CPU) -mtp=soft -fPIE
CFLAGS := $(ARCH) -std=gnu11 -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections \
    -D__SWITCH__ -D__SWITCH2__ -DPLUGIN_PORT=$(PLUGIN_PORT) \
    -I$(DEVKITPRO)/portlibs/switch2/include -I$(DEVKITPRO)/libounce/include
LDFLAGS := $(ARCH) -specs=$(DEVKITPRO)/libounce/switch.specs -Wl,--gc-sections
LIBS := -L$(DEVKITPRO)/portlibs/switch2/lib -L$(DEVKITPRO)/libounce/lib \
    -lkaihen_plugin -lounce_core

all: $(TARGET).nso

$(BUILD):
	mkdir -p $@

$(BUILD)/main.o: source/main.c source/remote_ops_key_private.h | $(BUILD)
	$(PREFIX)gcc $(CFLAGS) -c $< -o $@

$(BUILD)/$(TARGET).elf: $(BUILD)/main.o
	$(PREFIX)gcc $(LDFLAGS) $^ $(LIBS) -o $@

$(TARGET).nso: $(BUILD)/$(TARGET).elf
	$(DEVKITPRO)/tools/bin/elf2nso $< $@

# Named builds for the two ports that are deployed as siblings.
stage0:
	$(MAKE) PLUGIN_PORT=28903 TARGET=remote-ops-stage0

bis:
	$(MAKE) PLUGIN_PORT=28904 TARGET=remote-ops-bis

clean:
	rm -rf $(BUILD) $(TARGET).nso remote-ops-stage0.nso remote-ops-bis.nso

.PHONY: all clean stage0 bis
