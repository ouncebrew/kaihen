# SPDX-License-Identifier: ISC
# Builds one mmio plugin folder, build/mmio-<FOLDER>/. The folder holds
# mmio-<FOLDER>.nso and toolbox.json (the donor).
#
#   make FOLDER=vi2 DONOR=vi2.autogen
#
# tools/build_all.sh builds every donor in donors.txt.
DEVKITPRO ?= /opt/devkitpro
LIBOUNCE ?= $(DEVKITPRO)/libounce
include $(LIBOUNCE)/switch2_cpu.mk

FOLDER ?=
DONOR ?=
ifeq ($(FOLDER),)
$(error set FOLDER and DONOR; see tools/build_all.sh)
endif

NAME := mmio-$(FOLDER)
OUT := build/$(NAME)
PREFIX := $(DEVKITPRO)/devkitA64/bin/aarch64-none-elf-
ARCH := $(SWITCH2_CPU) -mtp=soft -fPIE
CFLAGS := $(ARCH) -std=gnu11 -O2 -Wall -Wextra -Werror \
    -ffunction-sections -fdata-sections -MMD -MP \
    -D__SWITCH__ -D__SWITCH2__ \
    -DMMIO_DONOR_NAME=\"$(DONOR)\" \
    -I$(LIBOUNCE)/include -I../../libkaihen/include -Iinclude -Isource
LDFLAGS := $(ARCH) -specs=build/switch.specs -Wl,--gc-sections

all: $(OUT)/$(NAME).nso $(OUT)/toolbox.json

build:
	mkdir -p $@

build/switch.specs: $(LIBOUNCE)/switch.specs | build
	sed 's|%:getenv(DEVKITPRO /libnx/switch.ld)|$(abspath $(LIBOUNCE))/switch.ld|' $< > $@

$(OUT)/mmio.o: source/mmio.c source/ranges.h | $(OUT)
	$(PREFIX)gcc $(CFLAGS) -c $< -o $@

$(OUT)/mmio.elf: $(OUT)/mmio.o build/switch.specs ../../libkaihen/build/libkaihen_plugin.a
	$(PREFIX)gcc $(LDFLAGS) $(OUT)/mmio.o -L../../libkaihen/build -lkaihen_plugin \
	    -L$(LIBOUNCE)/lib -lounce_core -o $@

$(OUT)/$(NAME).nso: $(OUT)/mmio.elf
	$(DEVKITPRO)/tools/bin/elf2nso $< $@

$(OUT)/toolbox.json: | $(OUT)
	printf '{\n    "donor": "%s"\n}\n' '$(DONOR)' > $@

$(OUT):
	mkdir -p $@

clean:
	rm -rf build

-include $(OUT)/*.d
.PHONY: all clean
