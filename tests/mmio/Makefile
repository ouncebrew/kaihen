# SPDX-License-Identifier: ISC
# Builds the mmio speedo/IDDQ test NRO: build/mmio-test.nro.
# Run it from hbloader, with the mmio-vi2 plugin in /kaihen/plugins/.
#
#   make DEVKITPRO=C:/devkitPro
DEVKITPRO ?= /opt/devkitpro
LIBOUNCE ?= $(DEVKITPRO)/libounce
include $(LIBOUNCE)/switch2_cpu.mk

NAME := mmio-test
OUT := build
MMIO := ../../plugins/mmio
PREFIX := $(DEVKITPRO)/devkitA64/bin/aarch64-none-elf-
ARCH := $(SWITCH2_CPU) -mtp=soft -fPIE
CFLAGS := $(ARCH) -std=gnu11 -O2 -Wall -Wextra -Werror \
    -ffunction-sections -fdata-sections -MMD -MP \
    -D__SWITCH__ -D__SWITCH2__ \
    -I$(LIBOUNCE)/include -I../../libkaihen/include \
    -I$(MMIO)/client -I$(MMIO)/include
LDFLAGS := $(ARCH) -specs=$(OUT)/switch.specs -Wl,--gc-sections

all: $(OUT)/$(NAME).nro

$(OUT):
	mkdir -p $@

$(OUT)/switch.specs: $(LIBOUNCE)/switch.specs | $(OUT)
	sed 's|%:getenv(DEVKITPRO /libnx/switch.ld)|$(abspath $(LIBOUNCE))/switch.ld|' $< > $@

$(OUT)/main.o: source/main.c | $(OUT)
	$(PREFIX)gcc $(CFLAGS) -c $< -o $@

$(OUT)/mmio.o: $(MMIO)/client/mmio.c | $(OUT)
	$(PREFIX)gcc $(CFLAGS) -c $< -o $@

$(OUT)/$(NAME).elf: $(OUT)/main.o $(OUT)/mmio.o $(OUT)/switch.specs
	$(PREFIX)gcc $(LDFLAGS) $(OUT)/main.o $(OUT)/mmio.o -L$(LIBOUNCE)/lib -lounce -o $@

$(OUT)/$(NAME).nro: $(OUT)/$(NAME).elf
	$(DEVKITPRO)/tools/bin/elf2nro $< $@

clean:
	rm -rf $(OUT)

-include $(OUT)/*.d
.PHONY: all clean
