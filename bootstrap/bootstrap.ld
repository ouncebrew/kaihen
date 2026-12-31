/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(bootstrapMain)
SECTIONS {
    . = 0x80;
    .text : { KEEP(*(.text.entry)) *(.text*) }
    ASSERT(. <= 0x9000, "Bootstrap text exceeds the NRO text region")
    /* Each NRO segment starts on its own page, as the loader's permission check
       expects (text RX, rodata R, data RW, BSS RW). The flat binary only holds the
       pages up to the end of the data, so the padding is small. */
    . = 0x9000;
    .rodata : { *(.rodata*) }
    ASSERT(. <= 0xa000, "Bootstrap rodata exceeds its NRO page")
    . = 0xa000;
    .data : { *(.data*) }
    ASSERT(. <= 0xb000, "Bootstrap exceeds NRO data page")
    . = 0xb000;
    .tdata : { *(.tdata*) }
    .tbss : { *(.tbss*) }
    .bss : { *(.bss*) *(COMMON) }
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
ASSERT(SIZEOF(.tdata) == 0, "Probe only supports zero-initialized compiler TLS")
ASSERT(SIZEOF(.tbss) <= 0xf0, "Compiler TLS exceeds bootstrap allocation")
ASSERT(ALIGNOF(.tbss) <= 16, "Compiler TLS alignment exceeds TCB alignment")
ASSERT(. <= 0xc000, "Bootstrap exceeds NRO BSS page")
