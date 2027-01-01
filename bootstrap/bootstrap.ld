/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(bootstrapMain)
PHDRS {
    text PT_LOAD FLAGS(5);
    rodata PT_LOAD FLAGS(4);
    data PT_LOAD FLAGS(6);
    tls PT_TLS FLAGS(4);
}
SECTIONS {
    . = 0;
    .text : {
        LONG(0x14000020) /* b bootstrapMain (at 0x80) */
        . = 0x80;       /* elf2nro fills in the NRO header. */
        KEEP(*(.text.entry)) *(.text*)
    } :text =0
    .rodata ALIGN(0x1000) : { *(.rodata*) } :rodata
    .data ALIGN(0x1000) : { *(.data*) } :data
    . = ALIGN(0x1000);
    .tdata : { *(.tdata*) } :data :tls
    .tbss : { *(.tbss*) } :data :tls
    .bss (NOLOAD) : { *(.bss*) *(COMMON) } :data
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
ASSERT(bootstrapMain == 0x80, "Bootstrap entry must follow the NRO header")
ASSERT(SIZEOF(.tdata) == 0, "Probe only supports zero-initialized compiler TLS")
ASSERT(SIZEOF(.tbss) <= 0xf0, "Compiler TLS exceeds bootstrap allocation")
ASSERT(ALIGNOF(.tbss) <= 16, "Compiler TLS alignment exceeds TCB alignment")
