// p63/p64/p65/p66 interposer stub — exact pass-through recorder for a chosen FS CodeStatic site.
//
// p64's site text+0xf19dc = "ldr x0,[x21]" is the instruction after the code FS mount's inner OpenFile
// returns success, immediately before the client path is compared with "/main.npdm"; it is the site
// whose x21 is known to hold a path object. p65 takes the site as a module-relative offset in the
// ARMINTERPOSE command, so any position-independent instruction can be hooked and tested without
// rebuilding the NRO.
//
// p66 fix: at a function entry x19/x20/x21 are the CALLER's saved registers, not arguments. p66 records
// the actual argument registers x0..x4 and the return address x30 (LR) instead, in a two-slot ring so a
// single boot that reaches the site twice yields two independent samples. x19/x20/x21 are still stored
// for the legacy INTERPOSEARGS line, but they are no longer the evidence.
//
// p67 (substitute mode): ip_stub_build inserts ONE word at 0xE8, after the save/restore block and before
// the re-executed pre-image:  movz w<reg>,#<imm16>  (w0..w4, imm 0..0xffff; movz w2,#2 = 0x52800042).
// That moves the pre-image to 0xEC and the back-branch to 0xF0, so the body is 61 words (0xF4) and still
// fits the 0x100 window. Every other register and NZCV is restored before it runs, and movz writes no
// flags, so only the chosen argument register changes. Pass-through (the default) is p66 exactly: 60
// words, byte-identical, with the pre-image at 0xE8 and the back-branch at 0xEC.
//
// Contract: save every register the stub touches (x0-x11, x16, x17) and NZCV, increment the hit counter,
// capture x0..x4/x30 into the ring, copy the client path ONLY at the known OpenFile site, restore
// everything, re-execute the overwritten instruction and branch back to site+4. No value used by the
// original changes; the only writes are to our own state block at data+0xa7b400 (and its capture-slot
// extension at +0x100/+0x140). The stub's own intra-body branches are relative, so the body can sit at
// any 16-byte-aligned offset in the page.
//
// Capture ring: slot = (hits-1) & 1, base = block + 0x100 + slot*0x40; see IP_B_ARG_* in
// source/research_switch.c. The values come from the stack frame where the entry registers were saved,
// never from the scratch registers (x0 is the block pointer by the time we write).
//
// adrp x10,. = page(PC) = module+0x24d000; +0x82e400 = module+0xa7b400 (state block). This is why the
// body must stay in the first 0x1000 page of HEN's RX tail region.
//
// Two words are assembled at run time by ip_stub_build: the re-executed instruction (+0xE8) and the
// back-branch to site+4 (+0xEC). The path-copy span (+0x98..+0xBC) is NOPed unless the site is the
// known OpenFile site. Substitute mode adds a third: the injected movz, placed at +0xE8, which pushes
// the pre-image to +0xEC and the back-branch to +0xF0 (the listing below is the pass-through form).
// The .org below is only the address this listing was disassembled at.
        .org 0x24d980
        sub     sp, sp, #0x80
        stp     x0, x1, [sp]
        stp     x2, x3, [sp, #0x10]
        stp     x4, x5, [sp, #0x20]
        stp     x6, x7, [sp, #0x30]
        stp     x8, x9, [sp, #0x40]
        stp     x16, x17, [sp, #0x50]
        stp     x10, x11, [sp, #0x60]
        mrs     x0, nzcv
        str     x0, [sp, #0x70]
        adrp    x10, .
        movz    x11, #0xe400
        movk    x11, #0x82, lsl #16
        add     x0, x10, x11
        ldr     w1, [x0]
        movz    w2, #0x4652
        movk    w2, #0x3336, lsl #16   // "RF63"
        cmp     w1, w2
        b.ne    9f
        ldr     w1, [x0, #0x18]        // armed
        cbz     w1, 9f
        ldr     w1, [x0, #0x1c]        // hits
        add     w1, w1, #1
        str     w1, [x0, #0x1c]
        // p66 ring: slot = (hits-1) & 1, write block+0x100+slot*0x40
        sub     w2, w1, #1
        and     w2, w2, #1
        lsl     w2, w2, #6
        add     x2, x0, x2
        ldp     x3, x4, [sp]           // entry x0, x1
        stp     x3, x4, [x2, #0x100]
        ldp     x3, x4, [sp, #0x10]    // entry x2, x3
        stp     x3, x4, [x2, #0x110]
        ldr     x3, [sp, #0x20]        // entry x4
        str     x3, [x2, #0x120]
        str     x30, [x2, #0x128]      // LR at entry (stub entered by B, x30 untouched)
        str     w1, [x2, #0x130]       // hit ordinal for this sample
        stp     x19, x20, [x0, #0x80]  // legacy slots (caller's saved regs, not arguments)
        str     x21, [x0, #0x90]
        ldr     x1, [x21]              // path string data pointer (path site only; NOPed otherwise)
        str     x1, [x0, #0x98]
        add     x2, x0, #0x40
        add     x3, x2, #47
1:      ldrb    w4, [x1], #1
        strb    w4, [x2], #1
        cbz     w4, 9f
        cmp     x2, x3
        b.lo    1b
        strb    wzr, [x2]
9:      ldr     x0, [sp, #0x70]
        msr     nzcv, x0
        ldp     x16, x17, [sp, #0x50]
        ldp     x10, x11, [sp, #0x60]
        ldp     x8, x9, [sp, #0x40]
        ldp     x6, x7, [sp, #0x30]
        ldp     x4, x5, [sp, #0x20]
        ldp     x2, x3, [sp, #0x10]
        ldp     x0, x1, [sp]
        add     sp, sp, #0x80
        .inst   0x00000000             // patched: the site's original instruction (0xE8; 0xEC in substitute mode)
        .inst   0x00000000             // patched: b module+<site+4> (0xEC; 0xF0 in substitute mode)
