// p62 interposing stub. Position: FS text tail page + 0x900 (HEN's LayeredFS RX tail page,
// text base + 0x24d000). The adrp below is the proven idiom from the p36 copier/call stubs:
// at runtime page(PC) = base + 0x24d000, so x10 = base; +0xa7b000 = the fixed scratch page
// inside FS's writable data mapping (map type 4, RW), where the p62 state block lives at +0x200.
//
// Contract: read the state block; if magic + armed -> record args, bump hits, return the
// marker 0xC0DEC0DE; otherwise return 0 (pass-through marker, nothing served).
        .org 0x24d900
        bti     c
        .inst   0xf0ffed8a            // adrp x10, (PC page) - 0x24d000  = FS module base
        movz    x11, #0xb000
        movk    x11, #0xa7, lsl #16
        add     x12, x10, x11            // x12 = state block base (or scratch page base)
        ldr     w13, [x12, #0x200]       // magic
        movz    w14, #0x4652
        movk    w14, #0x3236, lsl #16    // 0x32364652 "RF62"
        cmp     w13, w14
        b.ne    unarmed
        ldr     w13, [x12, #0x218]       // armed
        cbz     w13, unarmed
        add     x12, x12, #0x200         // state block address
        stp     x0, x1, [x12, #0x50]     // last_x0, last_x1
        stp     x2, x3, [x12, #0x60]     // last_x2, last_x3
        ldr     w13, [x12, #0x1c]        // hits
        add     w13, w13, #1
        str     w13, [x12, #0x1c]
        movz    w0, #0xC0DE
        movk    w0, #0xC0DE, lsl #16
        str     x0, [x12, #0x70]         // stub_result
        ret
unarmed:
        mov     w0, #0
        ret
