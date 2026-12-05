// p62 retained canary prologue, exactly 16 bytes, written at the chosen site.
        bti     c
        movz    w0, #0xC0DE
        movk    w0, #0xC0DE, lsl #16
        ret
