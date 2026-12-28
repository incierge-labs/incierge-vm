// The entry point. The VMM enters here at EL1h with the MMU off. Nothing else
// is taken for granted, not even that RAM is zeroed. X0 to X6 are the arguments
// of kernel_main, so this must not change them.

    .section .text.boot, "ax"
    .global _start
    .type _start, %function
_start:
    // No interrupts until the kernel is ready for them.
    msr     daifset, #0xf
    msr     spsel, #1

    // Permit FP/SIMD at EL1, which compiled Rust code uses.
    mov     x9, #(3 << 20)
    msr     cpacr_el1, x9

    adrp    x9, __stack_top
    add     x9, x9, :lo12:__stack_top
    mov     sp, x9

    adrp    x9, exception_vectors
    add     x9, x9, :lo12:exception_vectors
    msr     vbar_el1, x9
    isb

    // Zero .bss; the linker script aligns both ends to 16 bytes.
    adrp    x9, __bss_start
    add     x9, x9, :lo12:__bss_start
    adrp    x10, __bss_end
    add     x10, x10, :lo12:__bss_end
0:  cmp     x9, x10
    b.hs    1f
    stp     xzr, xzr, [x9], #16
    b       0b

    // No caller: this ends the chain of frame records.
1:  mov     x29, xzr
    mov     x30, xzr
    b       kernel_main
    .size _start, . - _start
