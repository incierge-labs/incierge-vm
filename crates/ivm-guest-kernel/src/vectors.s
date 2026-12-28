// The EL1 exception vector table, and how the interrupted context is saved and
// restored around the handler in Rust.

// Size of `exception::Frame`, a multiple of 16.
    .equ    FRAME, 816

    .section .text.vectors, "ax"

// Every entry passes its index in the table to `exception_entry`.
    .macro  vector index
    .balign 128
    sub     sp, sp, #FRAME
    stp     x0, x1, [sp]
    mov     x0, #\index
    b       exception_entry
    .endm

    .balign 2048
    .global exception_vectors
exception_vectors:
    // From EL1 with SP_EL0: sync, IRQ, FIQ, SError. The kernel never uses it.
    vector  0
    vector  1
    vector  2
    vector  3
    // From EL1 with SP_EL1, which is how the kernel runs.
    vector  4
    vector  5
    vector  6
    vector  7
    // From EL0 in AArch64. There is no EL0 code.
    vector  8
    vector  9
    vector  10
    vector  11
    // From EL0 in AArch32.
    vector  12
    vector  13
    vector  14
    vector  15
    .balign 128
    .global exception_vectors_end
exception_vectors_end:

    .type exception_entry, %function
exception_entry:
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x19, [sp, #144]
    stp     x20, x21, [sp, #160]
    stp     x22, x23, [sp, #176]
    stp     x24, x25, [sp, #192]
    stp     x26, x27, [sp, #208]
    stp     x28, x29, [sp, #224]
    mrs     x9, elr_el1
    mrs     x10, spsr_el1
    mrs     x11, esr_el1
    mrs     x12, far_el1
    mrs     x13, fpsr
    mrs     x14, fpcr
    stp     x30, x9, [sp, #240]
    stp     x10, x11, [sp, #256]
    stp     x12, x13, [sp, #272]
    str     x14, [sp, #288]
    // Compiled Rust code may use any SIMD register, and the calling convention
    // preserves only the lower halves of Q8 to Q15.
    add     x9, sp, #304
    stp     q0, q1, [x9], #32
    stp     q2, q3, [x9], #32
    stp     q4, q5, [x9], #32
    stp     q6, q7, [x9], #32
    stp     q8, q9, [x9], #32
    stp     q10, q11, [x9], #32
    stp     q12, q13, [x9], #32
    stp     q14, q15, [x9], #32
    stp     q16, q17, [x9], #32
    stp     q18, q19, [x9], #32
    stp     q20, q21, [x9], #32
    stp     q22, q23, [x9], #32
    stp     q24, q25, [x9], #32
    stp     q26, q27, [x9], #32
    stp     q28, q29, [x9], #32
    stp     q30, q31, [x9]

    mov     x1, sp
    bl      handle_exception

    // The handler wants to resume. It may have changed ELR in the frame.
    add     x9, sp, #304
    ldp     q0, q1, [x9], #32
    ldp     q2, q3, [x9], #32
    ldp     q4, q5, [x9], #32
    ldp     q6, q7, [x9], #32
    ldp     q8, q9, [x9], #32
    ldp     q10, q11, [x9], #32
    ldp     q12, q13, [x9], #32
    ldp     q14, q15, [x9], #32
    ldp     q16, q17, [x9], #32
    ldp     q18, q19, [x9], #32
    ldp     q20, q21, [x9], #32
    ldp     q22, q23, [x9], #32
    ldp     q24, q25, [x9], #32
    ldp     q26, q27, [x9], #32
    ldp     q28, q29, [x9], #32
    ldp     q30, q31, [x9]
    ldr     x14, [sp, #288]
    ldr     x13, [sp, #280]
    ldr     x10, [sp, #256]
    ldp     x30, x9, [sp, #240]
    msr     fpcr, x14
    msr     fpsr, x13
    msr     spsr_el1, x10
    msr     elr_el1, x9
    ldp     x28, x29, [sp, #224]
    ldp     x26, x27, [sp, #208]
    ldp     x24, x25, [sp, #192]
    ldp     x22, x23, [sp, #176]
    ldp     x20, x21, [sp, #160]
    ldp     x18, x19, [sp, #144]
    ldp     x16, x17, [sp, #128]
    ldp     x14, x15, [sp, #112]
    ldp     x12, x13, [sp, #96]
    ldp     x10, x11, [sp, #80]
    ldp     x8, x9, [sp, #64]
    ldp     x6, x7, [sp, #48]
    ldp     x4, x5, [sp, #32]
    ldp     x2, x3, [sp, #16]
    ldp     x0, x1, [sp]
    add     sp, sp, #FRAME
    eret
    .size exception_entry, . - exception_entry
