// The exception vectors of the guest OS, and how it changes between processes and itself.
//
// While a process runs, SP_EL1 is the top of the stack of the kernel. So its registers are
// always saved in the same place, and nothing else is there.

// Size of `context::Registers`, a multiple of 16.
    .equ    FRAME, 832

    .section .text.vectors, "ax"

    // The kernel itself has failed. Its stack may be the reason.
    .macro  fatal index
    .balign 128
    adrp    x0, emergency_stack_top
    add     x0, x0, :lo12:emergency_stack_top
    mov     sp, x0
    mov     x0, #\index
    b       kernel_fault
    .endm

    // From a process. \kind is 0 for a synchronous exception, and else 1.
    .macro  process kind
    .balign 128
    sub     sp, sp, #FRAME
    stp     x0, x1, [sp]
    mov     x1, #\kind
    b       process_entry
    .endm

    .balign 2048
    .global exception_vectors
exception_vectors:
    // From EL1 with SP_EL0: sync, IRQ, FIQ, SError. The kernel never uses it.
    fatal   0
    fatal   1
    fatal   2
    fatal   3
    // From EL1 with SP_EL1. The kernel masks interrupts and has no reason for others.
    fatal   4
    fatal   5
    fatal   6
    fatal   7
    // From EL0 in AArch64.
    process 0
    process 1
    fatal   10
    fatal   11
    // From EL0 in AArch32, which no process is started in.
    fatal   12
    fatal   13
    fatal   14
    fatal   15
    .balign 128
    .global exception_vectors_end
exception_vectors_end:

    .type process_entry, %function
process_entry:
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
    mrs     x9, sp_el0
    mrs     x10, elr_el1
    mrs     x11, spsr_el1
    mrs     x12, esr_el1
    mrs     x13, far_el1
    mrs     x14, tpidr_el0
    mrs     x15, fpsr
    mrs     x16, fpcr
    stp     x30, x9, [sp, #240]
    stp     x10, x11, [sp, #256]
    stp     x12, x13, [sp, #272]
    stp     x14, x15, [sp, #288]
    // With the padding, as Rust copies all of the registers.
    stp     x16, xzr, [sp, #304]
    add     x9, sp, #320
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

    mov     x0, sp
    mov     x29, xzr
    mov     x30, xzr
    bl      process_trap

    // Go on with the process whose registers are at the SP.
process_return:
    add     x9, sp, #320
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
    ldr     x16, [sp, #304]
    ldp     x14, x15, [sp, #288]
    ldp     x10, x11, [sp, #256]
    ldp     x30, x9, [sp, #240]
    msr     sp_el0, x9
    msr     elr_el1, x10
    msr     spsr_el1, x11
    msr     tpidr_el0, x14
    msr     fpsr, x15
    msr     fpcr, x16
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
    .size process_entry, . - process_entry

    // Leave the kernel for the first time, with the registers at X0. Never returns.
    .global enter_process
    .type enter_process, %function
enter_process:
    ldr     x9, =__stack_top
    sub     x9, x9, #FRAME
    // Both are on the stack of the kernel, and this is the higher one. So copy from the
    // end.
    mov     x10, #FRAME
0:  sub     x10, x10, #16
    add     x13, x0, x10
    ldp     x11, x12, [x13]
    add     x13, x9, x10
    stp     x11, x12, [x13]
    cbnz    x10, 0b
    mov     sp, x9
    b       process_return
    .ltorg
    .size enter_process, . - enter_process

    .section .bss.emergency, "aw", %nobits
    .balign 16
    .skip   8192
emergency_stack_top:
