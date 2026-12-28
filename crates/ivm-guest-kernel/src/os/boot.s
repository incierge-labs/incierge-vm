// The entry point of the guest OS. The VMM enters here at EL1h with the MMU off, at the
// physical address. X0 to X4 are the arguments of os_main.
//
// This makes two sets of tables. TTBR0_EL1 has RAM at its physical addresses, for as long as
// the kernel does not have its own tables complete. TTBR1_EL1 has the kernel where it is
// linked, each page with nothing but the permissions that it needs. Nothing is ever mapped
// for both writing and executing, not even here.

    // Entries: valid, accessed, inner shareable, memory. For pages of the kernel only.
    .equ    TABLE, 0x3
    .equ    PAGE, 0x703
    .equ    BLOCK, 0x701
    .equ    READ_ONLY, 1 << 7
    .equ    PXN_BIT, 53
    .equ    UXN_BIT, 54

    // The physical address of something, as the MMU is off.
    .macro  address reg, symbol
    adrp    \reg, \symbol
    add     \reg, \reg, :lo12:\symbol
    .endm

    // Entry \index of \table is \to, which is another table.
    .macro  link table, index, to
    address x9, \table
    address x10, \to
    orr     x10, x10, #TABLE
    str     x10, [x9, #8 * \index]
    .endm

    // Fill boot_high_3 for the pages from \start to \end, with the attributes in X12.
    .macro  pages start, end
    address x9, \start
    address x10, \end
    address x11, boot_high_3
0:  cmp     x9, x10
    b.hs    1f
    ubfx    x13, x9, #12, #9
    orr     x14, x9, x12
    str     x14, [x11, x13, lsl #3]
    add     x9, x9, #4096
    b       0b
1:
    .endm

    // Remove .bss from the caches: they may have something older than what is written with
    // the MMU off.
    .macro  invalidate
    address x9, __bss_start
    address x10, __bss_end
0:  dc      ivac, x9
    add     x9, x9, #64
    cmp     x9, x10
    b.lo    0b
    dsb     sy
    .endm

    .section .text.boot, "ax"
    .global _start
    .type _start, %function
_start:
    msr     daifset, #0xf
    msr     spsel, #1
    mov     x9, #(3 << 20)
    msr     cpacr_el1, x9
    isb

    invalidate
    address x9, __bss_start
    address x10, __bss_end
0:  stp     xzr, xzr, [x9], #16
    cmp     x9, x10
    b.lo    0b

    // Share the image leaves with the upper half. A single executable 2 MiB
    // block here would also cover writable data, the stack and page tables.
    link    boot_low_0, 0, boot_low_1
    link    boot_low_1, 1, boot_low_2
    link    boot_low_2, 0, boot_high_3
    address x9, boot_low_2
    add     x9, x9, #8
    mov     x10, #0x40000000
    mov     x11, #BLOCK
    orr     x11, x11, #1 << UXN_BIT
    orr     x11, x11, #1 << PXN_BIT
    mov     x13, #511
0:  add     x10, x10, #0x200000
    orr     x12, x10, x11
    str     x12, [x9], #8
    subs    x13, x13, #1
    b.ne    0b

    // The kernel where it is linked.
    link    boot_high_0, 0, boot_high_1
    link    boot_high_1, 1, boot_high_2
    link    boot_high_2, 0, boot_high_3
    mov     x12, #PAGE | READ_ONLY
    orr     x12, x12, #1 << UXN_BIT
    pages   __text_start, __rodata_start
    orr     x12, x12, #1 << PXN_BIT
    pages   __rodata_start, __data_start
    and     x12, x12, #~READ_ONLY
    pages   __data_start, __bss_end
    pages   __stack_bottom, __stack_top
    invalidate

    ldr     x9, ={mair}
    msr     mair_el1, x9
    // The size of physical addresses is up to the CPU. Larger ones than 48 bits would need
    // another format.
    ldr     x9, ={tcr}
    mrs     x10, id_aa64mmfr0_el1
    and     x10, x10, #0xf
    mov     x11, #5
    cmp     x10, x11
    csel    x10, x10, x11, lo
    orr     x9, x9, x10, lsl #32
    msr     tcr_el1, x9
    address x9, boot_low_0
    msr     ttbr0_el1, x9
    address x9, boot_high_0
    msr     ttbr1_el1, x9
    isb
    tlbi    vmalle1
    ic      iallu
    dsb     nsh
    isb
    ldr     x9, ={sctlr}
    msr     sctlr_el1, x9
    isb

    ldr     x9, =in_the_upper_half
    br      x9
in_the_upper_half:
    ldr     x9, =__stack_top
    mov     sp, x9
    ldr     x9, =exception_vectors
    msr     vbar_el1, x9
    isb
    // No caller: this ends the chain of frame records.
    mov     x29, xzr
    mov     x30, xzr
    b       os_main
    .ltorg
    .size _start, . - _start

    .section .bss.tables, "aw", %nobits
    .balign 4096
boot_low_0:     .skip 4096
boot_low_1:     .skip 4096
boot_low_2:     .skip 4096
    .global boot_high_0
boot_high_0:    .skip 4096
boot_high_1:    .skip 4096
boot_high_2:    .skip 4096
boot_high_3:    .skip 4096
    // What TTBR0_EL1 has while there is no process.
    .global no_process
no_process:     .skip 4096
