/*
 * One segment for each set of permissions, each on 16 KiB pages of its own, so
 * that the VMM can enforce them in stage 2 translation. Addresses are guest
 * physical ones: the MMU stays off.
 */
ENTRY(_start)

PHDRS
{
    text PT_LOAD FLAGS(5);   /* R X */
    rodata PT_LOAD FLAGS(4); /* R   */
    data PT_LOAD FLAGS(6);   /* RW  */
    stack PT_LOAD FLAGS(6);  /* RW  */
}

SECTIONS
{
    . = 0x40000000;

    .text : { KEEP(*(.text.boot)) KEEP(*(.text.vectors)) *(.text .text.*) } :text

    .rodata : ALIGN(0x4000) { *(.rodata .rodata.*) } :rodata

    . = ALIGN(0x4000);
    .data : { *(.data .data.*) } :data

    /* The loader leaves this as it is; `_start` zeroes it. */
    .bss (NOLOAD) : ALIGN(16)
    {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    } :data

    /* A page that is not mapped: the stack overflows into a fault. */
    . = ALIGN(0x4000) + 0x4000;

    .stack (NOLOAD) : ALIGN(0x4000)
    {
        __stack_bottom = .;
        . += 0x4000;
        __stack_top = .;
    } :stack

    /DISCARD/ : { *(.comment) *(.eh_frame*) *(.ARM.exidx*) }
}

ASSERT(__stack_top - __stack_bottom == 16K, "the stack is 16 KiB")
ASSERT(_start == 0x40000000, "the entry point is the load address")
ASSERT((exception_vectors & 0x7ff) == 0, "VBAR_EL1 ignores the low 11 bits")
ASSERT(exception_vectors_end - exception_vectors == 0x800, "16 vectors, 128 bytes each")
