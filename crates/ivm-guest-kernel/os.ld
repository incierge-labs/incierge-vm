/*
 * The guest OS. It runs in the upper half of the address space, at a constant distance from
 * where it is in RAM. One segment for each set of permissions, each on 16 KiB pages of its
 * own, so that the VMM can enforce them in stage 2, besides the page tables of the OS.
 */
OFFSET = 0xffff000000000000;
_start_physical = _start - OFFSET;
ENTRY(_start_physical)

PHDRS
{
    text PT_LOAD FLAGS(5);   /* R X */
    rodata PT_LOAD FLAGS(4); /* R   */
    data PT_LOAD FLAGS(6);   /* RW  */
    stack PT_LOAD FLAGS(6);  /* RW  */
}

SECTIONS
{
    . = OFFSET + 0x40000000;

    .text : AT(ADDR(.text) - OFFSET)
    {
        __text_start = .;
        KEEP(*(.text.boot)) KEEP(*(.text.vectors)) *(.text .text.*)
    } :text

    .rodata : AT(ADDR(.rodata) - OFFSET) ALIGN(0x4000)
    {
        __rodata_start = .;
        *(.rodata .rodata.*)
    } :rodata

    . = ALIGN(0x4000);
    .data : AT(ADDR(.data) - OFFSET)
    {
        __data_start = .;
        *(.data .data.*)
    } :data

    /* The loader leaves this as it is; `_start` zeroes it. */
    .bss (NOLOAD) : AT(ADDR(.bss) - OFFSET) ALIGN(64)
    {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(64);
        __bss_end = .;
    } :data

    /* A page that is not mapped: the stack overflows into a fault. */
    . = ALIGN(0x4000) + 0x4000;

    .stack (NOLOAD) : AT(ADDR(.stack) - OFFSET) ALIGN(0x4000)
    {
        __stack_bottom = .;
        . += 0x10000;
        __stack_top = .;
    } :stack

    __image_end = .;

    /DISCARD/ : { *(.comment) *(.eh_frame*) *(.ARM.exidx*) }
}

ASSERT(_start == OFFSET + 0x40000000, "the entry point is the load address")
ASSERT(__image_end <= OFFSET + 0x40200000, "one table has entries for 2 MiB")
ASSERT((exception_vectors & 0x7ff) == 0, "VBAR_EL1 ignores the low 11 bits")
ASSERT(exception_vectors_end - exception_vectors == 0x800, "16 vectors, 128 bytes each")
