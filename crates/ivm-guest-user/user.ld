/*
 * A program for the guest OS: one segment for each set of permissions, each on pages of its
 * own. The note tells the OS that it is one, and has to be at the start of the file.
 */
ENTRY(_start)

PHDRS
{
    text PT_LOAD FILEHDR PHDRS FLAGS(5);
    rodata PT_LOAD FLAGS(4);
    data PT_LOAD FLAGS(6);
    note PT_NOTE FLAGS(4);
}

SECTIONS
{
    . = 0x400000 + SIZEOF_HEADERS;
    .note.incierge : { KEEP(*(.note.incierge)) } :text :note
    .text : { *(.text .text.*) } :text
    .rodata : ALIGN(0x1000) { *(.rodata .rodata.*) } :rodata
    . = ALIGN(0x1000);
    .data : { *(.data .data.*) } :data
    .bss : { *(.bss .bss.*) *(COMMON) } :data
    /DISCARD/ : { *(.comment) *(.eh_frame*) *(.ARM.exidx*) }
}
