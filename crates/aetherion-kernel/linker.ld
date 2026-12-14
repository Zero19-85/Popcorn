/* Aetherion kernel: x86_64 ELF64, higher half, loaded by Limine (base revision 3). */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)

PHDRS
{
    limine_requests PT_LOAD FLAGS(6);  /* RW: the bootloader writes responses here */
    text            PT_LOAD FLAGS(5);  /* R-X */
    rodata          PT_LOAD FLAGS(4);  /* R-- */
    data            PT_LOAD FLAGS(6);  /* RW- */
}

SECTIONS
{
    /* Top 2 GiB of the address space: required by -C code-model=kernel. */
    . = 0xffffffff80000000;
    __kernel_start = .;

    .limine_requests : {
        KEEP(*(.limine_requests_start))
        KEEP(*(.limine_requests))
        KEEP(*(.limine_requests_end))
    } :limine_requests

    /* Page-aligned section boundaries: seraph-frame maps text r-x,
       rodata r--, everything else rw- (NX) from these symbols. */
    . = ALIGN(CONSTANT(MAXPAGESIZE));
    __text_start = .;
    .text : {
        *(.text .text.*)
    } :text

    . = ALIGN(CONSTANT(MAXPAGESIZE));
    __text_end = .;
    .rodata : {
        *(.rodata .rodata.*)
        /* Fully resolved at static link time: keep it read-only. */
        *(.got .got.*)
    } :rodata

    . = ALIGN(CONSTANT(MAXPAGESIZE));
    __rodata_end = .;
    .data : {
        *(.data .data.*)
    } :data

    .bss : {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    . = ALIGN(CONSTANT(MAXPAGESIZE));
    __kernel_end = .;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
        *(.comment)
    }
}
