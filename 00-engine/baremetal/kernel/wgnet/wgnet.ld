/* wgnet blob: linked at address 0 as a static PIE, written out as a flat
 * binary. wgnet.inc copies it anywhere, clears the part past the file's end
 * and applies the R_X86_64_RELATIVE entries between __wgnet_rela_start and
 * __wgnet_rela_end. The header (.wgnet_hdr, in wgnet.c) must come first. */

ENTRY(wgnet_init)

SECTIONS
{
    . = 0;

    .wgnet_hdr : { KEEP(*(.wgnet_hdr)) }

    .text : { *(.text .text.*) }
    .rodata : { *(.rodata .rodata.*) }

    .rela.dyn : {
        __wgnet_rela_start = .;
        *(.rela.dyn) *(.rela.*)
        __wgnet_rela_end = .;
    }

    /* What a PIE link adds; nothing reads them at run time. */
    .dynsym : { *(.dynsym) }
    .dynstr : { *(.dynstr) }
    .hash : { *(.hash) }
    .gnu.hash : { *(.gnu.hash) }
    .dynamic : { *(.dynamic) }

    . = ALIGN(16);
    .data.rel.ro : { *(.data.rel.ro .data.rel.ro.*) }
    .got : { *(.got) *(.got.plt) }
    .data : { *(.data .data.*) }
    . = ALIGN(16);
    __wgnet_file_end = .;

    .bss : { *(.bss .bss.*) *(COMMON) }
    . = ALIGN(4096);
    __wgnet_end = .;

    /DISCARD/ : { *(.comment) *(.note.*) *(.eh_frame) *(.eh_frame_hdr) }
}
