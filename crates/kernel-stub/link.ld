/* SPDX-License-Identifier: GPL-2.0-only
 *
 * Linker script for kernel-stub: produces a position-independent image that can be relocated
 * offline. Linked at base 0 so any leftover R_AARCH64_ABS64 relocations are caught at link time;
 * actual runtime placement is chosen by the injector, and both the trampoline and state machine
 * use PC-relative addressing exclusively.
 *
 * ## Page Permission Isolation (Review Round 12, Q1.3)
 *
 * `.text` / `.rodata` must reside on read-only executable (R-X) pages, while `.data` / `.bss`
 * must reside on read-write (RW-) pages. Placing them on the same page causes a Data Abort
 * (Permission Fault) on the first runtime write to `.data`/`.bss`.
 *
 * Therefore `.data` is aligned to `PAGE`, cleanly separating code/rodata from writable sections.
 *
 * `PAGE` is 4096 (stock AOSP 4 KiB page size; see `docs/SPEC.md` §9.11). For kernels with
 * 16 KiB or 64 KiB `PAGE_SIZE`, raise alignment to `max(4096, PAGE_SIZE)` accordingly.
 */

ENTRY(__stub_slot)

PAGE = 4096;

SECTIONS
{
    . = 0;

    .text : ALIGN(16)
    {
        KEEP(*(.text.stub))
        *(.text .text.*)
        KEEP(*(.text_hooks))
    }

    . = ALIGN(16);
    .rodata : ALIGN(16)
    {
        KEEP(*(.rodata.stub))
        *(.rodata .rodata.*)
    }

    /* Writable section must start on a new page to stay isolated from R-X pages (W^X). */
    . = ALIGN(PAGE);
    .data : ALIGN(16)
    {
        *(.data .data.*)
        *(.got .got.plt)
    }

    .bss (NOLOAD) : ALIGN(16)
    {
        *(.bss .bss.*)
        *(COMMON)
    }

    /DISCARD/ :
    {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame_hdr)
    }
}
