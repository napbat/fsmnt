//! Brings the processor to 64-bit mode.

#![expect(unsafe_code, reason = "only assembly can start a kernel")]

use super::stack::{STACK, STACK_SIZE};

// QEMU finds the entry through the note, and jumps to it in 32-bit protected mode
// without paging (the PVH protocol of Xen). The tables map the first GiB to itself.
core::arch::global_asm!(
    r#"
    .pushsection .note.Xen, "a", @note
    .balign 4
    .long 4
    .long 8
    .long 18
    .asciz "Xen"
    .quad _start
    .popsection

    .pushsection .data.boot, "aw", @progbits
    .balign 4096
boot_level_4:
    .quad boot_level_3 + 3
    .fill 511, 8, 0
boot_level_3:
    .quad boot_level_2 + 3
    .fill 511, 8, 0
boot_level_2:
    .set page, 0
    .rept 512
    .quad (page << 21) + 0x83
    .set page, page + 1
    .endr
boot_segments:
    .quad 0
    .quad 0x00af9a000000ffff
boot_segments_end:
boot_segments_pointer:
    .word boot_segments_end - boot_segments - 1
    .quad boot_segments
    .popsection

    .pushsection .text.boot, "ax", @progbits
    .code32
    .global _start
_start:
    cld
    movl $({stack} + {size}), %esp
    movl $boot_level_4, %eax
    movl %eax, %cr3
    movl %cr4, %eax
    orl $0x20, %eax
    movl %eax, %cr4
    movl $0xc0000080, %ecx
    rdmsr
    orl $0x100, %eax
    wrmsr
    movl %cr0, %eax
    orl $0x80000000, %eax
    movl %eax, %cr0
    lgdtl boot_segments_pointer
    ljmpl $8, $boot_long_mode
    .code64
boot_long_mode:
    xorl %eax, %eax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs
    xorl %ebp, %ebp
    call {main}
    ud2
    .popsection
    "#,
    stack = sym STACK,
    size = const STACK_SIZE,
    main = sym super::main,
    options(att_syntax),
);
