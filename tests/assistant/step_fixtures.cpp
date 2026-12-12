// Petits programmes x86 sans libc. Le point d'entrée est choisi à l'édition de liens.
asm(R"(
    .text
    .global null_read
    .type null_read,@function
null_read:
    movl 0, %eax
    .size null_read,.-null_read

    .global zero_divide
    .type zero_divide,@function
zero_divide:
    idivl divisor
    .size zero_divide,.-zero_divide

    .global prepare_flags
    .type prepare_flags,@function
prepare_flags:
    movl $1, %eax
    cmpl $2, %eax
    .size prepare_flags,.-prepare_flags
    .global compare_equal
    .type compare_equal,@function
compare_equal:
    cmpl %eax, %eax
    nop
    movl $1, %eax
    xorl %ebx, %ebx
    int $0x80
    .size compare_equal,.-compare_equal

    .global call_sequence
    .type call_sequence,@function
call_sequence:
    call call_wrapper
    call call_wrapper
    call call_wrapper
    movl $1, %eax
    xorl %ebx, %ebx
    int $0x80
    .size call_sequence,.-call_sequence
    .type call_wrapper,@function
call_wrapper:
    call call_leaf
    addl $2, %eax
    ret
    .size call_wrapper,.-call_wrapper
    .type call_leaf,@function
call_leaf:
    movl $5, %eax
    ret
    # Sans directive .size, seule l'adresse de départ du symbole est certaine.
    .section .rodata
divisor:
    .long 0
)");
