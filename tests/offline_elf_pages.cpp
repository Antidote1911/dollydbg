// Deux symboles à l'offset zéro de leurs sections. Le second occupe trois
// pages d'instructions pour vérifier la restauration de la sélection hexa.
asm(R"(
    .pushsection .text.first,"ax",@progbits
    .type first,@function
first:
    ret
    .size first,.-first
    .popsection
    .pushsection .text.samples,"ax",@progbits
    .type samples,@function
samples:
    .rept 255
    nop
    .endr
    .byte 0x66, 0x90
    .rept 344
    nop
    .endr
    ret
    .size samples,.-samples
    .popsection
)");
