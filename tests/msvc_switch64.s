# Tables de sauts de Visual C++ 64 bits (test msvc_switch64) : table simple, table d'octets « cas → entrée », indice
# masqué dont la table est suivie d'une autre. Seules les trois fonctions sont
# exportées ; le cas n° i renvoie 100 + i, le cas par défaut 0.
.intel_syntax noprefix
.text
.globl start
start:
  xor ecx, ecx
  call sw_plain
  xor ecx, ecx
  call sw_bytes
  xor ecx, ecx
  call sw_masked
  xor eax, eax
  ret
  .p2align 4, 0xCC
sw_plain:
  lea rdx, [rip + __ImageBase]
  movsxd rax, ecx
  cmp eax, 4
  ja sw_plain_def
  mov ecx, dword ptr [rdx + rax*4 + sw_plain_tab@IMGREL]
  add rcx, rdx
sw_plain_jmp:
  jmp rcx
sw_plain_c0:
  mov eax, 100
  ret
sw_plain_c1:
  mov eax, 101
  ret
sw_plain_c2:
  mov eax, 102
  ret
sw_plain_c3:
  mov eax, 103
  ret
sw_plain_def:
  xor eax, eax
  ret
  .p2align 2, 0x90
sw_plain_tab:
  .long sw_plain_c0@IMGREL
  .long sw_plain_c1@IMGREL
  .long sw_plain_c2@IMGREL
  .long sw_plain_c3@IMGREL
  .long sw_plain_c1@IMGREL
  .p2align 4, 0xCC
sw_bytes:
  lea rdx, [rip + __ImageBase]
  lea eax, [rcx - 10]
  cmp eax, 9
  ja sw_bytes_def
  movzx eax, byte ptr [rdx + rax + sw_bytes_idx@IMGREL]
  mov ecx, dword ptr [rdx + rax*4 + sw_bytes_tab@IMGREL]
  add rcx, rdx
sw_bytes_jmp:
  jmp rcx
sw_bytes_c0:
  mov eax, 100
  ret
sw_bytes_c1:
  mov eax, 101
  ret
sw_bytes_c2:
  mov eax, 102
  ret
sw_bytes_def:
  xor eax, eax
  ret
  .p2align 2, 0x90
sw_bytes_tab:
  .long sw_bytes_c0@IMGREL
  .long sw_bytes_c1@IMGREL
  .long sw_bytes_c2@IMGREL
  .long sw_bytes_def@IMGREL
sw_bytes_idx:
  .byte 0, 3, 3, 1, 1, 3, 2, 3, 3, 0
  .p2align 4, 0xCC
sw_masked:
  lea rdx, [rip + __ImageBase]
1:
  sub ecx, 256
  cmp ecx, 256
  jae 1b
  mov eax, ecx
  and eax, 3
  mov ecx, dword ptr [rdx + rax*4 + sw_masked_tab@IMGREL]
  add rcx, rdx
sw_masked_jmp:
  jmp rcx
sw_masked_c0:
  mov eax, 100
  ret
sw_masked_c1:
  mov eax, 101
  ret
sw_masked_c2:
  mov eax, 102
  ret
sw_masked_c3:
  mov eax, 103
  ret
  .p2align 2, 0x90
sw_masked_tab:
  .long sw_masked_c0@IMGREL
  .long sw_masked_c1@IMGREL
  .long sw_masked_c2@IMGREL
  .long sw_masked_c3@IMGREL
  .p2align 4, 0xCC
.globl sw_plain, sw_bytes, sw_masked
.section .drectve, "yn"
  .ascii " -export:sw_plain"
  .ascii " -export:sw_bytes"
  .ascii " -export:sw_masked"
