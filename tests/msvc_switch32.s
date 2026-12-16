# Tables de sauts de Visual C++ 32 bits (test msvc_switch32) : table simple, table d'octets « cas → entrée », indice
# masqué dont la table est suivie d'une autre. Seules les trois fonctions sont
# exportées ; le cas n° i renvoie 100 + i, le cas par défaut 0.
.intel_syntax noprefix
.text
.globl _start
_start:
  xor ecx, ecx
  call _sw_plain
  xor ecx, ecx
  call _sw_bytes
  xor ecx, ecx
  call _sw_masked
  xor eax, eax
  ret
  .p2align 4, 0xCC
_sw_plain:
  mov eax, ecx
  cmp eax, 4
  ja _sw_plain_def
_sw_plain_jmp:
  jmp dword ptr [eax*4 + _sw_plain_tab]
_sw_plain_c0:
  mov eax, 100
  ret
_sw_plain_c1:
  mov eax, 101
  ret
_sw_plain_c2:
  mov eax, 102
  ret
_sw_plain_c3:
  mov eax, 103
  ret
_sw_plain_def:
  xor eax, eax
  ret
  .p2align 2, 0x90
_sw_plain_tab:
  .long _sw_plain_c0
  .long _sw_plain_c1
  .long _sw_plain_c2
  .long _sw_plain_c3
  .long _sw_plain_c1
  .p2align 4, 0xCC
_sw_bytes:
  lea eax, [ecx - 10]
  cmp eax, 9
  ja _sw_bytes_def
  movzx eax, byte ptr [eax + _sw_bytes_idx]
_sw_bytes_jmp:
  jmp dword ptr [eax*4 + _sw_bytes_tab]
_sw_bytes_c0:
  mov eax, 100
  ret
_sw_bytes_c1:
  mov eax, 101
  ret
_sw_bytes_c2:
  mov eax, 102
  ret
_sw_bytes_def:
  xor eax, eax
  ret
  .p2align 2, 0x90
_sw_bytes_tab:
  .long _sw_bytes_c0
  .long _sw_bytes_c1
  .long _sw_bytes_c2
  .long _sw_bytes_def
_sw_bytes_idx:
  .byte 0, 3, 3, 1, 1, 3, 2, 3, 3, 0
  .p2align 4, 0xCC
_sw_masked:
1:
  sub ecx, 256
  cmp ecx, 256
  jae 1b
  mov eax, ecx
  and eax, 3
_sw_masked_jmp:
  jmp dword ptr [eax*4 + _sw_masked_tab]
_sw_masked_c0:
  mov eax, 100
  ret
_sw_masked_c1:
  mov eax, 101
  ret
_sw_masked_c2:
  mov eax, 102
  ret
_sw_masked_c3:
  mov eax, 103
  ret
  .p2align 2, 0x90
_sw_masked_tab:
  .long _sw_masked_c0
  .long _sw_masked_c1
  .long _sw_masked_c2
  .long _sw_masked_c3
  .p2align 4, 0xCC
.globl _sw_plain, _sw_bytes, _sw_masked
.section .drectve, "yn"
  .ascii " -export:sw_plain"
  .ascii " -export:sw_bytes"
  .ascii " -export:sw_masked"
