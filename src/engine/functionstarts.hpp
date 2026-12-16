// Débuts de fonctions reconnus à leurs octets : motifs de Ghidra pour Visual C++, GCC, Clang et Delphi.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace cm {

constexpr size_t kFunctionStartBytes = 48; // ce qu'il faut lire pour essayer tous les motifs

struct FunctionStart {
    bool known = false;
    std::string name; // le motif est toute la fonction : __security_check_cookie, __x86.get_pc_thunk.bx…
};

// À n'essayer qu'après la fin d'une fonction (ret, saut, remplissage) : les mêmes octets sont courants ailleurs.
FunctionStart functionStart(const uint8_t* code, size_t size, bool is64);

} // namespace cm
