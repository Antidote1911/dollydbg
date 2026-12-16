// Fonctions qui ne rendent jamais la main : le code qui suit leur appel n'est pas la suite de l'appelant.
#pragma once

#include <string_view>

namespace cm {

// Nom brut, décodé ou court, avec ou sans « @plt » : exit, __stack_chk_fail, std::terminate, core::panicking::panic_fmt…
// Listes de Ghidra (ElfFunctionsThatDoNotReturn, PE…, Rust…, Golang…) et quelques autres.
bool neverReturns(std::string_view name);

} // namespace cm
