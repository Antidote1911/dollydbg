// DollyDbg - décodage des noms décorés par MSVC.
#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace cm {

// Nom C++ décoré par MSVC (« ?f@C@@QEAAXH@Z ») → « C::f(int) ». std::nullopt si la forme n'est pas reconnue.
std::optional<std::string> demangleMsvc(std::string_view name);
// Nom C 32 bits décoré (__stdcall « _f@8 », __fastcall « @f@8 », __vectorcall « f@@8 ») → « f ».
std::optional<std::string> undecorateC(std::string_view name);

} // namespace cm
