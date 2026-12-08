// DollyDbg - appels système Linux x86-64 : noms, numéros et mise en forme des arguments.
//
// Sert à l'arrêt sur appel système du débogueur (DebugSession::setSyscallCatches) : « openat(AT_FDCWD,
// "/proc/self/status", 0x0) = 3 ». La table ne dépend pas de la plateforme de compilation.
#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace cm {

// Tous les appels connus, triés par numéro.
const std::vector<std::pair<int, const char*>>& syscallTable();
// « openat », ou « syscall_999 » pour un numéro inconnu.
std::string syscallName(long nr);
// Numéro d'après le nom (« openat ») ou un nombre (« 257 », « 0x101 ») ; -1 si inconnu.
long syscallNumber(const std::string& name);
// Programmes 32 bits (i386) : nom d'un appel (« mmap2 », ou « syscall_999 »), et son équivalent x86-64 d'après le
// nom (open → 2), pour la surveillance et la mise en forme ; -1 s'il n'en a pas (mmap2, socketcall…) ou si
// l'appel du même nom prend d'autres arguments (mmap et select d'i386 reçoivent une structure).
std::string syscallNameI386(long nr);
long syscallI386ToX64(long nr);
// Nom d'une erreur du noyau (« ENOENT ») ; vide si inconnue.
const char* errnoName(long code);

// « nom(arguments) ». 'readString' lit une chaîne terminée par zéro dans le processus (au plus 'max' octets) ;
// absent, les chaînes sont montrées comme des pointeurs. Un appel sans signature connue montre ses six arguments.
std::string formatSyscall(long nr, const std::array<uint64_t, 6>& args,
                          const std::function<bool(uint64_t address, size_t max, std::string& out)>& readString = {});
// Valeur de retour : « 3 », « 0x7f12a000 », « -2 (ENOENT) ».
std::string formatSyscallResult(uint64_t value);

} // namespace cm
