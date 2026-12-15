#pragma once

#include <vector>
#include <utility>
#include <array>
#include <functional>
#include <optional>

#include "process.hpp"

#include <chrono>
#include <map>
#include <mutex>

namespace cm {

#ifndef _WIN32
std::optional<bool> linuxElfIs64(uint32_t pid);
// Outils ptrace partagés avec le débogueur (Linux).
namespace ptraceutil {
// Adresse d'une instruction « syscall » (0F 05) exécutable dans le processus (0 : aucune).
// 'avoid' : zones [début, fin[ où ne pas la prendre (leurs droits vont changer).
uint64_t findSyscallGadget(uint32_t pid, const std::vector<std::pair<uint64_t, uint64_t>>& avoid = {});
// Fait exécuter un appel système à un thread déjà arrêté (ptrace-stop) et restaure ses registres ;
// un signal reçu entre-temps est rangé dans *pending.
std::optional<uint64_t> syscallOnStoppedThread(int tid, uint64_t gadget, long nr, const std::array<uint64_t, 6>& args,
                                               long* pending);
// Duplique le processus d'un thread arrêté (copie sur écriture). Le double, suivi par le même fil, est arrêté dans
// l'état du thread. 'exitSignal' : signal reçu par le parent à sa fin (0 : aucun). Renvoie son PID, 0 en cas d'échec.
int forkStoppedThread(int tid, uint64_t gadget, int exitSignal, long* pending);
// Écriture dans une projection partagée sans droit d'écriture (memfd r-xs d'UPX) : /proc/PID/mem et
// PTRACE_POKEDATA la refusent (FOLL_FORCE ne copie que les pages privées). Les pages reçoivent le droit
// d'écriture le temps de l'écriture, par l'appel système 'syscall' exécuté dans le processus.
using RemoteSyscall = std::function<std::optional<uint64_t>(long nr, const std::array<uint64_t, 6>& args)>;
bool writeShared(uint32_t pid, uint64_t address, const void* buffer, size_t size, const RemoteSyscall& syscall);
} // namespace ptraceutil
#endif

struct Process::Impl {
    uint32_t pid = 0;
    std::string name;
    std::string path;
    bool is64 = true;
    // Linux : programme Windows 32 bits sous Wine (nouveau WoW64) : processus 64 bits qui exécute surtout du
    // code 32 bits ; le mode du code dépend du module (voir codeIs64).
    bool wineWow = false;
    mutable std::map<uint64_t, bool> codeModeCache; // base de module → code 64 bits
    bool suspended = false;
    bool opened = false;
    // lastError peut être écrit (gel, scripts) pendant qu'un autre fil le lit.
    mutable std::mutex errMtx;
    mutable std::string lastError;
    void setError(std::string e) const
    {
        std::lock_guard lock(errMtx);
        lastError = std::move(e);
    }

    mutable std::mutex mtx;
    mutable std::vector<ModuleInfo> modCache;
    mutable std::chrono::steady_clock::time_point modTime{};
    std::unordered_map<std::string, uint64_t> symbols;

#ifdef _WIN32
    void* handle = nullptr;
#else
    int memfd = -1;
    int identityFd = -1; // conserve l'espace d'adressage ouvert, même si les lectures rouvrent memfd
#endif
};

// Adresses candidates pour une allocation de 'size' octets : début (aligné sur 'granularity') de
// trous libres entre les régions, triées par distance à 'nearAddress' et à moins de 2 Gio de lui.
std::vector<uint64_t> allocationCandidates(const std::vector<MemoryRegion>& regions, uint64_t size, uint64_t nearAddress,
                                           uint64_t granularity, uint64_t lowest, uint64_t highest);

} // namespace cm
