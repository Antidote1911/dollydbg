// DollyDbg - « Qu'est-ce qui écrit / accède à cette adresse ? » via points d'arrêt matériels
// (registres de débogage x86 DR0-DR7 ; ptrace sous Linux, API de débogage sous Windows).
#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace cm {

enum class WatchKind : uint8_t { Write, Access, Execute };

struct CpuRegisters {
    uint64_t rax = 0, rbx = 0, rcx = 0, rdx = 0, rsi = 0, rdi = 0, rbp = 0, rsp = 0;
    uint64_t r8 = 0, r9 = 0, r10 = 0, r11 = 0, r12 = 0, r13 = 0, r14 = 0, r15 = 0;
    uint64_t rip = 0, rflags = 0;
    // Segment de code (0x33 : 64 bits, 0x23 : 32 bits sous WoW64) et bases fs / gs (TEB sous
    // Windows et Wine).
    uint64_t cs = 0, fsBase = 0, gsBase = 0;
    std::string toString(bool is64) const;
};

// Adresse calculée à chaque passage sur une instruction surveillée en exécution.
struct ProbedAddress {
    uint64_t address = 0;
    uint64_t count = 0;
    CpuRegisters regs; // registres lors du dernier passage
};

struct WatchHit {
    uint64_t ip = 0;     // adresse renvoyée par le CPU (après l'instruction pour écriture/accès)
    uint64_t count = 0;
    uint32_t threadId = 0;
    CpuRegisters regs;   // registres lors du dernier passage
};

// Débogueur attaché à un processus (implémenté par DebugSession, bibliothèque du désassembleur) : le
// Process et les surveillances passent par lui tant qu'il est attaché, car un seul traceur est permis.
class DebugHooks {
public:
    virtual ~DebugHooks() = default;
    // Remet les octets d'origine sous les points d'arrêt logiciels.
    virtual void maskRead(uint64_t address, void* buffer, size_t size) const = 0;
    // Écrit en conservant les points d'arrêt logiciels (les octets d'origine mémorisés sont mis à jour).
    virtual bool writeThrough(uint64_t address, const void* buffer, size_t size) = 0;
    // Appel système exécuté par un thread du processus (Linux).
    virtual std::optional<uint64_t> remoteSyscall(long nr, const std::array<uint64_t, 6>& args, std::string* error) = 0;
    // Point d'arrêt matériel qui appelle onHit puis laisse le jeu continuer ; onRemoved est appelé si
    // le débogueur se détache avant removeLogBreakpoint. Renvoie l'identifiant (0 : échec).
    virtual int addLogBreakpoint(uint64_t address, WatchKind kind, int length,
                                 std::function<void(const CpuRegisters&, uint32_t)> onHit,
                                 std::function<void()> onRemoved, std::string* error) = 0;
    virtual void removeLogBreakpoint(int id) = 0;
};

// Débogueur attaché au processus 'pid', s'il y en a un.
DebugHooks* debugHooksFor(uint32_t pid);
void registerDebugHooks(uint32_t pid, DebugHooks* hooks); // nullptr : retire

class Watcher {
public:
    Watcher();
    ~Watcher();

    // len : 1, 2, 4 ou 8 (adresse alignée sur len).
    bool start(uint32_t pid, uint64_t address, int len, WatchKind kind, std::string* error);
    void stop();
    bool running() const { return running_; }
    std::string error() const;
    std::vector<WatchHit> hits() const;
    // Exécution uniquement, à appeler avant start() : 'probe' reçoit les registres de chaque passage
    // (avant l'instruction) et renvoie l'adresse visée ; les adresses distinctes sont comptées.
    void setAddressProbe(std::function<std::optional<uint64_t>(const CpuRegisters&)> probe) { probe_ = std::move(probe); }
    std::vector<ProbedAddress> probed() const;
    uint64_t address() const { return address_; }
    WatchKind kind() const { return kind_; }

private:
    void loop();

    std::thread thread_;
    std::atomic<bool> running_{false}, stop_{false}, ready_{false};
    mutable std::mutex mtx_;
    std::map<uint64_t, WatchHit> hits_;
    std::map<uint64_t, ProbedAddress> probed_;
    std::function<std::optional<uint64_t>(const CpuRegisters&)> probe_;
    void record(const CpuRegisters& regs, uint32_t threadId); // sous mtx_
    DebugHooks* hooks_ = nullptr; // surveillance confiée au débogueur attaché
    int hookId_ = 0;
    std::string error_;
    uint32_t pid_ = 0;
    uint64_t address_ = 0;
    int len_ = 4;
    WatchKind kind_ = WatchKind::Write;
};

} // namespace cm
