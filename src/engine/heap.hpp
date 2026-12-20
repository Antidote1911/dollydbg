// Relevé en lecture seule des blocs du tas. Les tailles décrivent les blocs de l'allocateur,
// et ne permettent pas de retrouver la taille demandée par le programme.
#pragma once

#include <atomic>
#include <cstdint>
#include <vector>

namespace cm {
class Process;
struct MemoryRegion;

enum class HeapState { Allocated, InUseOrCached, Free, Unknown };
struct HeapBlock {
    uint64_t address = 0; // début des données
    uint64_t size = 0;    // taille du bloc, en-tête compris pour la glibc
    HeapState state = HeapState::Unknown;
};
struct HeapSnapshot {
    enum Status { Complete, Unsupported, Unreadable, Incomplete, Limit };
    Status status = Unsupported;
    std::vector<HeapBlock> blocks;
};

// Le relevé peut tourner en arrière-plan, sans garder de référence à la session.
HeapSnapshot readHeap(uint32_t pid, const std::atomic<bool>& cancel);
#ifdef __linux__
HeapSnapshot readGlibcHeap(const Process& proc, const MemoryRegion& region, unsigned word, const std::atomic<bool>& cancel);
#endif
} // namespace cm
