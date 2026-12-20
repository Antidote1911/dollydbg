// Tas artificiels dans notre propre processus : le bit du bloc suivant, alignement, lecture bornée et annulation.
#include "heap.hpp"
#include "process.hpp"

#include <array>
#include <cstdio>
#include <cstring>
#include <unistd.h>

int main()
{
    using namespace cm;
    Process proc;
    if (!proc.open(getpid())) return 1;
    std::atomic<bool> cancel{false};
    for (unsigned word : {4u, 8u}) {
        alignas(16) std::array<uint8_t, 256> data{};
        const unsigned pad = word == 4 ? 8 : 0;
        auto sizeAt = [&](unsigned offset, uint64_t value) { std::memcpy(data.data() + pad + offset + word, &value, word); };
        const uint64_t base = reinterpret_cast<uintptr_t>(data.data());
        MemoryRegion r;
        r.base = base;
        r.size = data.size();
        sizeAt(0, 65);
        sizeAt(64, 65);
        sizeAt(128, 128 - pad);
        const auto snapshot = readGlibcHeap(proc, r, word, cancel);
        if (snapshot.status != HeapSnapshot::Complete || snapshot.blocks.size() != 3 ||
            snapshot.blocks[0].address != base + pad + 2 * word || snapshot.blocks[0].size != 64 ||
            snapshot.blocks[0].state != HeapState::InUseOrCached || snapshot.blocks[1].state != HeapState::Free ||
            snapshot.blocks[2].state != HeapState::Free) return 2;
        sizeAt(64, UINT64_MAX - 6);
        const auto partial = readGlibcHeap(proc, r, word, cancel);
        if (partial.status != HeapSnapshot::Incomplete || partial.blocks.size() != 1 || partial.blocks[0].state != HeapState::Unknown) return 3;
        cancel = true;
        if (!readGlibcHeap(proc, r, word, cancel).blocks.empty()) return 4;
        cancel = false;
    }
    std::puts("Tas glibc 32 et 64 bits, relevé interrompu et annulation : OK");
}
