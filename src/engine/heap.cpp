#include "heap.hpp"
#include "process.hpp"

#include <algorithm>
#include <array>
#include <cstring>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>
#endif

namespace cm {
namespace {
constexpr size_t maxBlocks = 200000;
}

#ifdef __linux__
HeapSnapshot readGlibcHeap(const Process& proc, const MemoryRegion& r, unsigned word, const std::atomic<bool>& cancel)
{
    HeapSnapshot result;
    result.status = HeapSnapshot::Incomplete;
    if ((word != 4 && word != 8) || r.size < 4 * word || r.end() < r.base) return result;
    // Lecture groupée. Ne jamais allouer un tampon de la taille du tas ou d'un bloc.
    std::array<uint8_t, 16384> page;
    uint64_t base = 0;
    size_t have = 0;
    auto readWord = [&](uint64_t at, uint64_t& value) {
        if (at < r.base || at > r.end() - word) return false;
        if (at < base || have < word || at - base > have - word) {
            base = at;
            have = proc.readRaw(at, page.data(), size_t(std::min<uint64_t>(page.size(), r.end() - at)));
            if (have < word) return false;
        }
        value = 0;
        std::memcpy(&value, page.data() + (at - base), word);
        return true;
    };
    uint64_t chunk = r.base, raw = 0;
    if (!readWord(chunk + word, raw)) return {HeapSnapshot::Unreadable, {}};
    // Sur i386 la glibc peut précéder le premier en-tête d'un alignement de 8 octets.
    if (word == 4 && !raw) chunk += 8;
    while (r.end() - chunk >= 2 * word && !cancel) {
        if (result.blocks.size() >= maxBlocks) {
            result.status = HeapSnapshot::Limit;
            break;
        }
        if (!readWord(chunk + word, raw)) break;
        const uint64_t size = raw & ~uint64_t(7);
        // Le tas principal ne contient ni blocs mmap séparés, ni arènes secondaires.
        if ((raw & 6) || size < 4 * word || size % (2 * word) || size > r.end() - chunk) break;
        // PREV_INUSE porte sur le bloc précédent. Les petits blocs des caches conservent ce bit.
        if (!result.blocks.empty()) result.blocks.back().state = (raw & 1) ? HeapState::InUseOrCached : HeapState::Free;
        result.blocks.push_back({chunk + 2 * word, size, HeapState::Unknown});
        chunk += size;
        if (r.end() - chunk < 2 * word) {
            result.blocks.back().state = HeapState::Free; // réserve finale (top chunk)
            result.status = HeapSnapshot::Complete;
            break;
        }
    }
    return result;
}
#endif

HeapSnapshot readHeap(uint32_t pid, const std::atomic<bool>& cancel)
{
    if (!pid || cancel) return {};
#ifdef __linux__
    Process proc;
    if (!proc.open(pid)) return {HeapSnapshot::Unreadable, {}};
    const auto regions = proc.regions();
    const auto libc = std::find_if(regions.begin(), regions.end(), [](const MemoryRegion& r) {
        return r.readable && (r.file.ends_with("/libc.so.6") || (r.file.find("/libc-2.") != std::string::npos && r.file.ends_with(".so")));
    });
    if (libc == regions.end()) return {};
    for (const auto& r : regions)
        if (r.file == "[heap]" && r.readable) return readGlibcHeap(proc, r, proc.codeIs64(libc->base) ? 8 : 4, cancel);
    return {};
#elif defined(_WIN32)
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST, pid);
    if (snapshot == INVALID_HANDLE_VALUE) return {HeapSnapshot::Unreadable, {}};
    HeapSnapshot result;
    HEAPLIST32 list{};
    list.dwSize = sizeof(list);
    if (Heap32ListFirst(snapshot, &list)) {
        result.status = HeapSnapshot::Complete;
        do {
            HEAPENTRY32 block{};
            block.dwSize = sizeof(block);
            if (!Heap32First(&block, pid, list.th32HeapID)) {
                if (GetLastError() != ERROR_NO_MORE_FILES) result.status = HeapSnapshot::Incomplete;
                continue;
            }
            do {
                const auto state = (block.dwFlags & LF32_FREE) ? HeapState::Free : HeapState::Allocated;
                result.blocks.push_back({block.dwAddress, block.dwBlockSize, state});
                if (result.blocks.size() == maxBlocks) {
                    result.status = HeapSnapshot::Limit;
                    break;
                }
                block.dwSize = sizeof(block);
            } while (!cancel && Heap32Next(&block));
            if (cancel || result.status == HeapSnapshot::Limit) break;
            if (GetLastError() != ERROR_NO_MORE_FILES) result.status = HeapSnapshot::Incomplete;
            list.dwSize = sizeof(list);
        } while (!cancel && Heap32ListNext(snapshot, &list));
    }
    CloseHandle(snapshot);
    return result;
#else
    return {};
#endif
}
} // namespace cm
