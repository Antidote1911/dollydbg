#include "callstack.hpp"

#include "disasm.hpp"
#include "process.hpp"
#include "symbols.hpp"
#include "types.hpp"
#include "watcher.hpp"

#include <algorithm>
#include <cstring>

namespace cm {

namespace {

// Instruction « call » qui se termine exactement à 'ret' (longueurs possibles : 2 à 7 octets, plus préfixes).
std::optional<Instruction> callEndingAt(const Process& proc, uint64_t ret)
{
    for (int len : {5, 6, 2, 3, 7, 4, 8, 9}) {
        if (ret < static_cast<uint64_t>(len)) continue;
        auto ins = disassembleOne(proc, ret - static_cast<uint64_t>(len));
        if (ins && ins->isCall && ins->end() == ret) return ins;
    }
    return std::nullopt;
}

// Suit les relais d'appel (PLT, table d'imports, « jmp » de liaison) jusqu'à la vraie fonction.
uint64_t resolveThunk(const Process& proc, uint64_t target)
{
    for (int hop = 0; hop < 4; ++hop) {
        auto ins = disassembleOne(proc, target);
        if (!ins) break;
        if (ins->mnemonic == "endbr64" || ins->mnemonic == "endbr32") {
            target = ins->end();
            continue;
        }
        if (!ins->isJump || ins->mnemonic != "jmp") break;
        if (ins->target) { // jmp direct
            target = *ins->target;
            continue;
        }
        // jmp [rip+x] (64 bits) ou jmp [adresse] (32 bits) : pointeur lu dans la table.
        const auto& m = ins->mem;
        if (!m.present || m.index != kNoReg) break;
        uint64_t slot = static_cast<uint64_t>(m.disp);
        if (m.base != kNoReg) {
            if (m.base != kRegRip) break;
            slot = ins->end() + static_cast<uint64_t>(m.disp);
        }
        uint64_t p = 0;
        if (!proc.readExact(slot, &p, proc.pointerSize()) || !p) break;
        target = p;
    }
    return target;
}

} // namespace

std::vector<CallFrame> callStack(const Process& proc, SymbolTable* symbols, const CpuRegisters& regs, size_t maxFrames,
                                 size_t maxScan)
{
    std::vector<CallFrame> frames;
    const bool is64 = proc.is64Bit();
    const size_t word = is64 ? 8 : 4;
    auto fnStart = [&](uint64_t a) -> uint64_t {
        if (!symbols) return 0;
        auto h = symbols->lookup(a);
        return h ? h->start : 0;
    };

    const auto regions = proc.regions();
    auto executable = [&](uint64_t a) {
        auto it = std::upper_bound(regions.begin(), regions.end(), a, [](uint64_t v, const MemoryRegion& r) { return v < r.base; });
        if (it == regions.begin()) return false;
        --it;
        return a < it->end() && it->executable;
    };

    CallFrame top;
    top.address = regs.rip;
    top.functionStart = fnStart(regs.rip);
    top.confirmed = true;
    frames.push_back(top);

    // Lecture de la pile jusqu'à la fin de sa région (ou maxScan).
    const uint64_t sp = regs.rsp & ~static_cast<uint64_t>(word - 1);
    uint64_t end = sp + maxScan;
    for (auto& r : regions)
        if (sp >= r.base && sp < r.end()) end = std::min(end, r.end());
    if (end <= sp) return frames;
    std::vector<uint8_t> stack(static_cast<size_t>(end - sp));
    const size_t got = proc.read(sp, stack.data(), stack.size());
    stack.resize(got - got % word);

    for (size_t off = 0; off + word <= stack.size() && frames.size() < maxFrames; off += word) {
        uint64_t v = 0;
        std::memcpy(&v, stack.data() + off, word);
        if (v < 0x1000 || !executable(v)) continue;
        auto call = callEndingAt(proc, v);
        if (!call) continue;
        CallFrame f;
        f.address = v;
        f.stackSlot = sp + off;
        f.callSite = call->address;
        f.callTarget = call->target;
        f.functionStart = fnStart(v);
        // Confirmé : l'appel direct vise la fonction du cadre précédent (symboles), ou son début exact
        // contient l'adresse du cadre précédent quand les symboles manquent (distance raisonnable).
        const CallFrame& prev = frames.back();
        if (f.callTarget) {
            const uint64_t t = resolveThunk(proc, *f.callTarget);
            f.callTarget = t;
            if (prev.functionStart) f.confirmed = t == prev.functionStart;
            else f.confirmed = t <= prev.address && prev.address - t < 0x10000;
        }
        frames.push_back(f);
    }
    return frames;
}

} // namespace cm
