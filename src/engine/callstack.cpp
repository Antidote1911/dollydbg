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

bool registersAre64(const Process& proc, const CpuRegisters& regs)
{
    if (regs.cs == 0x23) return false; // code 32 bits (Linux, WoW64)
    if (regs.cs == 0x33) return true;
    return proc.codeIs64(regs.rip);
}

namespace {

// Contexte 32 bits sauvegardé par WoW64 quand le thread est passé en 64 bits : TEB64->TlsSlots[1]
// (WOW64_TLS_CPURESERVED) désigne { USHORT Flags; USHORT Machine; CONTEXT x86 } ; Wine suit la même disposition.
struct Wow64Context {
    uint32_t eip = 0, esp = 0, ebp = 0;
};

std::optional<Wow64Context> wow64Context(const Process& proc, const CpuRegisters& regs)
{
    if (!regs.gsBase) return std::nullopt;
    uint64_t cpu = 0;
    if (!proc.readExact(regs.gsBase + 0x1480 + 8, &cpu, 8) || !cpu) return std::nullopt;
    uint16_t head[2] = {};
    if (!proc.readExact(cpu, head, sizeof head) || head[1] != 0x14C) return std::nullopt; // IMAGE_FILE_MACHINE_I386
    uint32_t ctx[0xCC / 4] = {};
    if (!proc.readExact(cpu + 4, ctx, sizeof ctx)) return std::nullopt;
    Wow64Context c;
    c.ebp = ctx[0xB4 / 4];
    c.eip = ctx[0xB8 / 4];
    c.esp = ctx[0xC4 / 4];
    if (ctx[0xBC / 4] != 0x23 || c.eip < 0x1000 || !c.esp) return std::nullopt; // segment de code 32 bits attendu
    return c;
}

} // namespace

std::vector<CallFrame> callStack(const Process& proc, SymbolTable* symbols, const CpuRegisters& regs, size_t maxFrames,
                                 size_t maxScan)
{
    std::vector<CallFrame> frames;
    const bool in64 = registersAre64(proc, regs);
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

    // Adresses de retour candidates de la pile qui commence en 'stackPointer' (mots de 'word' octets).
    auto scan = [&](uint64_t stackPointer, size_t word) {
        const uint64_t sp = stackPointer & ~static_cast<uint64_t>(word - 1);
        uint64_t end = sp + maxScan;
        for (auto& r : regions)
            if (sp >= r.base && sp < r.end()) end = std::min(end, r.end());
        if (end <= sp) return;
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
            // Le dernier cadre confirmé compte aussi : des restes d'anciens appels peuvent s'intercaler.
            const CallFrame& prev = frames.back();
            const CallFrame* sure = &prev;
            while (!sure->confirmed && sure != frames.data()) --sure;
            if (f.callTarget) {
                const uint64_t t = resolveThunk(proc, *f.callTarget);
                f.callTarget = t;
                if (prev.functionStart) f.confirmed = t == prev.functionStart;
                else f.confirmed = t <= prev.address && prev.address - t < 0x10000;
                if (sure->functionStart && t == sure->functionStart) f.confirmed = true;
            }
            frames.push_back(f);
        }
    };

    CallFrame top;
    top.address = regs.rip;
    top.functionStart = fnStart(regs.rip);
    top.confirmed = true;
    frames.push_back(top);
    scan(regs.rsp, in64 ? 8 : 4);

    // Programme 32 bits arrêté dans du code 64 bits : suite dans la pile 32 bits.
    if (in64 && !proc.is64Bit() && frames.size() < maxFrames)
        if (auto c = wow64Context(proc, regs)) {
            CallFrame t;
            t.address = c->eip;
            t.functionStart = fnStart(c->eip);
            t.confirmed = true;
            t.wow64Transition = true;
            frames.push_back(t);
            scan(c->esp, 4);
        }
    return frames;
}

} // namespace cm
