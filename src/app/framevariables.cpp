#include "framevariables.h"

#include "process.hpp"
#include "watcher.hpp"

#include <QStringList>

#include <algorithm>
#include <cstring>

using namespace cm;

std::vector<FrameVariableValues> readFrameVariables(Process& proc, SourceLines* sources, const std::vector<CallFrame>& frames,
                                                    const CpuRegisters& regs, int maxFrames)
{
    std::vector<FrameVariableValues> out;
    if (!sources) return out;
    auto regValue = [&](int dwarfReg) -> std::optional<uint64_t> {
        // Numéros DWARF x86-64 : 0 rax, 1 rdx, 2 rcx, 3 rbx, 4 rsi, 5 rdi, 6 rbp, 7 rsp, 8-15 r8-r15.
        const uint64_t low[] = {regs.rax, regs.rdx, regs.rcx, regs.rbx, regs.rsi, regs.rdi, regs.rbp, regs.rsp};
        if (dwarfReg >= 0 && dwarfReg < 8) return low[dwarfReg];
        const uint64_t high[] = {regs.r8, regs.r9, regs.r10, regs.r11, regs.r12, regs.r13, regs.r14, regs.r15};
        if (dwarfReg >= 8 && dwarfReg < 16) return high[dwarfReg - 8];
        return std::nullopt;
    };
    auto text = [&](uint64_t a) -> QString {
        char buf[65] = {};
        const size_t got = proc.read(a, buf, 64);
        QString t;
        for (size_t i = 0; i < got && buf[i]; ++i) {
            const auto c = static_cast<unsigned char>(buf[i]);
            if (c < 0x20 || c > 0x7e) return {};
            t += QChar(c);
        }
        return t;
    };
    // Valeur simple lue en mémoire ; vide pour un type qui n'en est pas une (structure…).
    auto scalar = [&](const SourceVariable& v, uint64_t a) -> std::optional<QString> {
        if (v.kind == SourceVariable::Kind::Other) return std::nullopt;
        uint64_t raw = 0;
        if (v.size == 0 || v.size > 8 || proc.read(a, &raw, v.size) != v.size) return QStringLiteral("?");
        switch (v.kind) {
        case SourceVariable::Kind::Signed: {
            const int shift = 64 - 8 * int(v.size);
            return QString::number(static_cast<int64_t>(raw << shift) >> shift);
        }
        case SourceVariable::Kind::Unsigned: return QString::number(raw);
        case SourceVariable::Kind::Bool: return raw ? QStringLiteral("true") : QStringLiteral("false");
        case SourceVariable::Kind::Float: {
            if (v.size == 4) {
                float f;
                std::memcpy(&f, &raw, 4);
                return QString::number(f);
            }
            double d;
            std::memcpy(&d, &raw, 8);
            return QString::number(d);
        }
        case SourceVariable::Kind::Pointer: return raw ? QStringLiteral("0x%1").arg(raw, 0, 16) : QStringLiteral("NULL");
        case SourceVariable::Kind::CharPointer: {
            if (!raw) return QStringLiteral("NULL");
            const QString t = text(raw);
            return QStringLiteral("0x%1%2").arg(raw, 0, 16).arg(t.isEmpty() ? QString() : QStringLiteral(" \"%1\"").arg(t));
        }
        case SourceVariable::Kind::Other: break;
        }
        return std::nullopt;
    };
    // Structure : « {x = 3, y = 4.5, name = 0x… "abc", inner = {…}} », tableaux courts de valeurs simples compris.
    auto structValue = [&](const SourceVariable& v, uint64_t at) {
        QStringList parts;
        for (const auto& f : v.fields) {
            SourceVariable fv;
            fv.kind = f.kind, fv.size = f.size, fv.count = f.count;
            const uint64_t a = at + f.offset;
            QString value;
            if (f.count && f.kind != SourceVariable::Kind::Other && f.size <= 8) {
                QStringList items;
                for (uint32_t i = 0; i < std::min<uint32_t>(f.count, 8); ++i) items << scalar(fv, a + uint64_t(i) * f.size).value_or(QStringLiteral("?"));
                value = QStringLiteral("{%1%2}").arg(items.join(QStringLiteral(", ")), f.count > 8 ? QStringLiteral(", …") : QString());
            } else if (f.count) {
                value = QStringLiteral("[%1]").arg(f.count);
            } else {
                value = scalar(fv, a).value_or(QStringLiteral("{…}"));
            }
            parts << QStringLiteral("%1 = %2").arg(QString::fromStdString(f.name), value);
        }
        return QStringLiteral("{%1}").arg(parts.join(QStringLiteral(", ")));
    };
    // Registres de chaque cadre : ceux de l'arrêt pour le cadre 0, puis déroulés par le CFI ou .pdata (registres
    // préservés retrouvés dans la pile). La pile d'appels, reconstruite sans ces tables, contient aussi des restes
    // d'anciens appels : le déroulement dit quel cadre suit vraiment, ceux d'avant sont sautés. Il s'arrête dès
    // qu'il ne retombe sur aucune adresse de retour de la pile.
    SourceLines::RegisterSet current{};
    for (int r = 0; r < 16; ++r) current[size_t(r)] = regValue(r);
    bool unwound = true;
    size_t next = 0;
    for (size_t k = 0; k < frames.size() && static_cast<int>(out.size()) < maxFrames; k = next) {
        // Cadre appelant : l'instruction de l'appel, pour être dans la bonne portée.
        const uint64_t pc = k ? frames[k].address - 1 : frames[k].address;
        const bool regsKnown = unwound;
        const SourceLines::RegisterSet mine = current;
        // Registres de l'appelant (cadre 'next') : aussi pour les valeurs d'entrée des arguments
        // (DW_OP_entry_value), retrouvées au site d'appel.
        std::optional<SourceLines::RegisterSet> callerRegs;
        next = k + 1;
        if (unwound) {
            callerRegs = sources->callerRegisters(pc, [&](int r) { return r >= 0 && r < 17 ? mine[size_t(r)] : std::nullopt; });
            size_t found = frames.size();
            if (callerRegs && (*callerRegs)[7] && (*callerRegs)[16])
                for (size_t j = k + 1; j < frames.size() && found == frames.size(); ++j)
                    if (frames[j].address == *(*callerRegs)[16] && (*(*callerRegs)[7] - frames[j].stackSlot == 8 || *(*callerRegs)[7] - frames[j].stackSlot == 4)) found = j;
            if (found < frames.size()) {
                next = found;
                current = *callerRegs;
            } else {
                callerRegs.reset();
                unwound = false;
            }
        }
        // Pas de déroulement : l'appel qui vise cette fonction, sinon le mot suivant de la pile.
        if (!unwound && frames[k].functionStart)
            for (size_t j = k + 1; j < frames.size(); ++j)
                if (frames[j].confirmed && frames[j].callTarget == frames[k].functionStart) {
                    next = j;
                    break;
                }
        auto entryValue = [&](int reg) -> std::optional<uint64_t> {
            if (!callerRegs) return std::nullopt;
            auto expr = sources->callSiteValue(frames[next].address, reg);
            if (!expr) return std::nullopt;
            const auto& cr = *callerRegs;
            return evaluateExpr(*expr, [&](int r) { return r >= 0 && r < 16 ? cr[size_t(r)] : std::nullopt; });
        };
        auto frameReg = [&](int r) -> std::optional<uint64_t> {
            if (!regsKnown || r < 0 || r >= 16) return std::nullopt;
            return mine[size_t(r)];
        };
        const auto fv = sources->variablesAt(pc);
        if (!fv || fv->variables.empty()) continue;
        // Base du cadre (CFA) : déduite du cadre appelé, dont l'adresse de retour est rangée juste sous elle.
        std::optional<uint64_t> base;
        if (fv->frameBaseReg < 0) {
            if (next < frames.size() && frames[next].stackSlot) base = frames[next].stackSlot + (proc.codeIs64(pc) ? 8 : 4);
        } else if (regsKnown) {
            if (auto r = frameReg(fv->frameBaseReg)) base = *r + fv->frameBaseOffset;
        }
        FrameVariableValues frame{k, QString::fromStdString(fv->function), {}};
        for (const SourceVariable& v : fv->variables) {
            VariableValue val{v, VariableValue::State::Unavailable, {}, std::nullopt};
            if (v.where == SourceVariable::Where::FrameBase && base) val.address = *base + v.offset;
            else if (v.where == SourceVariable::Where::Static) val.address = v.address;
            else if (v.where == SourceVariable::Where::RegisterMemory && regsKnown) {
                if (auto r = frameReg(v.reg)) val.address = *r + static_cast<uint64_t>(v.offset);
            } else if (((v.where == SourceVariable::Where::RegisterValue || v.where == SourceVariable::Where::Computed) && regsKnown) ||
                       v.where == SourceVariable::Where::Constant || v.where == SourceVariable::Where::EntryValue) {
                // Valeur calculée (registre + décalage, petit calcul) ou constante : rendue comme un registre qui la
                // contiendrait.
                std::optional<uint64_t> x;
                if (v.where == SourceVariable::Where::Constant) x = v.address;
                else if (v.where == SourceVariable::Where::EntryValue) x = entryValue(v.reg);
                else if (v.where == SourceVariable::Where::Computed) x = evaluateExpr(v.expr, frameReg);
                else if (auto r = frameReg(v.reg)) x = *r + static_cast<uint64_t>(v.offset);
                if (x) {
                    const uint64_t r64 = *x;
                    val.raw = r64;
                    val.state = VariableValue::State::Value;
                    if (v.kind == SourceVariable::Kind::Pointer || v.kind == SourceVariable::Kind::CharPointer)
                        val.value = r64 ? QStringLiteral("0x%1").arg(r64, 0, 16) : QStringLiteral("NULL");
                    else {
                        const int shift = 64 - 8 * int(std::clamp<uint32_t>(v.size, 1, 8));
                        val.value = v.kind == SourceVariable::Kind::Signed ? QString::number(static_cast<int64_t>(r64 << shift) >> shift)
                                                                           : QString::number((r64 << shift) >> shift);
                    }
                }
            }
            else if (v.where == SourceVariable::Where::Register && regsKnown) {
                if (auto r = frameReg(v.reg)) {
                    const uint64_t r64 = *r;
                    val.raw = r64;
                    val.state = VariableValue::State::Value;
                    if (v.kind == SourceVariable::Kind::Pointer || v.kind == SourceVariable::Kind::CharPointer) {
                        val.value = r64 ? QStringLiteral("0x%1").arg(r64, 0, 16) : QStringLiteral("NULL");
                        if (r64 && !v.fields.empty()) val.value += QStringLiteral(" \u2192 ") + structValue(v, r64);
                    }
                    else {
                        const int shift = 64 - 8 * int(std::clamp<uint32_t>(v.size, 1, 8));
                        val.value = v.kind == SourceVariable::Kind::Signed ? QString::number(static_cast<int64_t>(r64 << shift) >> shift)
                                                                           : QString::number((r64 << shift) >> shift);
                    }
                }
            }
            if (val.address) {
                const uint64_t at = *val.address;
                if (v.count && (v.kind == SourceVariable::Kind::Other || v.size > 8)) {
                    val.state = VariableValue::State::LargeArray;
                } else if (v.count) {
                    QStringList items;
                    for (uint32_t i = 0; i < std::min<uint32_t>(v.count, 16); ++i)
                        items << scalar(v, at + uint64_t(i) * v.size).value_or(QStringLiteral("?"));
                    val.state = VariableValue::State::Value;
                    val.value = QStringLiteral("{%1%2}").arg(items.join(QStringLiteral(", ")), v.count > 16 ? QStringLiteral(", …") : QString());
                } else if (auto s = scalar(v, at)) {
                    val.state = VariableValue::State::Value;
                    val.value = *s;
                    uint64_t target = 0;
                    if (v.kind == SourceVariable::Kind::Pointer && !v.fields.empty() && v.size <= 8 && proc.read(at, &target, v.size) == v.size && target)
                        val.value += QStringLiteral(" \u2192 ") + structValue(v, target);
                } else if (!v.fields.empty()) {
                    val.state = VariableValue::State::Value;
                    val.value = structValue(v, at);
                } else {
                    val.state = VariableValue::State::Opaque;
                }
            }
            frame.variables.push_back(std::move(val));
        }
        out.push_back(std::move(frame));
    }
    return out;
}
