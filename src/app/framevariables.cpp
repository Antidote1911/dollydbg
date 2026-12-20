#include "framevariables.h"

#include "debugger.hpp"
#include "process.hpp"
#include "watcher.hpp"

#include <QStringList>

#include <algorithm>
#include <cstring>
#include <span>

using namespace cm;

std::vector<FrameVariableValues> readFrameVariables(Process& proc, SourceLines* sources, const std::vector<CallFrame>& frames,
                                                    const CpuRegisters& regs, const XmmRegisters& xmm, int maxFrames)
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
    // Les registres et la mémoire utilisent le même rendu, notamment pour float et double.
    auto formatScalar = [&](const auto& v, uint64_t raw) -> std::optional<QString> {
        if (!v.size || v.size > 8) return std::nullopt;
        switch (v.kind) {
        case SourceVariable::Kind::Unsigned:
        case SourceVariable::Kind::Signed: {
            const int shift = 64 - 8 * int(v.size);
            const uint64_t bits = raw << shift;
            const QString number = v.kind == SourceVariable::Kind::Signed
                ? QString::number(static_cast<int64_t>(bits) >> shift) : QString::number(bits >> shift);
            for (const auto& [value, name] : v.enumerators)
                if ((value << shift) == bits) return QStringLiteral("%1 (%2)").arg(number, QString::fromStdString(name));
            return number;
        }
        case SourceVariable::Kind::Bool: return raw ? QStringLiteral("true") : QStringLiteral("false");
        case SourceVariable::Kind::Float: {
            if (v.size == 4) {
                float f;
                std::memcpy(&f, &raw, 4);
                return QString::number(f);
            }
            if (v.size != 8) return QStringLiteral("?");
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
    auto scalar = [&](const auto& v, uint64_t a, BitField bits = {}, std::span<const uint8_t> bytes = {}) -> std::optional<QString> {
        if (v.kind == SourceVariable::Kind::Other) return std::nullopt;
        uint64_t raw = 0;
        if (v.size == 0 || v.size > 8) return QStringLiteral("?");
        auto read = [&](void* dst, unsigned n) {
            if (bytes.empty()) return proc.read(a, dst, n) == n;
            if (a > bytes.size() || n > bytes.size() - a) return false;
            std::memcpy(dst, bytes.data() + a, n);
            return true;
        };
        if (bits.width) {
            const auto part = bits.read(read);
            if (!part) return QStringLiteral("?");
            raw = *part;
        } else if (!read(&raw, v.size)) return QStringLiteral("?");
        return formatScalar(v, raw);
    };
    // Structure : « {x = 3, y = 4.5, name = 0x… "abc", inner = {…}} », tableaux courts de valeurs simples compris.
    auto structValue = [&](const SourceVariable& v, uint64_t at, std::span<const uint8_t> bytes = {}, std::span<const uint8_t> known = {}) {
        QStringList parts;
        for (const auto& f : v.fields) {
            const uint64_t a = at + f.offset;
            QString value;
            const uint64_t n = f.bits.width ? (f.bits.first + f.bits.width + 7) / 8 : uint64_t(f.size) * std::max(1u, f.count);
            if (!known.empty() && (a >= known.size() || n > known.size() - a ||
                                  std::find(known.begin() + a, known.begin() + a + n, 0) != known.begin() + a + n)) {
                value = QStringLiteral("?");
            } else if (f.count && f.kind != SourceVariable::Kind::Other && f.size <= 8) {
                QStringList items;
                for (uint32_t i = 0; i < std::min<uint32_t>(f.count, 8); ++i) items << scalar(f, a + uint64_t(i) * f.size, {}, bytes).value_or(QStringLiteral("?"));
                value = QStringLiteral("{%1%2}").arg(items.join(QStringLiteral(", ")), f.count > 8 ? QStringLiteral(", …") : QString());
            } else if (f.count) {
                value = QStringLiteral("[%1]").arg(f.count);
            } else {
                value = scalar(f, a, f.bits, bytes).value_or(QStringLiteral("{…}"));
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
        auto readRegister = [&](int reg, void* dst, uint32_t n) {
            if (const auto gp = frameReg(reg); gp && n <= (proc.codeIs64(pc) ? 8u : 4u)) {
                std::memcpy(dst, &*gp, n);
                return true;
            }
            // Le déroulement des cadres appelants ne restaure pas les registres vectoriels.
            if (k == 0 && reg >= 17 && reg - 17 < xmm.count && n <= 16) {
                std::memcpy(dst, xmm.xmm[size_t(reg - 17)].data(), n);
                return true;
            }
            return false;
        };
        auto assemble = [&](const SourceVariable& v, std::vector<uint8_t>& coverage) -> std::vector<uint8_t> {
            if (!v.size || v.size > 4096 || v.count) return {};
            std::vector<uint8_t> bytes(v.size), known(v.size);
            for (const auto& piece : v.pieces) {
                if (piece.at >= v.size || piece.size > v.size - piece.at) return {};
                auto* dst = bytes.data() + piece.at;
                if (piece.displacement) {
                    const auto reg = frameReg(piece.reg);
                    if (!reg || !proc.readExact(*reg + *piece.displacement, dst, piece.size)) continue;
                } else if (!readRegister(piece.reg, dst, piece.size)) continue;
                std::fill_n(known.begin() + piece.at, piece.size, 1);
            }
            if (std::find(known.begin(), known.end(), 1) == known.end()) return {};
            // Une partie peut être optimisée. Garder les autres champs sans transformer les trous en zéros.
            if (std::find(known.begin(), known.end(), 0) != known.end()) {
                if (v.fields.empty()) return {};
                coverage = std::move(known);
            }
            return bytes;
        };
        const auto fv = sources->variablesAt(pc);
        if (!fv || fv->variables.empty()) continue;
        // Base du cadre (CFA) : déduite du cadre appelé, dont l'adresse de retour est rangée juste sous elle.
        std::optional<uint64_t> base;
        if (fv->frameBaseReg < 0) {
            if (next < frames.size() && frames[next].stackSlot) base = frames[next].stackSlot + (proc.codeIs64(pc) ? 8 : 4);
        } else if (regsKnown) {
            if (auto r = frameReg(fv->frameBaseReg)) base = (*r + fv->frameBaseOffset) & ~(uint64_t(fv->frameBaseAlignment) - 1);
        }
        FrameVariableValues frame{k, QString::fromStdString(fv->function), {}};
        for (const SourceVariable& v : fv->variables) {
            VariableValue val{v, VariableValue::State::Unavailable, {}, std::nullopt, {}, {}, std::nullopt};
            if (v.where == SourceVariable::Where::FrameBase && base) val.address = *base + v.offset;
            else if (v.where == SourceVariable::Where::Static) val.address = v.address;
            else if (v.where == SourceVariable::Where::RegisterMemory && regsKnown) {
                if (auto r = frameReg(v.reg)) val.address = *r + static_cast<uint64_t>(v.offset);
            } else {
                std::optional<uint64_t> x;
                if (v.where == SourceVariable::Where::Constant) x = v.address;
                else if (v.where == SourceVariable::Where::EntryValue) x = entryValue(v.reg);
                else if (v.where == SourceVariable::Where::Computed && regsKnown) x = evaluateExpr(v.expr, frameReg);
                else if (v.where == SourceVariable::Where::RegisterValue) {
                    if (auto r = frameReg(v.reg)) x = *r + static_cast<uint64_t>(v.offset);
                } else if (v.where == SourceVariable::Where::Pieces ||
                           (v.where == SourceVariable::Where::Register && v.kind == SourceVariable::Kind::Other && !v.fields.empty())) {
                    if (v.where == SourceVariable::Where::Pieces) val.bytes = assemble(v, val.known);
                    else if (v.size && v.size <= 16) {
                        val.bytes.resize(v.size);
                        if (!readRegister(v.reg, val.bytes.data(), v.size)) val.bytes.clear();
                    }
                    if (!val.bytes.empty() && !v.fields.empty()) {
                        val.state = VariableValue::State::Value;
                        val.value = structValue(v, 0, val.bytes, val.known);
                    } else if (!val.bytes.empty() && v.size <= 8) {
                        uint64_t raw = 0;
                        std::memcpy(&raw, val.bytes.data(), v.size);
                        x = raw;
                    } else val.bytes.clear();
                } else if (v.where == SourceVariable::Where::Register && v.size && v.size <= 8 && !v.count) {
                    uint64_t raw = 0;
                    if (readRegister(v.reg, &raw, v.size)) x = raw;
                }
                if (x && v.size <= 8) {
                    if (v.size && v.size < 8) *x &= (uint64_t(1) << (8 * v.size)) - 1;
                    val.raw = *x;
                    val.state = VariableValue::State::Value;
                    val.value = formatScalar(v, *x).value_or(QString::number(*x));
                    if (v.kind == SourceVariable::Kind::Pointer && *x && !v.fields.empty())
                        val.value += QStringLiteral(" → ") + structValue(v, *x);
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
