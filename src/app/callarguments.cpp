#include "callarguments.h"

#include "analysis.hpp"
#include "callstack.hpp"
#include "debugger.hpp"
#include "process.hpp"
#include "sourcelines.hpp"
#include "symbols.hpp"
#include "types.hpp"

#include <QHash>
#include <QStringList>

#include <cstring>

using namespace cm;

namespace {
// s texte, w texte UTF-16, p adresse, i entier signé, u entier, x hexadécimal, c caractère, * suite selon le format.
const QHash<QString, const char*>& knownFunctions()
{
    static const QHash<QString, const char*> known = {
        {"strlen", "s"}, {"strnlen", "su"}, {"strcmp", "ss"}, {"strncmp", "ssu"}, {"strcasecmp", "ss"}, {"strncasecmp", "ssu"},
        {"strcpy", "ps"}, {"strncpy", "psu"}, {"strcat", "ss"}, {"strncat", "ssu"}, {"strchr", "sc"}, {"strrchr", "sc"}, {"strstr", "ss"},
        {"strdup", "s"}, {"strtol", "spi"}, {"strtoul", "spi"}, {"strtoll", "spi"}, {"strtoull", "spi"}, {"atoi", "s"}, {"atol", "s"}, {"atof", "s"},
        {"memcmp", "ppu"}, {"memcpy", "ppu"}, {"memmove", "ppu"}, {"memset", "pxu"}, {"memchr", "pcu"}, {"bcmp", "ppu"},
        {"malloc", "u"}, {"calloc", "uu"}, {"realloc", "pu"}, {"free", "p"}, {"operator new", "u"}, {"operator delete", "p"}, {"operator new[]", "u"},
        {"puts", "s"}, {"fputs", "sp"}, {"putchar", "c"}, {"getenv", "s"}, {"system", "s"}, {"perror", "s"}, {"exit", "i"}, {"abort", ""},
        {"printf", "s*"}, {"fprintf", "ps*"}, {"sprintf", "ps*"}, {"snprintf", "pus*"}, {"__printf_chk", "is*"}, {"__fprintf_chk", "pis*"},
        {"__snprintf_chk", "puius*"}, {"__sprintf_chk", "pius*"}, {"scanf", "s*"}, {"sscanf", "ss*"}, {"__isoc99_scanf", "s*"}, {"__isoc99_sscanf", "ss*"},
        {"__isoc23_scanf", "s*"}, {"__isoc23_sscanf", "ss*"}, {"fopen", "ss"}, {"fopen64", "ss"}, {"fclose", "p"}, {"fread", "puup"}, {"fwrite", "puup"},
        {"fgets", "pip"}, {"fflush", "p"}, {"fseek", "pii"}, {"open", "sx"}, {"open64", "sx"}, {"openat", "isx"}, {"close", "i"}, {"read", "ipu"}, {"write", "ipu"},
        {"lseek", "iii"}, {"access", "si"}, {"unlink", "s"}, {"rename", "ss"}, {"mmap", "puxxii"}, {"munmap", "pu"}, {"mprotect", "pux"},
        {"sleep", "u"}, {"usleep", "u"}, {"nanosleep", "pp"}, {"getpid", ""}, {"rand", ""}, {"srand", "u"}, {"time", "p"},
        {"dlopen", "sx"}, {"dlsym", "ps"}, {"execve", "spp"}, {"execvp", "sp"}, {"fork", ""}, {"ptrace", "iipp"}, {"kill", "ii"},
        {"socket", "iii"}, {"connect", "ipu"}, {"send", "ipux"}, {"recv", "ipux"}, {"pthread_create", "pppp"}, {"pthread_mutex_lock", "p"}, {"pthread_mutex_unlock", "p"},
        {"MessageBoxA", "pssx"}, {"MessageBoxW", "pwwx"}, {"CreateFileA", "sxxpxxp"}, {"CreateFileW", "wxxpxxp"}, {"ReadFile", "ppupp"}, {"WriteFile", "ppupp"},
        {"CreateFileMappingA", "ppxxxs"}, {"CreateFileMappingW", "ppxxxw"}, {"MapViewOfFile", "pxxxu"}, {"UnmapViewOfFile", "p"}, {"CloseHandle", "p"}, {"LoadLibraryA", "s"}, {"LoadLibraryW", "w"}, {"GetModuleHandleA", "s"}, {"GetModuleHandleW", "w"}, {"GetProcAddress", "ps"},
        {"VirtualAlloc", "puxx"}, {"VirtualProtect", "puxp"}, {"VirtualFree", "pux"}, {"HeapAlloc", "pxu"}, {"HeapFree", "pxp"}, {"Sleep", "u"}, {"ExitProcess", "u"},
        {"GetWindowTextA", "ppi"}, {"GetWindowTextW", "ppi"}, {"GetDlgItemTextA", "pipi"}, {"GetDlgItemTextW", "pipi"}, {"SetWindowTextA", "ps"}, {"SetWindowTextW", "pw"},
        {"lstrcmpA", "ss"}, {"lstrcmpW", "ww"}, {"lstrlenA", "s"}, {"lstrlenW", "w"}, {"OutputDebugStringA", "s"}, {"OutputDebugStringW", "w"},
        {"RegOpenKeyExA", "psuxp"}, {"RegOpenKeyExW", "pwuxp"}, {"IsDebuggerPresent", ""},
    };
    return known;
}

struct Argument {
    char kind = '?'; // lettres ci-dessus, 'f' float, 'd' double, 'b' booléen, '?' d'après la valeur
    QString name;
    uint8_t size = 8;
};

bool windowsCode(const Process& proc, uint64_t address)
{
    const auto m = proc.moduleAt(address);
    char magic[2] = {};
    return m && proc.readExact(m->base, magic, 2) && magic[0] == 'M' && magic[1] == 'Z';
}

QString quoted(const Process& proc, uint64_t at, bool wide, int minimum, int maximum = 30)
{
    std::string buffer(static_cast<size_t>(maximum + 1) * 2, 0);
    char* raw = buffer.data();
    const size_t got = at >= 0x10000 ? proc.read(at, raw, static_cast<size_t>(maximum + 1) * (wide ? 2 : 1)) : 0;
    const int unit = wide ? 2 : 1, available = static_cast<int>(got) / unit;
    int n = 0;
    auto at16 = [&](int i) { char16_t c; std::memcpy(&c, raw + i * 2, 2); return c; };
    if (wide) while (n < available && at16(n)) ++n;
    else while (n < available && raw[n]) ++n;
    if (!available || n < minimum) return {};
    QString text = wide ? QString::fromUtf16(reinterpret_cast<const char16_t*>(raw), std::min(n, maximum)) : QString::fromUtf8(raw, std::min(n, maximum));
    for (const QChar c : text)
        if (!c.isPrint() && c != '\n' && c != '\t' && c != '\r' && c != '\x1b' && !(n >= maximum && c == QChar::ReplacementCharacter)) return {};
    text.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\t', "\\t").replace('\r', "\\r").replace('\x1b', "\\e");
    return QStringLiteral("\"%1%2\"").arg(text, n >= maximum ? QStringLiteral("…") : QString());
}

QString valueText(const CallContext& c, char kind, uint64_t v, uint8_t size)
{
    const int64_t s = size == 1 ? int8_t(v) : size == 2 ? int16_t(v) : size == 4 ? int32_t(v) : int64_t(v);
    const uint64_t u = size >= 8 ? v : v & ((1ull << (size * 8)) - 1);
    const QString hexa = QStringLiteral("0x%1").arg(QString::number(u, 16).toUpper());
    auto address = [&]() -> QString {
        if (!v) return QStringLiteral("NULL");
        if (u == (size >= 8 ? ~0ull : 0xFFFFFFFFull)) return QStringLiteral("-1"); // INVALID_HANDLE_VALUE, MAP_FAILED
        const std::string name = symbolicName(c.symbols, c.analysis && c.analysis->contains(v) ? c.analysis : nullptr, v);
        if (!name.empty()) return QStringLiteral("&") + QString::fromStdString(name);
        return c.proc.moduleAt(v) ? QString::fromStdString(c.proc.describeAddress(v)) : hexa;
    };
    switch (kind) {
    case 's':
    case 'w':
        if (const QString text = quoted(c.proc, v, kind == 'w', 0); !text.isEmpty()) return text;
        return address();
    case 'p': return address();
    case 'i': return QString::number(size > 4 && int64_t(v) > 0xFFFFFFFF ? s : int32_t(v));
    case 'u': return QString::number(u);
    case 'x': return u < 10 ? QString::number(u) : hexa;
    case 'b': return u & 0xFF ? QStringLiteral("true") : QStringLiteral("false");
    case 'c': return (v & 0xFF) >= 0x20 && (v & 0xFF) < 0x7F ? QStringLiteral("'%1'").arg(QLatin1Char(char(v & 0xFF))) : QString::number(v & 0xFF);
    default: break;
    }
    uint8_t probe;
    if (v >= 0x10000 && c.proc.read(v, &probe, 1) == 1) {
        if (const QString text = quoted(c.proc, v, false, 3); !text.isEmpty()) return text;
        return address();
    }
    if (u < 0x10000) return QString::number(u);
    if (int32_t(v) < 0 && int32_t(v) > -0x10000 && (v >> 32 == 0 || v >> 32 == 0xFFFFFFFF)) return QString::number(int32_t(v));
    return hexa;
}

// Conversions d'un format printf / scanf, comme lettres d'arguments.
QString formatKinds(const QString& format, bool scan)
{
    QString out;
    for (qsizetype i = 0; i + 1 < format.size(); ++i) {
        if (format[i] != '%') continue;
        ++i;
        if (format[i] == '%') continue;
        bool skip = false;
        while (i < format.size() && QStringLiteral("-+ #0123456789.*lhjztLq").contains(format[i])) {
            if (format[i] == '*') scan ? void(skip = true) : void(out += 'i');
            ++i;
        }
        if (i >= format.size() || skip) continue;
        const char k = format[i].toLatin1();
        out += scan ? 'p' : k == 's' ? 's' : k == 'd' || k == 'i' ? 'i' : k == 'c' ? 'c' : k == 'p' ? 'p' : QByteArray("fFeEgGaA").contains(k) ? 'd' : k == 'u' ? 'u' : 'x';
    }
    return out;
}

// Registres d'argument (dans l'ordre) écrits entre le bloc précédent et l'appel.
int preparedArguments(const Process& proc, const ModuleAnalysis* analysis, const Instruction& call, const std::vector<uint8_t>& order, bool is64)
{
    int count = 0, pushes = 0;
    uint64_t at = call.address;
    const auto* f = analysis ? analysis->functionAt(call.address) : nullptr;
    for (int i = 0; i < 24; ++i) {
        if (f && at <= f->start) break;
        const auto prev = previousInstruction(proc, at);
        if (!prev || prev->isCall || prev->isRet || (prev->isJump && !prev->conditional)) break;
        if (is64) {
            const uint64_t written = registerAccess(prev->bytes.data(), prev->bytes.size(), prev->address, true).written;
            for (size_t k = 0; k < order.size(); ++k)
                if (written & (1ull << order[k])) count = std::max(count, static_cast<int>(k) + 1);
        } else if (prev->mnemonic == "push") ++pushes;
        at = prev->address;
    }
    return is64 ? count : std::min(pushes, 6);
}
} // namespace

QString functionNameAt(const Process& proc, SymbolTable* symbols, const ModuleAnalysis* analysis, uint64_t& target, bool is64)
{
    for (int i = 0; i < 2; ++i) { // endbr64 ; jmp [GOT]
        const auto stub = disassembleOne(proc, target);
        if (!stub) break;
        uint64_t slot = target, to = 0;
        if (stub->mnemonic.starts_with("endbr")) {
            const auto next = disassembleOne(proc, stub->end());
            if (!next || !next->isJump || !next->fixedAddress(is64)) break;
            slot = *next->fixedAddress(is64);
        } else if (stub->isJump && stub->fixedAddress(is64)) slot = *stub->fixedAddress(is64);
        else break;
        const auto import = symbols ? symbols->importAt(slot) : std::nullopt;
        // Liaison paresseuse : la case ne mène pas encore à la fonction, mais son nom est connu.
        if (!proc.readExact(slot, &to, is64 ? 8 : 4) || !to) break;
        const auto resolved = symbols ? symbols->lookup(to) : std::nullopt;
        if (import && (!resolved || resolved->offset)) {
            target = slot;
            break;
        }
        target = to;
    }
    QString name;
    if (symbols) {
        if (const auto import = symbols->importAt(target)) name = QString::fromStdString(*import);
        else if (const auto hit = symbols->lookup(target); hit && !hit->offset) name = QString::fromStdString(hit->shortName);
    }
    if (name.isEmpty() && analysis && analysis->contains(target))
        if (const auto* f = analysis->functionAt(target); f && f->start == target) name = QString::fromStdString(f->displayName());
    name = name.section(QLatin1Char('@'), 0, 0);
    if (name.isEmpty()) name = QString::fromStdString(proc.describeAddress(target));
    return name;
}

QString describeCall(const CallContext& c, const Instruction& ins)
{
    const bool is64 = registersAre64(c.proc, c.regs);
    const auto* here = c.analysis ? c.analysis->functionAt(ins.address) : nullptr;
    const auto symbol = c.symbols ? c.symbols->lookup(ins.address) : std::nullopt;
    const bool entry = (here && here->start == ins.address) || (symbol && symbol->start == ins.address && symbol->offset == 0);
    if (!ins.isCall && !entry) return {};

    // Destination : directe, registre ou pointeur en mémoire ; à travers la souche PLT pour le nom.
    uint64_t target = entry && !ins.isCall ? ins.address : 0;
    if (ins.isCall) {
        if (ins.target) target = *ins.target;
        else if (ins.mem.present) {
            if (const auto slot = effectiveAddress(ins, c.regs, is64)) c.proc.readExact(*slot, &target, is64 ? 8 : 4);
        } else if (const int family = registerFamily(ins.operands); family >= 0) target = registerValue(c.regs, static_cast<uint8_t>(family));
        if (!is64) target &= 0xFFFFFFFF;
    }
    if (!target) return {};
    const QString name = functionNameAt(c.proc, c.symbols, c.analysis, target, is64);

    const bool windows = windowsCode(c.proc, target);
    const std::vector<uint8_t> order = windows ? std::vector<uint8_t>{2, 3, 8, 9} : std::vector<uint8_t>{5, 4, 3, 2, 8, 9};

    std::vector<Argument> args;
    bool known = false;
    const auto letters = knownFunctions().constFind(name);
    if (letters != knownFunctions().constEnd()) {
        known = true;
        for (const char* k = *letters; *k; ++k) args.push_back({*k, {}, uint8_t(*k == 'i' || *k == 'x' || !is64 ? 4 : 8)});
    } else if (c.sources) {
        if (const auto vars = c.sources->variablesAt(target); vars && vars->functionStart == target) {
            known = true;
            for (const SourceVariable& v : vars->variables) {
                if (!v.parameter) continue;
                using K = SourceVariable::Kind;
                if (v.count || (v.kind == K::Other && v.size > 8)) { // structure passée par morceaux : la suite serait décalée
                    if (args.empty()) known = false;
                    break;
                }
                args.push_back({v.kind == K::CharPointer ? 's' : v.kind == K::Pointer ? 'p' : v.kind == K::Float ? (v.size == 4 ? 'f' : 'd')
                                : v.kind == K::Bool ? 'b' : v.kind == K::Signed ? 'i' : v.kind == K::Unsigned ? 'u' : '?',
                                QString::fromStdString(v.name), uint8_t(v.size ? std::min<uint32_t>(v.size, 8) : 8)});
            }
        }
    }
    if (!known) {
        if (!ins.isCall) return {}; // entrée d'une fonction inconnue : rien de sûr à dire
        args.resize(static_cast<size_t>(preparedArguments(c.proc, c.analysis, ins, order, is64)));
    }

    // Valeurs : registres puis pile (au-dessus de l'adresse de retour si l'appel a eu lieu).
    const size_t word = is64 ? 8 : 4;
    const uint64_t stack = c.regs.rsp + (ins.isCall ? 0 : word) + (is64 && windows ? 32 : 0);
    size_t integers = 0, floats = 0, onStack = 0;
    auto general = [&](bool real) -> std::optional<uint64_t> {
        const size_t i = windows ? integers + floats : integers;
        ++(real ? floats : integers);
        if (is64 && i < order.size()) return registerValue(c.regs, order[i]);
        uint64_t v = 0;
        if (!c.proc.readExact(stack + word * onStack++, &v, word)) return std::nullopt;
        return v;
    };
    QStringList texts;
    uint64_t last = 0; // dernier argument entier : le format, pour la suite de printf
    for (size_t i = 0; i < args.size() && i < 12; ++i) {
        const Argument a = args[i];
        if (a.kind == '*') {
            const bool scan = name.contains(QLatin1String("scanf"));
            const QString format = quoted(c.proc, last, false, 0, 500);
            args.pop_back();
            if (format.startsWith('"'))
                for (const QChar k : formatKinds(format, scan)) args.push_back({k.toLatin1(), {}, 8});
            if (i >= args.size()) break;
            --i;
            continue;
        }
        QString text;
        if (a.kind == 'f' || a.kind == 'd') {
            const size_t reg = windows ? integers + floats : floats;
            if (is64 && reg < (windows ? 4u : 8u)) {
                ++floats;
                if (c.xmm && static_cast<int>(reg) < c.xmm->count) {
                    float f;
                    double d;
                    std::memcpy(&f, c.xmm->xmm[reg].data(), 4);
                    std::memcpy(&d, c.xmm->xmm[reg].data(), 8);
                    text = QString::fromStdString(a.kind == 'f' ? formatFloat(f) : formatDouble(d));
                }
            } else if (const auto v = general(true)) {
                double d = 0;
                float f = 0;
                std::memcpy(&d, &*v, 8);
                std::memcpy(&f, &*v, 4);
                if (is64 || a.kind == 'f') text = QString::fromStdString(a.kind == 'f' ? formatFloat(f) : formatDouble(d));
                else if (uint64_t high = 0; c.proc.readExact(stack + word * onStack++, &high, word)) {
                    const uint64_t both = *v | high << 32;
                    std::memcpy(&d, &both, 8);
                    text = QString::fromStdString(formatDouble(d));
                }
            }
        } else if (const auto v = general(false)) {
            last = *v;
            text = valueText(c, a.kind, *v, a.size);
        }
        if (text.isEmpty()) text = QStringLiteral("?");
        texts << (a.name.isEmpty() ? text : a.name + QStringLiteral(" = ") + text);
    }
    return QStringLiteral("%1(%2)").arg(name, texts.join(QStringLiteral(", ")));
}
