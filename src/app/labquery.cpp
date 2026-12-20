#include "labquery.h"

#include "analysis.hpp"
#include "callarguments.h"
#include "callstack.hpp"
#include "debugger.hpp"
#include "disasm.hpp"
#include "emulation.h"
#include "process.hpp"
#include "symbols.hpp"

#include <QElapsedTimer>
#include <QHash>
#include <QJsonArray>
#include <QRegularExpression>
#include <QStringList>

#include <algorithm>
#include <csignal>
#include <cstring>
#include <tuple>

using namespace cm;

namespace labquery {

namespace {
std::optional<CpuRegisters> stopRegisters(Workspace& ws)
{
    auto* dbg = ws.debugger();
    return dbg && ws.stopped() ? dbg->registers(dbg->currentThread()) : std::nullopt;
}

constexpr const char* kNames64[16] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                                      "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"};
constexpr const char* kNames32[8] = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"};
} // namespace

QString registerName(Workspace& ws, int family)
{
    return family < 0 || family >= 16 ? QString() : QLatin1String(family < 8 && !ws.process().is64Bit() ? kNames32[family] : kNames64[family]);
}

std::optional<uint8_t> generalRegister(Workspace& ws, const std::string& name)
{
    const bool is64 = ws.process().is64Bit();
    for (uint8_t f = 0; f < (is64 ? 16 : 8); ++f)
        if (name == (is64 ? kNames64[f] : kNames32[f])) return f;
    return std::nullopt;
}

LabAbi abiAt(Workspace& ws, uint64_t address)
{
    Process& proc = ws.process();
    uint8_t mz[2] = {};
    const auto mod = proc.moduleAt(address);
    return mod && proc.read(mod->base, mz, 2) == 2 && mz[0] == 'M' && mz[1] == 'Z' ? LabAbi::Windows : LabAbi::SystemV;
}

Target target(Workspace& ws, uint64_t address)
{
    Target t{address, 0, abiAt(ws, address)};
    if (const auto an = ws.analysis(address)) {
        if (const AnalyzedFunction* f = an->functionAt(address); f && f->size) {
            t.start = f->start;
            t.end = f->start + f->size;
        }
    } else if (auto* sym = ws.symbols()) {
        if (const auto hit = sym->lookup(address); hit && hit->size) {
            t.start = hit->start;
            t.end = hit->start + hit->size;
        }
    }
    if (!t.end) t.end = t.start + 0x400;
    return t;
}

CallSetup::CallSetup(const Lab& lab, uint64_t function, LabAbi abi, size_t outputSize)
    : next_(lab.input()), output_(lab.output()), outputSize_(outputSize)
{
    run.call = LabCall{function, {}, abi};
}

bool CallSetup::append(const CallArgument& a, size_t reserve)
{
    auto& args = run.call->args;
    const size_t space = std::max(reserve, a.inputSpace());
    if (space && space >= output_ - next_) return false;
    if (a.kind == CallArgument::Number) args.push_back(a.value);
    else if (a.kind == CallArgument::Output) {
        args.push_back(output_);
        run.read.push_back({output_, outputSize_});
    } else {
        args.push_back(next_);
        run.writes.push_back({next_, a.bytes});
        run.read.push_back({next_, a.bytes.size()});
    }
    next_ += space & ~size_t(0xF); // alignement et zéros après chaque texte
    if (a.kind != CallArgument::Number) buffers.push_back(args.size() - 1);
    return true;
}

std::vector<uint64_t> candidates(const ModuleAnalysis& analysis)
{
    std::vector<uint64_t> out;
    for (const auto& f : analysis.functions)
        if (f.name.size() < 4 || f.name.compare(f.name.size() - 4, 4, "@plt") != 0) out.push_back(f.start);
    return out;
}

std::optional<uint64_t> returnAddress(Workspace& ws)
{
    const auto regs = stopRegisters(ws);
    if (!regs) return std::nullopt;
    const auto frames = callStack(ws.process(), ws.symbols(), *regs);
    return frames.size() > 1 && frames[1].address ? std::optional(frames[1].address) : std::nullopt;
}

std::optional<uint64_t> resolve(Workspace& ws, const QString& text)
{
    const QString t = text.trimmed();
    if (t.isEmpty()) return std::nullopt;
    static const QRegularExpression reg(QStringLiteral("^([re][a-ds][xip]|[re][bs]p|r[89]|r1[0-5])\\s*(?:([+-])\\s*(0x[0-9a-f]+|[0-9]+))?$"),
                                        QRegularExpression::CaseInsensitiveOption);
    if (const auto m = reg.match(t); m.hasMatch())
        if (const auto regs = stopRegisters(ws)) {
            const auto f = generalRegister(ws, m.captured(1).toLower().toStdString());
            const uint64_t offset = m.captured(3).toULongLong(nullptr, 0);
            if (f) return registerValue(*regs, *f) + (m.captured(2) == QLatin1String("-") ? 0 - offset : offset);
        }
    if (const auto a = ws.resolve(t)) return a;
    for (const auto& an : ws.analyses())
        for (const AnalyzedFunction& f : an->functions)
            if (QString::fromStdString(f.displayName()).compare(t, Qt::CaseInsensitive) == 0) return f.start;
    return std::nullopt;
}

QString place(Workspace& ws, uint64_t address)
{
    if (!address || !ws.isOpen()) return QStringLiteral("—");
    auto named = [](const std::string& name, uint64_t offset) {
        return QString::fromStdString(name) + (offset ? QStringLiteral("+0x%1").arg(QString::number(offset, 16).toUpper()) : QString());
    };
    if (auto* sym = ws.symbols())
        if (const auto hit = sym->lookup(address)) return named(hit->shortName, hit->offset);
    if (const auto an = ws.analysis(address))
        if (const AnalyzedFunction* f = an->functionAt(address)) return named(f->displayName(), address - f->start);
    return QString::fromStdString(ws.process().describeAddress(address));
}

QString signalName(int sig)
{
    switch (sig) {
    case SIGSEGV: return QStringLiteral("SIGSEGV");
    case SIGILL: return QStringLiteral("SIGILL");
    case SIGFPE: return QStringLiteral("SIGFPE");
    case SIGABRT: return QStringLiteral("SIGABRT");
#ifndef _WIN32
    case SIGTRAP: return QStringLiteral("SIGTRAP");
    case SIGBUS: return QStringLiteral("SIGBUS");
#endif
    default: return QStringLiteral("signal %1").arg(sig);
    }
}

Workspace::LabMarks marks(const LabInfluenceMap& map)
{
    Workspace::LabMarks out;
    for (const LabInfluence& b : map.bytes)
        for (const uint64_t a : b.touched) out[a].push_back(int(b.index));
    return out;
}

namespace {
// « QtPrivate::equalStrings(QStringView, QLatin1String) », « strcmp », « _stricmp »…
std::optional<LabCompareCall> comparisonNamed(QString name)
{
    using Side = LabCompareSide;
    static const QHash<QString, Side> plain{
        {"memcmp", Side::Bytes},   {"bcmp", Side::Bytes},       {"CRYPTO_memcmp", Side::Bytes}, {"strcmp", Side::Text},
        {"strcasecmp", Side::Text}, {"strcoll", Side::Text},    {"stricmp", Side::Text},        {"lstrcmpA", Side::Text},
        {"lstrcmpiA", Side::Text}, {"strncmp", Side::Bounded},  {"strncasecmp", Side::Bounded}, {"strnicmp", Side::Bounded},
    };
    // Version du symbole : « memcmp@GLIBC_2.2.5 », « …@plt ».
    name = name.section(QLatin1Char('@'), 0, 0).trimmed();
    if (!name.contains(QLatin1Char('('))) {
        while (name.startsWith(QLatin1Char('_'))) name.remove(0, 1);
        const auto k = plain.constFind(name);
        return k == plain.constEnd() ? std::nullopt : std::optional(LabCompareCall{*k, *k});
    }
    name.remove(QStringLiteral("[abi:cxx11]"));
    const qsizetype close = name.lastIndexOf(QLatin1Char(')')), open = name.lastIndexOf(QLatin1Char('('), close);
    const QString function = name.left(open);
    const QStringList types = name.mid(open + 1, close - open - 1).split(QStringLiteral(", "));
    auto view = [](const QString& type) -> std::optional<Side> {
        if (type == QLatin1String("QStringView")) return Side::View16;
        if (type == QLatin1String("QByteArrayView") || type.startsWith(QLatin1String("QLatin1String")) || type.startsWith(QLatin1String("QBasicUtf8StringView"))) return Side::View8;
        return std::nullopt;
    };
    if (function == QLatin1String("QtPrivate::equalStrings") || function == QLatin1String("QtPrivate::compareStrings") || function == QLatin1String("QtPrivate::compareMemory")) {
        const auto a = types.size() > 1 ? view(types[0]) : std::nullopt, b = types.size() > 1 ? view(types[1]) : std::nullopt;
        return a && b ? std::optional(LabCompareCall{*a, *b}) : std::nullopt;
    }
    if (function == QLatin1String("operator==") && types.size() == 2 && types[0] == QLatin1String("QString const&") && types[1] == types[0])
        return LabCompareCall{Side::QtString, Side::QtString};
    if (function == QLatin1String("QString::compare")) {
        if (types[0] == QLatin1String("QString const&")) return LabCompareCall{Side::QtString, Side::QtString};
        if (const auto b = view(types[0])) return LabCompareCall{Side::QtString, *b};
    }
    if (function == QLatin1String("QString::compare_helper") && types.size() >= 4)
        return LabCompareCall{Side::View16, types[2] == QLatin1String("QChar const*") ? Side::View16 : Side::View8};
    if (function.startsWith(QLatin1String("std::")) && function.contains(QLatin1String("basic_string<char")) && function.endsWith(QLatin1String("::compare"))) {
        // compare(position, longueur, …) : pas reconnue.
        const QString parameters = name.mid(open + 1, close - open - 1);
        if (parameters == QLatin1String("char const*")) return LabCompareCall{Side::StdString, Side::Text};
        if (parameters.startsWith(QLatin1String("std::")) && parameters.endsWith(QLatin1String("const&"))) return LabCompareCall{Side::StdString, Side::StdString};
    }
    return std::nullopt;
}
} // namespace

LabCompareCalls comparisonCalls(Workspace& ws, uint64_t address)
{
    LabCompareCalls out;
    auto* symbols = ws.symbols();
    if (!symbols) return out;
    for (const ImportedSymbol& import : symbols->moduleImports(address))
        if (const auto call = comparisonNamed(QString::fromStdString(import.name))) {
            if (import.slot) out[import.slot] = *call;
            if (import.stub) out[import.stub] = *call;
        }
    // Bibliothèque C liée au programme.
    if (const auto analysis = ws.analysis(address))
        for (const AnalyzedFunction& f : analysis->functions)
            if (f.named() && f.name.find('(') == std::string::npos)
                if (const auto call = comparisonNamed(QString::fromStdString(f.name))) out[f.start] = *call;
    return out;
}

std::pair<uint64_t, uint64_t> moduleCode(Workspace& ws, uint64_t address)
{
    const auto analysis = ws.analysis(address);
    std::pair<uint64_t, uint64_t> range{0, 0};
    if (!analysis) return range;
    for (const AnalyzedFunction& f : analysis->functions) {
        if (f.name.ends_with("@plt")) continue;
        if (!range.first) range.first = f.start;
        range.first = std::min(range.first, f.start);
        range.second = std::max(range.second, f.start + std::max<uint64_t>(f.size, 1));
    }
    return range;
}

void comparisonScope(Workspace& ws, const Target& t, LabCompareSetup& setup)
{
    setup.begin = t.start;
    setup.end = t.end;
    std::tie(setup.moduleBegin, setup.moduleEnd) = moduleCode(ws, t.start);
    setup.calls = comparisonCalls(ws, t.start);
    setup.abi = t.abi;
}

void buildString(const Lab& lab, LabCompareSetup& setup, uint64_t function, LabAbi abi, const std::vector<uint8_t>& utf8, InputForm form)
{
    const size_t word = lab.is64() ? 8 : 4;
    setup.address = lab.input();
    setup.input = utf8;
    setup.unit = form == InputForm::QtString ? 2 : 1;
    if (setup.unit == 2) {
        const QString s = QString::fromUtf8(reinterpret_cast<const char*>(utf8.data()), qsizetype(utf8.size()));
        const auto* raw = reinterpret_cast<const uint8_t*>(s.utf16());
        setup.input.assign(raw, raw + s.size() * 2);
    }
    // {pointeur, taille}, précédés d'un bloc de partage nul pour QString : un texte qui n'appartient à personne.
    const uint64_t object = lab.input() + Lab::kBuffer - 0x1000, field = object + (setup.unit == 2 ? word : 0);
    setup.refs = {{field, field + word, Lab::kBuffer / 4}};
    setup.run.call = LabCall{function, {object, lab.output()}, abi};
    std::vector<uint8_t> head(2 * word);
    const uint64_t size = setup.input.size() / setup.unit;
    std::memcpy(head.data(), &setup.address, word);
    std::memcpy(head.data() + word, &size, word);
    setup.run.writes.push_back({field, head});
}

std::vector<uint8_t> shownInput(const LabComparisons& found) { return labNarrow(found.input, found.unit); }

} // namespace labquery

// ====================================================================== outils de l'assistant

namespace {

using namespace labquery;

constexpr size_t kMaxInput = 4096;

QString hexa(uint64_t v) { return QStringLiteral("0x") + QString::number(v, 16).toUpper(); }

QString quoted(const std::vector<uint8_t>& bytes)
{
    const bool text = !bytes.empty() && std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b >= 32 && b < 127; });
    const QByteArray raw(reinterpret_cast<const char*>(bytes.data()), qsizetype(bytes.size()));
    const QString digits = QString::fromLatin1(raw.toHex(' '));
    return text ? QStringLiteral("\"%1\" (%2)").arg(QString::fromLatin1(raw), digits) : digits;
}

// Sépare aux virgules, sauf entre guillemets.
QStringList pieces(const QString& text)
{
    QStringList out;
    QString current;
    bool inside = false, escaped = false;
    for (const QChar c : text) {
        if (c == QLatin1Char('"') && !escaped) inside = !inside;
        escaped = c == QLatin1Char('\\') && !escaped;
        if (c == QLatin1Char(',') && !inside) {
            out << current.trimmed();
            current.clear();
        } else {
            current += c;
        }
    }
    if (!current.trimmed().isEmpty() || !out.isEmpty()) out << current.trimmed();
    return out;
}

std::optional<uint64_t> number(const QString& text)
{
    bool ok = false;
    const QString t = text.trimmed();
    const uint64_t v = t.startsWith(QLatin1Char('-')) ? uint64_t(t.toLongLong(&ok, 0)) : t.toULongLong(&ok, 0);
    return ok ? std::optional(v) : std::nullopt;
}

// « "texte" », « hex:48 65 », « int32:5 ». nullopt : aucune de ces formes ('error' dit pourquoi si elle est mal écrite).
std::optional<std::vector<uint8_t>> bytesOf(const QString& text, QString& error)
{
    const QString t = text.trimmed();
    if (t.size() >= 2 && t.startsWith(QLatin1Char('"')) && t.endsWith(QLatin1Char('"'))) {
        QString s = t.mid(1, t.size() - 2);
        s.replace(QStringLiteral("\\\""), QStringLiteral("\""));
        const QByteArray b = s.toUtf8();
        return std::vector<uint8_t>(b.begin(), b.end());
    }
    static const QRegularExpression typed(QStringLiteral("^(hex|u?int(?:8|16|32|64)):(.*)$"), QRegularExpression::CaseInsensitiveOption);
    const auto m = typed.match(t);
    if (!m.hasMatch()) return std::nullopt;
    const QString kind = m.captured(1).toLower();
    if (kind == QLatin1String("hex")) {
        QString digits = m.captured(2);
        digits.remove(QRegularExpression(QStringLiteral("0x|\\s"), QRegularExpression::CaseInsensitiveOption));
        static const QRegularExpression pairs(QStringLiteral("^([0-9A-Fa-f]{2})+$"));
        if (!pairs.match(digits).hasMatch()) {
            error = QStringLiteral("error: '%1' is not a list of hexadecimal byte pairs").arg(m.captured(2));
            return std::nullopt;
        }
        const QByteArray b = QByteArray::fromHex(digits.toLatin1());
        return std::vector<uint8_t>(b.begin(), b.end());
    }
    const auto v = number(m.captured(2));
    if (!v) {
        error = QStringLiteral("error: '%1' is not a number").arg(m.captured(2));
        return std::nullopt;
    }
    std::vector<uint8_t> out(size_t(QString(kind).remove(QLatin1String("u")).mid(3).toInt()) / 8);
    for (size_t i = 0; i < out.size(); ++i) out[i] = uint8_t(*v >> (8 * i));
    return out;
}

QString textArgument(const QJsonObject& args, const char* key)
{
    const QJsonValue v = args.value(QLatin1String(key));
    if (v.isDouble()) {
        const double d = v.toDouble();
        return d < 0 ? QString::number(qint64(d)) : QString::number(quint64(d));
    }
    return v.toString().trimmed();
}

// Valeur d'un exemple : nombre, « "texte" », « hex: » ; un mot sans guillemets est pris pour du texte.
std::optional<LabValue> exampleValue(const QString& text, QString& error)
{
    LabValue v;
    if (const auto n = number(text)) {
        v.number = true;
        v.value = *n;
        return v;
    }
    const auto b = bytesOf(text, error);
    if (!error.isEmpty()) return std::nullopt;
    const QByteArray raw = text.toUtf8();
    v.bytes = b ? *b : std::vector<uint8_t>(raw.begin(), raw.end());
    if (v.bytes.empty() || v.bytes.size() > kMaxInput) {
        error = QStringLiteral("error: an example value needs 1 to %1 bytes").arg(kMaxInput);
        return std::nullopt;
    }
    return v;
}

QString describe(Workspace& ws, const LabOutcome& o)
{
    const QString at = o.pc ? QStringLiteral(" at %1 (%2)").arg(hexa(o.pc), place(ws, o.pc)) : QString();
    switch (o.end) {
    case LabEnd::Returned: return QStringLiteral("returned %1 (low 32 bits as signed: %2)").arg(hexa(o.result)).arg(int32_t(uint32_t(o.result)));
    case LabEnd::Crashed:
        return QStringLiteral("crashed with %1%2%3").arg(signalName(o.signal), at,
                                                         o.signal == SIGSEGV ? QStringLiteral(", accessing address %1").arg(hexa(o.fault)) : QString());
    case LabEnd::Blocked:
        return QStringLiteral("was stopped before the system call %1%2, which would act outside the copy (files, network, processes): the rest is unknown")
            .arg(QString::fromStdString(o.syscallName), at);
    case LabEnd::Shared: return QStringLiteral("was stopped before writing to memory shared with the outside%1: the rest is unknown").arg(at);
    case LabEnd::Timeout: return QStringLiteral("did not finish in time (a loop, or a lock held by a thread that does not exist in the copy)%1").arg(at);
    case LabEnd::Lost: break;
    }
    return QStringLiteral("could not be run in a copy of the program");
}

constexpr const char* kUntouched = "\nMeasured in disposable copies: the program itself did not move and its memory is unchanged.";

QJsonObject param(const char* type, const char* description) { return {{"type", type}, {"description", description}}; }

QJsonObject schema(const char* name, const char* description, const QJsonObject& properties, const QJsonArray& required)
{
    return {{"type", "function"},
            {"function", QJsonObject{{"name", name},
                                     {"description", description},
                                     {"parameters", QJsonObject{{"type", "object"}, {"properties", properties}, {"required", required}}}}}};
}

} // namespace

bool LabExperiment::supports(const QString& name)
{
    static const QStringList names{"lab_call", "lab_what_if", "lab_formula", "lab_influence", "lab_compare", "lab_find_function"};
    return names.contains(name) || emulates(name);
}

bool LabExperiment::emulates(const QString& name) { return name == QLatin1String("emulate") || name == QLatin1String("hidden_strings"); }

bool LabExperiment::available(Workspace& ws, const QString& name)
{
    if (name == QLatin1String("emulate")) return ws.isOpen() && !available(ws); // sinon lab_call, qui exécute pour de vrai
    return emulates(name) ? ws.isOpen() : available(ws);
}

bool LabExperiment::available(Workspace& ws)
{
#ifdef _WIN32
    Q_UNUSED(ws)
    return false;
#else
    return ws.stopped();
#endif
}

QJsonArray LabExperiment::toolSchemas()
{
    const QJsonObject function = param("string", "The function: name or hexadecimal address.");
    const QJsonObject stack = param("boolean", "Optional, 32-bit programs only: pass every argument on the stack. By default, the registers the function "
                                               "reads before writing them (ecx, edx, eax) receive the first arguments.");
    return {
        schema("emulate",
               "Simulate one function of the open program with the arguments you choose, without running the program: what it returns, what it writes, or where it "
               "stops. System calls are not executed. Use it to check what a function computes.",
               {{"address", function},
                {"args", param("string", "Arguments in order, separated by commas: numbers, \"text\" in double quotes (passed as a pointer), hex:48656C6C6F (pointer to "
                                         "these bytes), out (pointer to a zeroed output buffer), or a symbol name. Example: \"hello\", 5, out")}},
               {"address"}),
        schema("hidden_strings",
               "Texts that the program stores encrypted or builds in code, which list_strings cannot show: every call of the decoding functions is simulated with its "
               "own arguments, and loops that decode a text in place are simulated too, even in code that never ran. Without 'address', searches the whole main module. "
               "With 'address', only the calls and the body of that function.",
               {{"address", param("string", "Optional: the decoding function (address or name).")}}, {}),
        schema("lab_call",
               "Experiment: call one function of the stopped program in a disposable copy, with the arguments you choose, and see what it returns, "
               "which buffers it changes, or where it crashes. The program itself does not move and no confirmation is needed. Use it to check "
               "what a function does on a precise input (an empty text, zero, a negative size) instead of assuming it.",
               {{"address", function},
                {"args", param("string", "Arguments in order, separated by commas: numbers (5, -1, 0x10), \"text\" in double quotes (passed as a pointer to "
                                         "a zero-terminated copy), hex:48656C6C6F (pointer to these bytes), out (pointer to a zeroed output buffer), or a symbol name "
                                         "(its address). Example: \"hello\", 5, out")},
                {"stack", stack}},
               {"address"}),
        schema("lab_what_if",
               "Experiment: continue from the current stop in a disposable copy after changing registers or memory, until the current function returns, "
               "and compare with the same run without the change. The program itself does not move. Use it to test the suspected cause of a crash or of a "
               "wrong result: \"if this pointer were valid\", \"if this counter were 0\".",
               {{"registers", param("string", "Registers to set, separated by commas. Example: rax=0, rdi=0x404040 (eax=0 in a 32-bit program)")},
                {"memory", param("string", "Memory to write, separated by commas: address=value. The address is hexadecimal, a symbol, or a register with an offset "
                                           "(rbp-0x14). The value is int8:, int16:, int32: or int64: and a number, \"text\", or hex: and bytes. "
                                           "Example: counter=int32:0, rbp-0x14=int32:5")},
                {"until", param("string", "Optional: address where to stop instead of the return of the current function.")}},
               QJsonArray{}),
        schema("lab_formula",
               "Experiment: find what a function of 1 to 3 integer arguments computes, however its code is written: it is called with many values in disposable "
               "copies, and the shortest formula giving the same results is returned. Checked on samples: very likely, not proven.",
               {{"address", function}, {"arguments", param("integer", "Number of integer arguments, 1 to 3 (default 1).")},
                {"stack", stack}}, {"address"}),
        schema("lab_influence",
               "Experiment: call a function with an input buffer and change each byte in turn, in disposable copies: for each byte, the instruction that "
               "reads it, the first one it influences, the jump it flips and its effect on the result. Use it to find which part of the data causes a behaviour.",
               {{"address", function},
                {"input", param("string", "The input: \"text\" or hex: and bytes (64 bytes at most).")},
                {"args", param("string", "Optional: order of the arguments, among input, length, out. Default: input, length, out (a function taking fewer ignores the rest).")},
                {"stack", stack}},
               {"address", "input"}),
        schema("lab_compare",
               "Experiment: find what a function compares its input buffer with. It is called with the input and slightly different ones in disposable copies; "
               "every equality test that depends on the input is listed with the expected value, whether made byte by byte, 8 or 16 bytes at once, or by "
               "memcmp, strcmp, QString or std::string comparison, also in the functions of the same module it calls. The expected length is found too.",
               {{"address", function},
                {"input", param("string", "Optional: the starting input: \"text\" or hex: and bytes (64 bytes at most).")},
                {"args", param("string", "Optional: order of the arguments, among input, length, out. Default: input, length, out (a function taking fewer ignores the rest).")},
                {"as", param("string", "Optional: how the function takes the input: buffer (default), qstring (const QString&, Qt 6) or std::string (const std::string&).")},
                {"stack", stack}},
               {"address"}),
        schema("lab_find_function",
               "Experiment: find which function of a module turns an input into a result, by trying them all in disposable copies with several argument orders. "
               "Give a second example to rule out coincidences.",
               {{"input", param("string", "Input: number, \"text\" or hex: and bytes.")},
                {"output", param("string", "Expected result: number, \"text\" or hex: and bytes.")},
                {"input2", param("string", "Optional second example: input.")},
                {"output2", param("string", "Optional second example: result.")},
                {"module", param("string", "Optional: an address in the module to search (default: the main module).")},
                {"stack", stack}},
               {"input", "output"}),
    };
}

QString LabExperiment::prepare(Workspace& ws, const QString& name, const QJsonObject& args)
{
    if (!emulates(name) && !available(ws)) return QStringLiteral("error: experiments need a program stopped under the debugger, on Linux");
    session_ = ws.debugger();
    stackOnly_ = args.value(QLatin1String("stack")).toBool();
    if (emulates(name)) return prepareEmulation(ws, name, args);
    if (name == QLatin1String("lab_call")) return prepareCall(ws, args);
    if (name == QLatin1String("lab_what_if")) return prepareWhatIf(ws, args);
    if (name == QLatin1String("lab_formula")) return prepareFormula(ws, args);
    if (name == QLatin1String("lab_influence")) return prepareInfluence(ws, args);
    if (name == QLatin1String("lab_compare")) return prepareCompare(ws, args);
    if (name == QLatin1String("lab_find_function")) return prepareFind(ws, args);
    return QStringLiteral("error: unknown experiment '%1'").arg(name);
}

LabExperiment::Report LabExperiment::execute(const std::atomic<bool>& cancel, int seconds) const
{
    if (emulation_) return emulation_(cancel);
    std::string error;
    const auto lab = Lab::create(*session_, &error);
    if (!lab) return [text = QString::fromStdString(error)] { return QStringLiteral("error: the experiment could not start: %1").arg(text); };
    lab->setStackOnly(stackOnly_);
    QElapsedTimer clock;
    clock.start();
    bool late = false;
    Report report = job_(*lab, [&](double) {
        late = late || clock.elapsed() > qint64(seconds) * 1000;
        return !late && !cancel;
    });
    if (!late) return report;
    return [report, seconds] { return QStringLiteral("NOTE: stopped after %1 s, the result below is incomplete.\n").arg(seconds) + report(); };
}

namespace {
QString functionArgument(Workspace& ws, const QJsonObject& args, uint64_t& address)
{
    const QString text = textArgument(args, "address");
    if (text.isEmpty()) return QStringLiteral("error: missing 'address'");
    // Adresse écrite sans 0x, comme dans les autres outils.
    const auto a = args.value(QLatin1String("address")).isDouble() ? number(text) : resolve(ws, text);
    if (!a) return QStringLiteral("error: cannot resolve the function '%1'").arg(text);
    address = *a;
    return {};
}
} // namespace

QString LabExperiment::prepareEmulation(Workspace& ws, const QString& name, const QJsonObject& args)
{
    if (!ws.isOpen()) return QStringLiteral("error: no program is open");
    uint64_t function = 0;
    const bool hidden = name == QLatin1String("hidden_strings");
    if (!hidden || args.contains(QLatin1String("address")))
        if (const QString e = functionArgument(ws, args, function); !e.isEmpty()) return e;
    if (hidden) {
        const uint64_t start = function ? function : ws.defaultCodeAddress();
        const auto analysis = ws.analysis(start);
        if (!analysis) return QStringLiteral("error: this module has not been analyzed yet");
        emulation_ = [&ws, analysis, start, function](const std::atomic<bool>& cancel) -> Report {
            QString error;
            const auto found = Emulation(ws.process(), ws.symbols(), start).hiddenTexts(*analysis, function, cancel, error);
            return [&ws, found, error] {
                if (!error.isEmpty()) return QStringLiteral("error: %1").arg(error);
                if (found.isEmpty()) return QStringLiteral("no decoded text found. A function may still decode texts from data read at run time (file, network, user input).");
                QStringList out;
                for (const HiddenText& t : found.first(std::min<qsizetype>(found.size(), 200)))
                    out << (t.inlined ? QStringLiteral("%1 (%2) decoded in place in %3: \"%4\"") : QStringLiteral("%1 (%2) calls %3: \"%4\""))
                               .arg(hexa(t.call), place(ws, t.call), place(ws, t.function), t.text.left(300));
                if (found.size() > 200) out << QStringLiteral("… %1 more; pass 'address' to narrow").arg(found.size() - 200);
                return out.join(QLatin1Char('\n'));
            };
        };
        return {};
    }
    QList<EmulatedArgument> list;
    for (const QString& text : pieces(textArgument(args, "args"))) {
        QString error;
        EmulatedArgument a;
        if (const auto n = number(text)) a.value = *n;
        else if (text.compare(QLatin1String("out"), Qt::CaseInsensitive) == 0) a.kind = EmulatedArgument::Output;
        else if (const auto b = bytesOf(text, error)) {
            a.kind = EmulatedArgument::Bytes;
            a.bytes = QByteArray(reinterpret_cast<const char*>(b->data()), qsizetype(b->size()));
        } else if (!error.isEmpty()) return error;
        else if (const auto s = resolve(ws, text)) a.value = *s;
        else return QStringLiteral("error: argument '%1' is neither a number, a \"text\" in double quotes, hex: bytes, out, nor a known symbol").arg(text);
        list.append(a);
    }
    if (list.size() > 12) return QStringLiteral("error: 12 arguments at most");
    emulation_ = [&ws, function, list](const std::atomic<bool>& cancel) -> Report {
        const EmulatedRun r = Emulation(ws.process(), ws.symbols(), function).call(function, list, {}, 20000000, &cancel);
        return [&ws, function, r] {
            QStringList out;
            if (r.returned()) {
                out << QStringLiteral("%1 returned %2 (low 32 bits as signed: %3) after %4 instructions").arg(place(ws, function), hexa(r.result)).arg(int32_t(uint32_t(r.result))).arg(r.steps);
                if (!r.text.isEmpty()) out << QStringLiteral("text at the returned address: \"%1\"").arg(r.text);
            } else if (r.status == QLatin1String("error")) {
                return QStringLiteral("error: %1").arg(r.what);
            } else {
                out << QStringLiteral("%1 stopped at %2 (%3): %4 %5%6; the rest is unknown").arg(place(ws, function), hexa(r.pc), place(ws, r.pc), r.status, r.what, r.at ? QStringLiteral(" ") + hexa(r.at) : QString());
            }
            for (const auto& [at, bytes] : r.outputs) {
                std::vector<uint8_t> now(bytes.begin(), bytes.end());
                while (!now.empty() && !now.back()) now.pop_back();
                out << QStringLiteral("output buffer: ") + (now.empty() ? QStringLiteral("still all zeros") : quoted(now));
            }
            for (const EmulatedText& t : r.texts.first(std::min<qsizetype>(r.texts.size(), 20)))
                out << QStringLiteral("text written at %1 (%2): \"%3\"").arg(hexa(t.address), t.place, t.text.left(300));
            return out.join(QLatin1Char('\n')) + QStringLiteral("\nSimulated by DollyDbg: the program did not run and its memory is unchanged.");
        };
    };
    return {};
}

QString LabExperiment::prepareCall(Workspace& ws, const QJsonObject& args)
{
    uint64_t function = 0;
    if (const QString e = functionArgument(ws, args, function); !e.isEmpty()) return e;
    std::vector<CallArgument> list;
    for (const QString& text : pieces(textArgument(args, "args"))) {
        QString error;
        CallArgument a;
        if (const auto n = number(text)) a.value = *n;
        else if (text.compare(QLatin1String("out"), Qt::CaseInsensitive) == 0) a.kind = CallArgument::Output;
        else if (const auto b = bytesOf(text, error)) {
            a.kind = CallArgument::Bytes;
            a.bytes = *b;
            if (a.bytes.size() > kMaxInput) return QStringLiteral("error: a buffer may hold %1 bytes at most").arg(kMaxInput);
        } else if (!error.isEmpty()) return error;
        else if (const auto s = resolve(ws, text)) a.value = *s;
        else return QStringLiteral("error: argument '%1' is neither a number, a \"text\" in double quotes, hex: bytes, out, nor a known symbol").arg(text);
        list.push_back(std::move(a));
    }
    if (list.size() > 12) return QStringLiteral("error: 12 arguments at most");
    const LabAbi abi = abiAt(ws, function);
    job_ = [&ws, function, abi, list](Lab& lab, const LabProgress&) -> Report {
        CallSetup setup(lab, function, abi);
        setup.run.limits.milliseconds = 2000;
        for (const auto& a : list)
            if (!setup.append(a)) return [] { return QStringLiteral("error: arguments too large"); };
        const LabOutcome o = lab.run(setup.run);
        return [&ws, function, o, list, buffers = std::move(setup.buffers)] {
            QStringList out{QStringLiteral("%1 %2").arg(place(ws, function), describe(ws, o))};
            for (size_t k = 0; k < buffers.size() && k < o.memory.size(); ++k) {
                std::vector<uint8_t> now = o.memory[k];
                const CallArgument& a = list[buffers[k]];
                if (a.kind == CallArgument::Output) {
                    while (!now.empty() && !now.back()) now.pop_back();
                    out << (now.empty() ? QStringLiteral("output buffer (argument %1): still all zeros").arg(buffers[k] + 1)
                                        : QStringLiteral("output buffer (argument %1), up to its last nonzero byte: %2").arg(buffers[k] + 1).arg(quoted(now)));
                } else if (now != a.bytes) {
                    out << QStringLiteral("argument %1 was modified in place: %2").arg(buffers[k] + 1).arg(quoted(now));
                }
            }
            return out.join(QLatin1Char('\n')) + QLatin1String(kUntouched);
        };
    };
    return {};
}

QString LabExperiment::prepareWhatIf(Workspace& ws, const QJsonObject& args)
{
    LabRun run;
    run.limits.milliseconds = 3000;
    QStringList changes;
    for (const QString& text : pieces(textArgument(args, "registers"))) {
        const QString name = text.section(QLatin1Char('='), 0, 0).trimmed().toLower();
        const auto family = generalRegister(ws, name.toStdString());
        if (!family)
            return (ws.process().is64Bit() ? QStringLiteral("error: '%1' is not a 64-bit general register (rax, rdi, r8…)")
                                           : QStringLiteral("error: '%1' is not a 32-bit general register (eax, edi, esp…)")).arg(name);
        const QString value = text.section(QLatin1Char('='), 1).trimmed();
        auto v = number(value);
        if (!v) v = resolve(ws, value);
        if (!v) return QStringLiteral("error: '%1' is not a number or a known symbol").arg(value);
        run.registers.push_back({*family, *v});
        changes << QStringLiteral("%1 = %2").arg(name, hexa(*v));
    }
    for (const QString& text : pieces(textArgument(args, "memory"))) {
        const QString where = text.section(QLatin1Char('='), 0, 0).trimmed(), value = text.section(QLatin1Char('='), 1).trimmed();
        const auto a = resolve(ws, where);
        if (!a) return QStringLiteral("error: cannot resolve the address '%1'").arg(where);
        QString error;
        const auto b = bytesOf(value, error);
        if (!error.isEmpty()) return error;
        if (!b || b->empty() || b->size() > kMaxInput)
            return QStringLiteral("error: the value '%1' needs a type: int8:, int16:, int32: or int64: and a number, \"text\", or hex: and bytes").arg(value);
        uint8_t probe = 0;
        if (ws.process().read(*a, &probe, 1) != 1) return QStringLiteral("error: no memory at %1").arg(hexa(*a));
        run.writes.push_back({*a, *b});
        changes << QStringLiteral("[%1] = %2").arg(where, value);
    }
    if (changes.isEmpty()) return QStringLiteral("error: give 'registers' or 'memory' to change");
    const QString until = textArgument(args, "until");
    const auto stop = until.isEmpty() ? returnAddress(ws) : resolve(ws, until);
    if (!stop)
        return until.isEmpty() ? QStringLiteral("error: the call stack does not give the return address of the current function; give 'until'")
                               : QStringLiteral("error: cannot resolve the address '%1'").arg(until);
    run.until = *stop;
    if (!until.isEmpty()) run.orUntil = returnAddress(ws).value_or(0);
    run.changes = true;
    job_ = [&ws, run, changes, byReturn = until.isEmpty()](Lab& lab, const LabProgress& progress) -> Report {
        LabRun same = run;
        same.writes.clear();
        same.registers.clear();
        const LabOutcome before = lab.run(same);
        const LabOutcome after = progress(0.5) ? lab.run(run) : LabOutcome{};
        // Textes que seul le changement fait apparaître.
        QStringList fresh;
        const auto usual = labTexts(before);
        for (const LabText& t : labTexts(after)) {
            const QString line = QStringLiteral("%1: \"%2\"").arg(hexa(t.address), QString::fromStdString(t.text).left(200));
            if (fresh.size() < 30 && std::none_of(usual.begin(), usual.end(), [&](const LabText& u) { return u.text == t.text; })) fresh << line;
        }
        return [&ws, run, changes, before, after, byReturn, fresh] {
            // Arrivé à une adresse choisie : rax n'est pas forcément un résultat.
            auto text = [&](const LabOutcome& o) {
                return o.end != LabEnd::Returned || byReturn || o.pc != run.until ? describe(ws, o) : QStringLiteral("reached %1 with %2 = %3").arg(place(ws, run.until), registerName(ws, 0), hexa(o.result));
            };
            const bool same = before.end == after.end && before.result == after.result && before.pc == after.pc && before.fault == after.fault;
            return QStringLiteral("without any change: the run %1\nwith %2: the run %3\n%4")
                       .arg(text(before), changes.join(QStringLiteral(", ")), text(after),
                            same ? QStringLiteral("The change makes no difference here: it is not what decides this outcome.")
                                 : QStringLiteral("The change makes a difference.")) +
                   (fresh.isEmpty() ? QString() : QStringLiteral("\nTexts written in memory only with the change:\n") + fresh.join(QLatin1Char('\n'))) +
                   QLatin1String(kUntouched);
        };
    };
    return {};
}

QString LabExperiment::prepareFormula(Workspace& ws, const QJsonObject& args)
{
    uint64_t address = 0;
    if (const QString e = functionArgument(ws, args, address); !e.isEmpty()) return e;
    const int n = args.value(QLatin1String("arguments")).toInt(textArgument(args, "arguments").isEmpty() ? 1 : textArgument(args, "arguments").toInt());
    if (n < 1 || n > 3) return QStringLiteral("error: 'arguments' must be 1, 2 or 3");
    const Target t = target(ws, address);
    job_ = [&ws, t, n](Lab& lab, const LabProgress& progress) -> Report {
        const LabLaw law = labFormula(lab, t.start, n, labConstants(lab, t.start, t.end - t.start), t.abi, progress);
        return [&ws, t, n, law] {
            const LabFormula& f = law.formula;
            const QString name = place(ws, t.start);
            if (law.end != LabEnd::Returned)
                return QStringLiteral("%1 cannot be called with plain numbers: in one trial it %2. It may expect a pointer.").arg(name, describe(ws, law.failure));
            const QString args = QStringList{"x", "y", "z"}.mid(0, n).join(QStringLiteral(", "));
            QString s;
            if (!f.text.empty())
                s = QStringLiteral("%1(%2) = %3\n%4-bit computation, checked on %5 values: very likely, not proven.")
                        .arg(name, args, QString::fromStdString(f.text)).arg(f.bits).arg(f.checks);
            else if (f.linear) s = QStringLiteral("%1: no short formula; every bit of the result is a XOR of input bits (CRC, xorshift, bit permutation).").arg(name);
            else if (f.avalanche > 0.35)
                s = QStringLiteral("%1: no short formula; changing one input bit changes %2 % of the result bits on average: it looks like a hash or a cipher.")
                        .arg(name).arg(qRound(f.avalanche * 100));
            else s = QStringLiteral("%1: no short formula found in %2 trials; it may have several cases, use a table, or depend on memory.").arg(name).arg(f.checks);
            for (int i = 0; i < n; ++i)
                if (size_t(i) < f.used.size() && !f.used[size_t(i)]) s += QStringLiteral("\nThe argument %1 has no effect on the result.").arg(QLatin1Char("xyz"[i]));
            return s + QLatin1String(kUntouched);
        };
    };
    return {};
}

QString LabExperiment::prepareInfluence(Workspace& ws, const QJsonObject& args)
{
    uint64_t function = 0;
    if (const QString e = functionArgument(ws, args, function); !e.isEmpty()) return e;
    const QString text = textArgument(args, "input");
    QString error;
    auto input = bytesOf(text, error);
    if (!error.isEmpty()) return error;
    if (!input) {
        const QByteArray raw = text.toUtf8();
        input = std::vector<uint8_t>(raw.begin(), raw.end());
    }
    if (input->empty() || input->size() > 64) return QStringLiteral("error: 'input' needs 1 to 64 bytes");
    QStringList order = pieces(textArgument(args, "args").toLower());
    if (order.isEmpty()) order = {"input", "length", "out"};
    for (const QString& a : order)
        if (a != QLatin1String("input") && a != QLatin1String("length") && a != QLatin1String("out") && !number(a))
            return QStringLiteral("error: in 'args', '%1' is none of input, length, out or a number").arg(a);
    if (!order.contains(QStringLiteral("input"))) return QStringLiteral("error: 'args' must contain input");
    const LabAbi abi = abiAt(ws, function);
    job_ = [&ws, function, abi, input = *input, order](Lab& lab, const LabProgress& progress) -> Report {
        LabRun run;
        run.call = LabCall{function, {}, abi};
        run.writes.push_back({lab.input(), input});
        for (const QString& a : order)
            run.call->args.push_back(a == QLatin1String("input") ? lab.input() : a == QLatin1String("length") ? input.size()
                                     : a == QLatin1String("out") ? lab.output() : number(a).value_or(0));
        run.read = {{lab.output(), std::max<size_t>(64, input.size() * 2)}};
        const auto map = labInfluence(lab, run, lab.input(), input.size(), progress);
        return [&ws, function, map] {
            if (!map) return QStringLiteral("error: the reference run could not be followed, or the experiment was interrupted");
            QStringList out{QStringLiteral("without any change, %1 %2 (%3 instructions)").arg(place(ws, function), describe(ws, map->base)).arg(map->base.steps)};
            auto at = [&](uint64_t a) { return a ? QStringLiteral("%1 (%2)").arg(hexa(a), place(ws, a)) : QStringLiteral("none"); };
            for (const LabInfluence& b : map->bytes) {
                QString line = QStringLiteral("byte %1 (%2): ").arg(b.index).arg(quoted({b.value}));
                if (!b.effectAt && !b.changesResult) {
                    line += b.readAt ? QStringLiteral("read at %1, no effect seen").arg(at(b.readAt)) : QStringLiteral("never read");
                } else {
                    line += QStringLiteral("read at %1; first effect at %2; flips the jump at %3; ").arg(at(b.readAt), at(b.effectAt), at(b.branchAt));
                    line += !b.changesResult ? QStringLiteral("result unchanged")
                            : b.outcome.end == LabEnd::Returned && b.outcome.result == map->base.result ? QStringLiteral("changes the output buffer")
                                                                                                      : QStringLiteral("then the function %1").arg(describe(ws, b.outcome));
                }
                out << line;
            }
            out << QStringLiteral("At most three other values were tried per byte: \"no effect\" holds for those.");
            return out.join(QLatin1Char('\n')) + QLatin1String(kUntouched);
        };
    };
    return {};
}

QString LabExperiment::prepareCompare(Workspace& ws, const QJsonObject& args)
{
    uint64_t function = 0;
    if (const QString e = functionArgument(ws, args, function); !e.isEmpty()) return e;
    const QString text = textArgument(args, "input");
    QString error;
    auto input = bytesOf(text, error);
    if (!error.isEmpty()) return error;
    if (!input) {
        const QByteArray raw = text.isEmpty() ? QByteArray("ABCDEFGH") : text.toUtf8();
        input = std::vector<uint8_t>(raw.begin(), raw.end());
    }
    if (input->empty() || input->size() > 64) return QStringLiteral("error: 'input' needs 1 to 64 bytes");
    QStringList order = pieces(textArgument(args, "args").toLower());
    if (order.isEmpty()) order = {"input", "length", "out"};
    for (const QString& a : order)
        if (a != QLatin1String("input") && a != QLatin1String("length") && a != QLatin1String("out") && !number(a))
            return QStringLiteral("error: in 'args', '%1' is none of input, length, out or a number").arg(a);
    if (!order.contains(QStringLiteral("input"))) return QStringLiteral("error: 'args' must contain input");
    const QString as = textArgument(args, "as").toLower();
    if (!as.isEmpty() && as != QLatin1String("buffer") && as != QLatin1String("qstring") && as != QLatin1String("std::string"))
        return QStringLiteral("error: 'as' is buffer, qstring or std::string");
    const InputForm form = as == QLatin1String("qstring") ? InputForm::QtString : as == QLatin1String("std::string") ? InputForm::StdString : InputForm::Buffer;
    const Target t = target(ws, function);
    LabCompareSetup scope;
    comparisonScope(ws, t, scope);
    job_ = [&ws, t, scope, form, input = *input, order](Lab& lab, const LabProgress& progress) -> Report {
        LabCompareSetup setup = scope;
        if (form != InputForm::Buffer) {
            buildString(lab, setup, t.start, t.abi, input, form);
        } else {
            setup.address = lab.input();
            setup.input = input;
            setup.run.call = LabCall{t.start, {}, t.abi};
            for (const QString& a : order)
                setup.run.call->args.push_back(a == QLatin1String("input") ? lab.input() : a == QLatin1String("length") ? input.size()
                                               : a == QLatin1String("out") ? lab.output() : number(a).value_or(0));
            if (const auto length = order.indexOf(QStringLiteral("length")); length >= 0) setup.lengthArgument = size_t(length);
        }
        const auto found = labCompare(lab, setup, progress);
        return [&ws, t, found] {
            if (!found) return QStringLiteral("error: the function could not be followed, or the experiment was interrupted");
            if (found->list.empty())
                return QStringLiteral("%1 makes no equality test that depends on this input. It may compare in another module, or test ranges only.").arg(place(ws, t.start)) +
                       QLatin1String(kUntouched);
            QStringList out;
            for (const LabComparison& c : found->list) {
                QString what;
                if (c.length) {
                    out << QStringLiteral("%1: expects an input of %2 %3").arg(place(ws, c.at)).arg(c.expected[0] | c.expected[1] << 8).arg(found->unit == 2 ? QStringLiteral("characters") : QStringLiteral("bytes"));
                    continue;;
                }
                if (c.offset) what = QStringLiteral("input bytes %1-%2").arg(*c.offset).arg(*c.offset + c.value.size() - 1);
                else what = QStringLiteral("a value computed from %1 input byte(s)%2").arg(c.from.size()).arg(c.solved ? QStringLiteral(" (solved)") : QString());
                out << QStringLiteral("%1: compares %2, here %3, with %4").arg(place(ws, c.at), what, quoted(labNarrow(c.value, found->unit)), quoted(labNarrow(c.expected, found->unit)));
            }
            if (std::count(found->decided.begin(), found->decided.end(), true))
                out << QStringLiteral("input that passes the tests found: %1; with it the function %2 (with the first input it %3)")
                           .arg(quoted(shownInput(*found)), describe(ws, found->after), describe(ws, found->before));
            return out.join(QLatin1Char('\n')) + QLatin1String(kUntouched);
        };
    };
    return {};
}

QString LabExperiment::prepareFind(Workspace& ws, const QJsonObject& args)
{
    std::vector<LabExample> examples;
    for (const auto& [in, out] : {std::pair{"input", "output"}, std::pair{"input2", "output2"}}) {
        const QString a = textArgument(args, in), b = textArgument(args, out);
        if (!examples.empty() && a.isEmpty() && b.isEmpty()) continue;
        if (a.isEmpty() || b.isEmpty()) return QStringLiteral("error: '%1' and '%2' go together").arg(QLatin1String(in), QLatin1String(out));
        QString error;
        const auto x = exampleValue(a, error), y = x ? exampleValue(b, error) : std::nullopt;
        if (!y) return error;
        if (!examples.empty() && (x->number != examples[0].in.number || y->number != examples[0].out.number))
            return QStringLiteral("error: both examples must have the same kinds of input and result");
        examples.push_back({*x, *y});
    }
    const QString where = textArgument(args, "module");
    const auto mod = ws.process().mainModule();
    const auto base = where.isEmpty() ? (mod ? std::optional(mod->base) : std::nullopt) : resolve(ws, where);
    const auto an = base ? ws.analysis(*base) : nullptr;
    if (!an) return QStringLiteral("error: this module is not analyzed yet, its functions are unknown");
    const auto functions = candidates(*an);
    const LabAbi abi = abiAt(ws, an->module.base);
    job_ = [&ws, functions, examples, abi](Lab& lab, const LabProgress& progress) -> Report {
        const auto found = labFindFunctions(lab, functions, examples, {}, abi, progress);
        return [&ws, found, total = functions.size(), single = examples.size() == 1] {
            if (found.empty())
                return QStringLiteral("none of the %1 functions gives this result. The one you look for may take other arguments (an object, a key), "
                                      "be in another module, or make a system call.").arg(total) + QLatin1String(kUntouched);
            QStringList out{QStringLiteral("%1 of %2 functions give this result:").arg(found.size()).arg(total)};
            for (const LabMatch& m : found) {
                QStringList list;
                for (const auto& [kind, v] : m.args)
                    list << (kind == LabArg::Input ? QStringLiteral("input") : kind == LabArg::Length ? QStringLiteral("length")
                             : kind == LabArg::Output ? QStringLiteral("out") : hexa(v));
                using Where = LabMatch::Where;
                out << QStringLiteral("%1 %2(%3): result %4").arg(hexa(m.function), place(ws, m.function), list.join(QStringLiteral(", ")),
                                                                  m.where == Where::Result          ? QStringLiteral("returned")
                                                                  : m.where == Where::ResultSwapped ? QStringLiteral("returned, bytes swapped")
                                                                  : m.where == Where::Output        ? QStringLiteral("in the output buffer")
                                                                  : m.where == Where::InPlace       ? QStringLiteral("in the input, modified in place")
                                                                                                    : QStringLiteral("in the memory the function returns a pointer to"));
            }
            if (single && found.size() > 1) out << QStringLiteral("A second example (input2, output2) would rule out coincidences.");
            return out.join(QLatin1Char('\n')) + QLatin1String(kUntouched);
        };
    };
    return {};
}
