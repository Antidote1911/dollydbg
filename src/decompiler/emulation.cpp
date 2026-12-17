#include "emulation.h"

#include "decompilerclient.h"
#include "disasm.hpp"
#include "emulator.h"
#include "i18n.hpp"
#include "process.hpp"
#include "symbols.hpp"

#include <QHash>
#include <QSet>

#include <algorithm>

using namespace cm;

namespace {
constexpr uint64_t kPage = 4096;

EmulatedRun runOf(const QJsonObject& o)
{
    auto number = [](const QJsonValue& v) { return static_cast<uint64_t>(v.toInteger()); };
    EmulatedRun r;
    r.status = o.value("status").toString();
    r.result = number(o.value("result"));
    r.steps = number(o.value("steps"));
    r.pc = number(o.value("pc"));
    r.at = number(o.value("at"));
    r.what = o.value("what").toString();
    r.text = o.value("text").toString();
    r.fresh = o.value("fresh").toBool();
    for (const QJsonValue& t : o.value("texts").toArray()) r.texts.append({number(t.toArray().at(0)), t.toArray().at(1).toString(), t.toArray().at(2).toString(), number(t.toArray().at(3))});
    for (const QJsonValue& c : o.value("changes").toArray()) r.changes.append({number(c.toArray().at(0)), QByteArray::fromBase64(c.toArray().at(1).toString().toLatin1())});
    return r;
}

// Assez de lettres et de chiffres pour être un message, un nom ou un chemin.
bool looksWritten(const QString& s)
{
    const auto usual = std::count_if(s.begin(), s.end(), [](QChar c) { return c.isLetterOrNumber() || c == u' ' || c == u'_' || c == u'.' || c == u'-' || c == u'/'; });
    const auto letters = std::count_if(s.begin(), s.end(), [](QChar c) { return c.isLetter(); });
    return s.size() >= 5 && usual * 10 >= s.size() * 8 && letters * 2 >= s.size() && QSet<QChar>(s.begin(), s.end()).size() >= 4;
}

// La fonction transforme des octets dans une boucle, par blocs, ou directement en mémoire : elle en déchiffre peut-être.
bool mayDecode(const std::vector<Instruction>& code)
{
    static const QSet<QString> bytes{"al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"};
    std::vector<uint64_t> places;
    for (const Instruction& i : code) {
        std::string_view m = i.mnemonic;
        if (m.starts_with('v')) m.remove_prefix(1);
        const bool wide = m.starts_with("pxor") || m.starts_with("xorp") || m.starts_with("padd") || m.starts_with("psub");
        if (!wide && m != "xor" && m != "not" && m != "rol" && m != "ror" && m != "add" && m != "sub") continue;
        const QStringList operands = QString::fromStdString(i.operands).split(QStringLiteral(", "));
        if (i.mem.segment || (operands.size() > 1 && operands.last() == operands.at(operands.size() - 2))) continue; // témoin de pile, mise à zéro
        const bool memory = operands.first().contains(u'[');
        if ((m == "add" || m == "sub") && !bytes.contains(operands.first()) && !operands.first().startsWith(QLatin1String("byte"))) continue;
        if (wide || (memory && m == "xor")) return true;
        places.push_back(i.address);
    }
    return std::any_of(code.begin(), code.end(), [&](const Instruction& i) {
        return i.isJump && i.target && *i.target <= i.address && std::any_of(places.begin(), places.end(), [&](uint64_t p) { return p >= *i.target && p < i.address; });
    });
}
} // namespace

QString EmulatedRun::explanation() const
{
    if (returned()) return {};
    auto text = [](const char* s) { return QString::fromUtf8(T(s)); };
    const QString address = QString::number(at, 16).toUpper();
    if (status == QLatin1String("memory"))
        return (what == QLatin1String("write") ? text("écriture à une adresse sans mémoire (%1)") : what == QLatin1String("execute") ? text("saut à une adresse sans code (%1)") : text("lecture à une adresse sans mémoire (%1)"))
            .arg(address);
    if (status == QLatin1String("unsupported")) return text("instruction non prise en charge (%1)").arg(what);
    if (status == QLatin1String("syscall")) return text("appel du système, non exécuté");
    if (status == QLatin1String("trap")) return text("instruction d'arrêt du programme");
    if (status == QLatin1String("divide")) return text("division par zéro");
    if (status == QLatin1String("limit")) return text("trop d'instructions");
    return what;
}

Emulation::Emulation(const Process& process, SymbolTable* symbols, uint64_t place) : process_(process), symbols_(symbols), is64_(process.codeIs64(place))
{
    uint8_t mz[2] = {};
    if (const auto m = process.moduleAt(place)) windows_ = process.read(m->base, mz, 2) == 2 && mz[0] == 'M' && mz[1] == 'Z';
    // Place libre dans l'espace du programme, pour la pile et les tampons des essais.
    const auto regions = process.regions();
    const uint64_t from = is64_ ? 0x1d0000000000 : 0x08000000, to = is64_ ? 0x1e0000000000 : 0xb0000000;
    for (uint64_t a = from; !arena_ && a + emulation::kArena <= to; a += emulation::kArena)
        if (std::none_of(regions.begin(), regions.end(), [&](const MemoryRegion& r) { return r.readable && r.base < a + emulation::kArena && r.end() > a; })) arena_ = a;
}

QJsonObject Emulation::ask(const QJsonArray& jobs, uint64_t steps, int ms, const std::atomic<bool>* cancel)
{
    return engine({{"emulate", jobs}, {"steps", static_cast<qint64>(steps)}, {"ms", ms}}, 0, cancel);
}

QJsonObject Emulation::engine(const QJsonObject& question, int ms, const std::atomic<bool>* cancel)
{
    if (!arena_) return {{"error", QString::fromUtf8(T("pas assez de place libre dans l'espace du programme"))}};
    DecompilerClient engine([&](const QJsonObject& question) -> QJsonObject {
        if (cancel && *cancel) return {};
        const auto at = static_cast<uint64_t>(question.value("at").toInteger()), size = static_cast<uint64_t>(question.value("size").toInteger());
        if (question.value("need").toString() == QLatin1String("name")) {
            const auto hit = symbols_ ? symbols_->lookup(at) : std::nullopt;
            QJsonObject o{{"name", hit && !hit->offset ? QString::fromStdString(hit->name) : QString()}};
            // Entrée PLT : la vraie fonction, dans sa bibliothèque. Le premier appel passerait sinon par le résolveur de
            // liens (_dl_runtime_resolve), qui sauve l'état du processeur par des instructions que l'émulation ignore.
            if (hit && !hit->offset)
                if (const auto plt = hit->name.find("@plt"); plt != std::string::npos && plt)
                    if (const auto target = symbols_->addressOf(std::string_view(hit->name).substr(0, plt)); target && *target != at) {
                        o["target"] = static_cast<qint64>(*target);
                        // IFUNC : le symbole est le sélecteur, qui rend la version adaptée au processeur.
                        const auto exports = symbols_->moduleExports(*target);
                        o["resolver"] = std::any_of(exports.begin(), exports.end(), [&](const ExportedSymbol& e) { return e.address == *target && e.resolver; });
                    }
            return o;
        }
        if (size > (1u << 20)) return {};
        QJsonArray pages;
        for (uint64_t p = at; p < at + size; p += kPage) {
            QByteArray bytes(static_cast<qsizetype>(kPage), '\0');
            pages.append(process_.read(p, bytes.data(), kPage) == kPage ? QString::fromLatin1(bytes.toBase64()) : QString());
        }
        return {{"pages", pages}};
    });
    QJsonObject q = question;
    q["bits"] = is64_ ? 64 : 32;
    q["windows"] = windows_;
    q["arena"] = static_cast<qint64>(arena_);
    return engine.ask(q, ms);
}

bool Emulation::solverBuilt() { return solverAvailable(); }

SolveResult Emulation::solve(uint64_t function, const SolveOptions& o, const std::atomic<bool>* cancel)
{
    QJsonArray args, avoid, wins, losses;
    for (const uint64_t a : o.args) args.append(static_cast<qint64>(a));
    for (const uint64_t a : o.avoid) avoid.append(static_cast<qint64>(a));
    for (const auto& [list, out] : {std::pair{&o.wins, &wins}, std::pair{&o.losses, &losses}})
        for (const auto& [at, size] : *list) out->append(QJsonArray{static_cast<qint64>(at), static_cast<qint64>(size)});
    const QJsonObject job{{"function", static_cast<qint64>(function)}, {"args", args}, {"input", o.input}, {"size", o.size},
                          {"start", QString::fromLatin1(o.start.toBase64())}, {"printable", o.printable}, {"goal", static_cast<qint64>(o.goal)},
                          {"avoid", avoid}, {"runs", o.runs}, {"resultBits", o.resultBits}, {"from", o.from}, {"wins", wins},
                          {"losses", losses}, {"thread", static_cast<qint64>(o.thread)}};
    // Le moteur a sa limite ; la réponse peut arriver un peu après.
    const QJsonObject answer = engine({{"solve", job}, {"steps", static_cast<qint64>(20000000)}, {"ms", o.ms}}, o.ms + 15000, cancel);
    SolveResult r;
    if (answer.contains("error")) {
        r.status = QStringLiteral("error");
        r.error = answer.value("error").toString();
        return r;
    }
    r.status = answer.value("status").toString();
    r.input = QByteArray::fromBase64(answer.value("input").toString().toLatin1());
    r.runs = answer.value("runs").toInt();
    r.steps = static_cast<uint64_t>(answer.value("steps").toInteger());
    r.lost = static_cast<uint64_t>(answer.value("lost").toInteger());
    r.stops = answer.value("stops").toObject();
    return r;
}

EmulatedRun Emulation::call(uint64_t function, const QList<EmulatedArgument>& args, const QList<std::pair<QString, uint64_t>>& registers, uint64_t steps,
                            const std::atomic<bool>* cancel)
{
    constexpr qsizetype kOutput = 4096;
    QJsonArray values, buffers, set;
    uint64_t at = arena_ + emulation::kBuffers;
    EmulatedRun failed;
    failed.status = QStringLiteral("error");
    QList<std::pair<uint64_t, QByteArray>> outputs;
    for (const EmulatedArgument& a : args) {
        if (a.kind == EmulatedArgument::Number) {
            values.append(static_cast<qint64>(a.value));
            continue;
        }
        const qsizetype size = a.kind == EmulatedArgument::Output ? kOutput : a.bytes.size() + 2;
        if (at + static_cast<uint64_t>(size) > arena_ + emulation::kHeap) {
            failed.what = QString::fromUtf8(T("arguments trop longs"));
            return failed;
        }
        if (a.kind == EmulatedArgument::Bytes) buffers.append(QJsonArray{static_cast<qint64>(at), QString::fromLatin1(a.bytes.toBase64())});
        else outputs.append({at, QByteArray(kOutput, '\0')});
        values.append(static_cast<qint64>(at));
        at = (at + static_cast<uint64_t>(size) + 63) & ~uint64_t(15);
    }
    for (const auto& [name, value] : registers) set.append(QJsonArray{name, static_cast<qint64>(value)});
    const QJsonObject answer = ask({QJsonObject{{"function", static_cast<qint64>(function)}, {"args", values}, {"buffers", buffers}, {"registers", set}}}, steps, 20000, cancel);
    const QJsonArray runs = answer.value("runs").toArray();
    if (runs.isEmpty()) {
        failed.what = answer.value("error").toString();
        return failed;
    }
    EmulatedRun r = runOf(runs.at(0).toObject());
    for (auto& [address, bytes] : outputs)
        for (const auto& [from, changed] : r.changes)
            for (qsizetype i = 0; i < changed.size(); ++i)
                if (const uint64_t a = from + static_cast<uint64_t>(i); a >= address && a < address + kOutput) bytes[static_cast<qsizetype>(a - address)] = changed[i];
    r.outputs = outputs;
    return r;
}

QList<HiddenText> Emulation::hiddenTexts(const ModuleAnalysis& analysis, uint64_t function, const std::atomic<bool>& cancel, QString& error, const std::function<void(int)>& progress)
{
    constexpr int kBatch = 60, kFirstCalls = 4;
    constexpr size_t kMostCalls = 20000, kBefore = 48;
    struct Call {
        uint64_t at, function;
        int rank; // parmi les appels de cette fonction
    };
    std::vector<Call> calls;
    QHash<uint64_t, int> seen;
    for (const CodeRef& r : analysis.refs) {
        if (r.kind != RefKind::Call || (function && r.to != function)) continue;
        if (!function) {
            const AnalyzedFunction* f = analysis.functionAt(r.to);
            if (!f || f->start != r.to || !f->library.empty() || f->size < 16 || f->size > 6000 || f->name.ends_with("@plt")) continue;
        }
        if (calls.size() < kMostCalls) calls.push_back({r.from, r.to, seen[r.to]++});
    }
    // Code qui prépare un appel : le début de la fonction, jusqu'à son premier saut (registres réservés, adresse des
    // données), puis ce qui précède l'appel sans le contourner.
    auto before = [&](uint64_t call) {
        const AnalyzedFunction* f = analysis.functionAt(call);
        if (!f || !f->contains(call)) return QJsonArray();
        auto zone = [](uint64_t from, uint64_t to) { return QJsonArray{static_cast<qint64>(from), static_cast<qint64>(to)}; };
        uint64_t opening = f->start;
        for (const Instruction& i : disassemble(process_, f->start, 64)) {
            if (i.address >= call || i.isRet || i.isJump) break;
            opening = i.end();
        }
        if (opening >= call) return QJsonArray{zone(f->start, call)};
        QJsonArray out{zone(f->start, opening)};
        std::vector<uint64_t> starts;
        // Loin du début, le décodage peut partir au milieu d'une instruction ; il se recale en quelques-unes.
        for (const Instruction& i : disassemble(process_, std::max(opening, call > 2048 ? call - 2048 : 0), 2048)) {
            if (i.address >= call) {
                if (i.address == call && !starts.empty()) out.append(zone(starts[starts.size() > kBefore ? starts.size() - kBefore : 0], call));
                break;
            }
            if (i.isRet || (i.isJump && !i.conditional)) starts.clear();
            else starts.push_back(i.address);
        }
        return out;
    };
    // Textes déjà visibles, par suites de kPiece caractères : un message composé de morceaux visibles n'est pas caché.
    constexpr qsizetype kPiece = 8;
    QSet<size_t> known;
    QSet<QString> brief;
    for (const FoundString& s : analysis.strings) {
        const QString text = QString::fromStdString(s.text);
        if (text.size() < kPiece) brief.insert(text);
        for (qsizetype i = 0; i + kPiece <= text.size(); ++i) known.insert(qHash(QStringView(text).sliced(i, kPiece)));
    }
    // Données que le programme ne peut pas modifier : un texte qui s'y trouve tel quel n'est pas caché non plus (un
    // programme Rust colle ses textes les uns aux autres, l'analyse n'en connaît que des morceaux).
    std::vector<QByteArray> constants;
    for (const MemoryRegion& m : process_.regions()) {
        if (m.writable || !m.readable || m.base < analysis.module.base || m.base >= analysis.module.end() || m.size > (256u << 20)) continue;
        QByteArray bytes(static_cast<qsizetype>(m.size), '\0');
        bytes.truncate(static_cast<qsizetype>(process_.read(m.base, bytes.data(), static_cast<size_t>(bytes.size()))));
        constants.push_back(std::move(bytes));
    }
    auto constant = [&](const QString& t) {
        const QByteArray narrow = t.toUtf8(), wide(reinterpret_cast<const char*>(t.utf16()), t.size() * 2);
        return std::any_of(constants.begin(), constants.end(), [&](const QByteArray& b) { return b.contains(narrow) || b.contains(wide); });
    };
    // Adresse du programme écrite en hexadécimal : celle que donne un message d'erreur.
    auto address = [&](const QString& t) {
        bool number = false;
        const uint64_t value = t.toULongLong(&number, 16);
        return number && value >= analysis.module.base && value < analysis.module.end();
    };
    auto visible = [&](const QString& t) {
        if (t.size() < kPiece)
            return brief.contains(t) || std::any_of(analysis.strings.begin(), analysis.strings.end(), [&](const FoundString& s) { return s.text.find(t.toStdString()) != std::string::npos; });
        qsizetype covered = 0, until = 0;
        for (qsizetype i = 0; i + kPiece <= t.size(); ++i)
            if (known.contains(qHash(QStringView(t).sliced(i, kPiece)))) {
                covered += i + kPiece - std::max(i, until);
                until = i + kPiece;
            }
        return covered * 2 >= t.size();
    };

    QList<HiddenText> out;
    QHash<QString, std::pair<qsizetype, uint64_t>> shortest; // texte → place dans 'out', instructions
    QSet<uint64_t> useful;
    // Fonctions dont le corps déchiffre peut-être lui-même un texte.
    constexpr uint64_t kLongestBody = 20000;
    std::vector<const AnalyzedFunction*> bodies;
    for (const AnalyzedFunction& f : analysis.functions) {
        if (cancel) return out;
        if (function ? f.start != function : !f.library.empty() || f.name.ends_with("@plt")) continue;
        if (f.size >= 16 && f.size <= kLongestBody && mayDecode(disassemble(process_, f.start, f.size))) bodies.push_back(&f);
    }
    size_t done = 0;
    const size_t total = std::max<size_t>(calls.size() + bodies.size(), 1);
    auto replay = [&](const std::vector<Call>& part) {
        for (size_t i = 0; i < part.size() && !cancel;) {
            const size_t n = std::min<size_t>(kBatch, part.size() - i);
            QJsonArray jobs;
            for (size_t k = 0; k < n; ++k)
                jobs.append(QJsonObject{{"before", before(part[i + k].at)}, {"call", static_cast<qint64>(part[i + k].at)}, {"function", static_cast<qint64>(part[i + k].function)}});
            const QJsonObject answer = ask(jobs, function ? 2000000 : 100000, 15000, &cancel);
            const QJsonArray runs = answer.value("runs").toArray();
            if (cancel) return;
            if (runs.isEmpty()) { // moteur en échec sur ce lot : les autres servent quand même
                error = answer.value("error").toString();
                i += n;
                continue;
            }
            for (qsizetype k = 0; k < runs.size(); ++k) {
                const Call& c = part[i + static_cast<size_t>(k)];
                const EmulatedRun r = runOf(runs[k].toObject());
                QStringList found;
                if (r.returned() && !r.text.isEmpty() && (function || r.fresh)) found << r.text;
                for (const EmulatedText& t : r.texts)
                    if (std::none_of(found.begin(), found.end(), [&](const QString& f) { return f.contains(t.text); })) found << t.text;
                for (const QString& t : found) {
                    if (!function) {
                        if (!looksWritten(t) || address(t) || visible(t)) continue;
                        // Le même texte remonte par les fonctions appelantes : l'appel le plus court est le bon.
                        if (const auto s = shortest.constFind(t); s != shortest.cend()) {
                            if (r.steps < s->second) {
                                out[s->first] = {c.at, c.function, t, false};
                                shortest[t].second = r.steps;
                                useful.insert(c.function);
                            }
                            continue;
                        }
                        if (constant(t)) continue;
                        shortest.insert(t, {out.size(), r.steps});
                        useful.insert(c.function);
                    }
                    out.append({c.at, c.function, t, false});
                }
            }
            i += static_cast<size_t>(runs.size());
            done += static_cast<size_t>(runs.size());
            if (progress) progress(static_cast<int>(std::min<size_t>(99, done * 100 / total)));
        }
    };
    // D'abord quelques appels de chaque fonction, puis tous ceux des fonctions qui produisent des textes.
    std::vector<Call> first, rest;
    for (const Call& c : calls) (function || c.rank < kFirstCalls ? first : rest).push_back(c);
    replay(first);
    std::erase_if(rest, [&](const Call& c) { return !useful.contains(c.function); });
    replay(rest);
    for (size_t i = 0; i < bodies.size() && !cancel;) {
        const size_t n = std::min<size_t>(kBatch, bodies.size() - i);
        QJsonArray jobs;
        for (size_t k = 0; k < n; ++k)
            jobs.append(QJsonObject{{"walk", QJsonArray{static_cast<qint64>(bodies[i + k]->start), static_cast<qint64>(bodies[i + k]->start + bodies[i + k]->size)}}});
        const QJsonObject answer = ask(jobs, 100000, 15000, &cancel);
        const QJsonArray runs = answer.value("runs").toArray();
        if (cancel) break;
        if (runs.isEmpty()) error = answer.value("error").toString();
        for (qsizetype k = 0; k < runs.size(); ++k)
            for (const EmulatedText& t : runOf(runs[k].toObject()).texts) {
                // Déjà obtenu par un appel, peut-être avec ce qui l'entoure.
                if (std::any_of(out.begin(), out.end(), [&](const HiddenText& h) { return h.text.contains(t.text); })) continue;
                if (!looksWritten(t.text) || address(t.text) || visible(t.text) || constant(t.text)) continue;
                out.append({t.where, bodies[i + static_cast<size_t>(k)]->start, t.text, true});
            }
        i += runs.isEmpty() ? n : static_cast<size_t>(runs.size());
        done += runs.isEmpty() ? n : static_cast<size_t>(runs.size());
        if (progress) progress(static_cast<int>(std::min<size_t>(99, done * 100 / total)));
    }
    std::stable_sort(out.begin(), out.end(), [](const HiddenText& a, const HiddenText& b) { return a.call < b.call; });
    if (!out.isEmpty()) error.clear();
    return out;
}
