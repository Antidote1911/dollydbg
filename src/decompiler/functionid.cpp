#include "functionid.h"

#include "engineio.h"
#include "fingerprint.h"
#include "learnedfunctions.h"
#include "sleightable.h"
#include "symbols.hpp"

#include <QFile>
#include <QJsonArray>

#include <algorithm>
#include <cstring>
#include <map>
#include <optional>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {
constexpr uint64_t kChunk = 65536, kPage = 4096;
constexpr size_t kLongestBody = 40000; // instructions

// ------------------------------------------------------------------ mémoire du programme
class Code {
public:
    Code(uint64_t base, uint64_t end) : base_(base), end_(end) {}
    bool contains(uint64_t a) const { return a >= base_ && a < end_; }
    size_t read(uint64_t at, uint8_t* out, size_t size)
    {
        size_t done = 0;
        while (done < size && contains(at + done)) {
            const QByteArray& page = pageOf((at + done) / kPage);
            const auto from = static_cast<size_t>((at + done) % kPage);
            if (page.isEmpty()) break;
            const size_t n = std::min(size - done, static_cast<size_t>(kPage) - from);
            std::memcpy(out + done, page.constData() + from, n);
            done += n;
        }
        return done;
    }
    template <class T> std::optional<T> value(uint64_t at)
    {
        T v{};
        if (read(at, reinterpret_cast<uint8_t*>(&v), sizeof v) != sizeof v) return std::nullopt;
        return v;
    }

private:
    const QByteArray& pageOf(uint64_t index)
    {
        const auto it = pages_.find(index);
        if (it != pages_.end()) return it->second;
        // Par morceaux ; les pages illisibles y manquent.
        const uint64_t from = index * kPage / kChunk * kChunk;
        const QJsonArray parts = askDebugger({{"need", "bytes"}, {"at", jsonNumber(from)}, {"size", jsonNumber(kChunk)}}).value("pages").toArray();
        for (uint64_t k = 0; k < kChunk / kPage; ++k) {
            QByteArray bytes = QByteArray::fromBase64(parts.at(static_cast<qsizetype>(k)).toString().toLatin1());
            if (bytes.size() != static_cast<qsizetype>(kPage)) bytes.clear();
            pages_.emplace(from / kPage + k, std::move(bytes));
        }
        return pages_[index];
    }
    uint64_t base_, end_;
    std::unordered_map<uint64_t, QByteArray> pages_;
};

// Adresses que le chargeur corrige (.reloc) : les valeurs qui s'y trouvent changent d'une copie à l'autre.
std::vector<uint64_t> relocations(Code& code, uint64_t base, bool& known)
{
    std::vector<uint64_t> out;
    known = false;
    const auto nt = code.value<uint32_t>(base + 0x3c);
    if (code.value<uint16_t>(base) != 0x5a4d || !nt || code.value<uint32_t>(base + *nt) != 0x4550) return out;
    const uint64_t optional = base + *nt + 24;
    const bool plus = code.value<uint16_t>(optional) == 0x20b;
    const uint64_t directory = optional + (plus ? 112 : 96) + 5 * 8;
    const auto rva = code.value<uint32_t>(directory), size = code.value<uint32_t>(directory + 4);
    if (!rva || !*rva || !size || !*size) return out;
    for (uint64_t at = base + *rva, end = at + *size; at + 8 <= end;) {
        const auto page = code.value<uint32_t>(at), length = code.value<uint32_t>(at + 4);
        if (!page || !length || *length < 8 || at + *length > end) break;
        for (uint64_t e = at + 8; e + 2 <= at + *length; e += 2) {
            const uint16_t entry = code.value<uint16_t>(e).value_or(0);
            if (entry >> 12) out.push_back(base + *page + (entry & 0xfff));
        }
        at += *length;
    }
    std::sort(out.begin(), out.end());
    known = !out.empty();
    return out;
}

// ------------------------------------------------------------------ déroulement du x86
enum class Next { Follow, Call, Jump, Branch, Stop, Table };
struct Flow {
    Next next = Next::Follow;
    bool call = false; // compté comme un appel par Ghidra
    std::optional<uint64_t> target;
};

Flow flowOf(const uint8_t* b, size_t length, uint64_t at, bool is64)
{
    size_t i = 0;
    while (i < length && (b[i] == 0x66 || b[i] == 0x67 || b[i] == 0xf0 || b[i] == 0xf2 || b[i] == 0xf3 || b[i] == 0x2e || b[i] == 0x36 || b[i] == 0x3e ||
                          b[i] == 0x26 || b[i] == 0x64 || b[i] == 0x65))
        ++i;
    if (is64 && i < length && (b[i] & 0xf0) == 0x40) ++i;
    if (i >= length) return {};
    auto target = [&](size_t bytes) {
        int64_t d = 0;
        if (bytes == 1) d = static_cast<int8_t>(b[length - 1]);
        else if (int32_t v; length >= 4) {
            std::memcpy(&v, b + length - 4, 4);
            d = v;
        }
        const uint64_t to = at + length + static_cast<uint64_t>(d);
        return is64 ? to : to & 0xffffffff;
    };
    const uint8_t op = b[i], after = i + 1 < length ? b[i + 1] : 0;
    if (op == 0xe8) return {Next::Call, true, target(4)};
    if (op == 0xe9) return {Next::Jump, false, target(4)};
    if (op == 0xeb) return {Next::Jump, false, target(1)};
    if ((op & 0xf0) == 0x70 || (op & 0xfc) == 0xe0) return {Next::Branch, false, target(1)};
    if (op == 0x0f && (after & 0xf0) == 0x80) return {Next::Branch, false, target(4)};
    if (op == 0xc2 || op == 0xc3 || op == 0xca || op == 0xcb || op == 0xcf || op == 0xf4) return {Next::Stop, false, {}};
    if (op == 0xcc || op == 0xf1) return {Next::Stop, true, {}};
    if (op == 0xcd || (op == 0xce && !is64)) return {Next::Follow, true, {}};
    if (op == 0x0f && (after == 0x0b || after == 0xff || after == 0xb9)) return {Next::Stop, false, {}};
    if (op == 0xff) {
        const int what = after >> 3 & 7;
        if (what == 2 || what == 3) return {Next::Call, true, {}};
        if (what == 4 || what == 5) return {Next::Table, false, {}};
    }
    return {};
}

// ------------------------------------------------------------------ fonctions du programme
struct Function {
    uint64_t start = 0;
    bool wanted = false; // sans nom
    // Deux lectures : un « int3 » après un appel est du code, ou la preuve que l'appel ne revient pas. Les bases
    // contiennent l'une ou l'autre, selon que Ghidra connaissait la fonction appelée.
    std::vector<FunctionPrint> prints;
    std::vector<uint64_t> calls; // adresses appelées
};

class Program {
public:
    explicit Program(const QJsonObject& q)
        : is64_(q.value("bits").toInt(64) == 64), base_(jsonUnsigned(q.value("image").toArray().at(0))), end_(jsonUnsigned(q.value("image").toArray().at(1))),
          code_(base_, end_), printer_(is64_ ? 64 : 32)
    {
        for (const QJsonValue& f : q.value("functions").toArray()) {
            Function& added = functions_[jsonUnsigned(f.toArray().at(0))];
            added.start = jsonUnsigned(f.toArray().at(0));
            added.wanted = f.toArray().at(1).toInt();
        }
        for (const QJsonValue& t : q.value("tables").toArray()) {
            auto& to = tables_[jsonUnsigned(t.toArray().at(0))];
            for (const QJsonValue& c : t.toArray().at(1).toArray()) to.push_back(jsonUnsigned(c));
        }
        relocations_ = relocations(code_, base_, relocated_);
        // Relais (« jmp fonction », édition de liens incrémentale) : leur cible est une fonction.
        std::vector<uint64_t> starts;
        for (const auto& [start, f] : functions_) starts.push_back(start);
        for (size_t i = 0; i < starts.size(); ++i) {
            const auto to = relay(starts[i]);
            if (!to || !code_.contains(*to)) continue;
            relays_[starts[i]] = *to;
            if (functions_.contains(*to)) continue;
            functions_[*to] = {*to, true, {}, {}};
            starts.push_back(*to);
        }
        for (auto& [start, f] : functions_) {
            study(f, false);
            study(f, true);
        }
        for (const auto& [start, f] : functions_)
            for (const uint64_t to : f.calls)
                if (const Function* called = at(to)) callers_[called->start].insert(start);
    }

    const std::map<uint64_t, Function>& functions() const { return functions_; }
    bool isRelay(uint64_t start) const { return relays_.contains(start); }
    // Fonction appelée à cette adresse, relais suivis.
    const Function* at(uint64_t address) const
    {
        for (int hops = 0; hops < 8; ++hops) {
            const auto r = relays_.find(address);
            if (r == relays_.end()) break;
            address = r->second;
        }
        const auto it = functions_.find(address);
        return it == functions_.end() ? nullptr : &it->second;
    }
    const std::set<uint64_t>& callers(uint64_t start) const
    {
        static const std::set<uint64_t> none;
        const auto it = callers_.find(start);
        return it == callers_.end() ? none : it->second;
    }

private:
    std::optional<uint64_t> relay(uint64_t start)
    {
        uint8_t b[5] = {};
        if (code_.read(start, b, sizeof b) != sizeof b || (b[0] != 0xe9 && b[0] != 0xeb)) return std::nullopt;
        return flowOf(b, b[0] == 0xe9 ? 5 : 2, start, is64_).target;
    }

    bool isAddress(uint64_t from, uint64_t to, int64_t value) const
    {
        if (is64_ || !relocated_) return value && code_.contains(is64_ ? static_cast<uint64_t>(value) : static_cast<uint32_t>(value));
        const auto it = std::lower_bound(relocations_.begin(), relocations_.end(), from);
        return it != relocations_.end() && *it < to;
    }

    struct Item {
        InstructionPrint print;
        std::array<uint8_t, 16> bytes{};
        Flow flow;
    };
    const Item* item(uint64_t at) // instruction, gardée d'une lecture à l'autre
    {
        const auto [it, added] = items_.try_emplace(at);
        Item& i = it->second;
        if (added && code_.read(at, i.bytes.data(), i.bytes.size()) &&
            printer_.instruction(at, i.bytes, [this](uint64_t a, uint64_t b, int64_t v) { return isAddress(a, b, v); }, i.print)) {
            i.flow = flowOf(i.bytes.data(), i.print.length, at, is64_);
            // Saut vers une autre fonction : un appel dont on ne revient que chez l'appelant.
            if (i.flow.next == Next::Jump && functions_.contains(*i.flow.target)) i.flow.call = true;
        } else if (added) {
            i.print.length = 0;
        }
        return i.print.length ? &i : nullptr;
    }

    // Corps de la fonction, en suivant ses sauts comme Ghidra, puis son empreinte.
    void study(Function& f, bool strict)
    {
        if (!strict) items_.clear();
        std::map<uint64_t, const Item*> body;
        std::vector<uint64_t> work{f.start};
        std::set<uint64_t> calls;
        bool stopped = false;
        auto inside = [&](uint64_t a) { return code_.contains(a) && (a == f.start || !functions_.contains(a)); };
        while (!work.empty()) {
            uint64_t at = work.back();
            work.pop_back();
            while (inside(at) && !body.contains(at)) {
                if (body.size() >= kLongestBody) return;
                const Item* i = item(at);
                if (!i) break;
                body.emplace(at, i);
                const Flow& flow = i->flow;
                const uint64_t next = at + i->print.length;
                if (flow.call && flow.target && code_.contains(*flow.target)) calls.insert(*flow.target);
                else if (flow.target && inside(*flow.target)) work.push_back(*flow.target);
                if (flow.next == Next::Table)
                    if (const auto t = tables_.find(at); t != tables_.end())
                        for (const uint64_t to : t->second)
                            if (inside(to)) work.push_back(to);
                if (flow.next == Next::Jump || flow.next == Next::Stop || flow.next == Next::Table) break;
                if (strict && flow.next == Next::Call)
                    if (const Item* after = item(next); after && after->bytes[0] == 0xcc) {
                        stopped = true;
                        break;
                    }
                at = next;
            }
        }
        if (strict && !stopped) return;
        FunctionHasher hasher;
        for (const auto& [at, i] : body) hasher.add(i->print, std::span(i->bytes).first(i->print.length), i->flow.call);
        if (const FunctionPrint print = hasher.result(); print.units) f.prints.push_back(print);
        if (!strict) f.calls.assign(calls.begin(), calls.end());
    }

    bool is64_;
    uint64_t base_, end_;
    Code code_;
    Fingerprinter printer_;
    bool relocated_ = false;
    std::vector<uint64_t> relocations_;
    std::map<uint64_t, Function> functions_;
    std::unordered_map<uint64_t, Item> items_; // de la fonction en cours
    std::unordered_map<uint64_t, uint64_t> relays_;
    std::unordered_map<uint64_t, std::vector<uint64_t>> tables_;
    std::unordered_map<uint64_t, std::set<uint64_t>> callers_;
};

// ------------------------------------------------------------------ bibliothèques connues
// Fichier de scripts/functionid/BuildFunctionId.java : « DDFID1\n\0 », quatre nombres (bibliothèques, noms, empreintes,
// fonctions), les textes, les empreintes triées (écarts), puis les fonctions triées par empreinte, colonne par colonne :
// empreinte (écart), nom, instructions, bibliothèques (un bit chacune), constantes, drapeaux, empreinte précise (32 bits
// bas), empreintes des fonctions qu'elle appelle, et de celles qui l'appellent.
class FunctionLibrary {
public:
    enum Flag { AutoPass = 2, AutoFail = 4, ForceSpecific = 8, ForceRelation = 16 }; // FunctionRecord
    struct Entry {
        uint32_t name = 0, libraries = 0, specific = 0;
        uint16_t units = 0;
        uint8_t constants = 0, flags = 0;
        uint32_t callees = 0, callers = 0; // début de sa liste
    };

    explicit FunctionLibrary(const QByteArray& packed)
    {
        const QByteArray data = qUncompress(packed);
        const auto *p = reinterpret_cast<const uint8_t*>(data.constData()), *end = p + data.size();
        auto need = [&](size_t n) {
            if (static_cast<size_t>(end - p) < n) throw ghidra::LowlevelError("bad function library");
        };
        auto varint = [&] {
            uint64_t v = 0;
            for (int shift = 0;; shift += 7) {
                need(1);
                v |= static_cast<uint64_t>(*p & 0x7f) << shift;
                if (!(*p++ & 0x80) || shift > 56) return v;
            }
        };
        need(24);
        if (std::memcmp(p, "DDFID1\n", 8) != 0) throw ghidra::LowlevelError("bad function library");
        uint32_t counts[4];
        std::memcpy(counts, p + 8, sizeof counts);
        p += 24;
        auto texts = [&](std::vector<std::string>& out, size_t n) {
            for (out.reserve(n); n; --n) {
                const auto* stop = static_cast<const uint8_t*>(std::memchr(p, 0, static_cast<size_t>(end - p)));
                if (!stop) throw ghidra::LowlevelError("bad function library");
                out.emplace_back(p, stop);
                p = stop + 1;
            }
        };
        texts(libraries_, counts[0]);
        texts(names_, counts[1]);
        uint64_t before = 0;
        for (uint32_t i = 0; i < counts[2]; ++i) hashes_.push_back(before += varint());
        entries_.resize(counts[3]);
        firsts_.assign(hashes_.size() + 1, counts[3]);
        uint64_t hash = ~uint64_t(0);
        for (uint32_t i = 0; i < counts[3]; ++i) {
            const uint64_t step = varint();
            hash += step;
            if (hash >= hashes_.size()) throw ghidra::LowlevelError("bad function library");
            if (step) firsts_[hash] = i;
        }
        auto column = [&](int bytes, auto set) {
            for (int b = 0; b < bytes; ++b) {
                need(entries_.size());
                for (Entry& e : entries_) set(e, static_cast<uint32_t>(*p++) << (8 * b));
            }
        };
        column(3, [](Entry& e, uint32_t v) { e.name |= v; });
        column(2, [](Entry& e, uint32_t v) { e.units = static_cast<uint16_t>(e.units | v); });
        column(3, [](Entry& e, uint32_t v) { e.libraries |= v; });
        column(1, [](Entry& e, uint32_t v) { e.constants = static_cast<uint8_t>(v); });
        column(1, [](Entry& e, uint32_t v) { e.flags = static_cast<uint8_t>(v); });
        need(entries_.size() * 4);
        for (Entry& e : entries_) {
            std::memcpy(&e.specific, p, 4);
            p += 4;
        }
        auto relations = [&](uint32_t Entry::*first) {
            for (Entry& e : entries_) {
                e.*first = static_cast<uint32_t>(related_.size());
                uint64_t n = varint(), index = 0;
                related_.push_back(static_cast<uint32_t>(n));
                for (; n; --n) related_.push_back(static_cast<uint32_t>(index += varint()));
            }
        };
        relations(&Entry::callees);
        relations(&Entry::callers);
        for (const Entry& e : entries_)
            if (e.name >= names_.size()) throw ghidra::LowlevelError("bad function library");
    }

    std::span<const Entry> find(uint64_t hash) const
    {
        const uint32_t i = indexOf(hash);
        if (i == kNone) return {};
        return std::span(entries_).subspan(firsts_[i], firsts_[i + 1] - firsts_[i]);
    }
    const std::string& name(const Entry& e) const { return names_[e.name]; }
    bool calls(const Entry& e, uint64_t hash) const { return relates(e.callees, hash); }
    bool calledBy(const Entry& e, uint64_t hash) const { return relates(e.callers, hash); }
    const std::vector<std::string>& libraries() const { return libraries_; }

private:
    static constexpr uint32_t kNone = ~uint32_t(0);
    uint32_t indexOf(uint64_t hash) const
    {
        const auto it = std::lower_bound(hashes_.begin(), hashes_.end(), hash);
        return it == hashes_.end() || *it != hash ? kNone : static_cast<uint32_t>(it - hashes_.begin());
    }
    bool relates(uint32_t list, uint64_t hash) const
    {
        const uint32_t i = indexOf(hash), n = related_[list];
        const auto from = related_.begin() + list + 1;
        return i != kNone && std::binary_search(from, from + n, i);
    }
    std::vector<std::string> libraries_, names_;
    std::vector<uint64_t> hashes_;
    std::vector<uint32_t> firsts_, related_; // première fonction de chaque empreinte ; listes précédées de leur longueur
    std::vector<Entry> entries_;
};

// ------------------------------------------------------------------ recherche (FidProgramSeeker, MatchNameAnalysis)
struct Match {
    std::vector<const FunctionLibrary::Entry*> entries; // meilleures ex æquo
    float score = 0;
};

Match search(const Program& program, const Function& f, const FunctionLibrary& library)
{
    constexpr float kEnough = 14.6f; // SCORE_THRESHOLD
    constexpr size_t kTooManyCallers = 500;
    constexpr int kMedium = 24;
    Match best;
    std::vector<const Function*> callees, callers;
    for (const uint64_t to : f.calls)
        if (const Function* called = program.at(to)) callees.push_back(called);
    if (const auto& all = program.callers(f.start); all.size() < kTooManyCallers)
        for (const uint64_t from : all) callers.push_back(&program.functions().at(from));
    // Instructions des fonctions voisines que la base relie aussi à celle-ci.
    auto related = [&](const std::vector<const Function*>& around, auto relates) {
        int units = 0;
        for (const Function* other : around)
            for (const FunctionPrint& p : other->prints)
                if (relates(p.full)) {
                    units += p.units;
                    break;
                }
        return static_cast<float>(units);
    };
    for (const FunctionPrint& print : f.prints)
        for (const FunctionLibrary::Entry& e : library.find(print.full)) {
            if (e.flags & FunctionLibrary::AutoFail) continue;
            const bool specific = e.specific == static_cast<uint32_t>(print.specific);
            if ((e.flags & FunctionLibrary::ForceSpecific) && !specific) continue;
            const int units = e.flags & FunctionLibrary::AutoPass ? std::max<int>(e.units, kMedium) : e.units;
            const float below = related(callees, [&](uint64_t hash) { return library.calls(e, hash); });
            if ((e.flags & FunctionLibrary::ForceRelation) && below == 0) continue;
            const float above = related(callers, [&](uint64_t hash) { return library.calledBy(e, hash); });
            const float score = static_cast<float>(units + 0.67 * (specific ? e.constants : 0)) + below + above;
            if (score < kEnough || score < best.score) continue;
            if (score > best.score) best = {{}, score};
            best.entries.push_back(&e);
        }
    return best;
}

std::string withoutUnderscores(const std::string& s) { return s.substr(std::min(s.find_first_not_of('_'), s.size())); }

// Nom d'une fonction décodée, sans ses arguments ni son type de retour : « std::basic_string<…>::append ».
std::string plainName(const std::string& raw)
{
    const std::string full = cm::demangle(raw);
    return full == raw ? std::string() : cm::shortSymbolName(full);
}

// Nom commun à toutes les copies trouvées. Des fonctions au code identique (memcpy et memmove) gardent leurs deux noms,
// si la ressemblance est assez forte ; au-delà de trois, ce n'est plus un renseignement.
QStringList commonNames(const Match& m, const FunctionLibrary& library)
{
    constexpr float kSure = 30; // MULTINAME_SCORE_THRESHOLD
    std::set<std::string> raw, similar, plain;
    for (const auto* e : m.entries) raw.insert(library.name(*e));
    for (const std::string& s : raw) {
        similar.insert(withoutUnderscores(s));
        plain.insert(plainName(s));
    }
    QStringList out;
    if (similar.size() == 1) out << QString::fromStdString(*raw.rbegin()); // celui qui a le moins de « _ »
    else if (plain.size() == 1 && !plain.begin()->empty()) out << QString::fromStdString(*plain.begin());
    else if (raw.size() <= 3 && m.score >= kSure)
        for (const std::string& s : raw) out << QString::fromStdString(s);
    return out;
}

QString librariesOf(const Match& m, const FunctionLibrary& library)
{
    uint32_t bits = 0;
    for (const auto* e : m.entries) bits |= e->libraries;
    QStringList out;
    for (size_t i = 0; i < library.libraries().size(); ++i)
        if (bits >> i & 1) out << QString::fromStdString(library.libraries()[i]);
    return out.join(QLatin1Char('\n'));
}

// Base apprise d'un programme, au format de FunctionLibrary.
QByteArray writeLibrary(const Program& program, const std::map<uint64_t, std::string>& named, const std::string& title, int& count)
{
    constexpr size_t kMostRelations = 200;
    struct Row {
        const Function* f;
        const FunctionPrint* print;
        const std::string* name;
    };
    std::map<uint64_t, std::vector<Row>> rows; // par empreinte
    std::set<std::string> names;
    count = 0;
    for (const auto& [start, name] : named) {
        const auto f = program.functions().find(start);
        if (f == program.functions().end() || f->second.prints.empty() || program.isRelay(start) || name.find('\0') != std::string::npos) continue;
        names.insert(name);
        for (const FunctionPrint& p : f->second.prints) rows[p.full].push_back({&f->second, &p, &name});
        ++count;
    }
    QByteArray out("DDFID1\n\0", 8);
    auto number = [&](uint32_t v, int bytes) {
        for (int b = 0; b < bytes; ++b) out.append(static_cast<char>(v >> (8 * b)));
    };
    auto varint = [&](uint64_t v) {
        for (; v > 0x7f; v >>= 7) out.append(static_cast<char>(v | 0x80));
        out.append(static_cast<char>(v));
    };
    std::vector<Row> all;
    std::unordered_map<uint64_t, uint32_t> index;
    for (const auto& [hash, same] : rows) {
        index.emplace(hash, static_cast<uint32_t>(index.size()));
        all.insert(all.end(), same.begin(), same.end());
    }
    number(1, 4);
    number(static_cast<uint32_t>(names.size()), 4);
    number(static_cast<uint32_t>(rows.size()), 4);
    number(static_cast<uint32_t>(all.size()), 4);
    out.append(title.c_str(), static_cast<qsizetype>(title.size()) + 1);
    std::unordered_map<std::string_view, uint32_t> ranks;
    for (const std::string& n : names) {
        ranks.emplace(n, static_cast<uint32_t>(ranks.size()));
        out.append(n.c_str(), static_cast<qsizetype>(n.size()) + 1);
    }
    uint64_t before = 0;
    for (const auto& [hash, same] : rows) varint(hash - std::exchange(before, hash));
    for (const auto& [hash, same] : rows) // la première empreinte part de -1
        for (size_t i = 0; i < same.size(); ++i) varint(i ? 0 : 1);
    auto column = [&](int bytes, auto get) {
        for (int b = 0; b < bytes; ++b)
            for (const Row& r : all) out.append(static_cast<char>(static_cast<uint32_t>(get(r)) >> (8 * b)));
    };
    column(3, [&](const Row& r) { return ranks.at(*r.name); });
    column(2, [](const Row& r) { return r.print->units; });
    column(3, [](const Row&) { return 1; });
    column(1, [](const Row& r) { return r.print->constants; });
    column(1, [](const Row&) { return 0; });
    for (const Row& r : all) number(static_cast<uint32_t>(r.print->specific), 4);
    auto relations = [&](const auto& around) {
        for (const Row& r : all) {
            std::set<uint32_t> related;
            for (const uint64_t a : around(r))
                if (const Function* other = program.at(a); other && related.size() < kMostRelations)
                    for (const FunctionPrint& p : other->prints)
                        if (const auto it = index.find(p.full); it != index.end()) related.insert(it->second);
            varint(related.size());
            uint32_t last = 0;
            for (const uint32_t i : related) varint(i - std::exchange(last, i));
        }
    };
    relations([](const Row& r) -> const auto& { return r.f->calls; });
    relations([&](const Row& r) -> const auto& { return program.callers(r.f->start); });
    return qCompress(out);
}
} // namespace

QJsonObject identifyFunctions(const QJsonObject& q)
{
    try {
        const Program program(q);
        QJsonArray names, prints;
        if (q.value("prints").toBool()) {
            for (const auto& [start, f] : program.functions())
                for (const FunctionPrint& p : f.prints)
                    prints.append(QJsonArray{jsonNumber(start), p.units, jsonNumber(p.full), p.constants, jsonNumber(p.specific)});
            return {{"prints", prints}};
        }
        if (q.contains("learn")) {
            std::map<uint64_t, std::string> named;
            for (const QJsonValue& v : q.value("learn").toArray()) named[jsonUnsigned(v.toArray().at(0))] = v.toArray().at(1).toString().toStdString();
            int count = 0;
            const QByteArray base = writeLibrary(program, named, q.value("name").toString().toStdString(), count);
            return {{"base", QString::fromLatin1(base.toBase64())}, {"count", count}};
        }
        struct Found {
            float score = 0;
            QString name;
            int base = 0;
        };
        std::map<uint64_t, Found> found;
        const QJsonArray bases = q.value("bases").toArray();
        for (int i = 0; i < bases.size(); ++i) {
            QFile file(bases[i].toString());
            if (!file.open(QIODevice::ReadOnly)) continue;
            try {
                const FunctionLibrary learned(learnedfunctions::content(file.readAll()));
                for (const auto& [start, f] : program.functions()) {
                    if (!f.wanted || program.isRelay(start)) continue;
                    const Match m = search(program, f, learned);
                    Found& best = found[start];
                    if (m.entries.empty() || m.score <= best.score) continue;
                    best = {m.score, commonNames(m, learned).join(QLatin1Char('\n')), i};
                }
            } catch (const ghidra::LowlevelError&) { // base abîmée : les autres servent quand même
            }
        }
        QJsonArray learned;
        for (const auto& [start, f] : found)
            if (!f.name.isEmpty()) learned.append(QJsonArray{jsonNumber(start), f.name, f.base});
        if (!q.value("windows").toBool()) return {{"learned", learned}};
        const FunctionLibrary library(engineResource(q.value("bits").toInt(64) == 64 ? "visualstudio-x64.fid" : "visualstudio-x86.fid"));
        for (const auto& [start, f] : program.functions()) {
            if (!f.wanted || program.isRelay(start)) continue;
            const Match m = search(program, f, library);
            if (m.entries.empty()) continue;
            if (const QStringList found = commonNames(m, library); !found.isEmpty())
                names.append(QJsonArray{jsonNumber(start), found.join(QLatin1Char('\n')), librariesOf(m, library), m.score});
        }
        return {{"names", names}, {"learned", learned}};
    } catch (const ghidra::LowlevelError& e) {
        return {{"error", QString::fromStdString(e.explain)}};
    }
}
