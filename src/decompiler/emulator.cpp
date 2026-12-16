#include "emulator.h"

#include "engineio.h"
#include "sleightable.h"

#include "loadimage.hh"
#include "opbehavior.hh"

#include <QElapsedTimer>
#include <QJsonArray>
#include <QStringDecoder>

#include <algorithm>
#include <array>
#include <bitset>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

using namespace ghidra;
using namespace emulation;

namespace {
__extension__ using Wide = unsigned __int128;
__extension__ using SignedWide = __int128;
constexpr uint64_t kPage = 4096, kChunk = 65536;
constexpr size_t kLongestText = 4096, kMostTexts = 60, kMostChanges = 65536;

struct Stop {
    const char* status; // returned, memory, unsupported, syscall, trap, divide, limit
    uint64_t at = 0;
    std::string what;
};

Wide maskOf(size_t size) { return size >= 16 ? ~Wide(0) : (Wide(1) << (size * 8)) - 1; }
SignedWide extended(Wide v, size_t size)
{
    if (size >= 16) return static_cast<SignedWide>(v);
    const int shift = static_cast<int>(128 - size * 8);
    return static_cast<SignedWide>(v << shift) >> shift;
}

// ------------------------------------------------------------------ mémoire
// Pages du programme, communes à tous les essais ; chaque essai écrit dans ses propres copies.
class Memory {
public:
    Memory(uint64_t arena, bool is64) : arena_(arena), mask_(is64 ? ~uint64_t(0) : 0xffffffff) {}
    struct Copy {
        std::array<uint8_t, kPage> bytes{};
        std::bitset<kPage> written;
    };

    void restart() { copies_.clear(); }
    uint64_t writes() const { return writes_; } // augmente à chaque écriture du programme
    // Copie des pages écrites, pour reprendre plus tard au même point.
    using Saved = std::map<uint64_t, Copy>;
    Saved save() const
    {
        Saved out;
        for (const auto& [index, c] : copies_) out.emplace(index, *c);
        return out;
    }
    void restore(const Saved& saved)
    {
        copies_.clear();
        for (const auto& [index, c] : saved) copies_.emplace(index, std::make_unique<Copy>(c));
    }
    void forgetWrites()
    {
        for (auto& [index, c] : copies_) c->written.reset();
    }
    void unmark(uint64_t at, size_t size)
    {
        for (size_t i = 0; i < size; ++i)
            if (const auto c = copies_.find(((at + i) & mask_) / kPage); c != copies_.end()) c->second->written.reset((at + i) % kPage);
    }
    const std::map<uint64_t, std::unique_ptr<Copy>>& copies() const { return copies_; }
    bool own(uint64_t a) const { return a >= arena_ && a < arena_ + kArena; }
    bool inStack(uint64_t a) const { return own(a) && a - arena_ < kBuffers; }
    bool wrote(uint64_t a) const
    {
        const auto c = copies_.find((a & mask_) / kPage);
        return c != copies_.end() && c->second->written[a % kPage];
    }
    bool wrotePage(uint64_t a) const
    {
        const auto c = copies_.find(a / kPage);
        return c != copies_.end() && c->second->written.any();
    }

    size_t read(uint64_t at, uint8_t* out, size_t size, bool original = false) // octets lisibles
    {
        size_t done = 0;
        while (done < size) {
            const uint64_t a = (at + done) & mask_;
            const uint8_t* page = pageOf(a / kPage, original);
            if (!page) break;
            const size_t n = std::min<size_t>(size - done, kPage - a % kPage);
            std::memcpy(out + done, page + a % kPage, n);
            done += n;
        }
        return done;
    }
    void write(uint64_t at, const uint8_t* in, size_t size, bool mark = true)
    {
        writes_ += mark;
        for (size_t done = 0; done < size;) {
            const uint64_t a = (at + done) & mask_, index = a / kPage;
            auto& copy = copies_[index];
            if (!copy) {
                const uint8_t* page = pageOf(index, true);
                if (!page) {
                    copies_.erase(index);
                    throw Stop{"memory", a, "write"};
                }
                copy = std::make_unique<Copy>();
                std::memcpy(copy->bytes.data(), page, kPage);
            }
            const size_t n = std::min<size_t>(size - done, kPage - a % kPage);
            std::memcpy(copy->bytes.data() + a % kPage, in + done, n);
            if (mark)
                for (size_t i = 0; i < n; ++i) copy->written.set(a % kPage + i);
            done += n;
        }
    }
    void load(uint64_t at, uint8_t* out, size_t size)
    {
        if (const size_t n = read(at, out, size); n < size) throw Stop{"memory", (at + n) & mask_, "read"};
    }

private:
    const uint8_t* pageOf(uint64_t index, bool original)
    {
        if (!original)
            if (const auto c = copies_.find(index); c != copies_.end()) return c->second->bytes.data();
        if (const uint64_t a = index * kPage; own(a)) {
            static const std::array<uint8_t, kPage> zeros{};
            return a - arena_ < kStack ? nullptr : zeros.data();
        }
        auto it = pages_.find(index);
        if (it == pages_.end()) {
            const uint64_t from = index * kPage / kChunk * kChunk;
            const QJsonArray parts = askDebugger({{"need", "bytes"}, {"at", jsonNumber(from)}, {"size", jsonNumber(kChunk)}}).value("pages").toArray();
            for (uint64_t k = 0; k < kChunk / kPage; ++k) {
                QByteArray bytes = QByteArray::fromBase64(parts.at(static_cast<qsizetype>(k)).toString().toLatin1());
                if (bytes.size() != static_cast<qsizetype>(kPage)) bytes.clear();
                pages_.emplace(from / kPage + k, std::move(bytes));
            }
            it = pages_.find(index);
        }
        return it->second.isEmpty() ? nullptr : reinterpret_cast<const uint8_t*>(it->second.constData());
    }
    uint64_t arena_, mask_, writes_ = 0;
    std::unordered_map<uint64_t, QByteArray> pages_;
    std::map<uint64_t, std::unique_ptr<Copy>> copies_;
};

struct MemoryLoader : LoadImage {
    explicit MemoryLoader(Memory& m) : LoadImage("program"), memory(m) {}
    void loadFill(uint1* ptr, int4 size, const Address& addr) override
    {
        const size_t n = memory.read(addr.getOffset(), ptr, static_cast<size_t>(size));
        if (!n) throw Stop{"memory", addr.getOffset(), "execute"};
        std::memset(ptr + n, 0, static_cast<size_t>(size) - n);
    }
    std::string getArchType() const override { return "program"; }
    void adjustVma(long) override {}
    Memory& memory;
};

// ------------------------------------------------------------------ instructions
struct Place {
    enum Kind : uint8_t { None, Constant, Register, Temporary, Ram } kind = None;
    uint32_t size = 0;
    uint64_t offset = 0;
};
struct Operation {
    OpCode code = CPUI_COPY;
    Place out;
    std::vector<Place> in;
};
struct Decoded {
    uint32_t length = 0;
    std::vector<Operation> operations;
};

// Fonctions courantes rendues sans les exécuter : celles des bibliothèques dépendent du processeur ou du système.
struct Builtin {
    const char* name;
    int popped; // Windows 32 bits : octets d'arguments retirés par la fonction (stdcall)
};
constexpr Builtin kBuiltins[] = {
    {"malloc", 0}, {"calloc", 0}, {"realloc", 0}, {"free", 0}, {"operator new", 0}, {"operator delete", 0}, {"memcpy", 0}, {"memmove", 0}, {"memset", 0},
    {"memcmp", 0}, {"memchr", 0}, {"strlen", 0}, {"strnlen", 0}, {"wcslen", 0}, {"strcpy", 0}, {"strncpy", 0}, {"strcat", 0}, {"strcmp", 0}, {"strncmp", 0},
    {"strchr", 0}, {"HeapAlloc", 12}, {"RtlAllocateHeap", 12}, {"HeapFree", 12}, {"RtlFreeHeap", 12}, {"GetProcessHeap", 0}, {"VirtualAlloc", 16},
    {"VirtualFree", 12}, {"LocalAlloc", 8}, {"GlobalAlloc", 8}, {"LocalFree", 4}, {"GlobalFree", 4}, {"lstrlenA", 4}, {"lstrlenW", 4},
    {"EnterCriticalSection", 4}, {"LeaveCriticalSection", 4}, {"RtlEnterCriticalSection", 4}, {"RtlLeaveCriticalSection", 4}, {"Sleep", 4},
    {"OutputDebugStringA", 4}, {"OutputDebugStringW", 4}, {"pthread_mutex_lock", 0}, {"pthread_mutex_unlock", 0}, {"puts", 0}, {"printf", 0}, {"putchar", 0},
    {"fprintf", 0}, {"fputs", 0}, {"fwrite", 0}, {"fflush", 0}, {"printf_chk", 0}, {"fprintf_chk", 0},
};

const Builtin* builtinNamed(std::string_view name)
{
    if (const auto at = name.find('@'); at != name.npos) name = name.substr(0, at);
    while (name.starts_with('_')) name.remove_prefix(1);
    for (const std::string_view variant : {"_avx", "_sse", "_evex", "_ssse3", "_erms", "_unaligned", "_ia32"})
        if (const auto at = name.find(variant); at != name.npos && at) name = name.substr(0, at);
    for (const Builtin& b : kBuiltins) {
        const std::string_view known = b.name;
        if (name == known || (known.starts_with("operator") && name.starts_with(known) && (name.size() == known.size() || name[known.size()] == '[' || name[known.size()] == '('))) return &b;
        if (name.ends_with("_chk") && name.substr(0, name.size() - 4) == known && known.size() > 3) return &b;
    }
    return nullptr;
}

// ------------------------------------------------------------------ processeur
class Processor : PcodeEmit {
public:
    Processor(const QJsonObject& q)
        : is64_(q.value("bits").toInt(64) == 64), windows_(q.value("windows").toBool()), word_(is64_ ? 8 : 4), arena_(jsonUnsigned(q.value("arena"))),
          memory_(arena_, is64_), loader_(memory_), tables_(is64_ ? 64 : 32)
    {
        tables_.reset(&loader_, &context_);
        DocumentStorage none;
        tables_.initialize(none);
        tables_.setDefaults(context_);
        constant_ = tables_.getConstantSpace();
        registerSpace_ = tables_.getSpaceByName("register");
        temporary_ = tables_.getUniqueSpace();
        code_ = tables_.getDefaultCodeSpace();
        OpBehavior::registerInstructions(behaviors_, &tables_);
        tables_.getUserOpNames(userOps_);
        sp_ = named(is64_ ? "RSP" : "ESP");
        result_ = named(is64_ ? "RAX" : "EAX");
    }
    ~Processor()
    {
        for (OpBehavior* b : behaviors_) delete b;
    }

    QJsonObject run(const QJsonObject& job, uint64_t limit, const QElapsedTimer& clock, qint64 ms)
    {
        if (job.contains("walk")) {
            QJsonArray kept;
            std::array<std::vector<Found>, 2> found;
            for (variant_ = 0; variant_ < 2; ++variant_) {
                found[variant_] = walk(jsonUnsigned(job.value("walk").toArray().at(0)), jsonUnsigned(job.value("walk").toArray().at(1)), limit, clock, ms);
                if (found[variant_].empty()) break;
            }
            for (const Found& f : found[0])
                if (std::any_of(found[1].begin(), found[1].end(), [&](const Found& g) { return g.text == f.text; }))
                    kept.append(QJsonArray{jsonNumber(f.at), f.text, f.place, jsonNumber(f.where)});
            return {{"status", "walked"}, {"steps", jsonNumber(steps_)}, {"texts", kept}};
        }
        variant_ = 0;
        QJsonObject o = attempt(job, limit, clock, ms);
        if (!job.contains("call") || (o.value("text").toString().isEmpty() && o.value("texts").toArray().isEmpty())) return o;
        // Un texte qui dépend d'une valeur inconnue ne vaut rien : seuls restent ceux que d'autres valeurs ne changent pas.
        variant_ = 1;
        const QJsonObject other = attempt(job, limit, clock, ms);
        if (o.value("text") != other.value("text")) o["text"] = QString();
        QStringList same;
        for (const QJsonValue& t : other.value("texts").toArray()) same << t.toArray().at(1).toString();
        QJsonArray kept;
        for (const QJsonValue& t : o.value("texts").toArray())
            if (same.contains(t.toArray().at(1).toString())) kept.append(t);
        o["texts"] = kept;
        return o;
    }

private:
    QJsonObject attempt(const QJsonObject& job, uint64_t limit, const QElapsedTimer& clock, qint64 ms)
    {
        memory_.restart();
        registers_.fill(0);
        heap_ = arena_ + kHeap;
        steps_ = 0;
        pc_ = jsonUnsigned(job.value("function"));
        function_ = job.contains("call") ? 0 : pc_;
        Stop end{"limit", 0, {}};
        try {
            const uint64_t back = job.contains("call") ? prepare(job) : enter(job);
            memory_.forgetWrites();
            while (pc_ != back) {
                if (++steps_ > limit || (!(steps_ & 1023) && clock.elapsed() > ms)) throw Stop{"limit", 0, {}};
                step();
            }
            end = {"returned", 0, {}};
        } catch (const Stop& s) {
            end = s;
        } catch (const UnimplError& e) {
            end = {"unsupported", pc_, e.explain};
        } catch (const LowlevelError& e) {
            end = {"unsupported", pc_, e.explain};
        }
        const bool returned = !std::strcmp(end.status, "returned");
        QJsonObject o{{"status", end.status}, {"steps", jsonNumber(steps_)}, {"pc", jsonNumber(pc_)}, {"at", jsonNumber(end.at)}, {"what", QString::fromStdString(end.what)}};
        if (returned) {
            const auto r = static_cast<uint64_t>(value(result_));
            o["result"] = jsonNumber(r);
            o["text"] = textAt(r);
            o["fresh"] = memory_.wrote(r);
        }
        report(o);
        return o;
    }

    // ---------------------------------------------------------------- départ
    void initial()
    {
        const uint64_t thread = arena_ + kThread;
        for (const char* segment : {"FS_OFFSET", "GS_OFFSET"}) set(named(segment), thread);
        auto store = [&](uint64_t at, uint64_t v) { memory_.write(thread + at, reinterpret_cast<const uint8_t*>(&v), word_, false); };
        if (!windows_) {
            store(0, thread);
            store(2 * word_, thread);
            store(is64_ ? 0x28 : 0x14, 0x5bd1e995a7c3f100 & (is64_ ? ~uint64_t(0) : 0xffffffff)); // témoin de pile
        } else {
            store(is64_ ? 0x30 : 0x18, thread);
        }
        set(sp_, arena_ + kStackEnd - 0x40000);
    }
    uint64_t enter(const QJsonObject& job)
    {
        initial();
        for (const QJsonValue& b : job.value("buffers").toArray()) {
            const QByteArray bytes = QByteArray::fromBase64(b.toArray().at(1).toString().toLatin1());
            memory_.write(jsonUnsigned(b.toArray().at(0)), reinterpret_cast<const uint8_t*>(bytes.constData()), static_cast<size_t>(bytes.size()), false);
        }
        const QJsonArray args = job.value("args").toArray();
        const size_t inRegisters = !is64_ ? 0 : windows_ ? 4 : 6, shadow = is64_ && windows_ ? 4 : 0;
        const auto count = static_cast<size_t>(args.size()), stacked = shadow ? std::max(count, shadow) : count - std::min(count, inRegisters);
        uint64_t sp = (static_cast<uint64_t>(value(sp_)) - stacked * word_) & ~uint64_t(15);
        for (size_t i = 0; i < count; ++i) {
            const uint64_t v = jsonUnsigned(args.at(static_cast<qsizetype>(i)));
            if (i < inRegisters) set(named(argumentRegister(i)), v);
            else memory_.write(sp + (i - (shadow ? 0 : inRegisters)) * word_, reinterpret_cast<const uint8_t*>(&v), word_, false);
        }
        for (const QJsonValue& r : job.value("registers").toArray()) {
            std::string name = r.toArray().at(0).toString().toUpper().toStdString();
            set(named(name.c_str()), jsonUnsigned(r.toArray().at(1)));
        }
        sp -= word_;
        memory_.write(sp, reinterpret_cast<const uint8_t*>(&arena_), word_, false); // adresse de retour
        set(sp_, sp);
        return arena_;
    }
    // Registres et pile d'une fonction dont on ne connaît pas l'appelant ; renvoie le numéro de la prochaine valeur inconnue.
    unsigned strangers()
    {
        initial();
        unsigned n = 0;
        for (const char* r : is64_ ? std::vector<const char*>{"RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"}
                                   : std::vector<const char*>{"EAX", "EBX", "ECX", "EDX", "ESI", "EDI"})
            set(named(r), unknown(n++));
        set(named(is64_ ? "RBP" : "EBP"), static_cast<uint64_t>(value(sp_)) + 0x800);
        const auto top = static_cast<uint64_t>(value(sp_)); // variables et arguments de la fonction qui appelle : inconnus
        for (uint64_t at = top - 0x1000; at < top + 0x1000; at += word_) {
            const uint64_t v = unknown(n++);
            memory_.write(at, reinterpret_cast<const uint8_t*>(&v), word_, false);
        }
        return n;
    }
    // Instructions qui précèdent un appel : on en retient les arguments. Ce qui dépend d'une valeur inconnue est passé.
    uint64_t prepare(const QJsonObject& job)
    {
        unsigned n = strangers();
        const uint64_t call = jsonUnsigned(job.value("call"));
        for (const QJsonValue& zone : job.value("before").toArray()) sweep(jsonUnsigned(zone.toArray().at(0)), jsonUnsigned(zone.toArray().at(1)), n);
        const uint64_t back = call + decoded(call).length;
        pc_ = call;
        step();
        steps_ = 0;
        return back;
    }
    void sweep(uint64_t at, uint64_t end, unsigned& n)
    {
        while (at < end) {
            pc_ = at;
            const Decoded& d = decoded(at);
            const bool calls = std::any_of(d.operations.begin(), d.operations.end(), [](const Operation& o) { return o.code == CPUI_CALL || o.code == CPUI_CALLIND; });
            const bool jumps = std::any_of(d.operations.begin(), d.operations.end(), [](const Operation& o) {
                return o.code == CPUI_BRANCHIND || o.code == CPUI_RETURN || ((o.code == CPUI_BRANCH || o.code == CPUI_CBRANCH) && o.in.at(0).kind != Place::Constant);
            });
            if (calls && !givesAddress(d)) {
                set(result_, unknown(n++));
            } else if (calls) { // l'appel, puis les deux instructions de la fonction
                for (int i = 0; i < 3; ++i) step();
            }
            else if (!jumps) {
                try {
                    step();
                } catch (const Stop&) {
                }
            }
            at += d.length;
        }
    }
    struct Found {
        uint64_t at;
        QString text, place;
        uint64_t where; // instruction après laquelle le texte est complet
    };
    // Déchiffrement fondu dans une fonction : on ne sait ni d'où elle est appelée ni quelles conditions sont vraies. Chaque
    // saut vers l'avant ouvre donc un second chemin, avec sa copie de la mémoire ; un saut vers l'arrière ferme une boucle,
    // exécutée pour de vrai. Les textes sont relevés avant chaque boucle, avant chaque appel et à la fin de chaque chemin.
    struct Path {
        uint64_t at;
        std::array<uint8_t, 0x8000> registers;
        Memory::Saved memory;
        uint64_t heap;
    };
    std::vector<Found> walk(uint64_t start, uint64_t end, uint64_t limit, const QElapsedTimer& clock, qint64 ms)
    {
        constexpr uint64_t kLoopSteps = 20000, kNear = 12;
        constexpr size_t kMostReports = 200, kMostPaths = 64, kMostPages = 64, kOldCode = 60;
        memory_.restart();
        registers_.fill(0);
        heap_ = arena_ + kHeap;
        steps_ = 0;
        function_ = 0;
        unsigned n = strangers();
        std::vector<Found> out;
        size_t reports = 0;
        uint64_t seen = 0, where = start; // écritures déjà relevées ; dernière boucle
        auto collect = [&](uint64_t at) {
            const uint64_t place = where ? where : at;
            where = 0;
            if (memory_.writes() == seen || reports >= kMostReports) return;
            seen = memory_.writes();
            ++reports;
            QJsonObject o;
            report(o);
            for (const QJsonValue& t : o.value("texts").toArray()) {
                Found f{jsonUnsigned(t.toArray().at(0)), t.toArray().at(1).toString(), t.toArray().at(2).toString(), place};
                if (std::any_of(out.begin(), out.end(), [&](const Found& g) { return g.text.contains(f.text); })) continue;
                std::erase_if(out, [&](const Found& g) { return f.text.contains(g.text); }); // il n'était pas fini
                out.push_back(std::move(f));
            }
        };
        auto inside = [&](uint64_t a) { return a >= start && a < end; };
        std::deque<Path> paths;
        std::set<uint64_t> visited, opened; // instructions parcourues ; débuts de chemins déjà prévus
        paths.push_back({start, registers_, memory_.save(), heap_});
        while (!paths.empty() && steps_ < limit && clock.elapsed() <= ms) {
            uint64_t at = paths.front().at;
            registers_ = paths.front().registers;
            memory_.restore(paths.front().memory);
            heap_ = paths.front().heap;
            paths.pop_front();
            seen = memory_.writes();
            where = 0;
            uint64_t known = 0, last = at; // jusqu'à ce nombre d'instructions, les sauts dépendent de la boucle qui précède : ils sont suivis
            size_t old = 0;                // instructions de suite déjà parcourues par un autre chemin
            while (inside(at) && steps_ < limit && clock.elapsed() <= ms) {
                old = visited.insert(at).second ? 0 : old + 1;
                if (old > kOldCode) break;
                last = at;
                const Decoded* d = nullptr;
                try {
                    d = &decoded(at);
                } catch (const UnimplError& e) {
                    if (e.instruction_length <= 0) break;
                    at += static_cast<uint64_t>(e.instruction_length);
                    continue;
                } catch (const Stop&) {
                    break;
                } catch (const LowlevelError&) {
                    break;
                }
                uint64_t next = at + d->length;
                const Operation* call = nullptr;
                bool leaves = false, unconditional = false;
                std::optional<uint64_t> target;
                for (const Operation& o : d->operations) {
                    if (o.code == CPUI_CALL || o.code == CPUI_CALLIND) call = &o;
                    leaves |= o.code == CPUI_RETURN || o.code == CPUI_BRANCHIND;
                    if ((o.code != CPUI_BRANCH && o.code != CPUI_CBRANCH) || o.in.at(0).kind == Place::Constant || o.in[0].offset == next) continue; // cmov : vers la suivante
                    if (target && *target <= at) continue;
                    target = o.in[0].offset;
                    unconditional = o.code == CPUI_BRANCH;
                }
                ++steps_;
                pc_ = at;
                if (leaves) break;
                try {
                    if (call) {
                        known = 0;
                        collect(at);
                        if (givesAddress(*d)) {
                            for (int i = 0; i < 3; ++i) step();
                        } else {
                            const auto saved = registers_;
                            bool done = false;
                            if (call->code == CPUI_CALL && builtin(call->in[0].offset)) try {
                                    step();
                                    done = true;
                                } catch (const Stop&) {
                                    registers_ = saved;
                                }
                            if (!done) set(result_, unknown(n++));
                        }
                    } else if (target && *target > at) {
                        if (unconditional) next = *target;
                        else if (steps_ <= known) {
                            step();
                            next = pc_;
                        } else if (inside(*target) && paths.size() < kMostPaths && memory_.copies().size() <= kMostPages && opened.insert(*target).second) {
                            paths.push_back({*target, registers_, memory_.save(), heap_});
                        }
                    } else if (target) {
                        collect(at);
                        const auto saved = registers_;
                        const auto sp = static_cast<uint64_t>(value(sp_));
                        const uint64_t most = steps_ + kLoopSteps;
                        try {
                            do {
                                if (++steps_ > most || (!(steps_ & 1023) && clock.elapsed() > ms)) throw Stop{"limit", 0, {}};
                                if (inside(pc_)) visited.insert(pc_);
                                step();
                                if (!inside(pc_) && static_cast<uint64_t>(value(sp_)) > sp) throw Stop{"returned", 0, {}};
                            } while (!inside(pc_) || pc_ <= at);
                            next = pc_;
                            known = steps_ + kNear;
                        } catch (const Stop&) {
                            if (unconditional) break; // rien ne suit
                            registers_ = saved;
                        }
                        where = at;
                    } else {
                        step();
                    }
                } catch (const Stop&) { // adresse inconnue, instruction non prise en charge : le résultat est inconnu
                    forget(*d);
                } catch (const LowlevelError&) {
                    forget(*d);
                }
                at = next;
            }
            collect(last);
        }
        return out;
    }
    void forget(const Decoded& d)
    {
        uint8_t b[64];
        for (const Operation& o : d.operations) {
            if (o.out.kind != Place::Register || o.out.size > sizeof b || (o.out.offset < sp_.offset + sp_.size && o.out.offset + o.out.size > sp_.offset)) continue;
            for (size_t i = 0; i < o.out.size; ++i) b[i] = static_cast<uint8_t>(0x81 + i * 7 + variant_ * 0x15);
            setBytes(o.out, b);
        }
    }
    // « mov registre, [esp] ; ret » : le code 32 bits y lit sa propre adresse pour trouver ses données.
    bool givesAddress(const Decoded& d)
    {
        if (is64_) return false;
        for (const Operation& o : d.operations)
            if (uint8_t b[4] = {}; o.code == CPUI_CALL && memory_.read(o.in[0].offset, b, 4) == 4) return b[0] == 0x8b && (b[1] & 0xc7) == 0x04 && b[2] == 0x24 && b[3] == 0xc3;
        return false;
    }
    uint64_t unknown(unsigned n) const { return arena_ + 0x2000 + (n % 32) * 0x400 + variant_ * 0x4157; } // illisible
    const char* argumentRegister(size_t i) const
    {
        static constexpr const char* unixOrder[] = {"RDI", "RSI", "RDX", "RCX", "R8", "R9"};
        static constexpr const char* windowsOrder[] = {"RCX", "RDX", "R8", "R9"};
        return windows_ ? windowsOrder[i] : unixOrder[i];
    }

    // ---------------------------------------------------------------- valeurs
    Place named(const char* name) const
    {
        const VarnodeData& v = tables_.getRegister(name);
        return {Place::Register, v.size, v.offset};
    }
    Place placeOf(const VarnodeData& v) const
    {
        Place p{Place::Ram, v.size, v.offset};
        if (v.space == constant_) p.kind = Place::Constant;
        else if (v.space == registerSpace_) p.kind = Place::Register;
        else if (v.space == temporary_) p.kind = Place::Temporary;
        return p;
    }
    void bytes(const Place& p, uint8_t* out)
    {
        switch (p.kind) {
        case Place::Constant:
            std::memset(out, 0, p.size);
            std::memcpy(out, &p.offset, std::min<size_t>(p.size, 8));
            break;
        case Place::Register:
            if (p.offset + p.size > registers_.size()) throw Stop{"unsupported", pc_, "register"};
            std::memcpy(out, registers_.data() + p.offset, p.size);
            break;
        case Place::Temporary:
            if (p.offset + p.size > temporaries_.size()) std::memset(out, 0, p.size);
            else std::memcpy(out, temporaries_.data() + p.offset, p.size);
            break;
        case Place::Ram: memory_.load(p.offset, out, p.size); break;
        case Place::None: break;
        }
    }
    void setBytes(const Place& p, const uint8_t* in)
    {
        switch (p.kind) {
        case Place::Register:
            if (p.offset + p.size > registers_.size()) throw Stop{"unsupported", pc_, "register"};
            std::memcpy(registers_.data() + p.offset, in, p.size);
            break;
        case Place::Temporary:
            if (p.offset + p.size > temporaries_.size()) {
                if (p.offset > (64u << 20)) throw Stop{"unsupported", pc_, "temporary"};
                temporaries_.resize(p.offset + p.size + 4096);
            }
            std::memcpy(temporaries_.data() + p.offset, in, p.size);
            break;
        case Place::Ram: memory_.write(p.offset, in, p.size); break;
        default: break;
        }
    }
    Wide value(const Place& p)
    {
        if (p.size > 16) throw Stop{"unsupported", pc_, "AVX"};
        Wide v = 0;
        bytes(p, reinterpret_cast<uint8_t*>(&v));
        return v;
    }
    void set(const Place& p, Wide v)
    {
        uint8_t b[64] = {};
        if (p.size > sizeof b) throw Stop{"unsupported", pc_, "AVX"};
        std::memcpy(b, &v, sizeof v);
        setBytes(p, b);
    }

    // ---------------------------------------------------------------- décodage
    void dump(const Address&, OpCode opc, VarnodeData* out, VarnodeData* vars, int4 count) override
    {
        Operation o;
        o.code = opc;
        if (out) o.out = placeOf(*out);
        for (int4 i = 0; i < count; ++i) o.in.push_back(placeOf(vars[i]));
        decoding_->operations.push_back(std::move(o));
    }
    const Decoded& decoded(uint64_t at)
    {
        if (memory_.wrotePage(at)) throw Stop{"unsupported", at, "code modified by the program"};
        const auto it = instructions_.find(at);
        if (it != instructions_.end()) return *it->second;
        auto d = std::make_unique<Decoded>();
        decoding_ = d.get();
        d->length = static_cast<uint32_t>(tables_.oneInstruction(*this, Address(code_, at)));
        return *(instructions_[at] = std::move(d));
    }

    // ---------------------------------------------------------------- exécution
    void step()
    {
        const Decoded& d = decoded(pc_);
        uint64_t next = pc_ + d.length;
        for (size_t i = 0; i < d.operations.size();) {
            const Operation& o = d.operations[i];
            auto go = [&](const Place& to) { // vrai : vers une autre instruction
                if (to.kind == Place::Constant) {
                    i += static_cast<size_t>(static_cast<int64_t>(extended(to.offset, to.size)));
                    return false;
                }
                next = to.offset;
                return true;
            };
            switch (o.code) {
            case CPUI_BRANCH:
                if (go(o.in[0])) return arrive(next, false);
                continue;
            case CPUI_CBRANCH:
                if (value(o.in[1]) & 1) {
                    if (go(o.in[0])) return arrive(next, false);
                    continue;
                }
                break;
            case CPUI_CALL: return arrive(o.in[0].offset, true);
            case CPUI_BRANCHIND:
            case CPUI_CALLIND: return arrive(static_cast<uint64_t>(value(o.in[0])), true);
            case CPUI_RETURN:
                // L'adresse de retour ne sert plus : elle ne doit pas se lire avec un texte voisin.
                memory_.unmark(static_cast<uint64_t>(value(sp_)) - word_, word_);
                return arrive(static_cast<uint64_t>(value(o.in[0])), false);
            default: execute(o);
            }
            ++i;
        }
        pc_ = next;
    }

    void execute(const Operation& o)
    {
        uint8_t b[64] = {};
        const size_t out = o.out.size, in = o.in.empty() ? 0 : o.in[0].size;
        if (out > sizeof b || in > sizeof b) throw Stop{"unsupported", pc_, "AVX-512"};
        switch (o.code) {
        case CPUI_COPY:
            bytes(o.in[0], b);
            return setBytes(o.out, b);
        case CPUI_LOAD:
            memory_.load(static_cast<uint64_t>(value(o.in[1])), b, out);
            return setBytes(o.out, b);
        case CPUI_STORE:
            if (o.in[2].size > sizeof b) throw Stop{"unsupported", pc_, "AVX-512"};
            bytes(o.in[2], b);
            return memory_.write(static_cast<uint64_t>(value(o.in[1])), b, o.in[2].size);
        case CPUI_INT_ZEXT:
            bytes(o.in[0], b);
            return setBytes(o.out, b);
        case CPUI_SUBPIECE: {
            uint8_t whole[128] = {};
            bytes(o.in[0], whole);
            return setBytes(o.out, whole + std::min<size_t>(static_cast<size_t>(o.in[1].offset), 64));
        }
        case CPUI_PIECE:
            bytes(o.in[1], b);
            if (o.in[1].size + in > sizeof b) throw Stop{"unsupported", pc_, "AVX-512"};
            bytes(o.in[0], b + o.in[1].size);
            return setBytes(o.out, b);
        case CPUI_CALLOTHER: return special(o);
        default: break;
        }
        const OpBehavior* behavior = static_cast<size_t>(o.code) < behaviors_.size() ? behaviors_[o.code] : nullptr;
        if (!behavior || behavior->isSpecial()) throw Stop{"unsupported", pc_, get_opname(o.code)};
        const Wide x = value(o.in[0]), y = o.in.size() > 1 ? value(o.in[1]) : 0;
        if (out <= 8 && in <= 8 && (o.in.size() < 2 || o.in[1].size <= 8)) {
            const auto a = static_cast<uintb>(x), c = static_cast<uintb>(y);
            if (!c && (o.code == CPUI_INT_DIV || o.code == CPUI_INT_SDIV || o.code == CPUI_INT_REM || o.code == CPUI_INT_SREM)) throw Stop{"divide", pc_, {}};
            const auto so = static_cast<int4>(out), si = static_cast<int4>(in);
            return set(o.out, behavior->isUnary() ? behavior->evaluateUnary(so, si, a) : behavior->evaluateBinary(so, si, a, c));
        }
        set(o.out, wide(o.code, x, y, in, o.in.size() > 1 ? o.in[1].size : 0) & maskOf(out));
    }

    Wide wide(OpCode code, Wide x, Wide y, size_t size, size_t) const // opérandes de plus de 8 octets
    {
        const SignedWide sx = extended(x, size), sy = extended(y, size);
        switch (code) {
        case CPUI_INT_ADD: return x + y;
        case CPUI_INT_SUB: return x - y;
        case CPUI_INT_MULT: return x * y;
        case CPUI_INT_AND: return x & y;
        case CPUI_INT_OR: return x | y;
        case CPUI_INT_XOR: return x ^ y;
        case CPUI_INT_NEGATE: return ~x;
        case CPUI_INT_2COMP: return ~x + 1;
        case CPUI_INT_SEXT: return static_cast<Wide>(sx);
        case CPUI_INT_LEFT: return y < size * 8 ? x << static_cast<int>(y) : 0;
        case CPUI_INT_RIGHT: return y < size * 8 ? x >> static_cast<int>(y) : 0;
        case CPUI_INT_SRIGHT: return static_cast<Wide>(sx >> (y < size * 8 ? static_cast<int>(y) : static_cast<int>(size * 8 - 1)));
        case CPUI_INT_EQUAL: return x == y;
        case CPUI_INT_NOTEQUAL: return x != y;
        case CPUI_INT_LESS: return x < y;
        case CPUI_INT_LESSEQUAL: return x <= y;
        case CPUI_INT_SLESS: return sx < sy;
        case CPUI_INT_SLESSEQUAL: return sx <= sy;
        case CPUI_INT_DIV:
        case CPUI_INT_REM:
            if (!y) throw Stop{"divide", pc_, {}};
            return code == CPUI_INT_DIV ? x / y : x % y;
        case CPUI_INT_SDIV:
        case CPUI_INT_SREM:
            if (!y) throw Stop{"divide", pc_, {}};
            if (sy == -1) return code == CPUI_INT_SDIV ? ~x + 1 : 0; // le plus petit nombre n'a pas d'opposé
            return static_cast<Wide>(code == CPUI_INT_SDIV ? sx / sy : sx % sy);
        default: throw Stop{"unsupported", pc_, get_opname(code)};
        }
    }

    // Instructions que Ghidra nomme sans les décrire.
    void special(const Operation& o)
    {
        std::string name = o.in[0].offset < userOps_.size() ? userOps_[o.in[0].offset] : std::string();
        // Forme AVX d'une instruction SSE, sur 16 octets : même calcul.
        if (const auto suffix = name.find("_avx"); suffix != name.npos && name.starts_with('v')) name = name.substr(1, suffix - 1);
        auto starts = [&](const char* s) { return name.starts_with(s); };
        if (name == "LOCK" || name == "UNLOCK" || starts("XACQUIRE") || starts("XRELEASE") || starts("Prefetch") || name == "endbr64" || name == "pause") return;
        if (name == "syscall" || name == "sysenter" || name == "swi") throw Stop{name == "swi" && value(o.in.at(1)) == 3 ? "trap" : "syscall", pc_, name};
        if (name == "rdtsc") return set(o.out, steps_);
        if (name == "invalidInstructionException") throw Stop{"trap", pc_, name};
        if (o.out.kind == Place::None || o.out.size > 16 || o.in.size() < 2 || o.in[1].size > 16) throw Stop{"unsupported", pc_, name};
        std::array<uint8_t, 16> x{}, y{}, r{};
        bytes(o.in[1], x.data());
        if (o.in.size() > 2 && o.in[2].size <= 16) bytes(o.in[2], y.data());
        const size_t n = o.out.size;
        if (name == "pshufb") {
            for (size_t i = 0; i < n; ++i) r[i] = y[i] & 0x80 ? 0 : x[y[i] & (n - 1)];
        } else if (name == "pshuflw" || name == "pshufhw" || name == "pshufw") {
            // Résultat, source, ordre.
            const auto& from = o.in.size() > 3 ? y : x;
            const auto order = static_cast<uint8_t>(value(o.in.back()));
            const size_t base = name == "pshufhw" ? 8 : 0;
            r = from;
            for (size_t i = 0; i < 4; ++i) std::memcpy(&r[base + 2 * i], &from[base + 2 * (order >> (2 * i) & 3)], 2);
        } else if (name.size() == 8 && (starts("pmovzx") || starts("pmovsx"))) {
            auto width = [](char c) -> size_t { return c == 'b' ? 1 : c == 'w' ? 2 : c == 'd' ? 4 : 8; };
            const size_t from = width(name[6]), to = width(name[7]);
            const auto& source = o.in.size() > 2 ? y : x;
            for (size_t i = 0; (i + 1) * to <= n; ++i) {
                uint64_t v = 0;
                std::memcpy(&v, source.data() + i * from, from);
                if (name[4] == 's') v = static_cast<uint64_t>(static_cast<int64_t>(extended(v, from)));
                std::memcpy(r.data() + i * to, &v, to);
            }
        } else if (name.size() == 11 && starts("pbroadcast")) {
            const size_t unit = name.back() == 'b' ? 1 : name.back() == 'w' ? 2 : name.back() == 'd' ? 4 : 8;
            for (size_t i = 0; i < n; ++i) r[i] = x[i % unit];
        } else if (name == "pblendw" && n == 16) {
            const auto choice = static_cast<unsigned>(value(o.in.back()));
            for (size_t i = 0; i < 8; ++i) std::memcpy(r.data() + 2 * i, (choice >> i & 1 ? y : x).data() + 2 * i, 2);
        } else if (name == "packusdw" || name == "packssdw" || name == "packsswb") { // moitié basse : x, moitié haute : y
            const size_t from = name == "packsswb" ? 2 : 4, to = from / 2;
            const int64_t high = name == "packusdw" ? 0xffff : to == 2 ? 0x7fff : 0x7f, low = name == "packusdw" ? 0 : -high - 1;
            for (size_t i = 0; i < n / to; ++i) {
                uint64_t v = 0;
                std::memcpy(&v, (i < n / from ? x : y).data() + i % (n / from) * from, from);
                const int64_t clamped = std::clamp(static_cast<int64_t>(extended(v, from)), low, high);
                std::memcpy(r.data() + i * to, &clamped, to);
            }
        } else if (name == "paddusb" || name == "psubusb") {
            for (size_t i = 0; i < n; ++i) r[i] = static_cast<uint8_t>(name[1] == 'a' ? std::min(x[i] + y[i], 255) : std::max(x[i] - y[i], 0));
        } else {
            throw Stop{"unsupported", pc_, name};
        }
        setBytes(o.out, r.data());
    }

    // ---------------------------------------------------------------- appels
    void arrive(uint64_t to, bool call)
    {
        if (!is64_) to &= 0xffffffff;
        if (call && to != function_)
            if (const Builtin* b = builtin(to)) return perform(*b);
        pc_ = to;
    }
    const Builtin* builtin(uint64_t at)
    {
        const auto [it, added] = builtins_.try_emplace(at, nullptr);
        if (added) it->second = builtinNamed(askDebugger({{"need", "name"}, {"at", jsonNumber(at)}}).value("name").toString().toStdString());
        return it->second;
    }
    uint64_t argument(size_t i)
    {
        if (is64_) return static_cast<uint64_t>(value(named(argumentRegister(i))));
        uint32_t v = 0;
        memory_.load(static_cast<uint64_t>(value(sp_)) + 4 * (i + 1), reinterpret_cast<uint8_t*>(&v), 4);
        return v;
    }
    uint64_t allocate(uint64_t size)
    {
        const uint64_t at = heap_;
        size = (std::max<uint64_t>(size, 1) + 31) & ~uint64_t(15);
        if (size > arena_ + kArena - heap_) return 0;
        heap_ += size;
        sizes_[at] = size;
        return at;
    }
    uint8_t byteAt(uint64_t a)
    {
        uint8_t b = 0;
        memory_.load(a, &b, 1);
        return b;
    }
    uint64_t length(uint64_t at, size_t unit)
    {
        for (uint64_t n = 0; n < (1u << 20); ++n) {
            uint16_t c = 0;
            memory_.load(at + n * unit, reinterpret_cast<uint8_t*>(&c), unit);
            if (!c) return n;
        }
        throw Stop{"limit", at, {}};
    }
    void copy(uint64_t to, uint64_t from, uint64_t size)
    {
        if (size > kArena) throw Stop{"memory", to, "write"};
        std::vector<uint8_t> b(size);
        memory_.load(from, b.data(), b.size());
        memory_.write(to, b.data(), b.size());
    }
    int64_t compare(uint64_t a, uint64_t b, uint64_t size, bool text)
    {
        for (uint64_t i = 0; i < size; ++i) {
            const int x = byteAt(a + i), y = byteAt(b + i);
            if (x != y) return x - y;
            if (text && !x) return 0;
            if (i > (1u << 20)) throw Stop{"limit", a, {}};
        }
        return 0;
    }
    uint64_t find(uint64_t at, uint8_t c, uint64_t size, bool text)
    {
        for (uint64_t i = 0; i < std::min<uint64_t>(size, 1u << 20); ++i) {
            const uint8_t b = byteAt(at + i);
            if (b == c) return at + i;
            if (text && !b) return 0;
        }
        return 0;
    }

    void perform(const Builtin& b)
    {
        const std::string_view n = b.name;
        uint64_t r = 0;
        if (n == "malloc" || n == "operator new") r = allocate(argument(0));
        else if (n == "calloc") r = argument(1) && argument(0) > kArena / argument(1) ? 0 : allocate(argument(0) * argument(1));
        else if (n == "realloc") {
            const uint64_t old = argument(0), size = argument(1);
            r = allocate(size);
            if (const auto known = sizes_.find(old); r && old && known != sizes_.end()) copy(r, old, std::min(size, known->second));
            else if (r && old) throw Stop{"unsupported", pc_, "realloc"};
        } else if (n == "HeapAlloc" || n == "RtlAllocateHeap") r = allocate(argument(2));
        else if (n == "VirtualAlloc" || n == "LocalAlloc" || n == "GlobalAlloc") r = allocate(argument(1));
        else if (n == "HeapFree" || n == "RtlFreeHeap" || n == "VirtualFree" || n == "GetProcessHeap") r = 1;
        else if (n == "memcpy" || n == "memmove") copy(r = argument(0), argument(1), argument(2));
        else if (n == "memset") {
            r = argument(0);
            if (argument(2) > kArena) throw Stop{"memory", r, "write"};
            const std::vector<uint8_t> v(argument(2), static_cast<uint8_t>(argument(1)));
            memory_.write(r, v.data(), v.size());
        } else if (n == "strlen" || n == "lstrlenA") r = length(argument(0), 1);
        else if (n == "strnlen") {
            const uint64_t at = argument(0), end = find(at, 0, argument(1), false);
            r = end ? end - at : argument(1);
        } else if (n == "wcslen" || n == "lstrlenW") {
            if (!windows_) throw Stop{"unsupported", pc_, "wcslen"};
            r = length(argument(0), 2);
        } else if (n == "strcpy") copy(r = argument(0), argument(1), length(argument(1), 1) + 1);
        else if (n == "strcat") copy((r = argument(0)) + length(argument(0), 1), argument(1), length(argument(1), 1) + 1);
        else if (n == "strncpy") {
            r = argument(0);
            const uint64_t size = argument(2);
            if (size > kArena) throw Stop{"memory", r, "write"};
            std::vector<uint8_t> v;
            while (v.size() < size) {
                v.push_back(byteAt(argument(1) + v.size()));
                if (!v.back()) v.resize(size);
            }
            memory_.write(r, v.data(), v.size());
        } else if (n == "strcmp") r = static_cast<uint64_t>(compare(argument(0), argument(1), ~uint64_t(0), true));
        else if (n == "strncmp") r = static_cast<uint64_t>(compare(argument(0), argument(1), argument(2), true));
        else if (n == "memcmp") r = static_cast<uint64_t>(compare(argument(0), argument(1), argument(2), false));
        else if (n == "strchr") r = find(argument(0), static_cast<uint8_t>(argument(1)), ~uint64_t(0), true);
        else if (n == "memchr") r = find(argument(0), static_cast<uint8_t>(argument(1)), argument(2), false);
        // Le reste (affichage, verrous, libération) est sans effet ici.
        set(result_, r);
        const auto sp = static_cast<uint64_t>(value(sp_));
        uint64_t back = 0;
        memory_.load(sp, reinterpret_cast<uint8_t*>(&back), word_);
        set(sp_, sp + word_ + (is64_ || !windows_ ? 0 : static_cast<uint64_t>(b.popped)));
        pc_ = back;
    }

    // ---------------------------------------------------------------- compte rendu
    static bool printable(uint32_t c) { return (c >= 0x20 && c != 0x7f && !(c >= 0x80 && c < 0xa0)) || c == '\n' || c == '\t' || c == '\r'; }
    // Texte lisible de ces octets ; vide sinon.
    static QString readable(const uint8_t* b, size_t size)
    {
        if (!size) return {};
        QStringDecoder decoder(QStringDecoder::Utf8, QStringDecoder::Flag::Stateless);
        const QString s = decoder.decode(QByteArrayView(b, static_cast<qsizetype>(size)));
        if (decoder.hasError()) return {};
        for (const uint c : s.toUcs4())
            if (!printable(c)) return {};
        return s;
    }
    QString textAt(uint64_t at)
    {
        std::vector<uint8_t> b(kLongestText);
        b.resize(memory_.read(at, b.data(), b.size()));
        const auto end = static_cast<size_t>(std::find(b.begin(), b.end(), 0) - b.begin());
        if (end == b.size() || !end) return {};
        if (end == 1 && b.size() >= 4 && !b[1] && b[2] && !b[3]) { // UTF-16
            QString s;
            for (size_t i = 0; i + 1 < b.size(); i += 2) {
                const uint32_t c = b[i] | static_cast<uint32_t>(b[i + 1]) << 8;
                if (!c) return s;
                if (!printable(c)) return {};
                s += QChar(static_cast<char16_t>(c));
            }
            return {};
        }
        return readable(b.data(), end);
    }

    void report(QJsonObject& o)
    {
        constexpr size_t kShortest = 4;
        // Octets écrits et différents de ceux du programme, par suites.
        struct Run {
            uint64_t at = 0;
            std::vector<uint8_t> bytes;
        };
        std::vector<Run> runs;
        for (const auto& [index, c] : memory_.copies()) {
            if (c->written.none()) continue;
            std::array<uint8_t, kPage> before{};
            memory_.read(index * kPage, before.data(), kPage, true);
            const bool own = memory_.own(index * kPage);
            for (size_t i = 0; i < kPage; ++i) {
                if (!c->written[i] || (!own && c->bytes[i] == before[i] && c->bytes[i] < 0x20)) continue;
                const uint64_t at = index * kPage + i;
                if (runs.empty() || runs.back().at + runs.back().bytes.size() != at) runs.push_back({at, {}});
                runs.back().bytes.push_back(c->bytes[i]);
            }
            if (!own)
                std::erase_if(runs, [&](const Run& r) { // réécrits à l'identique
                    return r.at / kPage == index && r.at % kPage + r.bytes.size() <= kPage && !std::memcmp(r.bytes.data(), &before[r.at % kPage], r.bytes.size());
                });
        }
        QJsonArray texts, changes;
        size_t changed = 0;
        auto add = [&](uint64_t at, const QString& s) {
            if (texts.size() < static_cast<qsizetype>(kMostTexts))
                texts.append(QJsonArray{jsonNumber(at), s.left(static_cast<qsizetype>(kLongestText)), memory_.inStack(at) ? "stack" : memory_.own(at) ? "heap" : "program"});
        };
        for (const Run& r : runs) {
            auto b = r.bytes;
            // Une adresse du programme peut ressembler à du texte : @6s\xC6\x93U.
            if (is64_)
                for (size_t i = (8 - r.at % 8) % 8; i < b.size(); i += 8) { // ses zéros de tête manquent parfois à la suite
                    uint64_t v = 0;
                    uint8_t there = 0;
                    if (memory_.read(r.at + i, reinterpret_cast<uint8_t*>(&v), 8) == 8 && v > 0xffffffff && !(v >> 47) && memory_.read(v, &there, 1))
                        std::memset(&b[i], 0, std::min<size_t>(8, b.size() - i));
                }
            for (size_t i = 0; i < b.size();) {
                size_t end = i; // UTF-16
                while (end + 1 < b.size() && b[end] >= 0x20 && b[end] < 0x7f && !b[end + 1]) end += 2;
                if ((end - i) / 2 >= kShortest) {
                    QString s;
                    for (size_t k = i; k < end; k += 2) s += QLatin1Char(static_cast<char>(b[k]));
                    add(r.at + i, s);
                    i = end;
                    continue;
                }
                end = i;
                while (end < b.size() && (b[end] >= 0x80 || (b[end] < 0x80 && printable(b[end])))) ++end;
                if (end - i >= kShortest)
                    if (const QString s = readable(&b[i], end - i); s.size() >= static_cast<qsizetype>(kShortest)) add(r.at + i, s);
                i = std::max(end, i + 1);
            }
            if (memory_.inStack(r.at) || changed >= kMostChanges) continue;
            const size_t n = std::min(b.size(), kMostChanges - changed);
            changes.append(QJsonArray{jsonNumber(r.at), QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(r.bytes.data()), static_cast<qsizetype>(n)).toBase64())});
            changed += n;
        }
        o["texts"] = texts;
        o["changes"] = changes;
    }

    bool is64_, windows_;
    size_t word_;
    uint64_t arena_;
    Memory memory_;
    MemoryLoader loader_;
    ContextInternal context_;
    TableSleigh tables_;
    AddrSpace *constant_ = nullptr, *registerSpace_ = nullptr, *temporary_ = nullptr, *code_ = nullptr;
    std::vector<OpBehavior*> behaviors_;
    std::vector<std::string> userOps_;
    std::array<uint8_t, 0x8000> registers_{};
    std::vector<uint8_t> temporaries_;
    std::unordered_map<uint64_t, std::unique_ptr<Decoded>> instructions_;
    std::unordered_map<uint64_t, const Builtin*> builtins_;
    std::unordered_map<uint64_t, uint64_t> sizes_;
    Decoded* decoding_ = nullptr;
    Place sp_, result_;
    unsigned variant_ = 0;
    uint64_t pc_ = 0, function_ = 0, heap_ = 0, steps_ = 0;
};
} // namespace

QJsonObject emulate(const QJsonObject& q)
{
    QElapsedTimer clock;
    clock.start();
    try {
        Processor processor(q);
        const qint64 ms = q.value("ms").toInteger(10000);
        const auto limit = static_cast<uint64_t>(q.value("steps").toInteger(5000000));
        QJsonArray runs;
        for (const QJsonValue& job : q.value("emulate").toArray()) {
            if (clock.elapsed() > ms) break;
            runs.append(processor.run(job.toObject(), limit, clock, ms));
        }
        return {{"runs", runs}};
    } catch (const LowlevelError& e) {
        return {{"error", QString::fromStdString(e.explain)}};
    }
}
