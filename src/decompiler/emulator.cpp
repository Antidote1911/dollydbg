#include "emulator.h"

#include "engineio.h"
#include "sleightable.h"

#include "loadimage.hh"
#include "opbehavior.hh"

#include <QElapsedTimer>
#include <QJsonArray>
#include <QScopeGuard>
#include <QStringDecoder>

#include <algorithm>
#include <array>
#include <bitset>
#include <cstring>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <queue>
#include <set>
#include <tuple>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifdef DOLLYDBG_SOLVER
#include <z3++.h>
#endif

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
    {"strchr", 0}, {"strrchr", 0}, {"strstr", 0}, {"HeapAlloc", 12}, {"RtlAllocateHeap", 12}, {"HeapFree", 12}, {"RtlFreeHeap", 12}, {"GetProcessHeap", 0}, {"VirtualAlloc", 16},
    {"VirtualFree", 12}, {"LocalAlloc", 8}, {"GlobalAlloc", 8}, {"LocalFree", 4}, {"GlobalFree", 4}, {"lstrlenA", 4}, {"lstrlenW", 4},
    {"EnterCriticalSection", 4}, {"LeaveCriticalSection", 4}, {"RtlEnterCriticalSection", 4}, {"RtlLeaveCriticalSection", 4}, {"Sleep", 4},
    {"OutputDebugStringA", 4}, {"OutputDebugStringW", 4}, {"pthread_mutex_lock", 0}, {"pthread_mutex_unlock", 0}, {"puts", 0}, {"printf", 0}, {"putchar", 0},
    {"fprintf", 0}, {"fputs", 0}, {"fwrite", 0}, {"fflush", 0}, {"printf_chk", 0}, {"fprintf_chk", 0},
    // Saisie (seulement pendant une résolution), sortie et fin du programme.
    {"fgets", 0}, {"gets", 0}, {"read", 0}, {"scanf", 0}, {"isoc99_scanf", 0}, {"isoc23_scanf", 0}, {"getchar", 0}, {"fgetc", 0}, {"getc", 0},
    {"IO_getc", 0}, {"write", 0}, {"exit", 0}, {"strcspn", 0}, {"strspn", 0}, {"strpbrk", 0}, {"setvbuf", 0}, {"setbuf", 0},
    // Programmes à fenêtre (Qt) : champ de saisie lu, texte converti, résultat affiché ; seulement pendant une résolution.
    {"QLineEdit::text", 0}, {"QString::toStdString", 0}, {"QLabel::setText", 0}, {"basic_string::_M_dispose", 0},
    {"QString::fromUtf8", 0}, {"QString::fromLatin1", 0}, {"QString::fromLocal8Bit", 0},
    // Nombres lus dans un texte : leur valeur suit les caractères de l'entrée.
    {"atoi", 0}, {"atol", 0}, {"atoll", 0}, {"strtol", 0}, {"strtoul", 0}, {"strtoll", 0}, {"strtoull", 0},
    {"isoc23_strtol", 0}, {"isoc23_strtoul", 0}, {"isoc23_strtoll", 0}, {"isoc23_strtoull", 0},
    {"sscanf", 0}, {"isoc99_sscanf", 0}, {"isoc23_sscanf", 0},
    // Environnement d'un programme lancé normalement, sans débogueur : ptrace(PTRACE_TRACEME) réussit, aucune variable
    // d'environnement (ni LD_PRELOAD, ni LINES et COLUMNS que gdb pose), pas de débogueur présent ni distant.
    // Classes de caractères et casse (paramètres régionaux « C ») : simples tests, que le solveur suit.
    {"toupper", 0}, {"tolower", 0}, {"isalpha", 0}, {"isdigit", 0}, {"isalnum", 0}, {"isspace", 0}, {"isupper", 0}, {"islower", 0},
    {"isxdigit", 0}, {"isprint", 0}, {"ispunct", 0},
    {"ptrace", 0}, {"getenv", 0}, {"secure_getenv", 0}, {"getpid", 0}, {"getppid", 0}, {"prctl", 0},
    {"IsDebuggerPresent", 0}, {"CheckRemoteDebuggerPresent", 8},
    // Horloges : une nanoseconde par instruction simulée, comme rdtsc. Une boucle chronométrée paraît donc aussi rapide
    // que sans débogueur, et la page vvar du vDSO, que le solveur n'a pas, n'est jamais lue.
    {"clock_gettime", 0}, {"clock_gettime64", 0}, {"gettimeofday", 0}, {"time", 0},
};

const Builtin* builtinNamed(std::string_view name)
{
    if (const auto at = name.find('@'); at != name.npos) name = name.substr(0, at);
    while (name.starts_with('_')) name.remove_prefix(1);
    for (const std::string_view variant : {"_avx", "_sse", "_evex", "_ssse3", "_erms", "_unaligned", "_ia32"})
        if (const auto at = name.find(variant); at != name.npos && at) name = name.substr(0, at);
    for (const Builtin& b : kBuiltins) {
        const std::string_view known = b.name;
        // Méthode C++ : « QLineEdit::text const », « QString::toStdString[abi:cxx11] const », « QLabel::setText(QString const&) ».
        if (known.find("::") != known.npos && name.starts_with(known) &&
            (name.size() == known.size() || name[known.size()] == ' ' || name[known.size()] == '(' || name[known.size()] == '['))
            return &b;
        if (known == "basic_string::_M_dispose" && name.find("basic_string") != name.npos && name.ends_with("::_M_dispose")) return &b;
        if (name == known || (known.starts_with("operator") && name.starts_with(known) && (name.size() == known.size() || name[known.size()] == '[' || name[known.size()] == '('))) return &b;
    }
    // Variante renforcée (_FORTIFY_SOURCE) sans entrée à elle : mêmes premiers arguments. __printf_chk a la sienne (le
    // texte y est le deuxième argument) : elle a été trouvée ci-dessus.
    for (const Builtin& b : kBuiltins)
        if (const std::string_view known = b.name; name.ends_with("_chk") && name.substr(0, name.size() - 4) == known && known.size() > 3) return &b;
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
        files_.clear();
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
    // 'real' : base du vrai bloc du fil arrêté (Linux). La bibliothèque C y range ses variables par fil (tables de
    // toupper, errno…) : lues telles quelles, écrites dans la copie de l'émulation seulement.
    void initial(uint64_t real = 0)
    {
        const uint64_t thread = real ? real : arena_ + kThread;
        for (const char* segment : {"FS_OFFSET", "GS_OFFSET"}) set(named(segment), thread);
        if (real) {
            set(sp_, arena_ + kStackEnd - 0x40000);
            return;
        }
        auto store = [&](uint64_t at, uint64_t v) { memory_.write(thread + at, reinterpret_cast<const uint8_t*>(&v), word_, false); };
        if (!windows_) {
            store(0, thread);
            store(2 * word_, thread);
            store(is64_ ? 0x28 : 0x14, 0x5bd1e995a7c3f100 & (is64_ ? ~uint64_t(0) : 0xffffffff)); // témoin de pile
        } else {
            store(is64_ ? 0x30 : 0x18, thread);
            // PEB factice, vide : BeingDebugged et NtGlobalFlag à 0, comme pour un programme lancé sans débogueur.
            store(is64_ ? 0x60 : 0x30, thread + 0x2000);
        }
        set(sp_, arena_ + kStackEnd - 0x40000);
    }
    uint64_t enter(const QJsonObject& job)
    {
        initial(jsonUnsigned(job.value("thread")));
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
        files_.clear();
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
        symbolicWrite(p);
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
        symbolicStep();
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
                if (!symbolicGuard(d, i, value(o.in[1]) & 1)) symbolicBranch(o.in[1], value(o.in[1]) & 1);
                if (value(o.in[1]) & 1) {
                    if (go(o.in[0])) return arrive(next, false);
                    continue;
                }
                break;
            case CPUI_CALL: return arrive(o.in[0].offset, true);
            case CPUI_BRANCHIND:
            case CPUI_CALLIND:
                symbolicPin(o.in[0], true);
                return arrive(static_cast<uint64_t>(value(o.in[0])), true);
            case CPUI_RETURN:
                symbolicPin(o.in[0], true);
                // L'adresse de retour ne sert plus : elle ne doit pas se lire avec un texte voisin.
                memory_.unmark(static_cast<uint64_t>(value(sp_)) - word_, word_);
                return arrive(static_cast<uint64_t>(value(o.in[0])), false);
            default:
                execute(o);
                symbolicGuarded(i);
            }
            ++i;
        }
        pc_ = next;
    }

    void execute(const Operation& o)
    {
        symbolicExecute(o);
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
            {
                const auto to = static_cast<uint64_t>(value(o.in[1]));
                memory_.write(to, b, o.in[2].size);
                symbolicStore(to, o.in[2].size);
            }
            return;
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

    // Appels système de Linux x86-64 qui ne font que renseigner : l'environnement est celui d'un programme lancé
    // normalement, sans débogueur (voir ptrace dans les fonctions rendues). Les autres arrêtent l'essai.
    static constexpr uint64_t kPid = 4242;
    enum class ByteTest { Blank, Equal };
    void systemCall()
    {
        const auto number = static_cast<uint64_t>(value(named("RAX")));
        uint64_t r = 0;
        switch (number) {
        case 2:   // open
        case 257: // openat
            r = openFile(argument(number == 2 ? 0 : 1), argument(number == 2 ? 1 : 2));
            break;
        case 0:  // read
        case 17: // pread64
            r = readFile(argument(0), argument(1), argument(2), number == 17 ? std::optional<uint64_t>(argument(3)) : std::nullopt);
            break;
        case 3: // close
            if (!files_.erase(argument(0))) throw Stop{"syscall", pc_, "close"};
            r = 0;
            break;
        case 228: r = clock(argument(1), false); break;    // clock_gettime
        case 96: r = clock(argument(0), true); break;      // gettimeofday
        case 201: r = clock(0, false, argument(0)); break; // time
        case 101: // ptrace : PTRACE_TRACEME réussit
        case 157: // prctl
            r = 0;
            break;
        case 39:  // getpid
        case 186: // gettid
            r = kPid;
            break;
        case 110: r = kPid - 1; break; // getppid
        case 102: case 104: case 107: case 108: r = 1000; break; // getuid, getgid, geteuid, getegid
        default: throw Stop{"syscall", pc_, "syscall " + std::to_string(number)};
        }
        set(named("RAX"), r);
    }

    // Horloge simulée : 'to' reçoit un timespec (ou un timeval) ; 'seconds' reçoit le résultat de time().
    uint64_t clock(uint64_t to, bool micro, uint64_t seconds = 0, unsigned field = 0)
    {
        constexpr uint64_t kEpoch = 1'700'000'000; // date fixe : deux essais voient la même heure
        const uint64_t ns = steps_, s = kEpoch + ns / 1'000'000'000, part = micro ? ns % 1'000'000'000 / 1000 : ns % 1'000'000'000;
        if (!field) field = word_;
        if (to) {
            memory_.write(to, reinterpret_cast<const uint8_t*>(&s), field);
            memory_.write(to + field, reinterpret_cast<const uint8_t*>(&part), field);
            symbolicForget(to, 2 * field);
        }
        if (seconds) {
            memory_.write(seconds, reinterpret_cast<const uint8_t*>(&s), word_);
            symbolicForget(seconds, word_);
        }
        return to ? 0 : s; // clock_gettime, gettimeofday : 0 ; time : les secondes
    }

    // Fichiers que lit l'anti-débogage, tels que les voit un programme lancé sans débogueur. Les autres arrêtent l'essai.
    struct File {
        std::string data;
        size_t pos = 0;
    };
    std::map<uint64_t, File> files_; // descripteur → contenu
    uint64_t openFile(uint64_t pathAt, uint64_t flags)
    {
        std::string path;
        for (uint8_t c; path.size() < 4096 && (c = byteAt(pathAt + path.size()));) path.push_back(static_cast<char>(c));
        const std::string self = "/proc/" + std::to_string(kPid) + "/";
        std::string_view name = path;
        if (name.starts_with("/proc/self/")) name.remove_prefix(11);
        else if (name.starts_with("/proc/thread-self/")) name.remove_prefix(18);
        else if (name.starts_with(self)) name.remove_prefix(self.size());
        else name = {};
        if ((flags & 3) != 0 || name != "status") throw Stop{"syscall", pc_, "open " + path}; // 3 : O_ACCMODE
        const std::string pid = std::to_string(kPid);
        File f{"Name:\tprogramme\nUmask:\t0022\nState:\tR (running)\nTgid:\t" + pid + "\nNgid:\t0\nPid:\t" + pid + "\nPPid:\t" +
                   std::to_string(kPid - 1) + "\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n"
                   "FDSize:\t64\nThreads:\t1\nSeccomp:\t0\n",
               0};
        uint64_t fd = 3;
        while (files_.count(fd)) ++fd;
        files_[fd] = std::move(f);
        return fd;
    }
    bool isFile(uint64_t fd) const { return files_.count(fd) != 0; }
    uint64_t readFile(uint64_t fd, uint64_t to, uint64_t most, std::optional<uint64_t> at)
    {
        const auto it = files_.find(fd);
        if (it == files_.end()) throw Stop{"syscall", pc_, "read"};
        File& f = it->second;
        const size_t from = at ? static_cast<size_t>(std::min<uint64_t>(*at, f.data.size())) : f.pos;
        const size_t n = static_cast<size_t>(std::min<uint64_t>(most, f.data.size() - from));
        memory_.write(to, reinterpret_cast<const uint8_t*>(f.data.data() + from), n);
        symbolicForget(to, n);
        if (!at) f.pos = from + n;
        return n;
    }

    // Instructions que Ghidra nomme sans les décrire.
    void special(const Operation& o)
    {
        std::string name = o.in[0].offset < userOps_.size() ? userOps_[o.in[0].offset] : std::string();
        // Forme AVX d'une instruction SSE, sur 16 octets : même calcul.
        if (const auto suffix = name.find("_avx"); suffix != name.npos && name.starts_with('v')) name = name.substr(1, suffix - 1);
        auto starts = [&](const char* s) { return name.starts_with(s); };
        if (name == "LOCK" || name == "UNLOCK" || starts("XACQUIRE") || starts("XRELEASE") || starts("Prefetch") || name == "endbr64" || name == "pause") return;
        if (name == "syscall" && is64_ && !windows_) return systemCall();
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
        if (call && to != function_) {
            if (const Builtin* b = builtin(to)) return perform(*b);
            if (const auto r = redirects_.find(to); r != redirects_.end()) {
                if (r->second.resolver) r->second = {chosen(r->second.at), false};
                to = r->second.at;
            }
        }
        pc_ = to;
    }
    const Builtin* builtin(uint64_t at)
    {
        const auto [it, added] = builtins_.try_emplace(at, nullptr);
        if (added) {
            const QJsonObject a = askDebugger({{"need", "name"}, {"at", jsonNumber(at)}});
            it->second = builtinNamed(a.value("name").toString().toStdString());
            if (!it->second && a.contains("target")) redirects_[at] = {jsonUnsigned(a.value("target")), a.value("resolver").toBool()};
        }
        return it->second;
    }
    // Appelle le sélecteur d'une fonction IFUNC et rend la fonction qu'il choisit. L'état des registres est rendu tel
    // qu'avant : la fonction choisie reçoit les arguments de l'appel.
    uint64_t chosen(uint64_t resolver)
    {
        const auto registers = registers_;
#ifdef DOLLYDBG_SOLVER
        std::optional<std::unordered_map<uint64_t, Sym>> shadow;
        if (sym_) shadow = sym_->registers;
#endif
        const uint64_t back = pc_, sentinel = arena_ + 0x10;
        const uint64_t sp = ((static_cast<uint64_t>(value(sp_)) - 0x400) & ~uint64_t(15)) - word_;
        memory_.write(sp, reinterpret_cast<const uint8_t*>(&sentinel), word_, false);
        set(sp_, sp);
        pc_ = resolver;
        for (int steps = 0; pc_ != sentinel; ++steps) {
            if (steps > 200000) throw Stop{"unsupported", resolver, "IFUNC"};
            step();
        }
        const auto r = static_cast<uint64_t>(value(result_));
        registers_ = registers;
#ifdef DOLLYDBG_SOLVER
        if (shadow) sym_->registers = std::move(*shadow);
#endif
        pc_ = back;
        return r;
    }
    // Adresse d'un argument passé sur la pile, juste après l'appel (adresse de retour au sommet).
    uint64_t stackArgument(size_t i)
    {
        const auto sp = static_cast<uint64_t>(value(sp_));
        if (!is64_) return sp + 4 * (i + 1);
        return sp + 8 * (1 + (windows_ ? i : i - 6)); // Windows : 4 places réservées aux registres
    }
    bool inRegister(size_t i) const { return is64_ && i < (windows_ ? 4u : 6u); }
    uint64_t argument(size_t i)
    {
        if (inRegister(i)) return static_cast<uint64_t>(value(named(argumentRegister(i))));
        uint64_t v = 0;
        memory_.load(stackArgument(i), reinterpret_cast<uint8_t*>(&v), word_);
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
        symbolicCopy(to, from, size);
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
    // Classes de caractères du C (« C ») ; toupper et tolower rendent le caractère changé. Hors 0…255 : inchangé ou faux.
    static uint64_t characterClass(std::string_view n, int64_t v)
    {
        if (v < 0 || v > 255) return n == "toupper" || n == "tolower" ? static_cast<uint64_t>(v) : 0;
        const int c = static_cast<int>(v);
        const bool upper = c >= 'A' && c <= 'Z', lower = c >= 'a' && c <= 'z', digit = c >= '0' && c <= '9';
        const bool space = c == ' ' || (c >= '\t' && c <= '\r'), print = c >= 0x20 && c < 0x7f;
        if (n == "toupper") return static_cast<uint64_t>(lower ? c - 32 : c);
        if (n == "tolower") return static_cast<uint64_t>(upper ? c + 32 : c);
        bool r = false;
        if (n == "isalpha") r = upper || lower;
        else if (n == "isdigit") r = digit;
        else if (n == "isalnum") r = upper || lower || digit;
        else if (n == "isspace") r = space;
        else if (n == "isupper") r = upper;
        else if (n == "islower") r = lower;
        else if (n == "isxdigit") r = digit || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        else if (n == "isprint") r = print;
        else if (n == "ispunct") r = print && c != ' ' && !upper && !lower && !digit;
        return r ? 1 : 0;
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

    // Saisie au clavier pendant une résolution : la ligne tapée est l'entrée cherchée, suivie d'Entrée. Une seule ligne.
    struct Feed {
        uint64_t at = 0, pos = 0;
        bool done = false;   // ligne entièrement rendue : la suite est la fin du fichier
        bool window = false; // l'entrée est le texte d'un champ de fenêtre, pas une ligne tapée
    };
    static bool blank(uint8_t b) { return b == ' ' || (b >= '\t' && b <= '\r'); }
    // Saute les blancs en 'at' ; chaque octet examiné est une décision du chemin (blanc ou non).
    void skipBlanks(uint64_t& at)
    {
        for (;; ++at) {
            const bool b = blank(byteAt(at));
            symbolicByteIs(at, ByteTest::Blank, 0, b);
            if (!b) return;
        }
    }
    // L'octet en 'at' vaut-il 'c' ? Décision du chemin.
    bool byteMatches(uint64_t at, uint8_t c)
    {
        const bool same = byteAt(at) == c;
        symbolicByteIs(at, ByteTest::Equal, c, same);
        return same;
    }
    // Copie en 'to' les octets de la saisie jusqu'au premier qui arrête (fin, retour à la ligne, blanc pour un mot), au
    // plus 'most' ; rend le nombre copié. Chaque octet examiné devient une décision du chemin.
    uint64_t take(uint64_t to, uint64_t most, bool word)
    {
        Feed& f = *feed_;
        uint64_t from = f.at + f.pos;
        const uint64_t k = takeAt(from, to, most, word);
        f.pos = from - f.at;
        return k;
    }
    // Même chose depuis n'importe quel texte en mémoire (sscanf) ; 'from' avance.
    uint64_t takeAt(uint64_t& from, uint64_t to, uint64_t most, bool word)
    {
        if (word) skipBlanks(from);
        uint64_t k = 0;
        for (; k < most; ++k) {
            const uint8_t b = byteAt(from + k);
            const bool stop = !b || b == '\n' || (word && blank(b));
            symbolicFeed(from + k, stop, word, false);
            if (stop) break;
        }
        copy(to, from, k);
        from += k;
        return k;
    }
    static int digitOf(uint8_t c, int base)
    {
        const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'z' ? c - 'a' + 10 : c >= 'A' && c <= 'Z' ? c - 'A' + 10 : 99;
        return d < base ? d : -1;
    }
    // Nombre écrit en 'at' (blancs, signe, 0x pour la base 16 ou 0) ; 'at' avance après ses chiffres. Faux : aucun chiffre.
    // Converti comme strtol (signé) ou strtoul sur 'bits' : trop grand, il vaut le plus grand ou le plus petit possible.
    // 'value' est étendu à 64 bits selon le signe.
    bool number(uint64_t& at, int base, uint64_t& value, unsigned bits, bool isSigned)
    {
        skipBlanks(at);
        const uint64_t start = at;
        bool negative = false;
        const bool signed_ = byteAt(at) == '-' || byteAt(at) == '+';
        symbolicSign(at, signed_);
        if (signed_) negative = byteAt(at++) == '-';
        if ((base == 16 || base == 0) && byteAt(at) == '0' && (byteAt(at + 1) | 0x20) == 'x' && digitOf(byteAt(at + 2), 16) >= 0) at += 2, base = 16;
        else if (base == 0) base = byteAt(at) == '0' ? 8 : 10;
        const uint64_t first = at;
        uint64_t magnitude = 0;
        bool over = false;
        for (; at - first < 64; ++at) { // chaque caractère examiné, chiffre ou non, est une décision du chemin
            const int d = digitOf(byteAt(at), base);
            symbolicDigit(at, base, d >= 0);
            if (d < 0) break;
            const unsigned __int128 next = static_cast<unsigned __int128>(magnitude) * static_cast<unsigned>(base) + static_cast<unsigned>(d);
            over = over || next >> 64;
            magnitude = static_cast<uint64_t>(next);
        }
        if (at == first) {
            at = start;
            return false;
        }
        const uint64_t all = bits >= 64 ? ~uint64_t(0) : (uint64_t(1) << bits) - 1, top = uint64_t(1) << (bits - 1);
        auto widen = [&](uint64_t v) { return isSigned && (v & top) ? v | ~all : v & all; };
        if (isSigned) {
            if (negative) value = over || magnitude > top ? widen(top) : widen((~magnitude + 1) & all);
            else value = over || magnitude > top - 1 ? top - 1 : magnitude;
        } else {
            value = over || magnitude > all ? all : negative ? (~magnitude + 1) & all : magnitude;
        }
        symbolicNumber(start, first, at, base, bits, isSigned);
        return true;
    }
    // Lecture formatée (scanf, sscanf) : blancs, texte littéral, conversions %s %c %d %i %u %x %o (tailles hh h l ll z j t),
    // %* pour lire sans ranger. Rend le nombre de valeurs rangées ; -1 si le texte est fini avant la première.
    int64_t scan(uint64_t& from, const std::string& format, size_t first)
    {
        int64_t count = 0;
        size_t argumentIndex = first;
        for (size_t i = 0; i < format.size(); ++i) {
            const char c = format[i];
            if (blank(static_cast<uint8_t>(c))) {
                skipBlanks(from);
                continue;
            }
            if (c != '%' || (i + 1 < format.size() && format[i + 1] == '%')) {
                i += c == '%';
                if (c == '%') skipBlanks(from);
                if (!byteMatches(from, static_cast<uint8_t>(format[i]))) return count || byteAt(from) ? count : -1;
                ++from;
                continue;
            }
            ++i;
            const bool keep = i >= format.size() || format[i] != '*';
            if (!keep) ++i;
            uint64_t width = 0;
            for (; i < format.size() && format[i] >= '0' && format[i] <= '9'; ++i) width = width * 10 + static_cast<uint64_t>(format[i] - '0');
            size_t size = 4;
            if (format.compare(i, 2, "hh") == 0) size = 1, i += 2;
            else if (format.compare(i, 2, "ll") == 0) size = 8, i += 2;
            else if (i < format.size() && format[i] == 'h') size = 2, ++i;
            else if (i < format.size() && (format[i] == 'l' || format[i] == 'z' || format[i] == 't')) size = windows_ && format[i] == 'l' ? 4 : word_, ++i;
            else if (i < format.size() && (format[i] == 'j' || format[i] == 'q' || format[i] == 'L')) size = 8, ++i;
            if (i >= format.size()) break;
            const char kind = format[i];
            if (kind != 'c') skipBlanks(from);
            if (byteMatches(from, 0)) return count ? count : -1;
            const uint64_t to = keep ? argument(argumentIndex++) : 0;
            if (kind == 's') {
                const uint64_t scratch = arena_ + kBuffers + 0x3000; // %*s : lu, pas rangé
                const uint64_t k = takeAt(from, keep ? to : scratch, width ? width : 4096, true);
                if (!k) return count;
                const uint8_t zero = 0;
                memory_.write((keep ? to : scratch) + k, &zero, 1);
                symbolicForget((keep ? to : scratch) + k, 1);
            } else if (kind == 'c') {
                const uint64_t k = width ? width : 1;
                if (keep) copy(to, from, k);
                from += k;
            } else if (kind == 'd' || kind == 'i' || kind == 'u' || kind == 'x' || kind == 'X' || kind == 'o') {
                uint64_t value = 0;
                const int base = kind == 'x' || kind == 'X' ? 16 : kind == 'o' ? 8 : kind == 'i' ? 0 : 10;
                // La bibliothèque C convertit par strtol ou strtoul (long), strtoll pour « ll » : puis la valeur est tronquée.
                const unsigned bits = size == 8 || (is64_ && !windows_) ? 64 : 32;
                if (!number(from, base, value, bits, kind == 'd' || kind == 'i')) return count;
                if (keep) {
                    memory_.write(to, reinterpret_cast<const uint8_t*>(&value), size);
                    symbolicStoreNumber(to, size);
                }
            } else {
                throw Stop{"unsupported", pc_, "scanf %" + std::string(1, kind)};
            }
            count += keep;
        }
        return count;
    }
    std::string formatAt(uint64_t at)
    {
        std::string format;
        for (; format.size() < 256; ++at) {
            const uint8_t c = byteAt(at);
            if (!c) break;
            format += static_cast<char>(c);
        }
        return format;
    }
    // Champ de fenêtre pendant une résolution : son texte est l'entrée cherchée. QLineEdit::text rend un QString vide,
    // la conversion qui suit (toStdString) donne un std::string qui pointe sur l'entrée, de longueur jusqu'au premier zéro.
    uint64_t widget(std::string_view n)
    {
        if (!feed_ || !feed_->window) throw Stop{"unsupported", pc_, std::string(n)};
        if (n == "QLabel::setText") return 0; // jugé par watchOutput
        const uint64_t out = argument(0);     // objet rendu (adresse donnée par l'appelant)
        if (n.starts_with("QString::from")) {
            // QString qui désigne le texte d'origine, sans le convertir : seule compte son identité (message de réussite
            // ou d'échec). QByteArrayView (taille, données) ou ancien (données, taille) : le pointeur désigne de la mémoire.
            const uint64_t a = argument(1), b = argument(2);
            auto mapped = [&](uint64_t v) {
                uint8_t x = 0;
                return v >= 0x10000 && memory_.read(v, &x, 1) == 1;
            };
            const size_t which = mapped(b) || !mapped(a) ? 2 : 1;
            const uint64_t data = which == 2 ? b : a;
            uint64_t size = which == 2 ? a : b;
            if (static_cast<int64_t>(size) < 0) size = length(data, 1);
            std::vector<uint8_t> object(3 * word_, 0);
            std::memcpy(object.data() + word_, &data, word_);
            std::memcpy(object.data() + 2 * word_, &size, word_);
            memory_.write(out, object.data(), object.size());
            symbolicForget(out, object.size());
            symbolicMove(which, out + word_);
            return out;
        }
        if (n == "QLineEdit::text") {
            const std::vector<uint8_t> empty(3 * word_, 0); // d, ptr, size : rien à libérer
            memory_.write(out, empty.data(), empty.size());
            symbolicForget(out, empty.size());
            return out;
        }
        // std::string de libstdc++ : pointeur, longueur, tampon local de 16 octets.
        const uint64_t text = feed_->at, size = length(text, 1);
        std::vector<uint8_t> object(2 * word_ + 16, 0);
        std::memcpy(object.data(), &text, word_);
        std::memcpy(object.data() + word_, &size, word_);
        memory_.write(out, object.data(), object.size());
        symbolicForget(out, object.size());
        symbolicLength(out + word_, text);
        return out;
    }
    uint64_t typed(std::string_view n)
    {
        if (!feed_) throw Stop{"syscall", pc_, std::string(n)}; // hors résolution : rien à lire
        Feed& f = *feed_;
        constexpr uint64_t kEnd = 0xffffffff; // EOF (int)
        auto put = [&](uint64_t at, uint8_t c) {
            memory_.write(at, &c, 1);
            symbolicForget(at, 1);
        };
        if (n == "getchar" || n == "fgetc" || n == "getc" || n == "IO_getc") {
            if (f.done) return kEnd;
            const uint8_t b = byteAt(f.at + f.pos);
            const bool stop = !b || b == '\n';
            symbolicFeed(f.at + f.pos, stop, false, !stop);
            if (stop) {
                f.done = true;
                return '\n';
            }
            ++f.pos;
            return b;
        }
        if (n == "scanf" || n == "isoc99_scanf" || n == "isoc23_scanf") {
            if (f.done) return kEnd;
            uint64_t from = f.at + f.pos;
            const int64_t count = scan(from, formatAt(argument(0)), 1);
            f.pos = from - f.at;
            if (!byteAt(from)) f.done = true;
            return static_cast<uint64_t>(count) & kEnd;
        }
        uint64_t to = 0, most = 0;
        if (n == "fgets") {
            to = argument(0);
            const uint64_t size = argument(1) & 0xffffffff;
            if (!size || size > (1u << 20)) return 0;
            most = size - 1;
        } else if (n == "gets") {
            to = argument(0);
            most = 4096;
        } else { // read
            if (argument(0) != 0) throw Stop{"syscall", pc_, "read"};
            to = argument(1);
            most = std::min<uint64_t>(argument(2), 1u << 20);
        }
        if (f.done) return 0; // fgets : NULL ; read : 0 octet
        uint64_t k = take(to, most, false);
        if (k < most) { // la ligne s'arrête ici : Entrée
            f.done = true;
            if (n != "gets") put(to + k++, '\n');
        }
        if (n != "read") put(to + k, 0);
        return n == "read" ? k : to;
    }

    void perform(const Builtin& b)
    {
        const std::string_view n = b.name;
        uint64_t r = 0;
        watchOutput(n);
        if (n == "read" && isFile(argument(0)))
            r = readFile(argument(0), argument(1), argument(2), std::nullopt);
        else if (n == "fgets" || n == "gets" || n == "read" || n == "scanf" || n == "isoc99_scanf" || n == "isoc23_scanf" || n == "getchar" || n == "fgetc" || n == "getc" ||
            n == "IO_getc")
            r = typed(n);
        else if (n == "QLineEdit::text" || n == "QString::toStdString" || n == "QLabel::setText" || n == "QString::fromUtf8" ||
                 n == "QString::fromLatin1" || n == "QString::fromLocal8Bit")
            r = widget(n);
        else if (n == "basic_string::_M_dispose") {} // le texte de l'entrée n'est pas à libérer
        else if (n == "sscanf" || n == "isoc99_sscanf" || n == "isoc23_sscanf") {
            uint64_t from = argument(0);
            r = static_cast<uint64_t>(scan(from, formatAt(argument(1)), 2)) & 0xffffffff;
        } else if (n.starts_with("ato") || n.find("strto") != n.npos) {
            const bool ascii = n.starts_with("ato");
            uint64_t at = argument(0), value = 0;
            const int base = ascii ? 10 : static_cast<int>(argument(2) & 0xffffffff);
            if (base != 0 && (base < 2 || base > 36)) throw Stop{"unsupported", pc_, std::string(n)};
            const bool longLong = n.ends_with("ll") || n.ends_with("ull") || n == "atoll";
            const unsigned bits = longLong || (is64_ && !windows_) ? 64 : 32;
            if (!number(at, base, value, bits, !n.ends_with("ul") && !n.ends_with("ull"))) at = argument(0);
            if (!ascii && argument(1)) memory_.write(argument(1), reinterpret_cast<const uint8_t*>(&at), word_);
            const bool narrow = n == "atoi" || bits == 32; // atoi : (int) strtol
            r = narrow ? static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(value))) : value;
            symbolicNumberResult(narrow);
        }
        else if (n == "exit") throw Stop{"exit", pc_, {}};
        else if (n == "ptrace" || n == "getenv" || n == "secure_getenv" || n == "prctl" || n == "IsDebuggerPresent") r = 0;
        else if (n == "clock_gettime" || n == "clock_gettime64") r = clock(argument(1), false, 0, n == "clock_gettime64" ? 8 : 0);
        else if (n == "gettimeofday") r = clock(argument(0), true);
        else if (n == "time") r = clock(0, false, argument(0));
        else if (n == "getpid") r = kPid;
        else if (n == "getppid") r = kPid - 1;
        else if (n == "CheckRemoteDebuggerPresent") {
            const uint32_t no = 0;
            if (argument(1)) memory_.write(argument(1), reinterpret_cast<const uint8_t*>(&no), 4);
            r = 1;
        }
        else if (n == "write") r = argument(2);
        else if (n == "strcspn" || n == "strspn" || n == "strpbrk") {
            // strcspn : longueur du début sans aucun de ces caractères ; strspn : fait seulement d'eux ; strpbrk : place
            // du premier d'entre eux, ou 0.
            const uint64_t at = argument(0), set = argument(1);
            const uint64_t size = length(set, 1);
            const bool inside = n == "strspn";
            for (r = 0;; ++r) {
                const uint8_t c = byteAt(at + r);
                if (!c || (find(set, c, size, false) != 0) != inside) break;
                if (r > (1u << 20)) throw Stop{"limit", at, {}};
            }
            if (n == "strpbrk") r = byteAt(at + r) ? at + r : 0;
        } else if (n == "malloc" || n == "operator new") r = allocate(argument(0));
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
            symbolicForget(r, v.size());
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
            symbolicForget(r, v.size());
            symbolicCopy(r, argument(1), std::min<uint64_t>(size, static_cast<uint64_t>(std::find(v.begin(), v.end(), 0) - v.begin()) + 1));
        } else if (n == "strcmp") r = static_cast<uint64_t>(compare(argument(0), argument(1), ~uint64_t(0), true));
        else if (n == "strncmp") r = static_cast<uint64_t>(compare(argument(0), argument(1), argument(2), true));
        else if (n == "memcmp") r = static_cast<uint64_t>(compare(argument(0), argument(1), argument(2), false));
        else if (n == "strchr") r = find(argument(0), static_cast<uint8_t>(argument(1)), ~uint64_t(0), true);
        else if (n == "memchr") r = find(argument(0), static_cast<uint8_t>(argument(1)), argument(2), false);
        else if (n == "strrchr") {
            const uint64_t at = argument(0), size = length(at, 1);
            const auto c = static_cast<uint8_t>(argument(1));
            r = 0;
            for (uint64_t i = 0; i <= size; ++i)
                if (byteAt(at + i) == c) r = at + i;
        } else if (n == "strstr") {
            const uint64_t h = argument(0), needle = argument(1), hs = length(h, 1), ns = length(needle, 1);
            r = 0;
            for (uint64_t k = 0; k + ns <= hs && !r; ++k)
                if (!compare(h + k, needle, ns, false)) r = h + k;
        } else if (n.starts_with("is") || n == "toupper" || n == "tolower") {
            r = characterClass(n, static_cast<int64_t>(static_cast<int32_t>(argument(0))));
        }
        // Le reste (affichage, verrous, libération) est sans effet ici.
        symbolicCall(n);
        set(result_, r);
        const auto sp = static_cast<uint64_t>(value(sp_));
        uint64_t back = 0;
        memory_.load(sp, reinterpret_cast<uint8_t*>(&back), word_);
        set(sp_, sp + word_ + (is64_ || !windows_ ? 0 : static_cast<uint64_t>(b.popped)));
        pc_ = back;
    }

#ifdef DOLLYDBG_SOLVER
    // ---------------------------------------------------------------- résolution
    // Chaque octet qui dépend de l'entrée porte une expression de Z3 : l'octet 'index' de 'pool[whole]'. Les sauts qui en
    // dépendent forment le chemin suivi ; Z3 cherche une entrée qui en retourne un, puis le programme est rejoué avec elle.
    struct Sym {
        uint32_t whole;
        uint16_t index;
    };
    struct Branch {
        z3::expr condition;  // vraie sur le chemin suivi
        uint64_t at;
        uint32_t occurrence; // passages précédents par ce saut, sur ce chemin
        bool flippable, taken;
        bool jump = false;   // vrai saut du code (pas une décision du modèle d'une fonction rendue, comme scanf)
    };
    struct Symbolic {
        explicit Symbolic(z3::context& context) : c(context) {}
        z3::context& c;
        std::vector<z3::expr> pool;
        std::unordered_map<uint64_t, Sym> registers, temporaries, memory;
        std::vector<Branch> path;
        std::unordered_map<uint64_t, uint32_t> seen;
        std::optional<z3::expr> pending; // valeur de la prochaine écriture
        std::optional<z3::expr> number;  // dernier nombre lu (atoi, strtol, scanf) en fonction de l'entrée
        std::optional<z3::expr> hope;    // le message de réussite aurait été affiché si cette condition était vraie
        size_t hopeAt = 0;               // décisions du chemin qui la précèdent
        std::vector<std::pair<size_t, std::pair<Place, z3::expr>>> guarded; // opérations d'un cmov exécutées : leur valeur
        std::map<std::pair<uint64_t, uint64_t>, z3::expr> tables; // mémoire du programme lue à une adresse inconnue
        size_t lost = 0; // calculs que Z3 ne suit pas : leur résultat est pris tel quel
        bool none() const { return registers.empty() && temporaries.empty() && memory.empty(); }
    };

    uint64_t masked(uint64_t a) const { return is64_ ? a : a & 0xffffffff; }
    std::unordered_map<uint64_t, Sym>* shadowOf(const Place& p) const
    {
        switch (p.kind) {
        case Place::Register: return &sym_->registers;
        case Place::Temporary: return &sym_->temporaries;
        case Place::Ram: return &sym_->memory;
        default: return nullptr;
        }
    }
    uint64_t key(const Place& p, uint64_t a) const { return p.kind == Place::Ram ? masked(a) : a; }
    static z3::expr fit(const z3::expr& e, unsigned bits)
    {
        const unsigned n = e.get_sort().bv_size();
        return n == bits ? e : n < bits ? z3::zext(e, bits - n) : e.extract(bits - 1, 0);
    }
    z3::expr constantOf(const uint8_t* b, size_t n) const
    {
        z3::expr out(sym_->c);
        for (size_t at = 0; at < n; at += 8) {
            const size_t m = std::min<size_t>(8, n - at);
            uint64_t v = 0;
            std::memcpy(&v, b + at, m);
            const z3::expr piece = sym_->c.bv_val(v, static_cast<unsigned>(m * 8));
            out = at ? z3::concat(piece, out) : piece;
        }
        return out;
    }
    z3::expr concrete(const Place& p)
    {
        if (p.size > 64) throw Stop{"unsupported", pc_, "AVX-512"};
        uint8_t raw[64] = {};
        bytes(p, raw);
        return constantOf(raw, p.size);
    }
    // Valeur de 'p' en fonction de l'entrée ; rien si elle n'en dépend pas.
    std::optional<z3::expr> symbolic(const Place& p)
    {
        auto* map = shadowOf(p);
        if (!map || map->empty() || !p.size || p.size > 64) return std::nullopt;
        std::array<const Sym*, 64> found{};
        bool any = false;
        for (uint32_t j = 0; j < p.size; ++j)
            if (const auto it = map->find(key(p, p.offset + j)); it != map->end()) {
                found[j] = &it->second;
                any = true;
            }
        if (!any) return std::nullopt;
        if (const Sym* f = found[0]; f && !f->index && sym_->pool[f->whole].get_sort().bv_size() == p.size * 8) {
            bool whole = true;
            for (uint32_t j = 1; j < p.size && whole; ++j) whole = found[j] && found[j]->whole == f->whole && found[j]->index == j;
            if (whole) return sym_->pool[f->whole];
        }
        uint8_t raw[64] = {};
        try {
            bytes(p, raw);
        } catch (const Stop&) {
        }
        z3::expr out(sym_->c);
        for (uint32_t j = 0; j < p.size;) {
            uint32_t k = j;
            z3::expr piece(sym_->c);
            if (found[j]) {
                while (k + 1 < p.size && found[k + 1] && found[k + 1]->whole == found[j]->whole && found[k + 1]->index == found[k]->index + 1) ++k;
                piece = sym_->pool[found[j]->whole].extract((found[k]->index + 1u) * 8 - 1, found[j]->index * 8u);
            } else {
                while (k + 1 < p.size && !found[k + 1]) ++k;
                piece = constantOf(raw + j, k - j + 1);
            }
            out = j ? z3::concat(piece, out) : piece;
            j = k + 1;
        }
        return out;
    }
    void remember(const Place& p, std::optional<z3::expr> e)
    {
        auto* map = shadowOf(p);
        if (!map) return;
        if (e && p.size <= 64) {
            const z3::expr v = fit(*e, p.size * 8).simplify();
            if (!v.is_numeral()) {
                const auto id = static_cast<uint32_t>(sym_->pool.size());
                sym_->pool.push_back(v);
                for (uint32_t j = 0; j < p.size; ++j) (*map)[key(p, p.offset + j)] = {id, static_cast<uint16_t>(j)};
                return;
            }
        }
        if (!map->empty())
            for (uint32_t j = 0; j < p.size; ++j) map->erase(key(p, p.offset + j));
    }
    void record(const z3::expr& condition, bool flippable, bool taken, bool jump = false)
    {
        const z3::expr s = condition.simplify();
        if (s.is_true()) return;
        sym_->path.push_back({s, pc_, flippable ? sym_->seen[pc_]++ : 0, flippable, taken, jump});
    }

    // Crochets de l'exécution.
    void symbolicStep()
    {
        if (!sym_) return;
        sym_->temporaries.clear();
        sym_->guarded.clear();
        sym_->pending.reset();
    }
    void symbolicWrite(const Place& p)
    {
        if (sym_) remember(p, std::exchange(sym_->pending, std::nullopt));
    }
    void symbolicStore(uint64_t at, uint32_t size)
    {
        if (sym_) remember(Place{Place::Ram, size, at}, std::exchange(sym_->pending, std::nullopt));
    }
    void symbolicBranch(const Place& condition, bool taken)
    {
        if (!sym_ || sym_->none()) return;
        if (const auto e = symbolic(condition)) record(taken ? e->extract(0, 0) == 1 : e->extract(0, 0) == 0, true, taken, true);
    }
    // Saut interne qui ne fait que sauter la fin d'une instruction (cmov) : ce n'est pas un choix de chemin, mais de valeur.
    // Les copies sautées deviennent « si la condition, l'ancienne valeur, sinon la nouvelle », sans rien ajouter au chemin :
    // sinon la même décision serait posée deux fois, et retourner l'une sans l'autre serait impossible.
    bool symbolicGuard(const Decoded& d, size_t i, bool taken)
    {
        if (!sym_ || sym_->none()) return false;
        const Operation& o = d.operations[i];
        const auto condition = symbolic(o.in[1]);
        if (!condition) return false;
        size_t end = 0;
        if (o.in[0].kind == Place::Constant) {
            const auto offset = static_cast<int64_t>(extended(o.in[0].offset, o.in[0].size));
            if (offset <= 1) return false;
            end = i + static_cast<size_t>(offset);
        } else if (o.in[0].kind == Place::Ram && o.in[0].offset == pc_ + d.length) {
            end = d.operations.size();
        } else {
            return false;
        }
        if (end > d.operations.size() || end - i - 1 > 4) return false;
        auto storage = [](const Place& p) { return p.kind == Place::Register || p.kind == Place::Temporary; };
        for (size_t k = i + 1; k < end; ++k) {
            const Operation& c = d.operations[k];
            if ((c.code != CPUI_COPY && c.code != CPUI_INT_ZEXT) || !storage(c.out) || c.out.size > 16 || (!storage(c.in[0]) && c.in[0].kind != Place::Constant))
                return false;
            for (size_t m = i + 1; m < k; ++m) // une copie qui lit ce qu'une autre vient d'écrire : pas ici
                if (d.operations[m].out.kind == c.in[0].kind && d.operations[m].out.offset < c.in[0].offset + c.in[0].size && c.in[0].offset < d.operations[m].out.offset + d.operations[m].out.size)
                    return false;
        }
        try {
            const z3::expr skip = condition->extract(0, 0) == 1;
            for (size_t k = i + 1; k < end; ++k) {
                const Operation& c = d.operations[k];
                const auto before = symbolic(c.out), from = symbolic(c.in[0]);
                const z3::expr old = before ? *before : concrete(c.out), fresh = fit(from ? *from : concrete(c.in[0]), c.out.size * 8);
                const z3::expr value = z3::ite(skip, old, fresh);
                if (taken) remember(c.out, value); // sautée : la valeur reste, mais dépend de la condition
                else sym_->guarded.push_back({k, {c.out, value}});
            }
        } catch (const z3::exception&) {
            return false;
        }
        return true;
    }
    void symbolicGuarded(size_t i)
    {
        if (!sym_) return;
        for (const auto& [k, write] : sym_->guarded)
            if (k == i) remember(write.first, write.second);
    }
    // Adresse qui dépend de l'entrée : elle garde sa valeur, et le chemin s'en souvient. Une destination de saut peut être
    // retournée comme un saut conditionnel (machine virtuelle qui choisit son instruction d'après l'entrée).
    void symbolicPin(const Place& p, bool flippable = false)
    {
        if (!sym_ || sym_->none()) return;
        if (const auto e = symbolic(p)) record(*e == concrete(p), flippable, true);
    }
    void symbolicExecute(const Operation& o)
    {
        if (!sym_) return;
        sym_->pending.reset();
        if (sym_->none()) return;
        try {
            if (o.code == CPUI_LOAD) {
                sym_->pending = load(o);
                return;
            }
            if (o.code == CPUI_STORE) {
                symbolicPin(o.in[1]);
                sym_->pending = symbolic(o.in[2]);
                return;
            }
            std::array<std::optional<z3::expr>, 2> in;
            bool any = false;
            for (size_t i = 0; i < o.in.size(); ++i) {
                auto s = symbolic(o.in[i]);
                if (!s) continue;
                any = true;
                if (o.code != CPUI_CALLOTHER && i < in.size()) in[i] = std::move(s);
            }
            if (!any) return;
            if (o.code != CPUI_CALLOTHER && o.out.kind != Place::None && o.out.size <= 64) sym_->pending = combine(o, in);
            if (!sym_->pending) ++sym_->lost;
        } catch (const z3::exception&) {
            sym_->pending.reset();
            ++sym_->lost;
        }
    }
    std::optional<z3::expr> combine(const Operation& o, const std::array<std::optional<z3::expr>, 2>& in)
    {
        z3::context& c = sym_->c;
        const unsigned bits = o.out.size * 8;
        auto x = [&] { return in[0] ? *in[0] : concrete(o.in[0]); };
        auto y = [&] { return in[1] ? *in[1] : concrete(o.in[1]); };
        auto flag = [&](const z3::expr& b) { return z3::ite(b, c.bv_val(1, bits), c.bv_val(0, bits)); };
        auto sign = [](const z3::expr& e) { const unsigned n = e.get_sort().bv_size(); return e.extract(n - 1, n - 1); };
        // Décalage de la largeur de la valeur décalée ; au-delà de sa largeur, tout part.
        auto amount = [&](const z3::expr& v, unsigned n) {
            const unsigned m = v.get_sort().bv_size();
            if (m == n) return v;
            if (m < n) return z3::zext(v, n - m);
            return z3::ite(z3::uge(v, c.bv_val(n, m)), c.bv_val(n, n), v.extract(n - 1, 0));
        };
        switch (o.code) {
        case CPUI_COPY:
        case CPUI_INT_ZEXT: return fit(x(), bits);
        case CPUI_INT_SEXT: {
            const z3::expr a = x();
            const unsigned n = a.get_sort().bv_size();
            return n < bits ? z3::sext(a, bits - n) : fit(a, bits);
        }
        case CPUI_INT_ADD: return x() + y();
        case CPUI_INT_SUB: return x() - y();
        case CPUI_INT_MULT: return x() * y();
        case CPUI_INT_DIV: return z3::udiv(x(), y());
        case CPUI_INT_SDIV: return x() / y();
        case CPUI_INT_REM: return z3::urem(x(), y());
        case CPUI_INT_SREM: return z3::srem(x(), y());
        case CPUI_INT_AND:
        case CPUI_BOOL_AND: return x() & y();
        case CPUI_INT_OR:
        case CPUI_BOOL_OR: return x() | y();
        case CPUI_INT_XOR:
        case CPUI_BOOL_XOR: return x() ^ y();
        case CPUI_INT_NEGATE: return ~x();
        case CPUI_INT_2COMP: return -x();
        case CPUI_BOOL_NEGATE: return flag(x() == 0);
        case CPUI_INT_EQUAL: return flag(x() == y());
        case CPUI_INT_NOTEQUAL: return flag(x() != y());
        case CPUI_INT_LESS: return flag(z3::ult(x(), y()));
        case CPUI_INT_LESSEQUAL: return flag(z3::ule(x(), y()));
        case CPUI_INT_SLESS: return flag(x() < y());
        case CPUI_INT_SLESSEQUAL: return flag(x() <= y());
        case CPUI_INT_CARRY: {
            const z3::expr a = x();
            return flag(z3::ult(a + y(), a));
        }
        case CPUI_INT_SCARRY: {
            const z3::expr a = x(), b = y(), r = a + b;
            return flag(sign(a) == sign(b) && sign(r) != sign(a));
        }
        case CPUI_INT_SBORROW: {
            const z3::expr a = x(), b = y(), r = a - b;
            return flag(sign(a) != sign(b) && sign(r) != sign(a));
        }
        case CPUI_INT_LEFT: {
            const z3::expr a = x();
            return z3::shl(a, amount(y(), a.get_sort().bv_size()));
        }
        case CPUI_INT_RIGHT: {
            const z3::expr a = x();
            return z3::lshr(a, amount(y(), a.get_sort().bv_size()));
        }
        case CPUI_INT_SRIGHT: {
            const z3::expr a = x();
            return z3::ashr(a, amount(y(), a.get_sort().bv_size()));
        }
        case CPUI_PIECE: return z3::concat(x(), y());
        case CPUI_SUBPIECE: {
            const z3::expr a = x();
            const unsigned n = a.get_sort().bv_size(), lo = static_cast<unsigned>(o.in[1].offset) * 8;
            if (lo >= n) return c.bv_val(0, bits);
            return fit(a.extract(std::min(n, lo + bits) - 1, lo), bits);
        }
        case CPUI_POPCOUNT: {
            const z3::expr a = x();
            z3::expr total = c.bv_val(0, bits);
            for (unsigned i = 0; i < a.get_sort().bv_size(); ++i) total = total + fit(a.extract(i, i), bits);
            return total;
        }
        default: return std::nullopt;
        }
    }
    std::optional<z3::expr> load(const Operation& o)
    {
        const auto address = symbolic(o.in[1]);
        const uint64_t at = masked(static_cast<uint64_t>(value(o.in[1])));
        if (!address) return symbolic(Place{Place::Ram, o.out.size, at});
        return table(*address, at, o.out.size);
    }
    // Lecture à une adresse qui dépend de l'entrée : une table (substitution, alphabet, code d'une machine virtuelle), que
    // Z3 lit d'après les octets qui entourent l'adresse.
    std::optional<z3::expr> table(const z3::expr& address, uint64_t at, uint32_t size)
    {
        constexpr uint64_t kReach = 1024;
        z3::context& c = sym_->c;
        const unsigned bits = address.get_sort().bv_size();
        if (auto chosen = byChoice(address, size)) return chosen;
        auto readable = [&](uint64_t a) {
            uint8_t b = 0;
            return memory_.read(a, &b, 1) == 1;
        };
        const uint64_t floor = at > kReach ? at - kReach : 0, ceiling = at + kReach;
        uint64_t lo = at, hi = at;
        while (lo > floor && readable(lo - 1)) lo = std::max(floor, (lo - 1) / kPage * kPage);
        while (hi < ceiling && readable(hi)) hi = std::min(ceiling, (hi / kPage + 1) * kPage);
        if (hi < at + size || size > 64) {
            ++sym_->lost;
            return symbolic(Place{Place::Ram, size, at});
        }
        // Une table que le programme n'a pas touchée sert d'un essai à l'autre.
        bool clean = true;
        for (uint64_t page = lo / kPage; page <= (hi - 1) / kPage && clean; ++page) clean = !memory_.copies().count(page);
        for (uint64_t a = lo; a < hi && clean; ++a) clean = !sym_->memory.count(a);
        const auto range = std::make_pair(lo, hi);
        auto cached = clean ? sym_->tables.find(range) : sym_->tables.end();
        z3::expr array(c);
        if (cached != sym_->tables.end()) {
            array = cached->second;
        } else {
            std::vector<uint8_t> raw(hi - lo);
            memory_.read(lo, raw.data(), raw.size());
            array = z3::const_array(c.bv_sort(bits), c.bv_val(0, 8));
            for (uint64_t a = lo; a < hi; ++a) {
                const auto s = sym_->memory.find(a);
                const z3::expr v = s != sym_->memory.end() ? sym_->pool[s->second.whole].extract(s->second.index * 8u + 7, s->second.index * 8u) : c.bv_val(raw[a - lo], 8);
                array = z3::store(array, c.bv_val(a, bits), v);
            }
            if (clean) sym_->tables.insert_or_assign(range, array);
        }
        record(z3::uge(address, c.bv_val(lo, bits)) && z3::ule(address, c.bv_val(hi - size, bits)), false, true);
        z3::expr out(c);
        for (uint32_t j = 0; j < size; ++j) {
            const z3::expr b = z3::select(array, address + c.bv_val(j, bits));
            out = j ? z3::concat(b, out) : b;
        }
        return out;
    }
    // Octets de l'entrée dont dépend 'e'.
    std::vector<z3::expr> inputsOf(const z3::expr& e)
    {
        std::vector<z3::expr> out, stack{e};
        std::set<unsigned> seen;
        while (!stack.empty() && seen.size() < 100000) {
            const z3::expr x = stack.back();
            stack.pop_back();
            if (!seen.insert(x.id()).second || !x.is_app()) continue;
            if (x.is_const() && x.decl().decl_kind() == Z3_OP_UNINTERPRETED) {
                out.push_back(x);
                continue;
            }
            for (unsigned i = 0; i < x.num_args(); ++i) stack.push_back(x.arg(i));
        }
        return out;
    }
    // Adresse qui ne dépend que d'un octet de l'entrée : ses 256 valeurs, lues une à une. Z3 choisit bien mieux parmi elles
    // que dans un tableau de toute la mémoire voisine.
    std::optional<z3::expr> byChoice(const z3::expr& address, uint32_t size)
    {
        const auto inputs = inputsOf(address);
        if (inputs.size() != 1 || inputs[0].get_sort().bv_size() != 8) return std::nullopt;
        z3::context& c = sym_->c;
        const z3::expr& v = inputs[0];
        std::optional<z3::expr> out;
        z3::expr allowed = c.bool_val(false);
        for (unsigned k = 0; k < 256; ++k) {
            z3::expr_vector from(c), to(c);
            from.push_back(v);
            to.push_back(c.bv_val(k, 8));
            const z3::expr a = z3::expr(address).substitute(from, to).simplify();
            uint64_t where = 0;
            if (!a.is_numeral_u64(where)) return std::nullopt;
            where = masked(where);
            uint8_t raw[64] = {};
            if (memory_.read(where, raw, size) != size) continue; // ce choix mènerait hors de la mémoire
            z3::expr value(c);
            for (uint32_t j = 0; j < size; ++j) {
                const auto s = sym_->memory.find(masked(where + j));
                const z3::expr b = s != sym_->memory.end() ? sym_->pool[s->second.whole].extract(s->second.index * 8u + 7, s->second.index * 8u) : c.bv_val(raw[j], 8);
                value = j ? z3::concat(b, value) : b;
            }
            out = out ? z3::ite(v == static_cast<int>(k), value, *out) : value;
            allowed = allowed || v == static_cast<int>(k);
        }
        if (!out) return std::nullopt;
        record(allowed, false, true);
        return out->simplify();
    }
    void symbolicForget(uint64_t at, uint64_t size)
    {
        if (!sym_ || sym_->memory.empty()) return;
        auto& m = sym_->memory;
        if (size > m.size()) std::erase_if(m, [&](const auto& e) { return e.first - masked(at) < size; });
        else
            for (uint64_t i = 0; i < size; ++i) m.erase(masked(at + i));
    }
    void symbolicCopy(uint64_t to, uint64_t from, uint64_t size)
    {
        if (!sym_ || sym_->memory.empty()) return;
        auto& m = sym_->memory;
        std::vector<std::pair<uint64_t, Sym>> moved;
        for (uint64_t i = 0; i < size; ++i)
            if (const auto it = m.find(masked(from + i)); it != m.end()) moved.emplace_back(masked(to + i), it->second);
        symbolicForget(to, size);
        for (const auto& [a, s] : moved) m[a] = s;
    }
    // Octet de la saisie examiné : fin de la ligne (ou du mot) ou non. 'value' : il est aussi le résultat (getchar).
    void symbolicFeed(uint64_t at, bool stop, bool word, bool value)
    {
        if (!sym_) return;
        const auto it = sym_->memory.find(masked(at));
        if (it == sym_->memory.end()) return;
        try {
            const z3::expr b = sym_->pool[it->second.whole].extract(it->second.index * 8u + 7, it->second.index * 8u);
            z3::expr end = b == 0 || b == '\n';
            if (word) end = end || b == ' ' || (z3::uge(b, '\t') && z3::ule(b, '\r'));
            record(stop ? end : !end, true, stop);
            if (value) sym_->pending = z3::zext(b, result_.size * 8 - 8);
        } catch (const z3::exception&) {
            ++sym_->lost;
        }
    }
    // Valeur du dernier nombre lu, en fonction des caractères de l'entrée : signe éventuel en 'start', chiffres de 'first'
    // à 'end'. Le chemin a fixé quels caractères sont des chiffres (symbolicDigit, symbolicSign) : seuls ceux-là comptent.
    void symbolicNumber(uint64_t start, uint64_t first, uint64_t end, int base, unsigned bits, bool isSigned)
    {
        if (!sym_) return;
        sym_->number.reset();
        if (sym_->memory.empty()) return;
        z3::context& c = sym_->c;
        auto at = [&](uint64_t a) -> std::optional<z3::expr> {
            const auto it = sym_->memory.find(masked(a));
            if (it == sym_->memory.end()) return std::nullopt;
            return sym_->pool[it->second.whole].extract(it->second.index * 8u + 7, it->second.index * 8u);
        };
        try {
            // Le chemin a fixé le nombre de chiffres : le plus grand nombre qu'ils peuvent écrire dit la largeur utile du
            // calcul (64 bits, ou 128 au-delà de 19 chiffres décimaux) et si le dépassement de 'bits' est possible. Sans
            // dépassement possible, pas de test : l'équation reste petite (vieux Z3 compris).
            const uint64_t count = std::min<uint64_t>(end - first, 38);
            unsigned __int128 largest = 1;
            bool huge = false;
            for (uint64_t k = 0; k < count && !huge; ++k) {
                largest *= static_cast<unsigned>(base);
                huge = largest >> 120;
            }
            const unsigned kWide = !huge && !(largest >> 64) ? 64 : 128;
            const uint64_t all64 = bits >= 64 ? ~uint64_t(0) : (uint64_t(1) << bits) - 1;
            const bool overflows = huge || largest - 1 > all64 / (isSigned ? 2 : 1);
            bool any = false;
            z3::expr v = c.bv_val(0, kWide);
            for (uint64_t k = first; k < first + count; ++k) {
                const auto s = at(k);
                any = any || s.has_value();
                const z3::expr b = s ? *s : c.bv_val(byteAt(k), 8);
                z3::expr d = z3::zext(b - '0', kWide - 8);
                if (base > 10)
                    d = z3::ite(z3::uge(b, 'a'), z3::zext(b - 'a' + 10, kWide - 8), z3::ite(z3::uge(b, 'A'), z3::zext(b - 'A' + 10, kWide - 8), d));
                v = v * c.bv_val(base, kWide) + d;
            }
            z3::expr minus = c.bool_val(false);
            const bool sign = first != start;
            if (sign) {
                const auto at0 = at(start);
                any = any || at0.has_value();
                minus = at0 ? *at0 == '-' : c.bool_val(byteAt(start) == '-');
            }
            if (!any) return;
            const z3::expr all = c.bv_val(all64, 64);
            const uint64_t top = uint64_t(1) << (bits - 1);
            const z3::expr low = kWide == 64 ? v : v.extract(63, 0), negated = (-low) & all;
            auto widen = [&](const z3::expr& x) { // vers 64 bits selon le signe
                if (!isSigned || bits >= 64) return x;
                return z3::ite((x & c.bv_val(top, 64)) != 0, x | ~all, x);
            };
            auto wide = [&](uint64_t x) { return c.bv_val(x, kWide); };
            z3::expr r(c);
            if (isSigned) {
                const z3::expr negative = overflows ? z3::ite(z3::ugt(v, wide(top)), widen(c.bv_val(top, 64)), widen(negated)) : widen(negated);
                const z3::expr positive = overflows ? z3::ite(z3::ugt(v, wide(top - 1)), c.bv_val(top - 1, 64), low) : low;
                r = sign ? z3::ite(minus, negative, positive) : positive;
            } else {
                const z3::expr plain = sign ? z3::ite(minus, negated, low & all) : low & all;
                r = overflows ? z3::ite(z3::ugt(v, kWide == 64 ? all : z3::zext(all, kWide - 64)), all, plain) : plain;
            }
            sym_->number = r.simplify();
        } catch (const z3::exception&) {
            ++sym_->lost;
        }
    }
    void symbolicByteIs(uint64_t at, ByteTest test, uint8_t c, bool taken)
    {
        if (!sym_) return;
        const auto it = sym_->memory.find(masked(at));
        if (it == sym_->memory.end()) return;
        const z3::expr b = sym_->pool[it->second.whole].extract(it->second.index * 8u + 7, it->second.index * 8u);
        const z3::expr t = test == ByteTest::Blank ? b == ' ' || (z3::uge(b, '\t') && z3::ule(b, '\r')) : b == c;
        // Ajouter ou retirer un blanc ne mène nulle part de neuf : le saut des blancs n'est pas une branche à explorer.
        record(taken ? t : !t, test != ByteTest::Blank, taken);
    }
    void symbolicSign(uint64_t at, bool sign)
    {
        if (!sym_) return;
        const auto it = sym_->memory.find(masked(at));
        if (it == sym_->memory.end()) return;
        const z3::expr b = sym_->pool[it->second.whole].extract(it->second.index * 8u + 7, it->second.index * 8u);
        record(sign ? (b == '-' || b == '+') : !(b == '-' || b == '+'), true, sign);
    }
    void symbolicDigit(uint64_t at, int base, bool digit)
    {
        if (!sym_) return;
        const auto it = sym_->memory.find(masked(at));
        if (it == sym_->memory.end()) return;
        try {
            const z3::expr b = sym_->pool[it->second.whole].extract(it->second.index * 8u + 7, it->second.index * 8u);
            z3::expr valid = z3::uge(b, '0') && z3::ule(b, std::min(base, 10) - 1 + '0');
            if (base > 10) valid = valid || (z3::uge(b, 'a') && z3::ule(b, base - 11 + 'a')) || (z3::uge(b, 'A') && z3::ule(b, base - 11 + 'A'));
            record(digit ? valid : !valid, true, digit);
        } catch (const z3::exception&) {
            ++sym_->lost;
        }
    }
    void symbolicNumberResult(bool narrow)
    {
        if (!sym_ || !sym_->number) return;
        const unsigned bits = result_.size * 8;
        const z3::expr v = narrow ? z3::sext(sym_->number->extract(31, 0), 32) : *sym_->number;
        sym_->pending = fit(v, bits);
        sym_->number.reset();
    }
    void symbolicStoreNumber(uint64_t at, size_t size)
    {
        if (!sym_) return;
        if (sym_->number) remember(Place{Place::Ram, static_cast<uint32_t>(size), at}, sym_->number->extract(static_cast<unsigned>(size * 8 - 1), 0));
        else symbolicForget(at, size);
        sym_->number.reset();
    }
    // Argument 'i' recopié en mémoire à 'at', avec sa dépendance à l'entrée (pointeur de message choisi sans saut).
    void symbolicMove(size_t i, uint64_t at)
    {
        if (const auto p = symbolicArgument(i)) remember(Place{Place::Ram, static_cast<uint32_t>(word_), at}, *p);
    }
    // Longueur du texte en 'text', rangée en mémoire à 'at' (champ d'un std::string) : elle dépend des octets de l'entrée.
    void symbolicLength(uint64_t at, uint64_t text)
    {
        if (!sym_ || sym_->memory.empty()) return;
        try {
            z3::context& c = sym_->c;
            const unsigned bits = static_cast<unsigned>(word_ * 8);
            std::vector<std::pair<z3::expr, uint64_t>> tests;
            uint64_t k = 0;
            for (; k < 4096; ++k) {
                const auto it = sym_->memory.find(masked(text + k));
                if (it != sym_->memory.end()) tests.emplace_back(sym_->pool[it->second.whole].extract(it->second.index * 8u + 7, it->second.index * 8u) == 0, k);
                else if (!byteAt(text + k)) break;
            }
            if (tests.empty()) return;
            z3::expr r = c.bv_val(k, bits);
            for (auto t = tests.rbegin(); t != tests.rend(); ++t) r = z3::ite(t->first, c.bv_val(t->second, bits), r);
            remember(Place{Place::Ram, static_cast<uint32_t>(word_), at}, r.simplify());
        } catch (const z3::exception&) {
            ++sym_->lost;
        }
    }
    std::optional<z3::expr> symbolicArgument(size_t i)
    {
        if (!sym_) return std::nullopt;
        if (inRegister(i)) return symbolic(named(argumentRegister(i)));
        return symbolic(Place{Place::Ram, static_cast<uint32_t>(word_), stackArgument(i)});
    }
    // Texte affiché : message de réussite (le but) ou d'échec (chemin abandonné). Un pointeur qui dépend de l'entrée
    // (message choisi sans saut) laisse l'espoir : la condition qui l'aurait fait pointer sur la réussite.
    void watchOutput(std::string_view n)
    {
        if (!setup_ || setup_->wins.empty()) return;
        uint64_t text = 0;
        std::function<std::optional<z3::expr>()> pointer; // le pointeur du texte, s'il dépend de l'entrée
        if (n == "QLabel::setText") { // QString : d, ptr, size ; le texte est en ptr
            const uint64_t object = argument(1);
            memory_.load(object + word_, reinterpret_cast<uint8_t*>(&text), word_);
            pointer = [this, object] { return symbolic(Place{Place::Ram, static_cast<uint32_t>(word_), object + word_}); };
        } else {
            const int i = n == "puts" || n == "printf" || n == "fputs" || n == "fwrite" ? 0 : n == "fprintf" || n == "printf_chk" || n == "write" ? 1 : n == "fprintf_chk" ? 2 : -1;
            if (i < 0) return;
            text = argument(static_cast<size_t>(i));
            pointer = [this, i] { return symbolicArgument(static_cast<size_t>(i)); };
        }
        auto among = [&](const std::vector<std::pair<uint64_t, uint64_t>>& texts) {
            return std::any_of(texts.begin(), texts.end(), [&](const auto& t) { return text >= t.first && text < t.first + std::max<uint64_t>(t.second, 1); });
        };
        if (among(setup_->wins)) throw Stop{"goal", pc_, {}};
        if (sym_ && !sym_->hope) {
            try {
                if (const auto p = pointer()) {
                    z3::expr any = sym_->c.bool_val(false);
                    for (const auto& w : setup_->wins) any = any || *p == sym_->c.bv_val(w.first, p->get_sort().bv_size());
                    sym_->hope = any.simplify();
                    sym_->hopeAt = sym_->path.size();
                }
            } catch (const z3::exception&) {
            }
        }
        if (among(setup_->losses)) throw Stop{"avoided", pc_, {}};
    }
    // Fonctions de la bibliothèque rendues sans les exécuter : leur résultat, en fonction de l'entrée.
    void symbolicCall(std::string_view n)
    {
        if (!sym_ || sym_->memory.empty()) return;
        constexpr uint64_t kLongest = 4096;
        z3::context& c = sym_->c;
        const unsigned bits = result_.size * 8;
        auto at = [&](uint64_t a) -> std::optional<z3::expr> {
            const auto it = sym_->memory.find(masked(a));
            if (it == sym_->memory.end()) return std::nullopt;
            return sym_->pool[it->second.whole].extract(it->second.index * 8u + 7, it->second.index * 8u);
        };
        try {
            if (n == "strlen" || n == "lstrlenA") {
                const uint64_t s = argument(0);
                std::vector<std::pair<z3::expr, uint64_t>> tests;
                uint64_t k = 0;
                for (; k < kLongest; ++k) {
                    if (const auto b = at(s + k)) tests.emplace_back(*b == 0, k);
                    else if (!byteAt(s + k)) break;
                }
                if (tests.empty()) return;
                z3::expr r = c.bv_val(k, bits);
                for (auto t = tests.rbegin(); t != tests.rend(); ++t) r = z3::ite(t->first, c.bv_val(t->second, bits), r);
                sym_->pending = r;
            } else if (n == "strcmp" || n == "strncmp" || n == "memcmp") {
                const bool text = n != "memcmp";
                const uint64_t a = argument(0), b = argument(1), limit = n == "strcmp" ? kLongest : std::min(argument(2), kLongest);
                std::vector<std::pair<z3::expr, z3::expr>> steps;
                z3::expr last = c.bv_val(0, 32);
                for (uint64_t k = 0; k < limit; ++k) {
                    const auto sx = at(a + k), sy = at(b + k);
                    const uint8_t cx = byteAt(a + k), cy = byteAt(b + k);
                    if (!sx && !sy) {
                        if (cx != cy) {
                            last = c.bv_val(int(cx) - int(cy), 32);
                            break;
                        }
                        if (text && !cx) break;
                        continue;
                    }
                    steps.emplace_back(sx ? *sx : c.bv_val(cx, 8), sy ? *sy : c.bv_val(cy, 8));
                }
                if (steps.empty()) return;
                z3::expr r = last;
                for (auto s = steps.rbegin(); s != steps.rend(); ++s) {
                    const z3::expr& x = s->first;
                    const z3::expr& y = s->second;
                    r = z3::ite(x != y, z3::zext(x, 24) - z3::zext(y, 24), text ? z3::ite(x == 0, c.bv_val(0, 32), r) : r);
                }
                sym_->pending = bits > 32 ? z3::sext(r, bits - 32) : r;
            } else if (n == "strcspn" || n == "strspn" || n == "strpbrk") {
                const uint64_t s = argument(0), set = argument(1);
                std::vector<uint8_t> members;
                for (uint64_t k = 0; k < 256 && byteAt(set + k); ++k) {
                    if (at(set + k)) return void(++sym_->lost);
                    members.push_back(byteAt(set + k));
                }
                const bool inside = n == "strspn", place = n == "strpbrk";
                // Arrêt en k : fin du texte, ou caractère dans l'ensemble (strcspn, strpbrk) ou hors de lui (strspn).
                auto stopsAt = [&](const z3::expr& b) {
                    z3::expr member = c.bool_val(false);
                    for (const uint8_t x : members) member = member || b == x;
                    return b == 0 || (inside ? !member : member);
                };
                auto stopsConcrete = [&](uint8_t b) { return !b || (std::find(members.begin(), members.end(), b) != members.end()) != inside; };
                std::vector<std::pair<z3::expr, uint64_t>> tests;
                uint64_t k = 0;
                for (; k < kLongest; ++k) {
                    if (const auto b = at(s + k)) {
                        // strpbrk : un zéro rend 0, un membre rend sa place.
                        tests.emplace_back(stopsAt(*b), k);
                    } else if (stopsConcrete(byteAt(s + k))) {
                        break;
                    }
                }
                if (tests.empty()) return;
                if (!place) {
                    z3::expr r = c.bv_val(k, bits);
                    for (auto t = tests.rbegin(); t != tests.rend(); ++t) r = z3::ite(t->first, c.bv_val(t->second, bits), r);
                    sym_->pending = r;
                } else {
                    z3::expr r = c.bv_val(byteAt(s + k) ? s + k : 0, bits);
                    for (auto t = tests.rbegin(); t != tests.rend(); ++t) {
                        const z3::expr b = *at(s + t->second);
                        r = z3::ite(t->first, z3::ite(b == 0, c.bv_val(0, bits), c.bv_val(s + t->second, bits)), r);
                    }
                    sym_->pending = r;
                }
            } else if (n == "strchr" || n == "strrchr" || n == "memchr") {
                // Première (dernière) place du caractère : chaque octet suivi est un test. Le caractère cherché est connu.
                const uint64_t s = argument(0), limit = n == "memchr" ? std::min(argument(2), kLongest) : kLongest;
                const auto wanted = static_cast<uint8_t>(argument(1));
                if (symbolicArgument(1)) return void(++sym_->lost);
                const bool text = n != "memchr", last = n == "strrchr";
                z3::expr alive = c.bool_val(true), r = c.bv_val(0, bits);
                std::vector<std::pair<z3::expr, uint64_t>> hits; // (trouvé ici, encore dans le texte) dans l'ordre
                bool any = false;
                uint64_t k = 0;
                for (; k < limit; ++k) {
                    const auto b = at(s + k);
                    any = any || b.has_value();
                    const z3::expr x = b ? *b : c.bv_val(byteAt(s + k), 8);
                    hits.emplace_back(alive && x == wanted, k);
                    if (text) alive = alive && x != 0;
                    if (!b && (byteAt(s + k) == wanted && !last)) break;
                    if (!b && text && !byteAt(s + k)) break;
                }
                if (!any) return;
                if (last)
                    for (const auto& [hit, at] : hits) r = z3::ite(hit, c.bv_val(s + at, bits), r);
                else
                    for (auto h = hits.rbegin(); h != hits.rend(); ++h) r = z3::ite(h->first, c.bv_val(s + h->second, bits), r);
                sym_->pending = r;
            } else if (n == "strstr") {
                const uint64_t h = argument(0), needle = argument(1);
                std::vector<uint8_t> wanted;
                for (uint64_t k = 0; k < kLongest; ++k) {
                    if (at(needle + k)) return void(++sym_->lost); // texte cherché venu de l'entrée : non suivi
                    if (!byteAt(needle + k)) break;
                    wanted.push_back(byteAt(needle + k));
                }
                if (wanted.empty()) return;
                std::vector<z3::expr> bytes;
                bool any = false;
                for (uint64_t k = 0; k < kLongest; ++k) {
                    const auto b = at(h + k);
                    any = any || b.has_value();
                    bytes.push_back(b ? *b : c.bv_val(byteAt(h + k), 8));
                    if (!b && !byteAt(h + k)) break;
                }
                if (!any) return;
                // Trouvé en k : les octets d'avant ne finissent pas le texte, ceux de k… sont le texte cherché (non nul).
                std::vector<z3::expr> found;
                z3::expr alive = c.bool_val(true);
                for (size_t k = 0; k + wanted.size() <= bytes.size(); ++k) {
                    z3::expr match = alive;
                    for (size_t j = 0; j < wanted.size(); ++j) match = match && bytes[k + j] == wanted[j];
                    found.push_back(match);
                    alive = alive && bytes[k] != 0;
                }
                z3::expr r = c.bv_val(0, bits);
                for (size_t k = found.size(); k-- > 0;) r = z3::ite(found[k], c.bv_val(h + k, bits), r);
                sym_->pending = r;
            } else if (n.starts_with("is") || n == "toupper" || n == "tolower") {
                const auto a = symbolicArgument(0);
                if (!a) return;
                const z3::expr v = a->extract(31, 0), x = v.extract(7, 0);
                const z3::expr inside = z3::ule(v, 255);
                auto range = [&](char lo, char hi) { return z3::uge(x, lo) && z3::ule(x, hi); };
                const z3::expr upper = range('A', 'Z'), lower = range('a', 'z'), digit = range('0', '9');
                const z3::expr space = x == ' ' || range('\t', '\r'), print = z3::uge(x, 0x20) && z3::ult(x, 0x7f);
                z3::expr r = c.bv_val(0, 32);
                if (n == "toupper") r = z3::ite(inside && lower, v - 32, v);
                else if (n == "tolower") r = z3::ite(inside && upper, v + 32, v);
                else {
                    z3::expr t = c.bool_val(false);
                    if (n == "isalpha") t = upper || lower;
                    else if (n == "isdigit") t = digit;
                    else if (n == "isalnum") t = upper || lower || digit;
                    else if (n == "isspace") t = space;
                    else if (n == "isupper") t = upper;
                    else if (n == "islower") t = lower;
                    else if (n == "isxdigit") t = digit || range('a', 'f') || range('A', 'F');
                    else if (n == "isprint") t = print;
                    else if (n == "ispunct") t = print && x != ' ' && !upper && !lower && !digit;
                    r = z3::ite(inside && t, c.bv_val(1, 32), c.bv_val(0, 32));
                }
                sym_->pending = bits > 32 ? z3::sext(r, bits - 32) : r.extract(bits - 1, 0);
            } else if (n == "strnlen" || n == "strcpy" || n == "strcat") {
                ++sym_->lost; // longueur prise telle quelle
            }
        } catch (const z3::exception&) {
            sym_->pending.reset();
            ++sym_->lost;
        }
    }

    struct Attempt {
        QString status;
        bool success = false;
        uint64_t result = 0;
        std::optional<z3::expr> symbolicResult;
    };
    struct Setup {
        uint64_t function = 0, input = 0, goal = 0, thread = 0;
        QJsonArray args;
        int inputArgument = 0;
        size_t size = 0;
        std::set<uint64_t> avoid;
        unsigned resultBits = 32;
        // Window : fonction appelée comme le relais d'un signal Qt (impl(1, objet, …)) ; WindowObject : comme une méthode
        // (this d'abord). Les autres arguments pointent sur une zone dont chaque mot pointe sur elle-même : les captures et
        // les membres lus restent lisibles.
        enum class From { Argument, Stdin, Argv, Window, WindowObject } from = From::Argument;
        std::vector<std::pair<uint64_t, uint64_t>> wins, losses; // messages de réussite et d'échec : adresse, taille
    };
    // Un essai : la fonction appelée avec 'bytes', chaque octet de l'entrée suivi.
    Attempt once(const Setup& s, const std::vector<uint8_t>& bytes, const std::vector<z3::expr>& vars, z3::context& c, uint64_t limit, const QElapsedTimer& clock, qint64 ms)
    {
        auto tables = sym_ ? std::move(sym_->tables) : std::map<std::pair<uint64_t, uint64_t>, z3::expr>{};
        sym_.reset();
        memory_.restart();
        registers_.fill(0);
        heap_ = arena_ + kHeap;
        files_.clear();
        steps_ = 0;
        sizes_.clear();
        variant_ = 0;
        pc_ = s.function;
        function_ = pc_;
        QJsonArray args = s.args;
        QByteArray buffer(reinterpret_cast<const char*>(bytes.data()), static_cast<qsizetype>(bytes.size()));
        buffer.append('\0');
        QJsonArray buffers{QJsonArray{jsonNumber(s.input), QString::fromLatin1(buffer.toBase64())}};
        setup_ = &s;
        feed_.reset();
        if (s.from == Setup::From::Argument) {
            while (args.size() <= s.inputArgument) args.append(0);
            args[s.inputArgument] = jsonNumber(s.input);
        } else if (s.from == Setup::From::Window || s.from == Setup::From::WindowObject) {
            const uint64_t sink = s.input + 0x2000;
            QByteArray fill;
            for (uint64_t k = 0; k < 0x1000 / word_; ++k) fill.append(reinterpret_cast<const char*>(&sink), word_);
            buffers.append(QJsonArray{jsonNumber(sink), QString::fromLatin1(fill.toBase64())});
            args = {s.from == Setup::From::Window ? QJsonValue(1) : jsonNumber(sink), jsonNumber(sink), jsonNumber(sink), jsonNumber(sink), jsonNumber(sink),
                    jsonNumber(sink)};
            feed_ = Feed{s.input, 0, false, true};
        } else {
            // main(argc, argv, envp) : le programme seul, ou avec l'entrée pour premier argument.
            const uint64_t argv = s.input + 0x1000, name = s.input + 0x1100;
            QByteArray table;
            auto put = [&](uint64_t v) { table.append(reinterpret_cast<const char*>(&v), word_); };
            put(name);
            if (s.from == Setup::From::Argv) put(s.input);
            put(0);
            put(0);
            const int argc = s.from == Setup::From::Argv ? 2 : 1;
            args = {argc, jsonNumber(argv), jsonNumber(argv + static_cast<uint64_t>(argc + 1) * word_)};
            buffers.append(QJsonArray{jsonNumber(argv), QString::fromLatin1(table.toBase64())});
            buffers.append(QJsonArray{jsonNumber(name), QString::fromLatin1(QByteArray("./programme\0", 12).toBase64())});
            if (s.from == Setup::From::Stdin) feed_ = Feed{s.input, 0, false};
        }
        const QJsonObject job{{"function", jsonNumber(s.function)}, {"args", args}, {"buffers", buffers}, {"thread", jsonNumber(s.thread)}};
        Attempt a;
        try {
            const uint64_t back = enter(job);
            memory_.forgetWrites();
            sym_ = std::make_unique<Symbolic>(c);
            sym_->tables = std::move(tables);
            for (size_t i = 0; i < s.size; ++i) {
                sym_->memory[masked(s.input + i)] = {static_cast<uint32_t>(sym_->pool.size()), 0};
                sym_->pool.push_back(vars[i]);
            }
            while (pc_ != back) {
                if (s.goal && pc_ == s.goal) {
                    a.status = QStringLiteral("goal");
                    a.success = true;
                    return a;
                }
                if (s.avoid.count(pc_)) {
                    a.status = QStringLiteral("avoided");
                    return a;
                }
                if (++steps_ > limit || (!(steps_ & 1023) && clock.elapsed() > ms)) throw Stop{"limit", 0, {}};
                step();
            }
            a.status = QStringLiteral("returned");
            const uint64_t mask = s.resultBits >= 64 ? ~uint64_t(0) : (uint64_t(1) << s.resultBits) - 1;
            a.result = static_cast<uint64_t>(value(result_)) & mask;
            a.success = !s.goal && s.wins.empty() && a.result != 0;
            if (const auto r = symbolic(result_)) a.symbolicResult = fit(*r, s.resultBits).simplify();
        } catch (const Stop& e) {
            a.status = QString::fromLatin1(e.status);
if (const char* t = getenv("DDSOLVE")) if (FILE* f = fopen(t, "a")) { fprintf(f, "STOP %s at %lx pc %lx what %s\n", e.status, e.at, pc_, e.what.c_str()); fclose(f); }
            a.success = a.status == QLatin1String("goal");
        } catch (const UnimplError&) {
            a.status = QStringLiteral("unsupported");
        } catch (const LowlevelError&) {
            a.status = QStringLiteral("unsupported");
        } catch (const z3::exception&) {
            a.status = QStringLiteral("solver");
        }
        return a;
    }

public:
    // Cherche une entrée qui fait rendre autre chose que 0 à la fonction, ou qui mène à 'goal'.
    QJsonObject solve(const QJsonObject& job, uint64_t limit, const QElapsedTimer& clock, qint64 ms)
    {
        z3::context c;
        const auto forget = qScopeGuard([this] { sym_.reset(); }); // avant le contexte
        Setup s;
        s.function = jsonUnsigned(job.value("function"));
        s.goal = jsonUnsigned(job.value("goal"));
        s.thread = jsonUnsigned(job.value("thread"));
        s.args = job.value("args").toArray();
        s.inputArgument = std::max(0, job.value("input").toInt());
        s.size = static_cast<size_t>(std::clamp<qint64>(job.value("size").toInteger(32), 1, 1024));
        s.input = arena_ + kBuffers;
        s.resultBits = static_cast<unsigned>(std::clamp(job.value("resultBits").toInt(32), 8, 64));
        for (const QJsonValue& a : job.value("avoid").toArray()) s.avoid.insert(jsonUnsigned(a));
        const QString from = job.value("from").toString();
        s.from = from == QLatin1String("stdin")           ? Setup::From::Stdin
                 : from == QLatin1String("argv")          ? Setup::From::Argv
                 : from == QLatin1String("window")        ? Setup::From::Window
                 : from == QLatin1String("window-object") ? Setup::From::WindowObject
                                                          : Setup::From::Argument;
        for (const auto& [key, list] : {std::pair{"wins", &s.wins}, std::pair{"losses", &s.losses}})
            for (const QJsonValue& t : job.value(key).toArray()) list->emplace_back(jsonUnsigned(t.toArray().at(0)), jsonUnsigned(t.toArray().at(1)));
        const auto unwatch = qScopeGuard([this] {
            setup_ = nullptr;
            feed_.reset();
        });
        const bool printable = job.value("printable").toBool(true);
        const int most = std::max(1, job.value("runs").toInt(500));
        std::vector<z3::expr> vars;
        for (size_t i = 0; i < s.size; ++i) vars.push_back(c.bv_const(("b" + std::to_string(i)).c_str(), 8));
        // Premier essai : l'entrée donnée, sinon des A.
        std::vector<uint8_t> first(s.size, 0);
        const QByteArray start = QByteArray::fromBase64(job.value("start").toString().toLatin1());
        if (start.isEmpty()) std::fill_n(first.begin(), std::min<size_t>(8, s.size), uint8_t('A'));
        else std::copy_n(start.begin(), std::min<size_t>(static_cast<size_t>(start.size()), s.size), first.begin());

        struct Candidate {
            std::vector<uint8_t> bytes;
            size_t bound;  // sauts déjà retournés par ses ancêtres
            int priority;  // 3 : le but d'un coup ; 2 : un côté jamais pris ; 1 : le reste
            uint64_t order;
        };
        auto later = [](const Candidate& a, const Candidate& b) { return a.priority != b.priority ? a.priority < b.priority : a.order > b.order; };
        std::priority_queue<Candidate, std::vector<Candidate>, decltype(later)> queue(later);
        std::set<std::vector<uint8_t>> queued{first};
        std::set<std::pair<uint64_t, uint64_t>> tried; // début de chemin, saut retourné : déjà demandé
        std::set<std::pair<uint64_t, bool>> covered;
        std::map<uint64_t, int> promoted; // saut de la décision finale : bascules mises en tête de file
        uint64_t order = 0;
        queue.push({first, 0, 0, order++});
        const unsigned patience = static_cast<unsigned>(std::clamp<qint64>(ms / 3, 500, 20000));
        // Une question, un solveur neuf : en mode incrémental, Z3 est bien plus lent sur ces équations.
        std::optional<z3::model> model;
        std::vector<bool> used(s.size); // octets dont parlent les conditions de la dernière question
        auto inputsOf = [&](const std::vector<z3::expr>& conditions) {
            std::vector<bool> used(s.size);
            std::unordered_set<unsigned> seen;
            std::vector<z3::expr> todo(conditions.begin(), conditions.end());
            while (!todo.empty()) {
                const z3::expr e = todo.back();
                todo.pop_back();
                if (!e.is_app() || !seen.insert(e.id()).second) continue;
                if (e.num_args() == 0) {
                    const std::string name = e.decl().name().str();
                    if (name.size() > 1 && name[0] == 'b' && std::all_of(name.begin() + 1, name.end(), [](char ch) { return ch >= '0' && ch <= '9'; }))
                        if (const size_t i = std::stoul(name.substr(1)); i < used.size()) used[i] = true;
                }
                for (unsigned k = 0; k < e.num_args(); ++k) todo.push_back(e.arg(k));
            }
            return used;
        };
        auto prepared = [&](z3::solver& solver, const std::vector<z3::expr>& conditions) {
            z3::params p(c);
            p.set("timeout", std::min<unsigned>(patience, static_cast<unsigned>(std::max<qint64>(200, ms - clock.elapsed()))));
            solver.set(p);
            used = inputsOf(conditions);
            if (printable)
                for (size_t i = 0; i < vars.size(); ++i)
                    solver.add(vars[i] == 0 || (z3::uge(vars[i], 0x20) && z3::ule(vars[i], 0x7e)));
        };
        auto ask = [&](const std::vector<z3::expr>& conditions) {
            z3::solver solver(c);
            prepared(solver, conditions);
            for (const z3::expr& e : conditions) solver.add(e);
            const auto verdict = solver.check();
            if (verdict == z3::sat) model = solver.get_model();
            return verdict;
        };
        // La décision finale ne peut pas basculer : quelles décisions précédentes l'en empêchent ? (noyau insatisfiable)
        auto blocking = [&](const std::vector<z3::expr>& before, const z3::expr& wanted, bool impossible) {
            std::vector<z3::expr> all(before);
            all.push_back(wanted);
            // D'abord la question simple (les hypothèses passent Z3 en mode incrémental, bien plus lent quand c'est possible).
            if (const auto verdict = impossible ? z3::unsat : ask(all); verdict != z3::unsat) return std::pair<z3::check_result, std::vector<size_t>>{verdict, {}};
            z3::solver solver(c);
            prepared(solver, all);
            solver.add(wanted);
            z3::expr_vector marks(c);
            for (size_t i = 0; i < before.size(); ++i) {
                const z3::expr mark = c.bool_const(("keep" + std::to_string(i)).c_str());
                solver.add(z3::implies(mark, before[i]));
                marks.push_back(mark);
            }
            // Impossible : les décisions en cause.
            std::pair<z3::check_result, std::vector<size_t>> out{z3::unsat, {}};
            if (solver.check(marks) != z3::unsat) return out; // délai dépassé : pas de noyau
            const z3::expr_vector core = solver.unsat_core();
            for (unsigned k = 0; k < core.size(); ++k) out.second.push_back(std::stoul(core[k].decl().name().str().substr(4)));
            std::sort(out.second.begin(), out.second.end());
            return out;
        };
        QJsonObject stops;
        int runs = 0;
        uint64_t steps = 0;
        size_t lost = 0;
        std::optional<std::vector<uint8_t>> found;
        while (!queue.empty() && runs < most && clock.elapsed() < ms) {
            const Candidate next = queue.top();
            queue.pop();
            ++runs;
            const Attempt a = once(s, next.bytes, vars, c, limit, clock, ms);
            steps += steps_;
            stops[a.status] = stops.value(a.status).toInt() + 1;
            if (sym_) lost = std::max(lost, sym_->lost);
            if (a.success) {
                found = next.bytes;
                break;
            }
            if (!sym_) continue;
            const std::vector<Branch> path = sym_->path;
if (const char* t = getenv("DDSOLVE")) if (FILE* f = fopen(t, "a")) { std::string in(next.bytes.begin(), next.bytes.end()); fprintf(f, "t=%lld run %d [%s] %s res=%lx sym=%d lost=%zu path=%zu\n", static_cast<long long>(clock.elapsed()), runs, in.c_str(), a.status.toUtf8().constData(), a.result, a.symbolicResult ? 1 : 0, sym_->lost, path.size()); for (const Branch& b : path) fprintf(f, "  %lx #%u %s %s %.300s\n", b.at & 0xfff, b.occurrence, b.flippable ? "F" : "-", b.taken ? "T" : "N", b.condition.to_string().c_str()); if (a.symbolicResult) fprintf(f, "  result %.600s\n", a.symbolicResult->to_string().c_str()); fclose(f); }
            for (const Branch& b : path) covered.emplace(b.at, b.taken);
            // Les octets dont aucune condition ne parle restent ceux du parent (la suite de l'entrée n'est pas perdue).
            auto child = [&](size_t bound, int priority) {
                std::vector<uint8_t> bytes(next.bytes);
                for (size_t i = 0; i < s.size; ++i)
                    if (used[i]) bytes[i] = static_cast<uint8_t>(model->eval(vars[i], true).get_numeral_uint64());
                if (queued.insert(bytes).second) queue.push({std::move(bytes), bound, priority, order++});
            };
            try {
                std::vector<z3::expr> prefix;
                // Le but d'un coup, quand le résultat dépend de l'entrée.
                bool hoped = false; // le but d'un coup est possible
                if (sym_->hope) {
                    for (size_t i = 0; i < sym_->hopeAt; ++i) prefix.push_back(path[i].condition);
                    prefix.push_back(*sym_->hope);
                    if (ask(prefix) == z3::sat) {
                        child(sym_->hopeAt, 3);
                        hoped = true;
                    }
                    prefix.clear();
                }
                if (a.status == QLatin1String("returned") && a.symbolicResult && !s.goal && s.wins.empty()) {
                    for (const Branch& b : path) prefix.push_back(b.condition);
                    prefix.push_back(*a.symbolicResult != 0);
                    if (ask(prefix) == z3::sat) child(path.size(), 3);
                    prefix.clear();
                }
                // Échec affiché : la dernière décision qui dépend de l'entrée l'a choisi. Si elle ne peut pas basculer telle quelle,
                // retourner d'abord les décisions qui l'en empêchent (par exemple la classe d'un caractère : chiffre ou lettre).
                // Message choisi sans saut (cmov) : la condition de réussite tient lieu de dernière décision.
                if (a.status == QLatin1String("avoided") && !hoped) {
                    size_t d = path.size();
                    while (d && !path[d - 1].flippable) --d;
                    std::optional<z3::expr> wanted;
                    if (sym_->hope) {
                        d = sym_->hopeAt;
                        wanted = *sym_->hope;
                    } else if (d) {
                        // Même empreinte que la boucle suivante : cette bascule n'y sera pas redemandée.
                        uint64_t shape = 0xcbf29ce484222325;
                        for (size_t i = 0; i + 1 < d; ++i) shape = (shape ^ path[i].at ^ (uint64_t(path[i].taken) << 63)) * 0x100000001b3;
                        const Branch& b = path[--d];
                        if (d >= next.bound && tried.emplace(shape, b.at ^ (uint64_t(!b.taken) << 63)).second) wanted = !b.condition;
                    }
                    if (wanted) {
                        std::vector<z3::expr> before;
                        for (size_t i = 0; i < d; ++i) before.push_back(path[i].condition);
                        // Le noyau désigne une décision sur certains octets (« ce caractère est une majuscule »). On bascule
                        // chacune des décisions prises sur ces mêmes octets jusque-là (« chiffre ? » d'abord, pas seulement
                        // « majuscule ? »), en gardant celles qui portent sur les autres octets : longueur et suite intactes.
                        std::vector<std::vector<bool>> inputs;
                        for (size_t i = 0; i < d; ++i) inputs.push_back(inputsOf({path[i].condition}));
                        auto within = [&](size_t i, const std::vector<bool>& group) {
                            bool any = false;
                            for (size_t k = 0; k < group.size(); ++k) {
                                if (inputs[i][k] && !group[k]) return false;
                                any = any || inputs[i][k];
                            }
                            return any;
                        };
                        std::set<size_t> flipped;
                        const auto [verdict, core] = blocking(before, *wanted, sym_->hope.has_value()); // condition de réussite déjà jugée impossible
                        // La décision peut basculer : c'est l'essai le plus prometteur. Trois fois au plus par saut, car un
                        // modèle approché (sscanf) peut promettre une bascule que l'essai ne confirme pas, et une boucle
                        // (chiffres lus un à un) en ferait une nouvelle décision à chaque tour.
                        if (verdict == z3::sat) {
                            const bool first = sym_->hope || ++promoted[path[d].at] <= 3;
                            child(d + 1, first ? 3 : covered.count({path[d].at, !path[d].taken}) ? 1 : 2);
                        }
if (const char* t = getenv("DDSOLVE")) if (FILE* f = fopen(t, "a")) { fprintf(f, "  t=%lld decision %zu %lx core", static_cast<long long>(clock.elapsed()), d, d < path.size() ? path[d].at & 0xfff : 0); for (size_t j : core) fprintf(f, " %zu:%lx#%u", j, path[j].at & 0xfff, path[j].occurrence); fprintf(f, "\n"); fclose(f); }
                        // Les décisions sur peu d'octets d'abord : un test de longueur porte sur toute l'entrée.
                        auto width = [&](size_t j) { return std::count(inputs[j].begin(), inputs[j].end(), true); };
                        std::ptrdiff_t narrowest = PTRDIFF_MAX;
                        for (const size_t j : core) narrowest = std::min<std::ptrdiff_t>(narrowest, width(j));
                        // Seulement les vrais sauts : les décisions d'un modèle (chiffres lus par scanf) ont leur propre recherche.
                        for (const size_t j : core) {
                            if (!path[j].jump) continue;
                            if (width(j) > std::max<std::ptrdiff_t>(narrowest, 4)) continue;
                            const std::vector<bool>& group = inputs[j];
                            for (size_t i = j + 1; i-- > 0;) {
                                if (!within(i, group)) {
                                    if (i < j) break; // début des décisions sur ces octets
                                    continue;
                                }
                                if (!path[i].flippable || !path[i].jump || !flipped.insert(i).second) continue;
                                prefix.assign(before.begin(), before.begin() + static_cast<std::ptrdiff_t>(i));
                                prefix.push_back(!path[i].condition);
                                const size_t flip = prefix.size();
                                for (size_t m = i + 1; m < d; ++m)
                                    if (!within(m, group)) prefix.push_back(path[m].condition);
                                if (ask(prefix) == z3::sat) child(i + 1, 3);
                                else if (prefix.size() > flip) { // les décisions suivantes ne tiennent plus : bascule simple
                                    prefix.erase(prefix.begin() + static_cast<std::ptrdiff_t>(flip), prefix.end());
                                    if (ask(prefix) == z3::sat) child(i + 1, 3);
                                }
                            }
                        }
                        prefix.clear();
                    }
                }
                // Empreinte des décisions qui précèdent : le même début de chemin n'est jamais demandé deux fois, mais un même
                // saut l'est dans un autre contexte (« 9e passage dans la boucle » n'a pas le même sens partout).
                uint64_t before = 0xcbf29ce484222325;
                for (size_t i = 0; i < path.size() && clock.elapsed() < ms; ++i) {
                    const Branch& b = path[i];
                    const uint64_t here = (before ^ b.at ^ (uint64_t(b.taken) << 63)) * 0x100000001b3;
                    if (b.flippable && i >= next.bound && tried.emplace(before, b.at ^ (uint64_t(!b.taken) << 63)).second) {
                        prefix.push_back(!b.condition);
                        const auto verdict = ask(prefix);
if (const char* t = getenv("DDSOLVE")) if (FILE* f = fopen(t, "a")) { fprintf(f, "  t=%lld flip %zu -> %d\n", static_cast<long long>(clock.elapsed()), i, int(verdict)); fclose(f); }
                        if (verdict == z3::sat) child(i + 1, covered.count({b.at, !b.taken}) ? 1 : 2);
                        prefix.pop_back();
                    }
                    prefix.push_back(b.condition);
                    before = here;
                }
            } catch (const z3::exception&) {
            }
        }
        QJsonObject out{{"runs", runs}, {"steps", jsonNumber(steps)}, {"lost", jsonNumber(lost)}, {"stops", stops}};
        if (found) {
            const auto end = std::find(found->begin(), found->end(), 0);
            out["status"] = "solved";
            out["input"] = QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(found->data()), end - found->begin()).toBase64());
        } else {
            out["status"] = queue.empty() ? "exhausted" : "limit";
        }
        return out;
    }

private:
#else
    void symbolicStep() {}
    void symbolicWrite(const Place&) {}
    void symbolicStore(uint64_t, uint32_t) {}
    void symbolicBranch(const Place&, bool) {}
    bool symbolicGuard(const Decoded&, size_t, bool) { return false; }
    void symbolicGuarded(size_t) {}
    void symbolicPin(const Place&, bool = false) {}
    void symbolicExecute(const Operation&) {}
    void symbolicForget(uint64_t, uint64_t) {}
    void symbolicCopy(uint64_t, uint64_t, uint64_t) {}
    void symbolicCall(std::string_view) {}
    void symbolicFeed(uint64_t, bool, bool, bool) {}
    void symbolicLength(uint64_t, uint64_t) {}
    void symbolicMove(size_t, uint64_t) {}
    void symbolicNumber(uint64_t, uint64_t, uint64_t, int, unsigned, bool) {}
    void symbolicSign(uint64_t, bool) {}
    void symbolicByteIs(uint64_t, ByteTest, uint8_t, bool) {}
    void symbolicNumberResult(bool) {}
    void symbolicDigit(uint64_t, int, bool) {}
    void symbolicStoreNumber(uint64_t, size_t) {}
    void watchOutput(std::string_view) {}
#endif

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
    struct Redirect {
        uint64_t at = 0;
        bool resolver = false; // 'at' est le sélecteur d'une IFUNC, pas encore appelé
    };
    std::unordered_map<uint64_t, Redirect> redirects_; // entrée PLT → fonction de la bibliothèque
    std::unordered_map<uint64_t, uint64_t> sizes_;
    Decoded* decoding_ = nullptr;
    Place sp_, result_;
    unsigned variant_ = 0;
    uint64_t pc_ = 0, function_ = 0, heap_ = 0, steps_ = 0;
    std::optional<Feed> feed_;
#ifdef DOLLYDBG_SOLVER
    std::unique_ptr<Symbolic> sym_;
    const struct Setup* setup_ = nullptr;
#endif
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

bool solverAvailable()
{
#ifdef DOLLYDBG_SOLVER
    return true;
#else
    return false;
#endif
}

QJsonObject solveInput(const QJsonObject& q)
{
#ifdef DOLLYDBG_SOLVER
    QElapsedTimer clock;
    clock.start();
    try {
        Processor processor(q);
        return processor.solve(q.value("solve").toObject(), static_cast<uint64_t>(q.value("steps").toInteger(5000000)), clock, q.value("ms").toInteger(30000));
    } catch (const LowlevelError& e) {
        return {{"error", QString::fromStdString(e.explain)}};
    } catch (const z3::exception& e) {
        return {{"error", QString::fromUtf8(e.msg())}};
    }
#else
    Q_UNUSED(q);
    return {{"error", QStringLiteral("this DollyDbg was built without the solver (Z3 was not found)")}};
#endif
}
