#include "debugger.hpp"

#include "disasm.hpp"
#include "expression.hpp"
#include "i18n.hpp"
#include "process.hpp"
#include "process_impl.hpp"
#include "syscalls.hpp"
#include "types.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <utility>
#include <functional>
#include <cstdio>
#include <future>
#include <map>
#include <mutex>
#include <set>
#include <span>
#include <fstream>
#include <thread>
#include <unordered_map>
#include <unordered_set>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dirent.h>
#include <fcntl.h>
#ifndef _WIN32
#include <termios.h>
#endif
#include <time.h>
#include <linux/audit.h>
#include <signal.h>
#include <sys/mman.h>
#include <elf.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#include <x86intrin.h>

#include <cerrno>
#include <cstddef>
#endif

namespace cm {

namespace {

constexpr uint64_t kRF = 0x10000; // eflags.RF : ignore un point d'arrêt d'exécution matériel une fois
constexpr uint64_t kTF = 0x100;   // eflags.TF : pas à pas
constexpr int kMaxStepOut = 5'000'000;

// Bits de DR7 pour le registre 'slot' (0-3).
uint64_t dr7Bits(int slot, WatchKind kind, int len)
{
    const uint64_t rw = kind == WatchKind::Execute ? 0 : kind == WatchKind::Write ? 1 : 3;
    const uint64_t ln = kind == WatchKind::Execute ? 0 : len == 1 ? 0 : len == 2 ? 1 : len == 8 ? 2 : 3;
    return (1ull << (slot * 2)) | (rw << (16 + slot * 4)) | (ln << (18 + slot * 4));
}

std::mutex gSessionsMtx;
std::map<uint32_t, DebugSession*> gSessions;

struct Bp {
    Breakpoint info;
    std::function<void(const CpuRegisters&, uint32_t)> onHit;
    std::function<void()> onRemoved;
    int slot = -1; // registre DR0-DR3 attribué
};

// UntilRet / UntilBranch : pas à pas (call exécutés en entier) jusqu'à un ret, ou un saut ou un ret, à exécuter.
// UntilCondition : pas à pas jusqu'à ce que la condition soit vraie.
enum class Mode : uint8_t { None, StepInto, StepOver, StepOut, RunTo, Trace, UntilRet, UntilBranch, UntilCondition, Line };
bool stepsOverCalls(Mode m) { return m == Mode::StepOver || m == Mode::StepOut || m == Mode::UntilRet || m == Mode::UntilBranch; }

std::string trim(std::string s)
{
    const auto b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return {};
    const auto e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

void replaceAll(std::string& s, const std::string& from, const std::string& to)
{
    for (size_t p = 0; (p = s.find(from, p)) != std::string::npos; p += to.size()) s.replace(p, from.size(), to);
}

// Découpe 's' sur 'sep' hors crochets, parenthèses et guillemets.
std::vector<std::string> splitTop(const std::string& s, std::string_view sep)
{
    std::vector<std::string> out;
    int depth = 0;
    bool quoted = false;
    size_t start = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '"') quoted = !quoted;
        if (quoted) continue;
        if (c == '[' || c == '(') ++depth;
        if (c == ']' || c == ')') --depth;
        if (depth == 0 && s.compare(i, sep.size(), sep) == 0) {
            out.push_back(s.substr(start, i - start));
            i += sep.size() - 1;
            start = i + 1;
        }
    }
    out.push_back(s.substr(start));
    return out;
}

} // namespace

const char* StopEvent::reasonName() const
{
    static constexpr const char* names[] = {"breakpoint", "step", "pause", "trace", "exited", "detached", "signal", "newprocess", "syscall"};
    static_assert(std::size(names) == static_cast<size_t>(StopReason::Syscall) + 1);
    return names[static_cast<size_t>(reason)];
}

bool StopEvent::hasMemoryFaultAddress() const
{
    if (!hasFaultAddress || reason != StopReason::Signal) return false;
#ifdef _WIN32
    return signal == EXCEPTION_ACCESS_VIOLATION;
#else
    return signal == SIGSEGV || signal == SIGBUS;
#endif
}

SymbolMap registerSymbols(const CpuRegisters& r)
{
    SymbolMap m;
    const uint64_t v[16] = {r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp,
                            r.r8,  r.r9,  r.r10, r.r11, r.r12, r.r13, r.r14, r.r15};
    static const char* const n64[16] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                                        "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"};
    static const char* const n32[8] = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"};
    static const char* const n16[8] = {"ax", "bx", "cx", "dx", "si", "di", "bp", "sp"};
    static const char* const n8[8] = {"al", "bl", "cl", "dl", "sil", "dil", "bpl", "spl"};
    static const char* const nh[4] = {"ah", "bh", "ch", "dh"};
    for (int i = 0; i < 16; ++i) {
        m[n64[i]] = v[i];
        if (i < 8) {
            m[n32[i]] = v[i] & 0xFFFFFFFFull;
            m[n16[i]] = v[i] & 0xFFFF;
            m[n8[i]] = v[i] & 0xFF;
            if (i < 4) m[nh[i]] = (v[i] >> 8) & 0xFF;
        } else {
            m[std::string(n64[i]) + "d"] = v[i] & 0xFFFFFFFFull;
            m[std::string(n64[i]) + "w"] = v[i] & 0xFFFF;
            m[std::string(n64[i]) + "b"] = v[i] & 0xFF;
        }
    }
    m["rip"] = r.rip;
    m["eip"] = r.rip & 0xFFFFFFFFull;
    m["rflags"] = m["eflags"] = r.rflags;
    return m;
}

// Texte d'un point d'arrêt journal : {thread} et {hits} en décimal ; {address}, {rip} et toute autre expression
// entre accolades, évaluée avec les registres de l'arrêt, en hexadécimal : {rax}, {[rbp-8]},
// {[rsi]:1} (octet), {ecx:d} (décimal), {[rdi]:s} (chaîne, 64 caractères au plus). Échec : {expression?}.
// Suffixes après « : » : 1, 2 ou 4 (taille), d (décimal), s (chaîne).
std::string formatLogMessage(const Process& proc, std::string message, uint64_t address, uint32_t tid, uint64_t hits, const CpuRegisters& regs)
{
    replaceAll(message, "{thread}", std::to_string(tid));
    replaceAll(message, "{hits}", std::to_string(hits));
    SymbolMap syms = registerSymbols(regs);
    syms["address"] = address;
    syms["rip"] = regs.rip;
    std::string out;
    for (size_t at = 0; at < message.size();) {
        const size_t open = message.find('{', at);
        const size_t close = open == std::string::npos ? std::string::npos : message.find('}', open);
        if (close == std::string::npos) {
            out += message.substr(at);
            break;
        }
        out += message.substr(at, open - at);
        std::string expr = trim(message.substr(open + 1, close - open - 1)), format;
        if (const size_t colon = expr.rfind(':'); colon != std::string::npos && expr.find(']', colon) == std::string::npos) {
            format = trim(expr.substr(colon + 1));
            expr = trim(expr.substr(0, colon));
        }
        std::string lower = expr;
        std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        const auto v = lower.empty() ? std::nullopt : evaluateAddress(&proc, lower, nullptr, &syms);
        if (!v) {
            out += '{' + expr + "?}";
        } else if (format.find('s') != std::string::npos) {
            char text[65] = {};
            const size_t got = proc.read(*v, text, 64);
            std::string str(text, strnlen(text, got));
            for (char& c : str)
                if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) >= 0x7F) c = '.';
            out += '"' + str + '"';
        } else {
            uint64_t value = *v;
            for (char c : format)
                if (c == '1') value &= 0xFF;
                else if (c == '2') value &= 0xFFFF;
                else if (c == '4') value &= 0xFFFFFFFFull;
            if (format.find('d') != std::string::npos) out += std::to_string(value);
            else {
                char hex[24];
                std::snprintf(hex, sizeof hex, "%llX", static_cast<unsigned long long>(value));
                out += hex;
            }
        }
        at = close + 1;
    }
    return out;
}


// ====================================================================== état de la session

bool DebugSession::applyAssignments(const Process* proc, const std::string& assignments, CpuRegisters& regs,
                                    std::string* error)
{
    uint64_t* full[16] = {&regs.rax, &regs.rbx, &regs.rcx, &regs.rdx, &regs.rsi, &regs.rdi, &regs.rbp, &regs.rsp,
                          &regs.r8,  &regs.r9,  &regs.r10, &regs.r11, &regs.r12, &regs.r13, &regs.r14, &regs.r15};
    static const char* const n64[16] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                                        "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"};
    static const char* const n32[8] = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"};
    static const char* const n16[8] = {"ax", "bx", "cx", "dx", "si", "di", "bp", "sp"};
    static const char* const n8[8] = {"al", "bl", "cl", "dl", "sil", "dil", "bpl", "spl"};
    // Valeurs lues avant toute affectation : « rax = rbx; rbx = rax » échange les deux.
    const SymbolMap syms = registerSymbols(regs);
    std::string list = assignments;
    std::replace(list.begin(), list.end(), '\n', ';');
    bool any = false;
    for (auto& part : splitTop(list, ";")) {
        const std::string a = trim(part);
        if (a.empty()) continue;
        const auto eq = a.find('=');
        if (eq == std::string::npos || eq == 0) {
            if (error) *error = T("Affectation invalide : ") + a;
            return false;
        }
        std::string name = trim(a.substr(0, eq));
        std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        std::string err;
        auto v = evaluateAddress(proc, trim(a.substr(eq + 1)), &err, &syms);
        if (!v) {
            if (error) *error = T("Affectation invalide : ") + a + " (" + err + ")";
            return false;
        }
        bool done = false;
        for (int i = 0; i < 16 && !done; ++i) {
            const std::string r64 = n64[i];
            if (name == r64) *full[i] = *v, done = true;
            else if ((i < 8 && name == n32[i]) || (i >= 8 && name == r64 + "d")) *full[i] = *v & 0xFFFFFFFFull, done = true;
            else if ((i < 8 && name == n16[i]) || (i >= 8 && name == r64 + "w"))
                *full[i] = (*full[i] & ~0xFFFFull) | (*v & 0xFFFF), done = true;
            else if ((i < 8 && name == n8[i]) || (i >= 8 && name == r64 + "b"))
                *full[i] = (*full[i] & ~0xFFull) | (*v & 0xFF), done = true;
        }
        if (!done && (name == "rip" || name == "eip")) regs.rip = name == "eip" ? (*v & 0xFFFFFFFFull) : *v, done = true;
        if (!done && (name == "rflags" || name == "eflags")) regs.rflags = *v, done = true;
        if (!done) {
            if (error) *error = T("Registre inconnu : ") + name;
            return false;
        }
        any = true;
    }
    if (!any) {
        if (error) *error = T("expression vide");
        return false;
    }
    return true;
}

struct DebugSession::Impl {
    DebugSession& self;
    Process& proc;
    uint32_t pid = 0;
    int outputFd = -1; // pseudo-terminal des sorties du programme lancé (captureOutput)
    bool is64 = true;

    // Fil du débogueur et file de commandes.
    std::thread worker;
    std::thread::id workerId;
    std::mutex qMtx;
    std::condition_variable qCv;
    std::deque<std::function<void()>> queue;
    bool workerAlive = false; // sous qMtx
    std::atomic<bool> isAttached{false}, isStopped{false};
    uint64_t nextSessionId = 0;
    std::atomic<uint64_t> sessionId{0};
    std::atomic<bool> stealth{false}; // mode furtif (setStealth)
    std::atomic<bool> catching{false}; // des appels système sont surveillés (setSyscallCatches)
    std::vector<SyscallCatch> catches; // sous mtx
    // Les threads avancent d'appel système en appel système (PTRACE_SYSCALL).
    bool followSyscalls() const { return stealth || catching || timeActive; }
    // Temps caché (setHideTime). 'hiddenNs' : temps réel retranché des horloges du programme ; il grossit tant
    // que 'hideFrom' est posé (programme arrêté, pas à pas, trace), et à chaque arrêt interne d'un thread.
    std::atomic<bool> hideTime{false};
    std::atomic<bool> timeActive{false}; // le programme en cours a été lancé avec le temps caché
    int64_t hiddenNs = 0;
    int64_t hideFrom = 0;    // début de la période cachée en cours (0 : le programme tourne librement)
    int64_t hideEndedAt = 0; // fin de la dernière
    static int64_t monoNs()
    {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    }
    static int64_t realNs()
    {
        timespec now{};
        ::clock_gettime(CLOCK_REALTIME, &now);
        return int64_t(now.tv_sec) * 1'000'000'000 + now.tv_nsec;
    }
    void hideBegin()
    {
        if (timeActive && !hideFrom) {
            hideFrom = monoNs();
            hideFromReal = realNs();
        }
    }
    int64_t hideFromReal = 0; // heure réelle du début de la période cachée en cours
    void hideEnd()
    {
        if (!hideFrom) return;
        hideEndedAt = monoNs();
        hiddenNs += hideEndedAt - hideFrom;
        hideFrom = 0;
        // Historique pour les dates des fichiers : ce qui est écrit après le début de cette période cachée l'est
        // avec un retard de hiddenNs. Début plutôt que fin : les dates des fichiers viennent d'une horloge grossière
        // du noyau (en retard de quelques ms), et le programme n'écrit rien pendant la période. Les petits arrêts
        // internes qui suivent sont négligés (quelques microsecondes).
        if (hideFromReal) hideHistory.emplace_back(std::exchange(hideFromReal, 0), hiddenNs);
    }
    std::vector<std::pair<int64_t, int64_t>> hideHistory; // (heure réelle en ns, temps caché cumulé depuis)
    // Temps caché cumulé à l'heure réelle 't' (ns) : une date de fichier écrite à 't' est vue t - offsetAt(t).
    int64_t offsetAt(int64_t t) const
    {
        auto it = std::upper_bound(hideHistory.begin(), hideHistory.end(), t,
                                   [](int64_t v, const std::pair<int64_t, int64_t>& h) { return v < h.first; });
        return it == hideHistory.begin() ? 0 : std::prev(it)->second;
    }
    // Dates aux décalages 'offsets' de 'buf' : secondes sur secBytes (4 ou 8), nanosecondes sur nsecBytes, à la suite.
    void fixStatTimes(uint64_t buf, std::initializer_list<uint32_t> offsets, int secBytes, int nsecBytes);
    int64_t timeOffset() const { return hiddenNs + (hideFrom ? monoNs() - hideFrom : 0); }
    int unpackBp = 0;                 // point d'arrêt interne de runToUnpacked() (0 : aucun), sous mtx

    // Partagé avec les autres fils (lectures masquées, interface) : sous mtx.
    mutable std::mutex mtx;
    std::map<int, Bp> bps;
    int nextId = 1;
    std::map<uint64_t, uint8_t> swOrig; // octet d'origine sous chaque int3 posé
    std::map<uint64_t, int> swRefs;     // nombre de points d'arrêt (utilisateur + temporaires) par adresse
    std::optional<StopEvent> lastStop;
    uint64_t stopSequence = 0;
    std::function<void(const StopEvent&)> listener;
    std::function<void(const std::string&)> logListener;
    std::map<uint32_t, CpuRegisters> regsCache; // registres de chaque thread au dernier arrêt
    std::vector<TraceEntry> traceLog;
    size_t traceRead = 0;
    uint32_t current = 0;

    // Fil du débogueur uniquement.
    std::vector<std::pair<uint64_t, uint32_t>> temps; // points d'arrêt temporaires (adresse, thread ou 0)
    Mode mode = Mode::None;
    uint32_t stepTid = 0;
    bool lastWasRet = false;
    std::string untilCondition; // runUntilCondition
    long untilLeft = 0;
    bool untilOverCalls = true;
    int stepCount = 0;
    int traceLeft = 0;
    bool traceOverCalls = false;
    uint64_t traceLo = 0, traceHi = 0; // trace limitée à [traceLo, traceHi) : le reste est franchi d'un coup
    uint64_t runUntil = 0;             // prochain issueStep : point d'arrêt temporaire ici au lieu d'un pas
    uint64_t runUntilRsp = 0;          // avec lui : pile attendue à l'arrivée (0 : quelconque)
    uint64_t overRsp = 0;              // pile au retour de l'appel franchi ; plus bas, c'est un appel récursif qui revient
    // Pas à pas par ligne (Mode::Line).
    struct LineStep {
        enum class Phase { Walk, Called, Entering }; // dans la ligne ; un call vient d'être suivi ; prologue de la fonction appelée
        DebugSession::LineLookup lookup;
        DebugSession::FunctionLookup functionAt;
        std::map<uint64_t, LineSpan> spans; // déjà demandées, par début
        bool into = false, tail = false;    // tail : appel terminal franchi, l'arrivée est un retour
        Phase phase = Phase::Walk;
        std::string file;
        uint32_t line = 0;
        uint64_t previous = 0, entry = 0, back = 0, backRsp = 0;
        int trampoline = 0;
        std::optional<LineSpan> at(uint64_t a)
        {
            if (auto it = spans.upper_bound(a); it != spans.begin() && a < std::prev(it)->second.end) return std::prev(it)->second;
            auto s = lookup(a);
            if (s) spans[s->begin] = *s;
            return s;
        }
    } ln;
    // Fin du processus : code de sortie, ou signal qui l'a tué (relevés sur le thread principal).
    std::optional<int> exitCode;
    int exitSignal = 0;
    uint64_t dr[4] = {};
    uint64_t dr7 = 0;
    bool hwChanged = true;
    std::array<uint64_t, 4> guard{};    // registre libre surveillant l'octet d'un int3 (0 : aucun)
    bool guardCode = true;              // lectures du code sous les int3 signalées
    std::set<uint64_t> guardReported;   // lectures déjà signalées (une fois par point d'arrêt)
    // Pages de code sous un int3 rendues illisibles par une clé de protection (PKU) : une lecture par le programme
    // fait une faute ; il lit alors les octets d'origine, le temps d'un pas (shieldRead).
    int shieldKey = -1;                     // clé allouée dans le programme ; -1 : pas encore, -2 : indisponible
    std::map<uint64_t, int> shieldPages;    // page → protection d'origine (PROT_*)
    std::set<uint64_t> shieldReported;
    bool shieldWanted = false;              // le programme a lu son code sous un int3 (registre de surveillance)
    uint64_t entryPoint = 0;  // point d'entrée d'un processus lancé (launch)
    // Programme Windows lancé sous Wine : nom du .exe attendu ; dès qu'il est chargé, point d'arrêt
    // temporaire à son point d'entrée PE (celui de Wine n'intéresse pas l'utilisateur).
    std::string peWatch;
    std::chrono::steady_clock::time_point peWatchStart, peWatchLast;
    void checkPeWatch(bool now = false); // now : sans délai entre deux examens
    bool armPeEntry(); // point d'arrêt temporaire au point d'entrée du .exe s'il est chargé
#ifndef _WIN32
    // Lancement d'un .exe : les threads avancent d'appel système en appel système (PTRACE_SYSCALL) tant que le
    // .exe n'est pas repéré ; Wine nomme le processus (prctl PR_SET_NAME) avant d'appeler son point d'entrée.
    __ptrace_request resumeRequest() const;
    bool namesProcess(pid_t tid) const; // arrêt en sortie de prctl(PR_SET_NAME)
    pid_t foreignHeld = 0;              // thread étranger déjà arrêté (sortie d'appel système)
    std::map<pid_t, int> foreignSig;    // signal reçu par un thread étranger pendant son arrêt
    // Mode furtif : les threads avancent aussi d'appel système en appel système ; chaque arrêt passe par
    // onSyscallStop(), qui corrige en sortie d'appel ce qui trahirait le débogueur.
    bool traceMeDone = false;           // le programme a déjà appelé ptrace(PTRACE_TRACEME)
    // runToUnpacked() : appels système suivis jusqu'à ce qu'une image ELF sans fichier apparaisse (programme
    // qui se décompresse en mémoire) ; un point d'arrêt matériel est alors posé à son point d'entrée.
    bool unpackWatch = false;
    bool unpackCheck = false;           // un appel qui modifie les projections vient de se terminer
    bool unpackLoaderSeen = false;      // le chargeur intermédiaire d'UPX a déjà été laissé passer
    int unpackBudget = 0;               // appels système restants avant d'abandonner
    // Code écrit puis rendu exécutable dans une zone anonyme (sans en-tête ELF) : la zone est gardée non
    // exécutable ; sa première exécution (SIGSEGV) arrête le programme, les droits sont rendus.
    struct ArmedExec {
        uint64_t lo = 0, hi = 0;
        int prot = 0;
    };
    std::vector<ArmedExec> armedExec;
    bool protectRemote(pid_t tid, uint64_t lo, uint64_t len, int prot);
    void armExec(pid_t tid, uint64_t lo, uint64_t len, int prot);
    void disarmExec(pid_t tid); // droits rendus à toutes les zones gardées
    bool readsOwnFile(uint64_t address);
    bool firstExec(pid_t tid);  // SIGSEGV d'exécution dans une zone gardée : arrêt
    bool armUnpackedEntry();            // vrai si l'image existe et que le point d'arrêt est posé
    int idlePolls = 0;                  // tours de boucle sans événement (attente courte tant qu'il est petit)
    bool onSyscallStop(pid_t tid);      // vrai en sortie d'appel système
    void fixSyscallExit(pid_t tid, bool i386 = false); // mode furtif, décompression : corrections en sortie d'appel
    // Programme 32 bits : les corrections travaillent sur une vue x86-64 des registres (numéro traduit, arguments
    // ebx… ebp rangés dans rdi… r9) ; seul le résultat est réécrit, dans eax.
    bool fixingI386 = false;
    void setSyscallResult(pid_t tid, user_regs_struct& r);
    // Appels surveillés : arrêt demandé par le dernier onSyscallStop() (message vide : aucun).
    struct SysStop {
        std::string message;
        long nr = -1;
        bool exit = false;
    } sysStop;
    const SyscallCatch* catchFor(long nr) const; // sous mtx
    // nr : numéro x86-64 (-1 : appel i386 sans équivalent, alors nommé d'après nr32).
    void catchSyscallEntry(pid_t tid, long nr, const std::array<uint64_t, 6>& args, long nr32 = -1);
    void catchSyscallExit(pid_t tid, bool i386 = false);
    void logSysStop();                  // l'arrêt demandé n'aura pas lieu : il va au journal
    void followSyscallsChanged(bool was);
    // Temps caché.
    bool tscActive = false;   // rdtsc est fautive dans le programme : émulée par emulateTsc()
    double tscPerNs = 0;      // fréquence du compteur
    uint64_t lastTsc = 0;     // dernière valeur rendue (jamais décroissante)
    int64_t lastVirtual = 0;  // dernière heure monotone rendue, en temps du programme
    bool silentHid = false;   // silentStop() a ouvert une période cachée
    void startTimeControl(pid_t tid);
    // Processus auquel on s'attache (64 bits) : le vDSO est déjà utilisé ; ses fonctions d'horloge sont remplacées
    // par de vrais appels système (corrigés ensuite comme les autres), remises au détachement.
    void startTimeControlAttached();
    void updateShield();
    bool shieldRead(pid_t tid);
    void dropShield();
    std::optional<uint64_t> remoteCall(pid_t tid, long nr, const std::array<uint64_t, 6>& args);
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> vdsoPatches;
    int64_t clockOffset();    // décalage à retrancher d'une horloge lue maintenant
    void fixTimeEntry(pid_t tid, long nr, const std::array<uint64_t, 6>& args);
    void fixTimeEntryI386(pid_t tid, long nr, const std::array<uint64_t, 6>& args);
    void shiftDeadline(pid_t tid, uint64_t at, int word);
    void restoreDeadline(pid_t tid);
    void fixTimeExit(pid_t tid);
    void fixTimeExitI386(pid_t tid); // clock_gettime, clock_gettime64, gettimeofday, time d'un programme 32 bits
    bool emulateTsc(pid_t tid); // vrai si le SIGSEGV venait de rdtsc / rdtscp : registres mis à jour
    void noteStop(pid_t tid);
    void noteResume(pid_t tid);
    int64_t threadCpuNs(pid_t tid) const;
    void hideTracerPid(pid_t tid, user_regs_struct& r);
    void hideTracerPidVec(pid_t tid, user_regs_struct& r); // readv, preadv, preadv2 : tampons dispersés
    std::string statusFileOf(pid_t tid, int fd) const;     // chemin si fd désigne /proc/<pid>/status, vide sinon
    bool rewriteTracerPid(std::string& data) const;        // ligne TracerPid réécrite ; faux si rien à changer
    void hideParentName(pid_t tid, user_regs_struct& r); // /proc/<débogueur>/comm, cmdline, status, exe
    bool atSyscallInsn(uint64_t rip) const;
    void finishSyscallStep(pid_t tid);  // sortie de l'appel système d'un pas (LThread::sysStep)
#endif
    void stealthLog(const std::string& message) const;
    std::string tempMessage;  // message du prochain arrêt sur point d'arrêt temporaire
    bool launching = false;   // launch() en cours : le processus reste arrêté au premier événement
    LaunchOptions launchOptions; // arguments et entrée standard du programme lancé
    std::map<uint32_t, SignalPolicy> policies; // protégé par mtx
    SignalPolicy otherPolicy{false, true};
    SignalPolicy policyFor(uint32_t code) const
    {
        std::lock_guard lock(mtx);
        if (auto it = policies.find(code); it != policies.end()) return it->second;
        for (auto& i : knownSignals())
            if (i.code == code) return i.defaults;
        return otherPolicy;
    }

    Impl(DebugSession& s, Process& p) : self(s), proc(p) {}

    // ---------------------------------------------------------------- commandes

    // Exécute 'f' dans le fil du débogueur et attend son résultat.
    template <class F> auto call(F f) -> decltype(f())
    {
        using R = decltype(f());
        if (std::this_thread::get_id() == workerId) return f();
        auto task = std::make_shared<std::packaged_task<R()>>(std::move(f));
        auto fut = task->get_future();
        {
            std::unique_lock lock(qMtx);
            if (!workerAlive) {
                lock.unlock();
                (*task)();
                return fut.get();
            }
            queue.push_back([task] { (*task)(); });
        }
        qCv.notify_one();
        return fut.get();
    }
    // Sans attendre (pause, reprise…).
    void post(std::function<void()> f)
    {
        {
            std::lock_guard lock(qMtx);
            if (!workerAlive) return;
            queue.push_back(std::move(f));
        }
        qCv.notify_one();
    }
    bool runCommands()
    {
        std::deque<std::function<void()>> todo;
        {
            std::lock_guard lock(qMtx);
            todo.swap(queue);
        }
        for (auto& f : todo) f();
        return !todo.empty();
    }
    void waitForCommand(int ms) { waitForCommandFor(std::chrono::milliseconds(ms)); }
    void waitForCommandFor(std::chrono::microseconds d)
    {
        std::unique_lock lock(qMtx);
        qCv.wait_for(lock, d, [this] { return !queue.empty(); });
    }

    void workerLoop()
    {
#ifndef _WIN32
        auto nextExitCheck = std::chrono::steady_clock::now();
#endif
        while (isAttached) {
            runCommands();
            if (!isAttached) break;
            if (isStopped) {
#ifndef _WIN32
                const auto now = std::chrono::steady_clock::now();
                if (now >= nextExitCheck) {
                    pollStoppedExits();
                    nextExitCheck = now + std::chrono::milliseconds(100);
                }
#endif
                waitForCommand(50);
            } else {
                const bool busy = pollEvent();
                // Lancement d'un .exe : vérifié aussi pendant les rafales d'événements du démarrage de Wine.
                if (!peWatch.empty() && !isStopped) checkPeWatch();
                // Lancement d'un .exe : un arrêt par appel système ; attendre 1 ms entre deux rendrait le démarrage
                // de Wine (polices, registre…) des dizaines de fois plus lent.
                // Appels système suivis, trace : même cadence tant que les événements s'enchaînent, puis attente normale
                // (une trace à 1 ms par instruction serait cinquante fois plus lente).
#ifndef _WIN32
                idlePolls = busy ? 0 : std::min(idlePolls + 1, 1000);
                const bool quick = !peWatch.empty() || unpackWatch ||
                                   ((followSyscalls() || mode == Mode::Trace || mode >= Mode::UntilRet) && idlePolls < 200);
                // Appels système suivis (mode furtif…) : chaque appel arrête le programme. Une attente de 1 ms après
                // un calme rendrait les programmes à beaucoup d'appels (Wine : des milliers par fenêtre) si lents que
                // leurs propres délais expirent (explorer de Wine ne démarre pas, le programme quitte sans fenêtre).
                const int idleWait = followSyscalls() ? 100 : 1000;
#else
                const bool quick = !peWatch.empty();
                const int idleWait = 1000;
#endif
                if (!busy) waitForCommandFor(std::chrono::microseconds(quick ? 20 : idleWait));
            }
        }
        {
            std::lock_guard lock(qMtx);
            workerAlive = false;
        }
        runCommands(); // commandes arrivées pendant le détachement : elles échouent proprement
    }

    // ---------------------------------------------------------------- points d'arrêt

    bool swAt(uint64_t a) const
    {
        std::lock_guard lock(mtx);
        return swRefs.count(a) != 0;
    }
    // Écriture de code (int3, octets d'origine) : aussi dans une projection partagée sans droit d'écriture
    // (memfd d'UPX), si tous les threads sont arrêtés. Fil du débogueur seulement.
    bool writeCode(uint64_t a, const void* buffer, size_t size);
    bool insertSw(uint64_t a)
    {
        std::lock_guard lock(mtx);
        if (int& n = swRefs[a]; n++ > 0) return true;
        uint8_t orig = 0;
        const uint8_t cc = 0xCC;
        if (proc.readRaw(a, &orig, 1) != 1 || !writeCode(a, &cc, 1)) {
            swRefs.erase(a);
            return false;
        }
        swOrig[a] = orig;
        return true;
    }
    void removeSw(uint64_t a)
    {
        std::lock_guard lock(mtx);
        auto it = swRefs.find(a);
        if (it == swRefs.end() || --it->second > 0) return;
        swRefs.erase(it);
        writeCode(a, &swOrig[a], 1);
        swOrig.erase(a);
    }
    // Octet d'origine remis le temps d'un pas (le thread exécute l'instruction réelle).
    void liftSw(uint64_t a)
    {
        std::lock_guard lock(mtx);
        if (auto it = swOrig.find(a); it != swOrig.end()) writeCode(a, &it->second, 1);
    }
    void dropSw(uint64_t a)
    {
        std::lock_guard lock(mtx);
        if (swOrig.count(a)) {
            const uint8_t cc = 0xCC;
            writeCode(a, &cc, 1);
        }
    }
    bool insertTemp(uint64_t a, uint32_t tid)
    {
        if (!insertSw(a)) return false;
        temps.emplace_back(a, tid);
        overRsp = 0;
        return true;
    }
    void clearTemps()
    {
        for (auto& [a, t] : temps) removeSw(a);
        temps.clear();
    }
    bool isTemp(uint64_t a, uint32_t tid) const
    {
        for (auto& [ta, tt] : temps)
            if (ta == a && (tt == 0 || tt == tid)) return true;
        return false;
    }
    bool hwExecAt(uint64_t a) const
    {
        std::lock_guard lock(mtx);
        for (auto& [id, b] : bps)
            if (b.slot >= 0 && b.info.kind == WatchKind::Execute && b.info.address == a) return true;
        return false;
    }
    // Répartit les points d'arrêt matériels actifs sur DR0-DR3. Registres restants (Linux) : l'octet d'un int3
    // est surveillé en lecture, pour signaler un programme qui relit son code (somme de contrôle).
    void assignSlots()
    {
        std::lock_guard lock(mtx);
        int slot = 0;
        dr7 = 0;
        guard.fill(0);
        for (auto& [id, b] : bps) {
            b.slot = -1;
            if (!b.info.hardware || !b.info.enabled || slot >= 4) continue;
            b.slot = slot;
            dr[slot] = b.info.address;
            dr7 |= dr7Bits(slot, b.info.kind, b.info.length);
            ++slot;
        }
#ifndef _WIN32
        if (guardCode)
            for (auto& [id, b] : bps) {
                if (slot >= 4) break;
                if (b.info.hardware || !b.info.enabled || b.info.kind != WatchKind::Execute || id == unpackBp) continue;
                if (std::find(guard.begin(), guard.end(), b.info.address) != guard.end()) continue;
                guard[static_cast<size_t>(slot)] = b.info.address;
                dr[slot] = b.info.address;
                dr7 |= dr7Bits(slot, WatchKind::Access, 1);
                ++slot;
            }
#endif
        for (int s = slot; s < 4; ++s) dr[s] = 0;
        hwChanged = true;
    }
#ifndef _WIN32
    // Registre 'slot' surveillant l'octet d'un int3 : lecture du code par le programme, signalée une fois.
    bool guardHit(int slot, uint64_t rip)
    {
        uint64_t a = 0;
        {
            std::lock_guard lock(mtx);
            a = guard[static_cast<size_t>(slot)];
            if (!a || !guardReported.insert(a).second) return a != 0;
            shieldWanted = true; // désormais, toutes les pages sous un int3 sont gardées par une clé
        }
        char text[320];
        std::snprintf(text, sizeof text, T("Le programme lit le code sous le point d'arrêt %s (lecture juste avant %s) : "
                                           "il vérifie peut-être son code, préférez un point d'arrêt matériel."),
                      proc.describeAddress(a).c_str(), proc.describeAddress(rip).c_str());
        stealthLog(text);
        return true;
    }
#endif
    int hardwareInUse(int except) const
    {
        std::lock_guard lock(mtx);
        int n = 0;
        for (auto& [id, b] : bps)
            if (id != except && b.info.hardware && b.info.enabled) ++n;
        return n;
    }
    bool conditionHolds(const Breakpoint& b, const CpuRegisters& regs) const
    {
        if (b.condition.empty()) return true;
        if (b.condition.rfind("lua:", 0) == 0) return true; // condition Lua : décidée par la console Lua (Workspace)
        auto r = evaluateCondition(&proc, b.condition, regs, nullptr);
        return !r || *r; // condition invalide : on s'arrête, l'utilisateur verra pourquoi
    }

    // ---------------------------------------------------------------- arrêts

    void report(StopReason reason, uint32_t tid, int bp, std::string message = {}, uint32_t signal = 0, std::optional<uint64_t> fault = {},
                int64_t sysNr = -1, bool sysExit = false)
    {
        const bool targeting = mode == Mode::StepOver || mode == Mode::RunTo;
        mode = Mode::None;
        hideBegin(); // le temps d'arrêt, puis celui des pas et des traces, n'existe pas pour le programme
        std::map<uint32_t, CpuRegisters> regs = readAllRegisters();
        StopEvent e;
        e.reason = reason;
        if (!regs.count(tid) && !regs.empty()) tid = regs.begin()->first;
        e.threadId = tid;
        e.address = regs.count(tid) ? regs[tid].rip : 0;
        e.reachedRunTarget = targeting && (reason == StopReason::Breakpoint || reason == StopReason::Step) && isTemp(e.address, tid);
        if (e.reachedRunTarget && message.empty()) message = tempMessage;
        clearTemps();
        tempMessage.clear();
        e.breakpoint = bp;
        e.signal = signal;
        e.faultAddress = fault.value_or(0);
        e.hasFaultAddress = fault.has_value();
        e.syscall = sysNr;
        e.syscallExit = sysExit;
        e.message = std::move(message);
        std::function<void(const StopEvent&)> l;
        {
            std::lock_guard lock(mtx);
            regsCache = std::move(regs);
            current = tid;
            if (bp)
                if (auto it = bps.find(bp); it != bps.end()) e.breakpointHits = it->second.info.hits;
            e.sequence = ++stopSequence;
            lastStop = e;
            isStopped = true; // l'arrêt et ses registres sont maintenant consultables
            l = listener;
        }
        if (l) l(e);
    }
    void notifyEnd(StopReason reason)
    {
        isAttached = false;
        timeActive = false;
        hideFrom = 0;
        isStopped = false;
        registerDebugHooks(pid, nullptr);
        {
            std::lock_guard lock(gSessionsMtx);
            gSessions.erase(pid);
        }
        std::vector<std::function<void()>> removed;
        std::function<void(const StopEvent&)> l;
        StopEvent e;
        e.reason = reason;
        if (reason == StopReason::Exited) {
            char text[160] = {};
            if (exitCode) {
                e.exitCode = exitCode;
                std::snprintf(text, sizeof text, T("Le processus s'est terminé (code de sortie %d)."), *exitCode);
            } else if (exitSignal) {
                e.signal = static_cast<uint32_t>(exitSignal);
#ifndef _WIN32
                const std::string name = exitSignal == SIGKILL ? "SIGKILL" : DebugSession::signalName(e.signal);
#else
                const std::string name = DebugSession::signalName(e.signal);
#endif
                std::snprintf(text, sizeof text, T("Le processus s'est terminé : tué par le signal %s."), name.c_str());
            }
            e.message = text;
        }
        exitCode.reset();
        exitSignal = 0;
        {
            std::lock_guard lock(mtx);
            for (auto& [id, b] : bps)
                if (b.onRemoved) removed.push_back(b.onRemoved);
            bps.clear();
            swOrig.clear();
            swRefs.clear();
            regsCache.clear();
            shieldKey = -1;
            shieldPages.clear();
            shieldReported.clear();
            shieldWanted = false;
            e.sequence = ++stopSequence;
            lastStop = e;
            l = listener;
        }
        temps.clear();
        tempMessage.clear();
        for (auto& f : removed) f();
        if (l) l(e);
    }

    // Point d'arrêt atteint par 'tid' (registres 'regs', rip avant l'instruction pour une exécution).
    // Renvoie vrai si le jeu a été arrêté.
    bool breakpointHit(int id, uint32_t tid, const CpuRegisters& regs)
    {
        Breakpoint info;
        std::function<void(const CpuRegisters&, uint32_t)> onHit;
        std::function<void(const std::string&)> logListener;
        {
            std::lock_guard lock(mtx);
            auto it = bps.find(id);
            if (it == bps.end() || !it->second.info.enabled) return false;
            ++it->second.info.hits;
            info = it->second.info;
            onHit = it->second.onHit;
            logListener = this->logListener;
        }
        if (!conditionHolds(info, regs)) return false;
        bool unpacked = false;
        {
            std::lock_guard lock(mtx);
            if ((unpacked = id == unpackBp)) {
                bps.erase(id);
                unpackBp = 0;
            }
        }
        if (unpacked) {
            assignSlots();
            mode = Mode::None;
            stopAll();
            report(StopReason::Step, tid, 0, T("Arrêté au point d'entrée du programme décompressé."));
            return true;
        }
        if (info.action == BreakpointAction::Log) {
            if (onHit) onHit(regs, tid);
            if (logListener && !info.logMessage.empty()) {
                logListener(formatLogMessage(proc, info.logMessage, info.address, tid, info.hits, regs));
            }
            return false;
        }
        if (info.action == BreakpointAction::SetRegisters) {
            CpuRegisters nr = regs;
            if (applyAssignments(&proc, info.assignments, nr, nullptr)) writeRegisters(tid, nr, nullptr);
            return false;
        }
        stopAll();
        report(StopReason::Breakpoint, tid, id);
        return true;
    }
    int softwareBreakpointAt(uint64_t a) const
    {
        std::lock_guard lock(mtx);
        for (auto& [id, b] : bps)
            if (!b.info.hardware && b.info.enabled && b.info.address == a && b.info.kind == WatchKind::Execute) return id;
        return 0;
    }
    // Un retour d'appel peut partager son int3 temporaire avec un point d'arrêt de l'utilisateur.
    bool handleSoftwareStop(uint32_t tid, const CpuRegisters& regs)
    {
        const bool temporary = isTemp(regs.rip, tid);
        // Fonction récursive : un appel plus profond revient au même endroit. Le nôtre n'est pas terminé.
        if (temporary && overRsp && regs.rsp < overRsp) {
            if (const int id = softwareBreakpointAt(regs.rip); id && breakpointHit(id, tid, regs)) return true;
            runUntilRsp = overRsp;
            runUntil = regs.rip;
            clearTemps();
            issueStep(tid, true);
            return true;
        }
        if (temporary && (mode == Mode::StepOut || mode == Mode::Trace || mode >= Mode::UntilRet)) {
            clearTemps();
            lastWasRet = false;
            stepped(tid, regs);
            return true;
        }
        if (const int id = softwareBreakpointAt(regs.rip); id && breakpointHit(id, tid, regs)) return true;
        if (!temporary) return false;
        stopAll();
        report(StopReason::Step, tid, 0, std::exchange(tempMessage, {}));
        return true;
    }
    int breakpointForSlot(int slot) const
    {
        std::lock_guard lock(mtx);
        for (auto& [id, b] : bps)
            if (b.slot == slot) return id;
        return 0;
    }

    // Trace : relève ce que l'instruction précédente a écrit, puis enregistre celle qui va s'exécuter avec ses
    // octets et son accès mémoire. Les lectures se font hors de mtx (elles passent par maskRead).
    void traceRecord(uint32_t tid, const CpuRegisters& regs)
    {
        uint64_t prevAddress = 0, prev2Address = 0;
        uint8_t prevSize = 0, prev2Size = 0, prevSpan = 0;
        {
            std::lock_guard lock(mtx);
            if (!traceLog.empty() && !traceLog.back().memDone && traceLog.back().threadId == tid) {
                const TraceEntry& p = traceLog.back();
                if (p.memSize) prevAddress = p.memAddress, prevSize = p.memSize;
                if (p.memSpan && p.memWrite && p.wide) prevSpan = p.memSpan;
                if (p.mem2Size && p.mem2Write) prev2Address = p.mem2Address, prev2Size = p.mem2Size;
            }
        }
        uint64_t after = 0, after2 = 0;
        const bool gotAfter = prevSize && proc.read(prevAddress, &after, prevSize) == prevSize;
        const bool gotAfter2 = prev2Size && proc.read(prev2Address, &after2, prev2Size) == prev2Size;
        uint8_t wideAfter[64];
        const bool gotWide = prevSpan && proc.read(prevAddress, wideAfter, prevSpan) == prevSpan;
        TraceEntry e;
        e.address = regs.rip;
        e.threadId = tid;
        e.regs = regs;
        if (auto ins = disassembleOne(proc, regs.rip)) {
            e.length = static_cast<uint8_t>(std::min<size_t>(ins->bytes.size(), e.bytes.size()));
            std::copy_n(ins->bytes.begin(), e.length, e.bytes.begin());
            const uint8_t word = is64 ? 8 : 4;
            const uint64_t mask = is64 ? ~0ull : 0xFFFFFFFFull;
            const bool pushes = ins->mnemonic == "push" || ins->isCall, pops = ins->mnemonic == "pop" || ins->isRet;
            if (auto ea = effectiveAddress(*ins, regs, is64); ea && ins->mem.size && ins->mnemonic != "lea" && ins->mnemonic != "nop") {
                e.memAddress = *ea;
                e.memSize = std::min<uint8_t>(ins->mem.size, 8);
                if (ins->mem.size > 8) e.memSpan = ins->mem.size;
                e.memWrite = ins->mem.write;
                // Second accès : autre opérande mémoire (movs, cmps), ou la pile (push [mem], pop [mem], call [mem]).
                if (auto ea2 = effectiveAddress(*ins, ins->mem2, regs, is64); ea2 && ins->mem2.size) {
                    e.mem2Address = *ea2;
                    e.mem2Size = std::min<uint8_t>(ins->mem2.size, 8);
                    if (ins->mem2.size > 8) e.mem2Span = ins->mem2.size;
                    e.mem2Write = ins->mem2.write;
                } else if (pushes) {
                    e.mem2Address = (regs.rsp - word) & mask;
                    e.mem2Size = word;
                    e.mem2Write = true;
                } else if (pops) {
                    e.mem2Address = regs.rsp & mask;
                    e.mem2Size = word;
                }
            } else if (pushes) {
                e.memAddress = (regs.rsp - word) & mask;
                e.memSize = word;
                e.memWrite = true;
            } else if (pops) {
                e.memAddress = regs.rsp & mask;
                e.memSize = word;
            }
            if (e.memSize && proc.read(e.memAddress, &e.memBefore, e.memSize) != e.memSize) e.memSize = 0;
            if (e.memSize && e.memSpan && e.memSpan <= 64) {
                auto wide = std::make_shared<std::vector<uint8_t>>(e.memSpan * 2u);
                if (proc.read(e.memAddress, wide->data(), e.memSpan) == e.memSpan) e.wide = std::move(wide);
            }
            if (e.mem2Size && proc.read(e.mem2Address, &e.mem2Before, e.mem2Size) != e.mem2Size) e.mem2Size = 0;
        }
        std::lock_guard lock(mtx);
        if ((gotAfter || gotAfter2) && !traceLog.empty()) {
            if (gotAfter) traceLog.back().memAfter = after;
            if (gotWide && traceLog.back().wide && traceLog.back().wide->size() == prevSpan * 2u)
                std::memcpy(traceLog.back().wide->data() + prevSpan, wideAfter, prevSpan);
            if (gotAfter2) traceLog.back().mem2After = after2;
            traceLog.back().memDone = true;
        }
        traceLog.push_back(e);
    }

    // Prochaine instruction du pas à pas par ligne : un call est suivi ou franchi.
    void issueLineStep(uint32_t tid, const CpuRegisters& regs)
    {
        ln.previous = regs.rip;
        const auto ins = ln.into && ln.phase == LineStep::Phase::Walk ? disassembleOne(proc, regs.rip) : std::nullopt;
        const bool follow = ins && ins->isCall;
        if (follow) {
            ln.phase = LineStep::Phase::Called;
            ln.back = ins->end();
            ln.backRsp = regs.rsp;
            ln.trampoline = 0;
        }
        issueStep(tid, !follow);
    }
    void lineStepped(uint32_t tid, const CpuRegisters& regs)
    {
        using Phase = LineStep::Phase;
        auto stop = [&](std::string message = {}) {
            stopAll();
            report(StopReason::Step, tid, 0, std::move(message));
        };
        // Un pas n'exécute pas l'int3 posé là où il arrive : le point d'arrêt compte quand même.
        int bp = 0;
        {
            std::lock_guard lock(mtx);
            for (const auto& [id, b] : bps)
                if (b.info.enabled && b.info.kind == WatchKind::Execute && b.info.address == regs.rip) bp = id;
        }
        if (bp && breakpointHit(bp, tid, regs)) return;
        if (++stepCount > kMaxStepOut) return stop(T("Pas à pas par ligne interrompu : la ligne ne se termine pas."));
        const bool returned = std::exchange(ln.tail, false) || lastWasRet;
        const auto span = ln.at(regs.rip);
        if (ln.phase == Phase::Called) {
            if (!span) {
                // Souche (PLT, table d'import) : la suivre. Sinon, fonction sans source : jusqu'à son retour.
                const auto ins = disassembleOne(proc, regs.rip);
                if (ins && ++ln.trampoline < 8 && ((ins->isJump && !ins->conditional) || ins->mnemonic.starts_with("endbr"))) {
                    issueStep(tid, false);
                    return;
                }
                ln.phase = Phase::Walk;
                runUntil = ln.back;
                runUntilRsp = ln.backRsp;
                issueStep(tid, true);
                return;
            }
            ln.file = span->file;
            ln.line = span->line;
            ln.entry = regs.rip;
            // Le corps commence dès la première instruction : pas de prologue à passer.
            if (span->starts && span->severalLines && span->begin == regs.rip) return stop();
            ln.phase = Phase::Entering;
            issueLineStep(tid, regs);
            return;
        }
        if (returned) return stop(); // l'appelant, au milieu de la ligne qui a fait l'appel
        const bool starts = span && span->starts && span->begin == regs.rip;
        if (ln.phase == Phase::Entering) {
            if (starts && regs.rip != ln.entry) return stop();
            issueLineStep(tid, regs);
            return;
        }
        // Appel terminal (« return f(x) » compilé en jmp) : l'adresse de retour est au sommet de la pile.
        const bool other = span ? starts && !ln.into && ln.functionAt(regs.rip) == regs.rip : true;
        if (other && ln.functionAt(regs.rip) != ln.functionAt(ln.previous)) {
            const size_t word = is64 ? 8 : 4;
            uint64_t back = 0;
            if (proc.read(regs.rsp, &back, word) != word || !ln.at(back)) return stop();
            ln.tail = true;
            runUntil = back;
            runUntilRsp = regs.rsp + word;
            issueStep(tid, true);
            return;
        }
        if (span && (span->line != ln.line || span->file != ln.file)) {
            if (starts) return stop();
            // Au milieu d'une autre ligne (code réordonné) : c'est d'elle qu'il faut maintenant sortir.
            ln.file = span->file;
            ln.line = span->line;
        }
        issueLineStep(tid, regs);
    }

    // Pas terminé pour 'tid' : décide de la suite selon le mode.
    void stepped(uint32_t tid, const CpuRegisters& regs)
    {
        switch (mode) {
        case Mode::StepInto:
        case Mode::StepOver:
            stopAll();
            report(StopReason::Step, tid, 0);
            return;
        case Mode::StepOut:
            if (lastWasRet || ++stepCount > kMaxStepOut) {
                stopAll();
                report(StopReason::Step, tid, 0, lastWasRet ? std::string() : std::string(T("Pas à pas sortant interrompu : aucun ret rencontré.")));
                return;
            }
            issueStep(tid, true);
            return;
        case Mode::UntilRet:
        case Mode::UntilBranch: {
            // Arrêt sur l'instruction, avant de l'exécuter : valeur de retour (rax) ou drapeaux encore modifiables.
            const auto ins = disassembleOne(proc, regs.rip);
            if (ins && (ins->isRet || (mode == Mode::UntilBranch && ins->isJump))) {
                stopAll();
                report(StopReason::Step, tid, 0);
                return;
            }
            if (++stepCount > kMaxStepOut) {
                stopAll();
                report(StopReason::Step, tid, 0,
                       mode == Mode::UntilRet ? T("Exécution jusqu'au ret interrompue : aucun ret rencontré.")
                                              : T("Exécution jusqu'au prochain saut interrompue : aucun saut rencontré."));
                return;
            }
            issueStep(tid, true);
            return;
        }
        case Mode::UntilCondition: {
            std::string err;
            const auto holds = evaluateCondition(&proc, untilCondition, regs, &err);
            if (!holds || *holds) {
                stopAll();
                report(StopReason::Step, tid, 0,
                       holds ? std::string(T("Condition vraie : ")) + untilCondition
                             : std::string(T("Condition illisible, exécution arrêtée : ")) + err);
                return;
            }
            if (--untilLeft <= 0) {
                stopAll();
                report(StopReason::Step, tid, 0, std::string(T("Condition toujours fausse après le nombre d'instructions permis : ")) + untilCondition);
                return;
            }
            issueStep(tid, untilOverCalls);
            return;
        }
        case Mode::Line: lineStepped(tid, regs); return;
        case Mode::Trace: {
            if (traceHi && (regs.rip < traceLo || regs.rip >= traceHi)) {
                // Hors du module (appel ou saut vers une bibliothèque) : l'exécution reprend jusqu'à l'adresse de
                // retour, au sommet de la pile. Sortie par un ret, ou retour ailleurs : la trace s'arrête.
                // Liaison paresseuse : la souche PLT commune empile deux mots avant de sauter au chargeur, l'adresse
                // de retour est alors le troisième.
                uint64_t ret = 0;
                const size_t word = is64 ? 8 : 4;
                for (int slot = 0; slot < 3 && !lastWasRet; ++slot) {
                    uint64_t v = 0;
                    if (proc.read(regs.rsp + slot * word, &v, word) == word && v >= traceLo && v < traceHi) {
                        ret = v;
                        break;
                    }
                }
                if (!ret) {
                    stopAll();
                    report(StopReason::Trace, tid, 0, T("Trace arrêtée : l'exécution a quitté le module."));
                    return;
                }
                runUntil = ret;
                issueStep(tid, true);
                return;
            }
            traceRecord(tid, regs);
            if (--traceLeft <= 0) {
                stopAll();
                report(StopReason::Trace, tid, 0);
                return;
            }
            issueStep(tid, traceOverCalls);
            return;
        }
        default: continueThread(tid); return;
        }
    }

    // ---------------------------------------------------------------- commandes d'exécution

    void startStep(Mode m)
    {
        if (!isStopped) return;
        uint32_t tid;
        {
            std::lock_guard lock(mtx);
            tid = regsCache.count(current) ? current : regsCache.empty() ? 0 : regsCache.begin()->first;
        }
        if (!tid) return;
        mode = m;
        stepTid = tid;
        stepCount = 0;
        if (m == Mode::Trace) {
            CpuRegisters first;
            {
                std::lock_guard lock(mtx);
                traceLog.clear();
                traceRead = 0;
                first = regsCache[tid];
            }
            traceRecord(tid, first);
        }
        if (m == Mode::Trace && traceLeft <= 0) {
            report(StopReason::Trace, tid, 0);
            return;
        }
        isStopped = false;
        resumeAll(tid);
        if (m == Mode::Line) {
            CpuRegisters first;
            {
                std::lock_guard lock(mtx);
                first = regsCache[tid];
            }
            if (const auto span = ln.at(first.rip)) ln.file = span->file, ln.line = span->line;
            issueLineStep(tid, first);
            return;
        }
        issueStep(tid, stepsOverCalls(m) || (m == Mode::Trace && traceOverCalls) || (m == Mode::UntilCondition && untilOverCalls));
    }
    void resumeCmd()
    {
        if (!isStopped) return;
        mode = Mode::None;
        isStopped = false;
        hideEnd();
        resumeAll(0);
    }
    void runToCmd(uint64_t address)
    {
        if (!isStopped) return;
        if (!insertTemp(address, 0)) {
            // Code où l'int3 ne s'écrit pas : le programme partirait jusqu'au bout.
            report(StopReason::Step, current, 0, T("Impossible d'écrire le point d'arrêt (int3) à cette adresse.") + std::string(" ") +
                                                     T("Essayez un point d'arrêt matériel : il n'écrit rien dans le code."));
            return;
        }
        mode = Mode::RunTo;
        isStopped = false;
        hideEnd();
        resumeAll(0);
    }
    void pauseCmd()
    {
        if (isStopped || !isAttached) return;
        mode = Mode::None;
        stopAll();
        if (isStopped || !isAttached) return; // un point d'arrêt a été atteint entre-temps
        report(StopReason::Pause, mainThread(), 0);
    }
    // Registres de débogage modifiés pendant que le jeu tourne : arrêt invisible, application, reprise.
    void applyHardwareNow()
    {
        assignSlots();
        if (isStopped || !isAttached) return; // appliqué à la reprise
        silentStop();
        silentResume();
    }

    // ---------------------------------------------------------------- plateforme
    bool platformAttach(std::string* error);
    bool platformLaunch(const std::string& path, const std::string& cwd, std::string* error);
    void platformDetach();
    bool start(const std::function<bool(std::string*)>& platform, std::string* error);
    bool pollEvent();                // traite un événement ; faux s'il n'y en avait pas
    void stopAll();                  // arrête tous les threads
    void resumeAll(uint32_t except); // reprend tous les threads sauf 'except' (qui va faire un pas)
    void silentStop();
    void silentResume();
    void issueStep(uint32_t tid, bool overCalls);
    void continueThread(uint32_t tid);
    uint32_t mainThread() const;
    std::map<uint32_t, CpuRegisters> readAllRegisters();
    bool writeRegisters(uint32_t tid, const CpuRegisters& regs, std::string* error);
    XmmRegisters readXmm(uint32_t tid);
    std::optional<uint64_t> syscall(long nr, const std::array<uint64_t, 6>& args, std::string* error);

#ifndef _WIN32
    struct LThread {
        bool stopped = false;
        int pendingSig = 0;
        bool groupStop = false;
        bool drApplied = false;
        bool stepping = false;     // PTRACE_SINGLESTEP en cours
        bool rfOnResume = false;   // repartir sans redéclencher le point d'arrêt matériel d'exécution
        uint64_t reinsertAt = 0;   // int3 retiré le temps d'un pas
        bool pendingStep = false;  // pas terminé pendant un arrêt général : à traiter à la reprise
        bool inSyscall = false;    // appels suivis : arrêté ou reparti depuis une entrée d'appel système
        bool sysStep = false;      // appels suivis : pas sur un appel système, mené par PTRACE_SYSCALL
        long sysNr = -1;           // appel surveillé en cours (catchSyscallEntry)
        std::string sysText;       // « nom(arguments) » relevé à son entrée
        // Temps caché : arrêt interne en cours, dernière reprise, temps processeur à cette reprise.
        int64_t stopAt = 0, resumedAt = 0, cpuAt = -1;
        bool userRun = false;      // reparti en mode utilisateur : jusqu'au prochain arrêt, il ne dort pas
        uint64_t timeFixAddr = 0;  // échéance absolue décalée à l'entrée d'un appel système : à remettre
        uint64_t timeFixOrig[2] = {};
        uint8_t timeFixWord = 8;   // taille des deux champs de l'échéance (4 : timespec d'un programme 32 bits)
    };
    std::map<pid_t, LThread> threads;
    bool silentWasStopped = false;
    // Lancement d'un .exe sous Wine : processus créés par le programme lancé (suivis automatiquement par
    // PTRACE_O_TRACEFORK), thread → processus. Celui qui charge le .exe remplace le processus de la session.
    std::map<pid_t, pid_t> foreign;
    bool followForks = false;
    void pollForeign();
    void handleForeign(pid_t tid, int status);
    void stopForeignGroup(pid_t tgid);
    void detachForeignGroup(pid_t tgid);
    void switchToForeign(pid_t tgid);

    void applyDr(pid_t tid);
    void pollStoppedExits();
    pid_t waitThread(int* status, bool block);
    pid_t unknownStatus = 0; // waitThread : thread déjà récupéré ailleurs, statut inconnu
    void noteExit(pid_t tid, int status);
    void discardReplacedImage(pid_t tid);
    void onStoppedWhileStopping(pid_t tid, int status);
    void handleTrap(pid_t tid);
    void stepOverSoftware(pid_t tid);
    CpuRegisters toRegs(const user_regs_struct& r) const;
#else
    HANDLE hProcess = nullptr;
    std::map<DWORD, HANDLE> threads;
    std::map<DWORD, uint64_t> tebs, wowTebs; // thread → TEB (base de gs), et TEB 32 bits (base de fs)
    DWORD firstThread = 0;
    bool wow = false;
    bool eventPending = false;
    DEBUG_EVENT pending{};
    bool attachBreakSeen = false;
    bool wowBreakSeen = false;
    bool pauseRequested = false;
    std::optional<DWORD> exceptionStatus; // arrêt sur une exception : statut de reprise (transmise ou non)
    std::map<DWORD, uint64_t> reinsert;    // int3 à reposer après le pas du thread
    std::set<DWORD> stepping;              // threads en pas à pas (TF)
    std::set<DWORD> silentContinue;        // pas pour franchir un int3, puis reprise sans arrêt

    bool getContext(DWORD tid, CpuRegisters& out);
    uint64_t tebOf(DWORD tid);
    bool setContextFlags(DWORD tid, uint64_t setFlags, uint64_t clearFlags);
    bool setIp(DWORD tid, uint64_t ip);
    void applyDrAll();
    void continueEvent(DWORD status);
    void handleException(const DEBUG_EVENT& ev);

    // Mode furtif : PEB (BeingDebugged, NtGlobalFlag) et fonctions de ntdll détournées dans le programme.
    std::vector<uint64_t> dllBases;                  // modules annoncés par LOAD_DLL_DEBUG_EVENT
    std::map<uint64_t, std::vector<uint8_t>> detours; // adresse → octets d'origine
    bool wowLoaderPending = false;                   // 32 bits lancé : second point d'arrêt du chargeur attendu
    void resetStealth();
    void applyStealth(bool on);
    bool setPebDebugged(bool debugged, bool flags); // faux si BeingDebugged n'a pas pu être écrit
    bool installDetours(std::string* why);
    void removeDetours();
    bool readMem(uint64_t a, void* out, size_t n) const;
    bool writeMem(uint64_t a, const void* in, size_t n) const;
#endif
};

// ====================================================================== condition

std::optional<bool> DebugSession::evaluateCondition(const Process* proc, const std::string& condition,
                                                    const CpuRegisters& regs, std::string* error)
{
    const SymbolMap syms = registerSymbols(regs);
    const std::string cond = trim(condition);
    if (cond.empty()) return true;
    auto value = [&](const std::string& text) -> std::optional<uint64_t> {
        std::string t = trim(text);
        std::transform(t.begin(), t.end(), t.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (t.empty()) {
            if (error) *error = T("expression vide");
            return std::nullopt;
        }
        return evaluateAddress(proc, t, error, &syms);
    };
    bool anyTrue = false;
    for (auto& alt : splitTop(cond, "||")) {
        bool allTrue = true;
        for (auto& part : splitTop(alt, "&&")) {
            std::string p = trim(part);
            static const char* const ops[] = {"==", "!=", "<=", ">=", "<", ">"};
            size_t at = std::string::npos;
            std::string op;
            int depth = 0;
            for (size_t i = 0; i < p.size() && at == std::string::npos; ++i) {
                if (p[i] == '[' || p[i] == '(') ++depth;
                if (p[i] == ']' || p[i] == ')') --depth;
                if (depth) continue;
                for (const char* o : ops)
                    if (p.compare(i, std::strlen(o), o) == 0) {
                        at = i;
                        op = o;
                        break;
                    }
            }
            bool ok;
            if (at == std::string::npos) {
                auto v = value(p);
                if (!v) return std::nullopt;
                ok = *v != 0;
            } else {
                auto a = value(p.substr(0, at)), b = value(p.substr(at + op.size()));
                if (!a || !b) return std::nullopt;
                ok = op == "==" ? *a == *b : op == "!=" ? *a != *b : op == "<=" ? *a <= *b : op == ">=" ? *a >= *b
                   : op == "<"  ? *a < *b  : *a > *b;
            }
            allTrue = allTrue && ok;
        }
        anyTrue = anyTrue || allTrue;
    }
    return anyTrue;
}

// ====================================================================== API publique

DebugSession::DebugSession(Process& proc) : d(std::make_unique<Impl>(*this, proc)) {}

DebugSession::~DebugSession() { detach(); }

DebugSession* DebugSession::forPid(uint32_t pid)
{
    std::lock_guard lock(gSessionsMtx);
    auto it = gSessions.find(pid);
    return it == gSessions.end() ? nullptr : it->second;
}

bool DebugSession::attach(std::string* error)
{
    if (attached()) return true;
    if (!d->proc.isOpen()) {
        if (error) *error = T("Aucun processus ouvert.");
        return false;
    }
    if (d->worker.joinable()) d->worker.join();
    d->pid = d->proc.pid();
    d->is64 = d->proc.is64Bit();
    {
        std::lock_guard lock(gSessionsMtx);
        if (gSessions.count(d->pid)) {
            if (error) *error = T("Un débogueur est déjà attaché à ce processus.");
            return false;
        }
    }
    return d->start([this](std::string* err) { return d->platformAttach(err); }, error);
}

uint32_t DebugSession::launch(const std::string& path, const std::string& workingDir, std::string* error, const LaunchOptions& options)
{
    d->launchOptions = options;
    if (attached()) detach();
    closeProgramOutput();
    if (d->worker.joinable()) d->worker.join();
    d->pid = 0;
    d->is64 = true;
    d->entryPoint = 0;
    d->peWatch.clear();
    const bool ok = d->start([this, path, workingDir](std::string* err) {
        d->launching = true;
        const bool r = d->platformLaunch(path, workingDir, err);
        d->launching = false;
        return r;
    }, error);
    return ok ? d->pid : 0;
}

void DebugSession::runToEntry()
{
    d->post([this] {
        d->is64 = d->proc.isOpen() ? d->proc.is64Bit() : d->is64;
        if (!d->isStopped) return;
        if (!d->peWatch.empty()) {
#ifndef _WIN32
            // .exe déjà chargé (session passée au processus créé par Wine) : arrêt à son point d'entrée.
            if (d->armPeEntry()) {
                d->isStopped = false;
                d->resumeAll(0);
                return;
            }
#endif
            // Programme Windows : le point d'entrée sera posé quand Wine aura chargé le .exe.
            d->peWatchStart = d->peWatchLast = std::chrono::steady_clock::now();
            d->resumeCmd();
            return;
        }
        if (!d->entryPoint) {
            d->resumeCmd();
            return;
        }
        d->tempMessage = T("Arrêté au point d'entrée du programme.");
        d->runToCmd(d->entryPoint);
    });
}

bool DebugSession::Impl::start(const std::function<bool(std::string*)>& platform, std::string* error)
{
    sessionId = ++nextSessionId;
    {
        std::lock_guard lock(mtx);
        bps.clear();
        swOrig.clear();
        swRefs.clear();
        regsCache.clear();
        shieldKey = -1;
        shieldPages.clear();
        shieldReported.clear();
        shieldWanted = false;
        lastStop.reset();
        traceLog.clear();
    }
    // L'attachement se fait dans le fil du débogueur : ptrace n'accepte que le fil qui s'est attaché.
    std::promise<std::pair<bool, std::string>> done;
    auto fut = done.get_future();
    isAttached = true;
    isStopped = false;
    {
        std::lock_guard lock(qMtx);
        workerAlive = true;
        queue.clear();
    }
    worker = std::thread([this, &done, &platform] {
        workerId = std::this_thread::get_id();
        std::string err;
        const bool ok = platform(&err);
        if (!ok) {
            sessionId = 0;
            isAttached = false;
            isStopped = false;
            {
                std::lock_guard lock(qMtx);
                workerAlive = false;
            }
            done.set_value({false, err});
            return;
        }
        {
            std::lock_guard lock(gSessionsMtx);
            gSessions[pid] = &self;
        }
        registerDebugHooks(pid, &self);
        done.set_value({true, {}});
        workerLoop();
    });
    auto [ok, err] = fut.get();
    if (!ok) {
        worker.join();
        if (error) *error = err;
    }
    return ok;
}

void DebugSession::detach()
{
    if (d->isAttached) d->call([this] {
        if (!d->isAttached) return;
        d->platformDetach();
        d->notifyEnd(StopReason::Detached);
    });
    if (d->worker.joinable() && std::this_thread::get_id() != d->workerId) d->worker.join();
}

bool DebugSession::attached() const { return d->isAttached; }
uint64_t DebugSession::sessionId() const { return d->sessionId; }
int DebugSession::programOutputFd() const { return d->outputFd; }
void DebugSession::closeProgramOutput()
{
#ifndef _WIN32
    if (d->outputFd >= 0) ::close(d->outputFd);
#endif
    d->outputFd = -1;
}
bool DebugSession::stopped() const { return d->isAttached && d->isStopped; }

void DebugSession::setListener(std::function<void(const StopEvent&)> listener)
{
    std::lock_guard lock(d->mtx);
    d->listener = std::move(listener);
}

void DebugSession::setLogListener(std::function<void(const std::string&)> listener)
{
    std::lock_guard lock(d->mtx);
    d->logListener = std::move(listener);
}

std::optional<StopEvent> DebugSession::lastStop() const
{
    std::lock_guard lock(d->mtx);
    return d->lastStop;
}

std::optional<StopEvent> DebugSession::dismissBreakpointAtRunTarget(uint64_t sequence)
{
    return d->call([&]() -> std::optional<StopEvent> {
        std::lock_guard lock(d->mtx);
        auto& e = d->lastStop;
        if (!d->isStopped || !e || e->sequence != sequence || !e->reachedRunTarget || e->reason != StopReason::Breakpoint) return {};
        e->reason = StopReason::Step;
        e->breakpoint = 0;
        e->breakpointHits = 0;
        return e;
    });
}

bool DebugSession::matchesStop(uint64_t sequence, uint32_t thread, std::optional<uint64_t> pc) const
{
    return d->call([&] {
        std::lock_guard lock(d->mtx);
        if (!d->isAttached || !d->isStopped || !d->lastStop || d->lastStop->sequence != sequence || d->current != thread)
            return false;
        const auto regs = d->regsCache.find(thread);
        return !pc || (regs != d->regsCache.end() && regs->second.rip == *pc);
    });
}

void DebugSession::pause() { d->post([this] { d->pauseCmd(); }); }
void DebugSession::resume() { d->post([this] { d->resumeCmd(); }); }
void DebugSession::stepInto() { d->post([this] { d->startStep(Mode::StepInto); }); }
void DebugSession::stepOver() { d->post([this] { d->startStep(Mode::StepOver); }); }
void DebugSession::stepOut() { d->post([this] { d->startStep(Mode::StepOut); }); }
void DebugSession::runUntilReturn() { d->post([this] { d->startStep(Mode::UntilRet); }); }
void DebugSession::runUntilBranch() { d->post([this] { d->startStep(Mode::UntilBranch); }); }

bool DebugSession::runUntilCondition(const std::string& condition, int maxInstructions, bool overCalls, std::string* error)
{
    std::string err;
    // Vérifiée avec des registres nuls ; une condition qui lit la mémoire ([rbp-0x14]) peut échouer ici seulement.
    if (!evaluateCondition(&d->proc, condition, CpuRegisters{}, &err) && condition.find('[') == std::string::npos) {
        if (error) *error = err;
        return false;
    }
    const std::string cond = trim(condition);
    d->post([this, cond, maxInstructions, overCalls] {
        d->untilCondition = cond;
        d->untilLeft = std::clamp(maxInstructions, 1, 100'000'000);
        d->untilOverCalls = overCalls;
        d->startStep(Mode::UntilCondition);
    });
    return true;
}
void DebugSession::stepLine(bool into, LineLookup lines, FunctionLookup functionAt)
{
    d->post([this, into, lines = std::move(lines), functionAt = std::move(functionAt)] {
        if (!d->isStopped) return;
        d->ln = {};
        d->ln.lookup = lines;
        d->ln.functionAt = functionAt;
        d->ln.into = into;
        d->runUntil = 0;
        d->startStep(Mode::Line);
    });
}
void DebugSession::runTo(uint64_t address) { d->post([this, address] { d->runToCmd(address); }); }

void DebugSession::trace(int count, bool overCalls, uint64_t rangeStart, uint64_t rangeEnd)
{
    d->post([this, count, overCalls, rangeStart, rangeEnd] {
        d->traceLeft = std::clamp(count, 1, 1'000'000) - 1;
        d->traceOverCalls = overCalls;
        d->traceLo = rangeStart;
        d->traceHi = rangeEnd > rangeStart ? rangeEnd : 0;
        d->runUntil = 0;
        d->startStep(Mode::Trace);
    });
}

std::vector<TraceEntry> DebugSession::traceLog() const
{
    std::lock_guard lock(d->mtx);
    return d->traceLog;
}

std::vector<uint64_t> DebugSession::takeTraceAddresses()
{
    std::lock_guard lock(d->mtx);
    std::vector<uint64_t> result;
    if (d->traceRead < d->traceLog.size()) {
        result.reserve(d->traceLog.size() - d->traceRead);
        while (d->traceRead < d->traceLog.size()) result.push_back(d->traceLog[d->traceRead++].address);
    }
    return result;
}

std::vector<uint32_t> DebugSession::threads() const
{
    std::lock_guard lock(d->mtx);
    std::vector<uint32_t> out;
    for (auto& [tid, r] : d->regsCache) out.push_back(tid);
    return out;
}

// ====================================================================== signaux et exceptions

const std::vector<SignalInfo>& DebugSession::knownSignals()
{
#ifndef _WIN32
    static const std::vector<SignalInfo> list = {
        {SIGSEGV, "SIGSEGV", "Accès mémoire invalide", {true, true}},
        {SIGBUS, "SIGBUS", "Erreur de bus (accès mal aligné ou fichier tronqué)", {true, true}},
        {SIGILL, "SIGILL", "Instruction illégale", {true, true}},
        {SIGFPE, "SIGFPE", "Erreur arithmétique (division par zéro…)", {true, true}},
        {SIGABRT, "SIGABRT", "Abandon (abort, assertion)", {true, true}},
        {SIGSYS, "SIGSYS", "Appel système refusé (seccomp)", {true, true}},
        {SIGINT, "SIGINT", "Interruption (Ctrl+C)", {false, true}},
        {SIGTERM, "SIGTERM", "Demande de fin", {false, true}},
        {SIGHUP, "SIGHUP", "Terminal fermé", {false, true}},
        {SIGQUIT, "SIGQUIT", "Quitter (Ctrl+\\)", {false, true}},
        {SIGPIPE, "SIGPIPE", "Écriture dans un tube fermé", {false, true}},
        {SIGUSR1, "SIGUSR1", "Signal utilisateur 1", {false, true}},
        {SIGUSR2, "SIGUSR2", "Signal utilisateur 2", {false, true}},
        {SIGALRM, "SIGALRM", "Minuterie (alarm)", {false, true}},
        {SIGVTALRM, "SIGVTALRM", "Minuterie virtuelle", {false, true}},
        {SIGPROF, "SIGPROF", "Minuterie de profilage", {false, true}},
        {SIGCHLD, "SIGCHLD", "Processus enfant terminé ou arrêté", {false, true}},
        {SIGWINCH, "SIGWINCH", "Fenêtre du terminal redimensionnée", {false, true}},
        {SIGIO, "SIGIO", "Entrée / sortie possible", {false, true}},
        {SIGURG, "SIGURG", "Données urgentes sur un socket", {false, true}},
        {SIGXCPU, "SIGXCPU", "Limite de temps processeur dépassée", {false, true}},
        {SIGXFSZ, "SIGXFSZ", "Limite de taille de fichier dépassée", {false, true}},
    };
#else
    static const std::vector<SignalInfo> list = {
        {EXCEPTION_ACCESS_VIOLATION, "EXCEPTION_ACCESS_VIOLATION", "Accès mémoire invalide", {true, true}},
        {EXCEPTION_ILLEGAL_INSTRUCTION, "EXCEPTION_ILLEGAL_INSTRUCTION", "Instruction illégale", {true, true}},
        {EXCEPTION_PRIV_INSTRUCTION, "EXCEPTION_PRIV_INSTRUCTION", "Instruction privilégiée", {true, true}},
        {EXCEPTION_INT_DIVIDE_BY_ZERO, "EXCEPTION_INT_DIVIDE_BY_ZERO", "Division entière par zéro", {true, true}},
        {EXCEPTION_INT_OVERFLOW, "EXCEPTION_INT_OVERFLOW", "Dépassement entier", {true, true}},
        {EXCEPTION_STACK_OVERFLOW, "EXCEPTION_STACK_OVERFLOW", "Débordement de pile", {true, true}},
        {EXCEPTION_ARRAY_BOUNDS_EXCEEDED, "EXCEPTION_ARRAY_BOUNDS_EXCEEDED", "Dépassement de tableau", {true, true}},
        {EXCEPTION_IN_PAGE_ERROR, "EXCEPTION_IN_PAGE_ERROR", "Page illisible", {true, true}},
        {EXCEPTION_DATATYPE_MISALIGNMENT, "EXCEPTION_DATATYPE_MISALIGNMENT", "Accès mal aligné", {true, true}},
        {EXCEPTION_FLT_DIVIDE_BY_ZERO, "EXCEPTION_FLT_DIVIDE_BY_ZERO", "Division flottante par zéro", {false, true}},
        {EXCEPTION_FLT_INVALID_OPERATION, "EXCEPTION_FLT_INVALID_OPERATION", "Opération flottante invalide", {false, true}},
        {EXCEPTION_FLT_OVERFLOW, "EXCEPTION_FLT_OVERFLOW", "Dépassement flottant", {false, true}},
        {EXCEPTION_GUARD_PAGE, "EXCEPTION_GUARD_PAGE", "Page de garde atteinte", {false, true}},
        {0xE06D7363u, "C++ EH", "Exception C++ (throw)", {false, true}},
        // Delphi et C++Builder lèvent leurs exceptions par RaiseException, très souvent en fonctionnement
        // normal (conversions, VCL) : les arrêter rendrait le programme indébogable.
        {0x0EEDFADEu, "Delphi EH", "Exception Delphi (raise)", {false, true}},
        {0x0EEFFACEu, "C++Builder EH", "Exception C++Builder (throw)", {false, true}},
        {0x406D1388u, "SET_THREAD_NAME", "Nom de thread (MSVC)", {false, true}},
        {0x40010006u, "DBG_PRINTEXCEPTION_C", "OutputDebugString", {false, true}},
        {0x4001000Au, "DBG_PRINTEXCEPTION_WIDE_C", "OutputDebugStringW", {false, true}},
        {0x40010005u, "DBG_CONTROL_C", "Ctrl+C", {false, true}},
    };
#endif
    return list;
}

std::string DebugSession::signalName(uint32_t code)
{
    for (auto& i : knownSignals())
        if (i.code == code) return std::string(i.name) + " — " + T(i.description);
#ifndef _WIN32
    return "signal " + std::to_string(code);
#else
    char buf[32];
    std::snprintf(buf, sizeof buf, "exception 0x%08X", code);
    return buf;
#endif
}

void DebugSession::setSignalPolicy(uint32_t code, SignalPolicy policy)
{
    std::lock_guard lock(d->mtx);
    d->policies[code] = policy;
}

void DebugSession::setOtherSignalsPolicy(SignalPolicy policy)
{
    std::lock_guard lock(d->mtx);
    d->otherPolicy = policy;
}

SignalPolicy DebugSession::signalPolicy(uint32_t code) const { return d->policyFor(code); }

void DebugSession::Impl::stealthLog(const std::string& message) const
{
    std::function<void(const std::string&)> l;
    {
        std::lock_guard lock(mtx);
        l = logListener;
    }
    if (l) l(message);
}

void DebugSession::setStealth(bool on)
{
    const bool was = d->followSyscalls();
    if (d->stealth.exchange(on) == on) return;
#ifndef _WIN32
    d->post([this, was] { d->followSyscallsChanged(was); });
#else
    (void)was;
    d->post([this, on] {
        if (d->isAttached) d->applyStealth(on);
    });
#endif
}

void DebugSession::setSyscallCatches(std::vector<SyscallCatch> catches)
{
    const bool was = d->followSyscalls();
    {
        std::lock_guard lock(d->mtx);
        d->catching = !catches.empty();
        d->catches = std::move(catches);
    }
#ifndef _WIN32
    d->post([this, was] { d->followSyscallsChanged(was); });
#else
    (void)was;
#endif
}

std::vector<SyscallCatch> DebugSession::syscallCatches() const
{
    std::lock_guard lock(d->mtx);
    return d->catches;
}

bool DebugSession::stealth() const { return d->stealth; }

void DebugSession::setHideTime(bool on)
{
    d->hideTime = on;
#ifndef _WIN32
    // Activé pendant une session (programme arrêté) : effet immédiat, par le vDSO comme après attachement.
    if (on && d->isAttached && !d->timeActive)
        d->post([this] {
            if (d->isStopped && !d->timeActive && d->vdsoPatches.empty() && d->peWatch.empty()) {
                d->startTimeControlAttached();
                if (d->timeActive) d->hideBegin(); // arrêté maintenant : ce temps-là est déjà caché
            }
        });
#endif
}
bool DebugSession::hideTime() const { return d->hideTime; }
bool DebugSession::timeHidden() const { return d->timeActive; }

void DebugSession::runToUnpacked()
{
#ifndef _WIN32
    d->post([this] {
        if (!d->isStopped) return;
        if (!d->armUnpackedEntry()) {
            d->unpackWatch = true;
            d->unpackCheck = false;
            d->unpackLoaderSeen = false;
            d->unpackBudget = 200000;
        }
        d->resumeCmd();
    });
#endif
}

bool DebugSession::signalPending() const
{
    if (!stopped()) return false;
    return d->call([this]() -> bool {
        if (!d->isStopped || !d->lastStop || d->lastStop->reason != StopReason::Signal) return false;
#ifndef _WIN32
        auto it = d->threads.find(static_cast<pid_t>(d->lastStop->threadId));
        return it != d->threads.end() && it->second.pendingSig != 0;
#else
        return d->exceptionStatus && *d->exceptionStatus == DBG_EXCEPTION_NOT_HANDLED;
#endif
    });
}

void DebugSession::discardSignal()
{
    d->call([this]() -> bool {
        if (!d->lastStop || d->lastStop->reason != StopReason::Signal) return false;
#ifndef _WIN32
        auto it = d->threads.find(static_cast<pid_t>(d->lastStop->threadId));
        if (it != d->threads.end()) it->second.pendingSig = 0;
#else
        if (d->exceptionStatus) d->exceptionStatus = DBG_CONTINUE;
#endif
        return true;
    });
}

uint32_t DebugSession::currentThread() const
{
    std::lock_guard lock(d->mtx);
    return d->current;
}

void DebugSession::setCurrentThread(uint32_t tid)
{
    std::lock_guard lock(d->mtx);
    if (d->regsCache.count(tid)) d->current = tid;
}

std::optional<CpuRegisters> DebugSession::registers(uint32_t tid) const
{
    std::lock_guard lock(d->mtx);
    auto it = d->regsCache.find(tid);
    if (it == d->regsCache.end()) return std::nullopt;
    return it->second;
}

XmmRegisters DebugSession::xmm(uint32_t tid) const
{
    if (!stopped()) return {};
    return d->call([this, tid] { return d->isStopped ? d->readXmm(tid) : XmmRegisters{}; });
}

std::optional<CpuRegisters> DebugSession::registersAtStop(uint64_t sequence, uint32_t tid) const
{
    std::lock_guard lock(d->mtx);
    if (!d->isStopped || !d->lastStop || d->lastStop->sequence != sequence) return std::nullopt;
    auto it = d->regsCache.find(tid);
    return it == d->regsCache.end() ? std::nullopt : std::optional<CpuRegisters>(it->second);
}

bool DebugSession::setRegisters(uint32_t tid, const CpuRegisters& regs, std::string* error)
{
    return d->call([&]() -> bool {
        if (!d->isAttached || !d->isStopped) {
            if (error) *error = T("Le jeu doit être arrêté pour modifier les registres.");
            return false;
        }
        if (!d->writeRegisters(tid, regs, error)) return false;
        std::lock_guard lock(d->mtx);
        d->regsCache[tid] = regs;
        return true;
    });
}

int DebugSession::addBreakpoint(uint64_t address, WatchKind kind, int length, bool hardware, std::string* error,
                                BreakpointAction action, std::function<void(const CpuRegisters&, uint32_t)> onHit,
                                std::function<void()> onRemoved)
{
    return d->call([&]() -> int {
        if (!d->isAttached) {
            if (error) *error = T("Le débogueur n'est pas attaché.");
            return 0;
        }
        if (kind != WatchKind::Execute) hardware = true; // écriture / accès : registres de débogage seulement
        if (kind == WatchKind::Execute) length = 1;
        if (length != 1 && length != 2 && length != 4 && length != 8) length = 4;
        while (length > 1 && address % static_cast<uint64_t>(length)) length /= 2;
        if (hardware && d->hardwareInUse(0) >= 4) {
            if (error) *error = T("Les 4 registres de débogage sont déjà utilisés (points d'arrêt matériels et surveillances).");
            return 0;
        }
        if (!hardware) {
            std::lock_guard lock(d->mtx);
            for (auto& [id, b] : d->bps)
                if (!b.info.hardware && b.info.address == address && b.info.action == action) return id;
        }
        if (!hardware && !d->insertSw(address)) {
            if (error)
                *error = T("Impossible d'écrire le point d'arrêt (int3) à cette adresse.") + std::string(" ") +
                         T("Essayez un point d'arrêt matériel : il n'écrit rien dans le code.");
            return 0;
        }
        int id;
        {
            std::lock_guard lock(d->mtx);
            id = d->nextId++;
            Bp b;
            b.info.id = id;
            b.info.address = address;
            b.info.kind = kind;
            b.info.length = length;
            b.info.hardware = hardware;
            b.info.action = action;
            b.onHit = std::move(onHit);
            b.onRemoved = std::move(onRemoved);
            d->bps[id] = std::move(b);
        }
        if (hardware || d->guardCode) d->applyHardwareNow();
        return id;
    });
}

bool DebugSession::removeBreakpoint(int id)
{
    return d->call([&]() -> bool {
        Bp b;
        {
            std::lock_guard lock(d->mtx);
            auto it = d->bps.find(id);
            if (it == d->bps.end()) return false;
            b = std::move(it->second);
            d->bps.erase(it);
        }
        if (!b.info.hardware && b.info.enabled) d->removeSw(b.info.address);
        if (b.info.hardware || d->guardCode) d->applyHardwareNow();
        return true;
    });
}

bool DebugSession::setBreakpointEnabled(int id, bool enabled, std::string* error)
{
    return d->call([&]() -> bool {
        Breakpoint info;
        {
            std::lock_guard lock(d->mtx);
            auto it = d->bps.find(id);
            if (it == d->bps.end()) return false;
            if (it->second.info.enabled == enabled) return true;
            info = it->second.info;
        }
        if (info.hardware && enabled && d->hardwareInUse(id) >= 4) {
            if (error) *error = T("Les 4 registres de débogage sont déjà utilisés (points d'arrêt matériels et surveillances).");
            return false;
        }
        if (!info.hardware) {
            if (enabled && !d->insertSw(info.address)) return false;
            if (!enabled) d->removeSw(info.address);
        }
        {
            std::lock_guard lock(d->mtx);
            d->bps[id].info.enabled = enabled;
        }
        if (info.hardware || d->guardCode) d->applyHardwareNow();
        return true;
    });
}

bool DebugSession::setBreakpointCondition(int id, const std::string& condition, std::string* error)
{
    // Vérifie avec des registres nuls. Une condition qui lit la mémoire ([rdi+10]) ne peut pas être
    // vérifiée ainsi (adresse invalide) : elle est acceptée telle quelle.
    std::string err;
    const bool lua = trim(condition).rfind("lua:", 0) == 0; // évaluée en Lua à chaque arrêt
    if (!lua && !evaluateCondition(&d->proc, condition, CpuRegisters{}, &err) && condition.find('[') == std::string::npos) {
        if (error) *error = err;
        return false;
    }
    std::lock_guard lock(d->mtx);
    auto it = d->bps.find(id);
    if (it == d->bps.end()) return false;
    it->second.info.condition = trim(condition);
    return true;
}

bool DebugSession::setBreakpointAssignments(int id, const std::string& assignments, std::string* error)
{
    const std::string a = trim(assignments);
    if (!a.empty()) {
        CpuRegisters test;
        // Validation sans mémoire : une lecture [x] ne peut échouer qu'à l'exécution.
        if (!applyAssignments(nullptr, a, test, error) && a.find('[') == std::string::npos) return false;
    }
    std::lock_guard lock(d->mtx);
    auto it = d->bps.find(id);
    if (it == d->bps.end() || it->second.info.action == BreakpointAction::Log) return false;
    it->second.info.assignments = a;
    it->second.info.action = a.empty() ? BreakpointAction::Break : BreakpointAction::SetRegisters;
    return true;
}

bool DebugSession::setBreakpointLogMessage(int id, const std::string& message)
{
    std::lock_guard lock(d->mtx);
    auto it = d->bps.find(id);
    if (it == d->bps.end()) return false;
    it->second.info.logMessage = trim(message);
    if (it->second.info.logMessage.empty()) {
        it->second.info.action = it->second.info.assignments.empty() ? BreakpointAction::Break : BreakpointAction::SetRegisters;
    } else {
        it->second.info.action = BreakpointAction::Log;
        it->second.info.assignments.clear();
    }
    return true;
}

std::vector<Breakpoint> DebugSession::breakpoints() const
{
    std::lock_guard lock(d->mtx);
    std::vector<Breakpoint> out;
    for (auto& [id, b] : d->bps)
        if (id != d->unpackBp && (b.info.action != BreakpointAction::Log || !b.info.logMessage.empty())) out.push_back(b.info);
    return out;
}

int DebugSession::breakpointAt(uint64_t address) const
{
    std::lock_guard lock(d->mtx);
    for (auto& [id, b] : d->bps)
        if (b.info.action != BreakpointAction::Log && b.info.kind == WatchKind::Execute && b.info.address == address)
            return id;
    return 0;
}

void DebugSession::maskRead(uint64_t address, void* buffer, size_t size) const
{
    std::lock_guard lock(d->mtx);
    if (d->swOrig.empty()) return;
    auto* out = static_cast<uint8_t*>(buffer);
    for (auto it = d->swOrig.lower_bound(address); it != d->swOrig.end() && it->first < address + size; ++it)
        out[it->first - address] = it->second;
}

bool DebugSession::writeThrough(uint64_t address, const void* buffer, size_t size)
{
    std::vector<uint8_t> data(static_cast<const uint8_t*>(buffer), static_cast<const uint8_t*>(buffer) + size);
    std::unique_lock lock(d->mtx);
    const auto first = d->swOrig.lower_bound(address);
    const auto end = size > UINT64_MAX - address ? d->swOrig.end() : d->swOrig.lower_bound(address + size);
    for (auto it = first; it != end; ++it)
        data[it->first - address] = 0xCC;
    if (!d->proc.writeRaw(address, data.data(), data.size())) {
        // Projection partagée sans droit d'écriture (memfd d'UPX) : écriture par le fil du débogueur.
        lock.unlock();
        if (!d->call([&] {
                std::lock_guard relock(d->mtx);
                for (auto it = d->swOrig.lower_bound(address); it != d->swOrig.end() && it->first - address < size; ++it)
                    data[it->first - address] = 0xCC;
                return d->writeCode(address, data.data(), data.size());
            }))
            return false;
        lock.lock();
    }
    for (auto it = d->swOrig.lower_bound(address); it != d->swOrig.end() && it->first - address < size; ++it)
        it->second = static_cast<const uint8_t*>(buffer)[it->first - address];
    return true;
}

std::optional<uint64_t> DebugSession::remoteSyscall(long nr, const std::array<uint64_t, 6>& args, std::string* error)
{
    return d->call([&]() -> std::optional<uint64_t> {
        if (!d->isAttached) {
            if (error) *error = T("Le débogueur n'est pas attaché.");
            return std::nullopt;
        }
        return d->syscall(nr, args, error);
    });
}

void DebugSession::onTracer(const std::function<void()>& f) { d->call(f); }

#ifdef _WIN32
uint32_t DebugSession::forkStopped(std::string* error)
{
    if (error) *error = T("Le Labo n'est pas encore disponible sous Windows.");
    return 0;
}

void DebugSession::dropFork(uint32_t) {}
#else
namespace {
void clearDr6(pid_t tid);
}

uint32_t DebugSession::forkStopped(std::string* error)
{
    return d->call([&]() -> uint32_t {
        auto fail = [&](const char* why) {
            if (error) *error = why;
            return 0u;
        };
        if (!d->isAttached || !d->isStopped) return fail(T("Le programme doit être arrêté sous le débogueur."));
        const pid_t tid = static_cast<pid_t>(d->threads.count(static_cast<pid_t>(d->current)) ? d->current : d->mainThread());
        auto& t = d->threads[tid];
        user_regs_struct r{};
        if (!t.stopped || ::ptrace(PTRACE_GETREGS, tid, nullptr, &r) != 0) return fail(T("Le programme doit être arrêté sous le débogueur."));
        if (r.cs != (d->is64 ? 0x33u : 0x23u)) // Wine (WoW64) : bibliothèques 64 bits d'un programme 32 bits
            return fail(T("Le thread n'est pas dans le code du programme : avancez jusqu'à une de ses fonctions."));
        if (t.inSyscall) return fail(T("Le thread est au milieu d'un appel système : avancez d'un pas."));
        const uint64_t gadget = ptraceutil::findSyscallGadget(d->pid);
        if (!gadget) return fail(T("aucune instruction syscall trouvée dans le processus"));
        long pending = 0;
        const pid_t c = ptraceutil::forkStoppedThread(tid, gadget, 0, &pending);
        clearDr6(tid);
        if (pending) t.pendingSig = static_cast<int>(pending);
        if (!c) return fail(T("Impossible de cloner le programme (appel système refusé ?)."));
        ::ptrace(PTRACE_SETOPTIONS, c, nullptr,
                 reinterpret_cast<void*>(long(PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACEEXEC |
                                              PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL)));
        std::lock_guard lock(d->mtx);
        for (const auto& [at, orig] : d->swOrig) {
            errno = 0;
            const uint64_t word = at & ~7ull;
            const long v = ::ptrace(PTRACE_PEEKDATA, c, reinterpret_cast<void*>(word), nullptr);
            if (errno) continue;
            const int shift = static_cast<int>(at - word) * 8;
            const uint64_t fixed = (static_cast<uint64_t>(v) & ~(0xFFull << shift)) | (uint64_t(orig) << shift);
            ::ptrace(PTRACE_POKEDATA, c, reinterpret_cast<void*>(word), reinterpret_cast<void*>(fixed));
        }
        if (d->timeActive) { // rdtsc rendue fautive par le temps caché : rétablie dans le double
            constexpr long kPrctl = 157;
            ptraceutil::syscallOnStoppedThread(c, gadget, kPrctl, {26 /* PR_SET_TSC */, 1, 0, 0, 0, 0}, &pending);
        }
        return static_cast<uint32_t>(c);
    });
}

void DebugSession::dropFork(uint32_t pid)
{
    d->call([&] {
        const pid_t c = static_cast<pid_t>(pid);
        ::kill(c, SIGKILL);
        int st = 0;
        while (::waitpid(c, &st, __WALL) == c && WIFSTOPPED(st)) {}
        // Enfant du programme, qui ignore son existence : c'est à nous de le lui faire ramasser.
        constexpr long kWait4 = 61;
        if (d->isAttached) d->syscall(kWait4, {pid, 0, __WALL | WNOHANG, 0, 0, 0}, nullptr);
    });
}
#endif

int DebugSession::addLogBreakpoint(uint64_t address, WatchKind kind, int length,
                                   std::function<void(const CpuRegisters&, uint32_t)> onHit,
                                   std::function<void()> onRemoved, std::string* error)
{
    return addBreakpoint(address, kind, length, true, error, BreakpointAction::Log, std::move(onHit), std::move(onRemoved));
}

void DebugSession::removeLogBreakpoint(int id) { removeBreakpoint(id); }

#ifndef _WIN32
// ====================================================================== Linux (ptrace)

namespace {

const long kDrOff = static_cast<long>(offsetof(struct user, u_debugreg));

void* drAddr(int i) { return reinterpret_cast<void*>(kDrOff + i * static_cast<long>(sizeof(long))); }

bool isGroupStopSignal(int sig) { return sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU; }

std::vector<pid_t> taskList(uint32_t pid)
{
    std::vector<pid_t> out;
    std::string path = "/proc/" + std::to_string(pid) + "/task";
    if (DIR* dir = ::opendir(path.c_str())) {
        while (auto* e = ::readdir(dir)) {
            char* end = nullptr;
            long t = std::strtol(e->d_name, &end, 10);
            if (end && !*end && t > 0) out.push_back(static_cast<pid_t>(t));
        }
        ::closedir(dir);
    }
    return out;
}

uint64_t peekDr6(pid_t tid)
{
    errno = 0;
    long v = ::ptrace(PTRACE_PEEKUSER, tid, drAddr(6), nullptr);
    return errno ? 0 : static_cast<uint64_t>(v);
}

void clearDr6(pid_t tid) { ::ptrace(PTRACE_POKEUSER, tid, drAddr(6), nullptr); }

} // namespace

CpuRegisters DebugSession::Impl::toRegs(const user_regs_struct& r) const
{
    return CpuRegisters{r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp, r.r8, r.r9, r.r10,
                        r.r11, r.r12, r.r13, r.r14, r.r15, r.rip, r.eflags, r.cs, r.fs_base, r.gs_base};
}

bool DebugSession::Impl::platformAttach(std::string* error)
{
    threads.clear();
    for (pid_t tid : taskList(pid))
        if (::ptrace(PTRACE_SEIZE, tid, nullptr, reinterpret_cast<void*>(PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_TRACESYSGOOD)) == 0)
            threads[tid] = {};
    if (threads.empty()) {
        *error = std::string(T("ptrace impossible : ")) + std::strerror(errno) + "\n\n" +
                 T("Une surveillance « Qu'est-ce qui écrit » ou un autre débogueur est peut-être déjà attaché.") +
                 "\n\n" + permissionHint();
        return false;
    }
    traceMeDone = false;
    assignSlots();
    stopAll();
    if (hideTime) startTimeControlAttached();
    resumeAll(0);
    return true;
}

namespace {
struct ElfSymbol {
    std::string name;
    uint64_t value; // relatif au début de l'image en mémoire
    uint64_t size;
};

// Symboles dynamiques d'une image ELF en mémoire (le vDSO), par les en-têtes de sections.
template <class Ehdr, class Phdr, class Shdr, class Sym>
std::vector<ElfSymbol> elfDynamicSymbols(const std::vector<uint8_t>& img)
{
    std::vector<ElfSymbol> out;
    Ehdr eh{};
    if (img.size() < sizeof eh) return out;
    std::memcpy(&eh, img.data(), sizeof eh);
    auto section = [&](size_t i) {
        Shdr sh{};
        const size_t at = eh.e_shoff + i * sizeof(Shdr);
        if (at + sizeof sh <= img.size()) std::memcpy(&sh, img.data() + at, sizeof sh);
        return sh;
    };
    uint64_t loadVaddr = 0;
    for (size_t i = 0; i < eh.e_phnum; ++i) {
        Phdr ph{};
        const size_t at = eh.e_phoff + i * sizeof(Phdr);
        if (at + sizeof ph > img.size()) break;
        std::memcpy(&ph, img.data() + at, sizeof ph);
        if (ph.p_type == PT_LOAD) {
            loadVaddr = ph.p_vaddr;
            break;
        }
    }
    for (size_t i = 0; i < eh.e_shnum; ++i) {
        const Shdr sym = section(i);
        if (sym.sh_type != SHT_DYNSYM || !sym.sh_entsize) continue;
        const Shdr str = section(sym.sh_link);
        for (size_t k = 0; k < sym.sh_size / sym.sh_entsize; ++k) {
            Sym e{};
            const size_t at = sym.sh_offset + k * sym.sh_entsize;
            if (at + sizeof e > img.size()) break;
            std::memcpy(&e, img.data() + at, sizeof e);
            if (!e.st_value || e.st_name >= str.sh_size || str.sh_offset + e.st_name >= img.size()) continue;
            const char* p = reinterpret_cast<const char*>(img.data() + str.sh_offset + e.st_name);
            out.push_back({std::string(p, strnlen(p, img.size() - (str.sh_offset + e.st_name))), e.st_value - loadVaddr, e.st_size});
        }
    }
    return out;
}
} // namespace

void DebugSession::Impl::startTimeControlAttached()
{
    // [vdso] : petite image ELF en mémoire ; symboles dynamiques par les en-têtes de sections.
    std::optional<MemoryRegion> vdso;
    for (const MemoryRegion& r : proc.regions())
        if (r.file == "[vdso]") vdso = r;
    if (!vdso || vdso->size > (1u << 16)) {
        stealthLog(T("Temps caché : vDSO introuvable, les horloges ne seront pas corrigées."));
        return;
    }
    std::vector<uint8_t> img(vdso->size);
    if (proc.readRaw(vdso->base, img.data(), img.size()) != img.size() || img.size() < sizeof(Elf64_Ehdr) ||
        std::memcmp(img.data(), ELFMAG, SELFMAG) != 0)
        return;
    const bool i386 = img[EI_CLASS] == ELFCLASS32;
    const auto syms = i386 ? elfDynamicSymbols<Elf32_Ehdr, Elf32_Phdr, Elf32_Shdr, Elf32_Sym>(img)
                           : elfDynamicSymbols<Elf64_Ehdr, Elf64_Phdr, Elf64_Shdr, Elf64_Sym>(img);
    // Nom → numéro de l'appel système qui fait la même chose.
    static const std::pair<const char*, int> wanted64[] = {
        {"clock_gettime", SYS_clock_gettime}, {"__vdso_clock_gettime", SYS_clock_gettime}, {"gettimeofday", SYS_gettimeofday},
        {"__vdso_gettimeofday", SYS_gettimeofday}, {"time", SYS_time}, {"__vdso_time", SYS_time}};
    static const std::pair<const char*, int> wanted32[] = {
        {"__vdso_clock_gettime", 265}, {"__vdso_clock_gettime64", 403}, {"__vdso_gettimeofday", 78}, {"__vdso_time", 13}};
    std::set<uint64_t> done;
    for (const auto& [name, value, size] : syms) {
        int nr = -1;
        for (const auto& [n, k] : i386 ? std::span<const std::pair<const char*, int>>(wanted32) : std::span<const std::pair<const char*, int>>(wanted64))
            if (name == n) nr = k;
        if (nr < 0) continue;
        std::vector<uint8_t> stub;
        if (i386) // push ebx ; mov ebx, [esp+8] ; mov ecx, [esp+12] ; mov eax, nr ; int 0x80 ; pop ebx ; ret
            stub = {0x53, 0x8B, 0x5C, 0x24, 0x08, 0x8B, 0x4C, 0x24, 0x0C, 0xB8, uint8_t(nr), uint8_t(nr >> 8), 0, 0, 0xCD, 0x80, 0x5B, 0xC3};
        else // mov eax, nr ; syscall ; ret — arguments déjà dans rdi, rsi (même convention)
            stub = {0xB8, uint8_t(nr), uint8_t(nr >> 8), 0, 0, 0x0F, 0x05, 0xC3};
        const uint64_t addr = vdso->base + value;
        if ((size && size < stub.size()) || !done.insert(addr).second) continue;
        // Un thread arrêté au début de la fonction exécuterait un mélange des deux codes.
        bool inside = false;
        for (auto& [tid, t] : threads) {
            user_regs_struct r{};
            if (::ptrace(PTRACE_GETREGS, tid, nullptr, &r) == 0 && r.rip >= addr && r.rip < addr + stub.size()) inside = true;
        }
        if (inside) continue;
        std::vector<uint8_t> orig(stub.size());
        if (proc.readRaw(addr, orig.data(), orig.size()) != orig.size() || !proc.writeRaw(addr, stub.data(), stub.size())) continue;
        vdsoPatches.emplace_back(addr, std::move(orig));
    }
    if (vdsoPatches.empty()) {
        stealthLog(T("Temps caché : fonctions d'horloge du vDSO introuvables, les horloges ne seront pas corrigées."));
        return;
    }
    // rdtsc : fautive dans chaque thread (réglage propre à chaque thread).
    tscActive = false;
    if (const uint64_t gadget = ptraceutil::findSyscallGadget(static_cast<uint32_t>(pid))) {
        tscActive = true;
        for (auto& [tid, t] : threads) {
            long pending = 0;
            const auto res = ptraceutil::syscallOnStoppedThread(tid, gadget, SYS_prctl, {PR_SET_TSC, PR_TSC_SIGSEGV, 0, 0, 0, 0}, &pending);
            if (pending && !t.pendingSig) t.pendingSig = static_cast<int>(pending);
            tscActive = tscActive && res && *res == 0;
        }
    }
    const int64_t t0 = monoNs();
    const uint64_t c0 = __rdtsc();
    ::usleep(5000);
    const int64_t t1 = monoNs();
    tscPerNs = t1 > t0 ? static_cast<double>(__rdtsc() - c0) / static_cast<double>(t1 - t0) : 0;
    hiddenNs = 0;
    hideHistory.clear();
    hideEndedAt = 0;
    lastVirtual = 0;
    lastTsc = 0;
    timeActive = true;
    hideFrom = 0;
    stealthLog(std::string(T("Temps caché : fonctions d'horloge du vDSO remplacées par des appels système (")) +
               std::to_string(vdsoPatches.size()) + ")" + (tscActive ? T(", rdtsc émulée.") : T(" ; rdtsc n'a pas pu être interceptée.")));
}

namespace {
bool isPeFile(const std::string& path)
{
    char mz[2] = {};
    std::FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    const bool ok = std::fread(mz, 1, 2, f) == 2 && mz[0] == 'M' && mz[1] == 'Z';
    std::fclose(f);
    return ok;
}

// wine : $DOLLYDBG_WINE, sinon le premier « wine » du PATH.
std::string findWine()
{
    if (const char* w = std::getenv("DOLLYDBG_WINE"); w && *w) return w;
    const char* p = std::getenv("PATH");
    std::string all = p ? p : "/usr/local/bin:/usr/bin:/bin";
    size_t start = 0;
    while (start <= all.size()) {
        size_t end = all.find(':', start);
        if (end == std::string::npos) end = all.size();
        std::string cand = all.substr(start, end - start) + "/wine";
        if (end > start && ::access(cand.c_str(), X_OK) == 0) return cand;
        start = end + 1;
    }
    return {};
}
} // namespace

namespace {
uint32_t le32(const uint8_t* b) { return uint32_t(b[0]) | uint32_t(b[1]) << 8 | uint32_t(b[2]) << 16 | uint32_t(b[3]) << 24; }

std::string readComm(pid_t pid)
{
    std::FILE* f = std::fopen(("/proc/" + std::to_string(pid) + "/comm").c_str(), "r");
    if (!f) return {};
    char buf[64] = {};
    const bool ok = std::fgets(buf, sizeof buf, f) != nullptr;
    std::fclose(f);
    std::string s = ok ? buf : "";
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    return s;
}

// Nom de processus (tronqué à 15 caractères par le noyau) qui désigne le .exe attendu.
bool commMatches(const std::string& comm, const std::string& exe)
{
    return !comm.empty() && iequals(comm, std::string_view(exe).substr(0, std::min<size_t>(exe.size(), 15)));
}

// Le processus a-t-il projeté le fichier 'exe' (nom de fichier) ?
bool mapsFile(pid_t pid, const std::string& exe)
{
    std::ifstream f("/proc/" + std::to_string(pid) + "/maps");
    for (std::string line; std::getline(f, line);) {
        const size_t slash = line.rfind('/');
        if (slash != std::string::npos && iequals(std::string_view(line).substr(slash + 1), exe)) return true;
    }
    return false;
}
} // namespace

bool DebugSession::Impl::armPeEntry()
{
    std::optional<ModuleInfo> mod;
    for (const auto& m : proc.modules(true))
        if (iequals(m.name, peWatch)) mod = m;
    if (!mod) return false;
    // AddressOfEntryPoint : en-tête optionnel + 16.
    uint8_t b[4] = {};
    if (!proc.readExact(mod->base + 0x3C, b, 4)) return false;
    const uint64_t nt = mod->base + le32(b);
    if (!proc.readExact(nt + 24 + 16, b, 4) || !le32(b)) return false;
    peWatch.clear();
    insertTemp(mod->base + le32(b), 0);
    mode = Mode::RunTo;
    tempMessage = T("Arrêté au point d'entrée du programme Windows.");
    return true;
}

__ptrace_request DebugSession::Impl::resumeRequest() const
{
    return peWatch.empty() && !followSyscalls() && !unpackWatch ? PTRACE_CONT : PTRACE_SYSCALL;
}

// ---------------------------------------------------------------- mode furtif

bool DebugSession::Impl::atSyscallInsn(uint64_t rip) const
{
    uint8_t b[2] = {};
    return proc.read(rip, b, 2) == 2 && b[0] == 0x0F && b[1] == 0x05; // lecture masquée : sous un int3 aussi
}

bool DebugSession::Impl::onSyscallStop(pid_t tid)
{
    __ptrace_syscall_info info{};
    if (::ptrace(PTRACE_GET_SYSCALL_INFO, tid, reinterpret_cast<void*>(sizeof info), &info) <= 0) return false;
    auto it = threads.find(tid);
    sysStop = {};
    if (info.op == PTRACE_SYSCALL_INFO_ENTRY) {
        if (it != threads.end()) {
            it->second.inSyscall = true;
            it->second.sysNr = -1;
            it->second.sysText.clear();
        }
        if ((catching || timeActive) && info.arch == AUDIT_ARCH_X86_64) {
            std::array<uint64_t, 6> args{};
            for (size_t i = 0; i < 6; ++i) args[i] = info.entry.args[i];
            if (timeActive) fixTimeEntry(tid, static_cast<long>(info.entry.nr), args);
            if (catching) catchSyscallEntry(tid, static_cast<long>(info.entry.nr), args);
        } else if ((catching || timeActive) && info.arch == AUDIT_ARCH_I386) {
            // Programme 32 bits : arguments ebx, ecx, edx, esi, edi, ebp ; numéro traduit par le nom.
            std::array<uint64_t, 6> args{};
            for (size_t i = 0; i < 6; ++i) args[i] = info.entry.args[i] & 0xFFFFFFFFull;
            const long nr32 = static_cast<long>(info.entry.nr);
            if (timeActive) fixTimeEntryI386(tid, nr32, args);
            if (catching) catchSyscallEntry(tid, syscallI386ToX64(nr32), args, nr32);
        }
        return false;
    }
    if (info.op != PTRACE_SYSCALL_INFO_EXIT) return false;
    if (it != threads.end()) it->second.inSyscall = false;
    if (info.arch == AUDIT_ARCH_I386) {
        if (stealth || unpackWatch) fixSyscallExit(tid, true);
        if (timeActive) fixTimeExitI386(tid);
        if (catching) catchSyscallExit(tid, true);
    }
    if (info.arch != AUDIT_ARCH_X86_64) return true;
    if (stealth || unpackWatch) fixSyscallExit(tid);
    if (timeActive) fixTimeExit(tid);
    if (catching) catchSyscallExit(tid);
    return true;
}

// Changement de la façon dont les threads repartent (PTRACE_CONT ou PTRACE_SYSCALL). En cours d'exécution : arrêt
// invisible, pour qu'ils repartent avec la bonne requête ptrace.
void DebugSession::Impl::followSyscallsChanged(bool was)
{
    if (!isAttached || followSyscalls() == was) return;
    if (!followSyscalls())
        for (auto& [tid, t] : threads) t.inSyscall = false; // plus d'arrêt en sortie d'appel pour le remettre à zéro
    if (!isStopped) {
        silentStop();
        silentResume();
    }
}

const SyscallCatch* DebugSession::Impl::catchFor(long nr) const
{
    const SyscallCatch* all = nullptr;
    for (const SyscallCatch& c : catches) {
        if (c.nr == nr) return &c;
        if (c.nr < 0) all = &c;
    }
    return all;
}

void DebugSession::Impl::logSysStop()
{
    if (!sysStop.message.empty()) stealthLog(sysStop.message);
    sysStop = {};
}

// Appel i386 sans équivalent x86-64 : nom et six arguments bruts ; mmap2 mis en forme comme mmap (même ordre,
// décalage compté en pages).
static std::string formatI386Raw(long nr32, const std::array<uint64_t, 6>& args)
{
    if (syscallNameI386(nr32) == "mmap2") {
        std::string text = formatSyscall(syscallNumber("mmap"), args);
        if (text.rfind("mmap(", 0) == 0) return "mmap2(" + text.substr(5);
    }
    std::string text = syscallNameI386(nr32) + "(";
    for (size_t i = 0; i < args.size(); ++i) {
        char hex[24];
        std::snprintf(hex, sizeof hex, "%s0x%llx", i ? ", " : "", static_cast<unsigned long long>(args[i]));
        text += hex;
    }
    return text + ")";
}

void DebugSession::Impl::catchSyscallEntry(pid_t tid, long nr, const std::array<uint64_t, 6>& args, long nr32)
{
    bool stop = false;
    {
        std::lock_guard lock(mtx);
        const SyscallCatch* c = catchFor(nr);
        if (!c) return;
        stop = c->stop;
    }
    const std::string text = nr < 0 && nr32 >= 0 ? formatI386Raw(nr32, args) : formatSyscall(nr, args, [this](uint64_t a, size_t max, std::string& out) {
        out.assign(max, '\0');
        // Lecture par morceaux : la chaîne peut finir juste avant une page illisible.
        size_t got = 0;
        while (got < max) {
            const size_t n = std::min<size_t>(max - got, 0x1000 - ((a + got) & 0xFFF));
            const size_t r = proc.readRaw(a + got, out.data() + got, n);
            got += r;
            if (r != n || std::memchr(out.data() + got - r, 0, r)) break;
        }
        out.resize(got);
        if (const size_t z = out.find('\0'); z != std::string::npos) out.resize(z);
        return got != 0;
    });
    if (auto it = threads.find(tid); it != threads.end()) {
        it->second.sysNr = nr;
        it->second.sysText = text;
    }
    const std::string where = " (thread " + std::to_string(tid) + ")";
    if (stop) sysStop = {std::string(T("Appel système : ")) + text + where, nr, false};
    else if (nr == SYS_exit || nr == SYS_exit_group) stealthLog(std::string(T("Appel système : ")) + text + where);
}

void DebugSession::Impl::catchSyscallExit(pid_t tid, bool i386)
{
    user_regs_struct r{};
    if (::ptrace(PTRACE_GETREGS, tid, nullptr, &r) != 0) return;
    const long nr32 = i386 ? static_cast<long>(static_cast<int32_t>(r.orig_rax)) : -1;
    const long nr = i386 ? syscallI386ToX64(nr32) : static_cast<long>(r.orig_rax);
    if (i386) {
        // Résultat sur 32 bits : erreur (-4095 à -1) étendue avec son signe, adresse ou nombre sans.
        const int32_t v = static_cast<int32_t>(r.rax);
        r.rax = v < 0 && v >= -4095 ? static_cast<uint64_t>(static_cast<int64_t>(v)) : static_cast<uint32_t>(v);
    }
    bool stop = false;
    {
        std::lock_guard lock(mtx);
        const SyscallCatch* c = catchFor(nr);
        if (!c) return;
        stop = c->stop;
    }
    std::string text;
    if (auto it = threads.find(tid); it != threads.end() && it->second.sysNr == nr) text = std::exchange(it->second.sysText, {});
    // Surveillance posée pendant l'appel : arguments relus dans les registres, que le noyau conserve.
    if (text.empty())
        text = !i386  ? formatSyscall(nr, {r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9})
               : nr >= 0 ? formatSyscall(nr, {r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp})
                         : formatI386Raw(nr32, {r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp});
    text += " = " + formatSyscallResult(r.rax) + " (thread " + std::to_string(tid) + ")";
    if (stop) sysStop = {std::string(T("Retour de l'appel système : ")) + text, nr, true};
    else stealthLog(std::string(T("Appel système : ")) + text);
}

// ---------------------------------------------------------------- temps caché

namespace {

// Horloges dont l'heure avance pendant que le programme est arrêté (les horloges de temps processeur, non).
bool wallClock(uint64_t id)
{
    switch (static_cast<int32_t>(id)) {
    case CLOCK_REALTIME: case CLOCK_MONOTONIC: case CLOCK_MONOTONIC_RAW: case CLOCK_REALTIME_COARSE:
    case CLOCK_MONOTONIC_COARSE: case CLOCK_BOOTTIME: case CLOCK_REALTIME_ALARM: case CLOCK_BOOTTIME_ALARM: case CLOCK_TAI:
        return true;
    default: return false;
    }
}

// { secondes, fraction } ± décalage en nanosecondes ; 'unit' : nanosecondes par unité de la fraction.
void shiftTime(uint64_t v[2], int64_t deltaNs, int64_t unit)
{
    const __int128 total = static_cast<__int128>(static_cast<int64_t>(v[0])) * 1'000'000'000 +
                           static_cast<int64_t>(v[1]) * unit + deltaNs;
    int64_t sec = static_cast<int64_t>(total / 1'000'000'000), rem = static_cast<int64_t>(total % 1'000'000'000);
    if (rem < 0) rem += 1'000'000'000, --sec;
    v[0] = static_cast<uint64_t>(sec);
    v[1] = static_cast<uint64_t>(rem / unit);
}

} // namespace

// Au lancement, programme arrêté avant sa première instruction : le vDSO est retiré du vecteur auxiliaire (la
// libc lit alors l'heure par de vrais appels système, que l'on peut corriger) et rdtsc est rendue fautive.
void DebugSession::Impl::startTimeControl(pid_t tid)
{
    user_regs_struct r{};
    if (::ptrace(PTRACE_GETREGS, tid, nullptr, &r) != 0 || (r.cs != 0x33 && r.cs != 0x23)) return;
    // Programme 32 bits : mots de 4 octets ; le vDSO y sert aussi d'entrée des appels système (AT_SYSINFO),
    // la libc revient alors à int 0x80.
    const bool i386 = r.cs == 0x23;
    const uint64_t word = i386 ? 4 : 8, mask = i386 ? 0xFFFFFFFFull : ~0ull;
    auto peek = [tid, mask](uint64_t a, uint64_t& v) {
        errno = 0;
        const long x = ::ptrace(PTRACE_PEEKDATA, tid, reinterpret_cast<void*>(a), nullptr);
        v = static_cast<uint64_t>(x) & mask;
        return errno == 0;
    };
    // Type d'une entrée remplacé par AT_IGNORE (1) ; en 32 bits, la valeur qui suit est gardée.
    auto ignore = [tid, i386](uint64_t a) {
        errno = 0;
        uint64_t x = static_cast<uint64_t>(::ptrace(PTRACE_PEEKDATA, tid, reinterpret_cast<void*>(a), nullptr));
        if (errno) return false;
        x = i386 ? (x & 0xFFFFFFFF00000000ull) | 1 : 1;
        return ::ptrace(PTRACE_POKEDATA, tid, reinterpret_cast<void*>(a), reinterpret_cast<void*>(x)) == 0;
    };
    // Pile initiale : argc, argv…, 0, envp…, 0, puis le vecteur auxiliaire (type, valeur).
    uint64_t p = r.rsp & mask, v = 0;
    if (!peek(p, v) || v > 4096) return;
    p += word * (v + 2);
    for (int n = 0; n < 65536; ++n) {
        if (!peek(p, v)) return;
        p += word;
        if (!v) break;
    }
    bool hidden = false;
    for (int n = 0; n < 256; ++n, p += 2 * word) {
        if (!peek(p, v) || v == 0 /* AT_NULL */) break;
        if (v == 33 /* AT_SYSINFO_EHDR */) hidden = ignore(p);
        else if (v == 32 /* AT_SYSINFO */ && i386) ignore(p);
    }
    if (!hidden) {
        stealthLog(T("Temps caché : vDSO introuvable dans le vecteur auxiliaire, les horloges ne seront pas corrigées."));
        return;
    }
    // L'arrêt EXEC a lieu dans execve : un appel injecté là verrait son numéro écrasé par le résultat d'execve.
    // On avance jusqu'à la sortie de l'appel (avant la première instruction du programme).
    int st = 0;
    if (::ptrace(PTRACE_SYSCALL, tid, nullptr, nullptr) == 0 && ::waitpid(tid, &st, __WALL) == tid && WIFSTOPPED(st) &&
        WSTOPSIG(st) == (SIGTRAP | 0x80)) {
        if (const uint64_t gadget = ptraceutil::findSyscallGadget(static_cast<uint32_t>(tid))) {
            long pending = 0;
            const auto res = ptraceutil::syscallOnStoppedThread(tid, gadget, SYS_prctl, {PR_SET_TSC, PR_TSC_SIGSEGV, 0, 0, 0, 0}, &pending);
            tscActive = res && *res == 0;
        }
    }
    // Fréquence du compteur, pour convertir le temps caché en tops.
    const int64_t t0 = monoNs();
    const uint64_t c0 = __rdtsc();
    ::usleep(5000);
    const int64_t t1 = monoNs();
    tscPerNs = t1 > t0 ? static_cast<double>(__rdtsc() - c0) / static_cast<double>(t1 - t0) : 0;
    hiddenNs = 0;
    hideHistory.clear();
    hideEndedAt = 0;
    lastVirtual = 0;
    lastTsc = 0;
    timeActive = true;
    hideFrom = monoNs(); // arrêté jusqu'à runToEntry()
    hideFromReal = realNs();
    stealthLog(tscActive ? T("Temps caché : horloges du programme corrigées (vDSO retiré), rdtsc émulée.")
                         : T("Temps caché : horloges du programme corrigées (vDSO retiré) ; rdtsc n'a pas pu être interceptée."));
}

// Temps processeur consommé par un thread, en nanosecondes (-1 : inconnu).
int64_t DebugSession::Impl::threadCpuNs(pid_t tid) const
{
    char path[64], buf[64] = {};
    std::snprintf(path, sizeof path, "/proc/%u/task/%d/schedstat", pid, tid);
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    const ssize_t n = ::read(fd, buf, sizeof buf - 1);
    ::close(fd);
    return n > 0 ? static_cast<int64_t>(std::strtoll(buf, nullptr, 10)) : -1;
}

// Arrêt interne d'un thread (appel système suivi, rdtsc…) pendant que le programme tourne : ce qu'il coûte est
// caché. Reparti en mode utilisateur, le thread ne peut pas dormir : le temps écoulé depuis qu'il n'a pas passé
// sur le processeur est l'attente de cet arrêt.
void DebugSession::Impl::noteStop(pid_t tid)
{
    if (!timeActive || hideFrom) return;
    auto& t = threads[tid];
    const int64_t now = monoNs();
    if (t.userRun && t.cpuAt >= 0 && t.resumedAt >= hideEndedAt) {
        const int64_t cpu = threadCpuNs(tid);
        const int64_t wait = cpu >= 0 ? (now - t.resumedAt) - (cpu - t.cpuAt) : 0;
        if (wait > 0) hiddenNs += wait;
    }
    t.userRun = false;
    t.stopAt = now;
}

void DebugSession::Impl::noteResume(pid_t tid)
{
    if (!timeActive) return;
    auto& t = threads[tid];
    const int64_t stopAt = std::exchange(t.stopAt, 0);
    t.userRun = false;
    if (hideFrom) return; // période cachée en cours : tout y passe déjà
    const int64_t now = monoNs();
    if (stopAt && stopAt >= hideEndedAt) hiddenNs += now - stopAt;
    t.resumedAt = now;
    t.userRun = !t.inSyscall && !t.groupStop && !t.stepping;
    t.cpuAt = t.userRun ? threadCpuNs(tid) : -1;
}

int64_t DebugSession::Impl::clockOffset()
{
    const int64_t now = monoNs();
    int64_t off = timeOffset();
    // Les arrêts de plusieurs threads peuvent se recouvrir : l'heure rendue ne recule jamais.
    if (now - off < lastVirtual) off = now - lastVirtual;
    else lastVirtual = now - off;
    return off;
}

// Entrée d'un appel système qui attend jusqu'à une heure absolue, donnée dans le temps du programme : elle est
// avancée du temps caché (le noyau compte en temps réel), puis remise à la sortie de l'appel.
void DebugSession::Impl::fixTimeEntry(pid_t tid, long nr, const std::array<uint64_t, 6>& args)
{
    auto it = threads.find(tid);
    if (it == threads.end()) return;
    it->second.timeFixAddr = 0;
    uint64_t at = 0;
    switch (nr) {
    case SYS_clock_nanosleep:
        if ((args[1] & TIMER_ABSTIME) && wallClock(args[0])) at = args[2];
        break;
    case SYS_futex: {
        const uint64_t op = args[1] & 0x7F;
        if (op == 9 /* WAIT_BITSET */ || op == 6 /* LOCK_PI */ || op == 11 /* WAIT_REQUEUE_PI */ || op == 13 /* LOCK_PI2 */)
            at = args[3];
        break;
    }
    case SYS_timerfd_settime:
    case SYS_timer_settime:
        if ((args[1] & 1 /* …_ABSTIME */) && args[2]) at = args[2] + 16; // it_value, après it_interval
        break;
    case SYS_mq_timedsend:
    case SYS_mq_timedreceive: at = args[4]; break;
    case 449: // futex_waitv(waiters, nr, flags, échéance absolue, horloge)
        if (args[3] && wallClock(args[4])) at = args[3];
        break;
    default: break;
    }
    shiftDeadline(tid, at, 8);
}

// Programme 32 bits : mêmes appels, numéros i386 ; les anciennes formes ont des timespec de deux mots de 4 octets,
// les formes « time64 » de 8.
void DebugSession::Impl::fixTimeEntryI386(pid_t tid, long nr, const std::array<uint64_t, 6>& args)
{
    auto it = threads.find(tid);
    if (it == threads.end()) return;
    it->second.timeFixAddr = 0;
    uint64_t at = 0;
    int word = 4;
    switch (nr) {
    case 407: word = 8; [[fallthrough]]; // clock_nanosleep_time64
    case 267:                            // clock_nanosleep
        if ((args[1] & TIMER_ABSTIME) && wallClock(args[0])) at = args[2];
        break;
    case 422: word = 8; [[fallthrough]]; // futex_time64
    case 240: {                          // futex
        const uint64_t op = args[1] & 0x7F;
        if (op == 9 || op == 6 || op == 11 || op == 13) at = args[3];
        break;
    }
    case 411: case 409: word = 8; [[fallthrough]]; // timerfd_settime64, timer_settime64
    case 325: case 260:                             // timerfd_settime, timer_settime
        if ((args[1] & 1) && args[2]) at = args[2] + 2 * uint64_t(word); // it_value, après it_interval
        break;
    case 418: case 419: word = 8; [[fallthrough]]; // mq_timedsend_time64, mq_timedreceive_time64
    case 279: case 280: at = args[4]; break;
    case 449: // futex_waitv : __kernel_timespec (8 octets) même en 32 bits
        word = 8;
        if (args[3] && wallClock(args[4])) at = args[3];
        break;
    default: break;
    }
    shiftDeadline(tid, at, word);
}

// Échéance absolue (timespec de deux mots de 'word' octets) avancée du temps caché ; remise à la sortie.
void DebugSession::Impl::shiftDeadline(pid_t tid, uint64_t at, int word)
{
    auto it = threads.find(tid);
    if (it == threads.end() || !at) return;
    const int64_t off = timeOffset();
    uint64_t v[2] = {};
    if (word == 8) {
        if (!off || proc.readRaw(at, v, sizeof v) != sizeof v || (!v[0] && !v[1])) return;
    } else {
        int32_t w[2] = {};
        if (!off || proc.readRaw(at, w, sizeof w) != sizeof w || (!w[0] && !w[1])) return;
        v[0] = static_cast<uint64_t>(static_cast<int64_t>(w[0]));
        v[1] = static_cast<uint64_t>(static_cast<int64_t>(w[1]));
    }
    it->second.timeFixOrig[0] = v[0];
    it->second.timeFixOrig[1] = v[1];
    it->second.timeFixWord = static_cast<uint8_t>(word);
    shiftTime(v, off, 1);
    bool ok;
    if (word == 8) ok = proc.writeRaw(at, v, sizeof v);
    else {
        const uint32_t w[2] = {static_cast<uint32_t>(v[0]), static_cast<uint32_t>(v[1])};
        ok = proc.writeRaw(at, w, sizeof w);
    }
    if (ok) it->second.timeFixAddr = at;
}

void DebugSession::Impl::restoreDeadline(pid_t tid)
{
    auto it = threads.find(tid);
    if (it == threads.end() || !it->second.timeFixAddr) return;
    const uint64_t at = std::exchange(it->second.timeFixAddr, 0);
    if (it->second.timeFixWord == 8) proc.writeRaw(at, it->second.timeFixOrig, sizeof it->second.timeFixOrig);
    else {
        const uint32_t w[2] = {static_cast<uint32_t>(it->second.timeFixOrig[0]), static_cast<uint32_t>(it->second.timeFixOrig[1])};
        proc.writeRaw(at, w, sizeof w);
    }
}

// struct stat : timespec (sec, nsec sur 8 octets chacun) ; struct statx : statx_timestamp (sec sur 8, nsec sur 4) ;
// struct stat64 des programmes 32 bits : sec et nsec sur 4.
void DebugSession::Impl::fixStatTimes(uint64_t buf, std::initializer_list<uint32_t> offsets, int secBytes, int nsecBytes)
{
    if (!buf || hideHistory.empty()) return;
    auto readInt = [&](uint64_t at, int bytes, int64_t& out) {
        if (bytes == 8) return proc.readRaw(at, &out, 8) == 8;
        int32_t v = 0;
        if (proc.readRaw(at, &v, 4) != 4) return false;
        out = int64_t(uint32_t(v)); // 32 bits non signé : st_atime de stat64, nanosecondes
        return true;
    };
    auto writeInt = [&](uint64_t at, int bytes, int64_t v) {
        if (bytes == 8) proc.writeRaw(at, &v, 8);
        else {
            const uint32_t w = static_cast<uint32_t>(v);
            proc.writeRaw(at, &w, 4);
        }
    };
    for (uint32_t off : offsets) {
        int64_t sec = 0, nsec = 0;
        if (!readInt(buf + off, secBytes, sec) || !readInt(buf + off + uint32_t(secBytes), nsecBytes, nsec)) return;
        if (sec == 0 && nsec == 0) continue; // date absente (stx_btime non fournie)
        const int64_t t = sec * 1'000'000'000 + nsec;
        const int64_t shifted = t - offsetAt(t);
        if (shifted == t) continue;
        writeInt(buf + off, secBytes, shifted / 1'000'000'000);
        writeInt(buf + off + uint32_t(secBytes), nsecBytes, shifted % 1'000'000'000);
    }
}

// Sortie d'un appel système : l'heure lue est ramenée dans le temps du programme.
void DebugSession::Impl::fixTimeExit(pid_t tid)
{
    restoreDeadline(tid);
    user_regs_struct r{};
    if (::ptrace(PTRACE_GETREGS, tid, nullptr, &r) != 0) return;
    const long long nr = static_cast<long long>(r.orig_rax), ret = static_cast<long long>(r.rax);
    uint64_t v[2] = {};
    // Dates des fichiers (stat, fstat, lstat, newfstatat, statx) : ramenées à l'horloge du programme.
    if (ret == 0) {
        switch (nr) {
        case SYS_stat:
        case SYS_fstat:
        case SYS_lstat: fixStatTimes(r.rsi, {72, 88, 104}, 8, 8); return;
        case SYS_newfstatat: fixStatTimes(r.rdx, {72, 88, 104}, 8, 8); return;
        case SYS_statx: fixStatTimes(r.r8, {0x40, 0x50, 0x60, 0x70}, 8, 4); return;
        default: break;
        }
    }
    // /proc/uptime lu par read / pread64 : la durée depuis le démarrage (premier nombre) perd le temps caché.
    if ((nr == SYS_read || nr == SYS_pread64) && ret > 0 && ret < 256) {
        char link[64] = {};
        const std::string fd = "/proc/" + std::to_string(tid) + "/fd/" + std::to_string(static_cast<int>(r.rdi));
        if (::readlink(fd.c_str(), link, sizeof link - 1) > 0 && std::string_view(link) == "/proc/uptime") {
            std::string data(static_cast<size_t>(ret), '\0');
            if (proc.readRaw(r.rsi, data.data(), data.size()) != data.size()) return;
            // « 12345.67 23456.78 » : lu et réécrit sans la locale (le débogueur peut être en français).
            const size_t sp = data.find(' '), dot = data.find('.');
            if (sp == std::string::npos || dot == std::string::npos || dot > sp || sp - dot != 3) return;
            int64_t cs = 0; // centièmes de seconde
            for (size_t i = 0; i < sp; ++i)
                if (i != dot) {
                    if (data[i] < '0' || data[i] > '9') return;
                    cs = cs * 10 + (data[i] - '0');
                }
            cs = std::max<int64_t>(0, cs - clockOffset() / 10'000'000);
            char first[32];
            std::snprintf(first, sizeof first, "%lld.%02lld", static_cast<long long>(cs / 100), static_cast<long long>(cs % 100));
            data.replace(0, sp, first);
            if (data.size() > r.rdx) data.resize(r.rdx);
            if (!proc.writeRaw(r.rsi, data.data(), data.size())) return;
            r.rax = data.size();
            ::ptrace(PTRACE_SETREGS, tid, nullptr, &r);
        }
        return;
    }
    if (nr == SYS_clock_gettime && ret == 0 && wallClock(r.rdi) && r.rsi) {
        if (proc.readRaw(r.rsi, v, sizeof v) != sizeof v) return;
        shiftTime(v, -clockOffset(), 1);
        proc.writeRaw(r.rsi, v, sizeof v);
    } else if (nr == SYS_gettimeofday && ret == 0 && r.rdi) {
        if (proc.readRaw(r.rdi, v, sizeof v) != sizeof v) return;
        shiftTime(v, -clockOffset(), 1000);
        proc.writeRaw(r.rdi, v, sizeof v);
    } else if (nr == SYS_time && ret > 0) {
        const uint64_t now = static_cast<uint64_t>(ret - clockOffset() / 1'000'000'000);
        if (r.rdi) proc.writeRaw(r.rdi, &now, sizeof now);
        r.rax = now;
        ::ptrace(PTRACE_SETREGS, tid, nullptr, &r);
    }
}

// Programme 32 bits : timespec et timeval de deux mots de 4 octets (clock_gettime64 : de 8), time() sur 4.
void DebugSession::Impl::fixTimeExitI386(pid_t tid)
{
    restoreDeadline(tid);
    user_regs_struct r{};
    if (::ptrace(PTRACE_GETREGS, tid, nullptr, &r) != 0) return;
    const long nr = static_cast<long>(r.orig_rax);
    const auto ret = static_cast<int32_t>(r.rax);
    const uint64_t a1 = r.rbx & 0xFFFFFFFFull, a2 = r.rcx & 0xFFFFFFFFull;
    auto shift32 = [&](uint64_t at, int64_t unit) {
        int32_t w[2] = {};
        if (!at || proc.readRaw(at, w, sizeof w) != sizeof w) return;
        uint64_t v[2] = {static_cast<uint64_t>(static_cast<int64_t>(w[0])), static_cast<uint64_t>(static_cast<int64_t>(w[1]))};
        shiftTime(v, -clockOffset(), unit);
        w[0] = static_cast<int32_t>(v[0]), w[1] = static_cast<int32_t>(v[1]);
        proc.writeRaw(at, w, sizeof w);
    };
    // Dates des fichiers : stat64 (195), lstat64 (196), fstat64 (197) → tampon en 2e argument ; fstatat64 (300) en
    // 3e ; statx (383) en 5e (même disposition qu'en 64 bits).
    if (ret == 0 && (nr == 195 || nr == 196 || nr == 197)) return fixStatTimes(a2, {64, 72, 80}, 4, 4);
    if (ret == 0 && nr == 300) return fixStatTimes(r.rdx & 0xFFFFFFFFull, {64, 72, 80}, 4, 4);
    if (ret == 0 && nr == 383) return fixStatTimes(r.rdi & 0xFFFFFFFFull, {0x40, 0x50, 0x60, 0x70}, 8, 4);
    if (nr == 265 /* clock_gettime */ && ret == 0 && wallClock(a1)) {
        shift32(a2, 1);
    } else if (nr == 403 /* clock_gettime64 */ && ret == 0 && wallClock(a1) && a2) {
        uint64_t v[2] = {};
        if (proc.readRaw(a2, v, sizeof v) != sizeof v) return;
        shiftTime(v, -clockOffset(), 1);
        proc.writeRaw(a2, v, sizeof v);
    } else if (nr == 78 /* gettimeofday */ && ret == 0) {
        shift32(a1, 1000);
    } else if (nr == 13 /* time */ && ret > 0) {
        const auto now = static_cast<uint32_t>(ret - clockOffset() / 1'000'000'000);
        if (a1) proc.writeRaw(a1, &now, sizeof now);
        r.rax = now;
        ::ptrace(PTRACE_SETREGS, tid, nullptr, &r);
    }
}

// SIGSEGV sur rdtsc (0F 31) ou rdtscp (0F 01 F9), rendues fautives par startTimeControl() : le compteur est
// rendu sans le temps caché, et l'instruction franchie.
std::optional<uint64_t> DebugSession::Impl::remoteCall(pid_t tid, long nr, const std::array<uint64_t, 6>& args)
{
    const uint64_t gadget = ptraceutil::findSyscallGadget(static_cast<uint32_t>(pid));
    if (!gadget) return std::nullopt;
    long pending = 0;
    auto res = ptraceutil::syscallOnStoppedThread(tid, gadget, nr, args, &pending);
    if (pending) {
        auto it = threads.find(tid);
        if (it != threads.end() && !it->second.pendingSig) it->second.pendingSig = static_cast<int>(pending);
    }
    return res;
}

// Pages qui portent un int3 : protégées par la clé avant chaque reprise ; celles qui n'en portent plus, rendues.
void DebugSession::Impl::updateShield()
{
#ifndef _WIN32
    // Pas pour Wine (il lit l'image du .exe) ; seulement si le programme a été pris à lire son code, ou si des int3
    // échappent aux registres de surveillance : sinon un programme qui lit beaucoup ces pages (amorce d'UPX)
    // ferait une faute à chaque lecture.
    if (shieldKey == -2 || !peWatch.empty() || followForks) return;
    std::set<uint64_t> wanted;
    if (guardCode) {
        std::lock_guard lock(mtx);
        // Points d'arrêt logiciels de l'utilisateur seulement (pas les int3 temporaires d'un « exécuter jusqu'à »).
        std::set<uint64_t> user;
        for (auto& [id, b] : bps)
            if (!b.info.hardware && b.info.enabled && b.info.kind == WatchKind::Execute && id != unpackBp) user.insert(b.info.address);
        size_t guarded = 0;
        for (uint64_t g : guard) guarded += g != 0;
        if (!user.empty() && (shieldWanted || user.size() > guarded))
            for (uint64_t a : user) wanted.insert(a & ~0xFFFull);
    }
    bool same = wanted.size() == shieldPages.size();
    for (auto it = shieldPages.begin(); same && it != shieldPages.end(); ++it) same = wanted.count(it->first) != 0;
    if (same) return;
    pid_t tid = 0;
    for (auto& [t, th] : threads)
        if (th.stopped) {
            tid = t;
            break;
        }
    if (!tid) return;
    if (shieldKey == -1 && !wanted.empty()) {
        // pkey_alloc(0, PKEY_DISABLE_ACCESS) : lecture et écriture refusées, l'exécution permise.
        const auto k = remoteCall(tid, 330, {0, 1, 0, 0, 0, 0});
        // 0 : appel injecté pendant l'arrêt dans execve, son résultat écrasé par celui d'execve ; réessayé plus tard.
        if (k && *k == 0) return;
        if (!k || static_cast<int64_t>(*k) < 0) {
            shieldKey = -2;
            return;
        }
        shieldKey = static_cast<int>(*k);
    }
    for (auto it = shieldPages.begin(); it != shieldPages.end();) {
        if (wanted.count(it->first)) {
            ++it;
            continue;
        }
        remoteCall(tid, 329, {it->first, 4096, static_cast<uint64_t>(it->second), 0, 0, 0}); // pkey_mprotect, clé 0
        it = shieldPages.erase(it);
    }
    std::vector<MemoryRegion> regions;
    for (uint64_t page : wanted) {
        if (shieldPages.count(page)) continue;
        if (regions.empty()) regions = proc.regions();
        int prot = -1;
        for (const MemoryRegion& m : regions)
            if (page >= m.base && page < m.end())
                prot = (m.readable ? PROT_READ : 0) | (m.writable ? PROT_WRITE : 0) | (m.executable ? PROT_EXEC : 0);
        if (prot < 0 || !(prot & PROT_EXEC)) continue;
        const auto r = remoteCall(tid, 329, {page, 4096, static_cast<uint64_t>(prot), static_cast<uint64_t>(shieldKey), 0, 0});
        if (r && *r == 0) shieldPages[page] = prot;
    }
#endif
}

void DebugSession::Impl::dropShield()
{
#ifndef _WIN32
    pid_t tid = 0;
    for (auto& [t, th] : threads)
        if (th.stopped) tid = t;
    if (tid)
        for (auto& [page, prot] : shieldPages) remoteCall(tid, 329, {page, 4096, static_cast<uint64_t>(prot), 0, 0, 0});
    shieldPages.clear();
#endif
}

// Faute de clé de protection sur une page gardée : le programme lit son code. La page redevient lisible, ses int3
// sont retirés, l'instruction est exécutée d'un pas (elle lit les octets d'origine), puis tout est remis.
bool DebugSession::Impl::shieldRead(pid_t tid)
{
#ifndef _WIN32
    if (shieldPages.empty()) return false;
    siginfo_t si{};
    if (::ptrace(PTRACE_GETSIGINFO, tid, nullptr, &si) != 0 || si.si_code != 4 /* SEGV_PKUERR */) return false;
    const uint64_t addr = reinterpret_cast<uint64_t>(si.si_addr);
    const auto page = shieldPages.find(addr & ~0xFFFull);
    if (page == shieldPages.end()) return false;
    user_regs_struct r{};
    ::ptrace(PTRACE_GETREGS, tid, nullptr, &r);
    // Protection actuelle : le programme a pu la changer (mprotect garde la clé).
    for (const MemoryRegion& m : proc.regions())
        if (page->first >= m.base && page->first < m.end())
            page->second = (m.readable ? PROT_READ : 0) | (m.writable ? PROT_WRITE : 0) | (m.executable ? PROT_EXEC : 0);
    remoteCall(tid, 329, {page->first, 4096, static_cast<uint64_t>(page->second), 0, 0, 0});
    std::vector<std::pair<uint64_t, uint8_t>> here;
    {
        std::lock_guard lock(mtx);
        for (auto it = swOrig.lower_bound(page->first); it != swOrig.end() && it->first < page->first + 4096; ++it)
            here.emplace_back(it->first, it->second);
    }
    for (auto& [a, b] : here) proc.writeRaw(a, &b, 1);
    int st = 0;
    if (::ptrace(PTRACE_SINGLESTEP, tid, nullptr, nullptr) == 0)
        while (::waitpid(tid, &st, __WALL) == tid && WIFSTOPPED(st)) {
            const int sg = WSTOPSIG(st);
            if (sg == SIGTRAP || (st >> 16) != 0) break;
            if (sg == (SIGTRAP | 0x80)) continue;
            threads[tid].pendingSig = sg;
            break;
        }
    clearDr6(tid);
    const uint8_t cc = 0xCC;
    for (auto& [a, b] : here) {
        // Écriture du programme par-dessus l'int3 pendant le pas : son octet devient l'octet d'origine.
        uint8_t now = b;
        if (proc.readRaw(a, &now, 1) == 1 && now != b) {
            std::lock_guard lock(mtx);
            if (auto it = swOrig.find(a); it != swOrig.end()) it->second = now;
        }
        proc.writeRaw(a, &cc, 1);
    }
    remoteCall(tid, 329, {page->first, 4096, static_cast<uint64_t>(page->second), static_cast<uint64_t>(shieldKey), 0, 0});
    if (!here.empty() && shieldReported.insert(page->first).second) {
        char text[320];
        std::snprintf(text, sizeof text, T("Le programme lit le code près du point d'arrêt %s (instruction %s) : il lit les "
                                           "octets d'origine."),
                      proc.describeAddress(here.front().first).c_str(), proc.describeAddress(r.rip).c_str());
        stealthLog(text);
    }
    return true;
#else
    (void)tid;
    return false;
#endif
}

bool DebugSession::Impl::emulateTsc(pid_t tid)
{
    user_regs_struct r{};
    if (::ptrace(PTRACE_GETREGS, tid, nullptr, &r) != 0) return false;
    uint8_t b[3] = {};
    const size_t got = proc.read(r.rip, b, sizeof b); // lecture masquée : sous un int3 aussi
    const bool rdtsc = got >= 2 && b[0] == 0x0F && b[1] == 0x31;
    const bool rdtscp = got == 3 && b[0] == 0x0F && b[1] == 0x01 && b[2] == 0xF9;
    if (!rdtsc && !rdtscp) return false;
    unsigned aux = 0;
    const uint64_t real = rdtscp ? __rdtscp(&aux) : __rdtsc();
    uint64_t v = real - static_cast<uint64_t>(static_cast<double>(timeOffset()) * tscPerNs);
    if (v <= lastTsc) v = lastTsc + 1;
    lastTsc = v;
    r.rax = v & 0xFFFFFFFFu;
    r.rdx = v >> 32;
    if (rdtscp) r.rcx = aux;
    r.rip += rdtscp ? 3 : 2;
    return ::ptrace(PTRACE_SETREGS, tid, nullptr, &r) == 0;
}

void DebugSession::Impl::setSyscallResult(pid_t tid, user_regs_struct& r)
{
    if (!fixingI386) {
        ::ptrace(PTRACE_SETREGS, tid, nullptr, &r);
        return;
    }
    user_regs_struct real{};
    if (::ptrace(PTRACE_GETREGS, tid, nullptr, &real) != 0) return;
    real.rax = r.rax & 0xFFFFFFFFull;
    ::ptrace(PTRACE_SETREGS, tid, nullptr, &real);
}

void DebugSession::Impl::fixSyscallExit(pid_t tid, bool i386)
{
    user_regs_struct r{};
    if (::ptrace(PTRACE_GETREGS, tid, nullptr, &r) != 0) return;
    fixingI386 = i386;
    if (i386) {
        const uint64_t m = 0xFFFFFFFFull;
        const int32_t v = static_cast<int32_t>(r.rax);
        user_regs_struct x = r;
        // mmap2 (192) : mêmes arguments que mmap en 64 bits, le décalage compté en pages (sans effet ici).
        const int32_t nr32 = static_cast<int32_t>(r.orig_rax);
        x.orig_rax = static_cast<unsigned long long>(nr32 == 192 ? SYS_mmap : syscallI386ToX64(nr32));
        x.rdi = r.rbx & m, x.rsi = r.rcx & m, x.rdx = r.rdx & m, x.r10 = r.rsi & m, x.r8 = r.rdi & m, x.r9 = r.rbp & m;
        x.rax = v < 0 && v >= -4095 ? static_cast<unsigned long long>(static_cast<int64_t>(v)) : static_cast<uint32_t>(v);
        r = x;
    }
    const long long nr = static_cast<long long>(r.orig_rax), ret = static_cast<long long>(r.rax);
    if (unpackWatch) {
        if (nr == SYS_mmap || nr == SYS_mprotect || nr == SYS_munmap) unpackCheck = true;
        // Zone anonyme rendue exécutable (mprotect), ou projetée exécutable sans fichier (mmap anonyme).
        if (nr == SYS_mprotect && ret == 0) {
            if (r.rdx & PROT_EXEC) armExec(tid, r.rdi, r.rsi, static_cast<int>(r.rdx));
            else std::erase_if(armedExec, [&](const ArmedExec& z) { return z.lo >= r.rdi && z.hi <= r.rdi + r.rsi; });
        } else if (nr == SYS_mmap && ret > 0 && (r.rdx & PROT_EXEC) && (r.r10 & MAP_ANONYMOUS)) {
            armExec(tid, static_cast<uint64_t>(ret), r.rsi, static_cast<int>(r.rdx));
        }
        if (--unpackBudget <= 0) {
            unpackWatch = unpackCheck = false;
            disarmExec(tid);
            stealthLog(T("Aucun programme décompressé en mémoire n'a été trouvé : le programme continue."));
        }
    }
    if (!stealth) return;
    if (nr == SYS_ptrace && r.rdi == PTRACE_TRACEME) {
        // Sans débogueur, le premier appel réussit et les suivants échouent (déjà suivi par le parent).
        const long long want = traceMeDone ? -EPERM : 0;
        traceMeDone = true;
        if (ret != want) {
            r.rax = static_cast<unsigned long long>(want);
            setSyscallResult(tid, r);
        }
        stealthLog(std::string(T("Mode furtif : ptrace(PTRACE_TRACEME) intercepté, résultat rendu au programme : ")) +
                   std::to_string(want));
    } else if ((nr == SYS_readv || nr == SYS_preadv || nr == SYS_preadv2) && ret > 0 && ret <= (1 << 16)) {
        hideTracerPidVec(tid, r);
    } else if ((nr == SYS_read || nr == SYS_pread64) && ret > 0 && ret <= (1 << 16)) {
        hideTracerPid(tid, r);
        hideParentName(tid, r);
    } else if ((nr == SYS_readlink || nr == SYS_readlinkat) && ret > 0) {
        hideParentName(tid, r);
    }
}

// Le parent d'un programme lancé est le débogueur : son nom le trahit. Ce que le programme lit de
// /proc/<débogueur>/comm, cmdline, status (ligne Name) et exe devient ce qu'il lirait lancé depuis un terminal :
// l'interpréteur de commandes de l'utilisateur ($SHELL, sinon bash).
void DebugSession::Impl::hideParentName(pid_t tid, user_regs_struct& r)
{
    const char* env = std::getenv("SHELL");
    const std::string shell = env && *env == '/' ? env : "/usr/bin/bash";
    const std::string name = shell.substr(shell.rfind('/') + 1).substr(0, 15);
    const std::string me = "/proc/" + std::to_string(::getpid()) + "/";
    const long long nr = static_cast<long long>(r.orig_rax);
    auto give = [&](uint64_t buffer, uint64_t capacity, std::string data, const std::string& what) {
        if (data.size() > capacity) data.resize(capacity);
        if (!proc.writeRaw(buffer, data.data(), data.size())) return;
        r.rax = data.size();
        setSyscallResult(tid, r);
        stealthLog(std::string(T("Mode furtif : nom du débogueur masqué dans ")) + what);
    };
    if (nr == SYS_readlink || nr == SYS_readlinkat) {
        // readlink(chemin, tampon, taille) ; readlinkat(dossier, chemin, tampon, taille).
        const bool at = nr == SYS_readlinkat;
        char path[64] = {};
        if (proc.readRaw(at ? r.rsi : r.rdi, path, sizeof path - 1) == 0) return;
        if (std::string(path) != me + "exe") return;
        give(at ? r.rdx : r.rsi, at ? r.r10 : r.rdx, shell, path);
        return;
    }
    char link[96] = {};
    const std::string fd = "/proc/" + std::to_string(tid) + "/fd/" + std::to_string(static_cast<int>(r.rdi));
    const ssize_t ln = ::readlink(fd.c_str(), link, sizeof link - 1);
    if (ln <= 0) return;
    const std::string target(link, static_cast<size_t>(ln));
    if (target.rfind(me, 0) != 0) return;
    const std::string file = target.substr(me.size());
    std::string data(static_cast<size_t>(r.rax), '\0');
    if (proc.readRaw(r.rsi, data.data(), data.size()) != data.size()) return;
    if (file == "comm") {
        if (data != name + "\n") give(r.rsi, r.rdx, name + "\n", target);
    } else if (file == "cmdline") {
        if (data != name + std::string(1, '\0')) give(r.rsi, r.rdx, name + std::string(1, '\0'), target);
    } else if (file == "status" && data.rfind("Name:\t", 0) == 0) {
        const size_t eol = data.find('\n');
        if (eol == std::string::npos || data.compare(6, eol - 6, name) == 0) return;
        data.replace(6, eol - 6, name);
        give(r.rsi, r.rdx, data, target);
    }
}

// Sortie de read() : si le fichier lu est /proc/<pid>/status, la ligne TracerPid est réécrite. Elle vaut 0,
// ou le PID du parent si le programme a lui-même appelé PTRACE_TRACEME (c'est ce qu'il lirait sans débogueur).
std::string DebugSession::Impl::statusFileOf(pid_t tid, int fd) const
{
    char link[96] = {};
    const std::string path = "/proc/" + std::to_string(tid) + "/fd/" + std::to_string(fd);
    const ssize_t ln = ::readlink(path.c_str(), link, sizeof link - 1);
    if (ln <= 0) return {};
    const std::string target(link, static_cast<size_t>(ln));
    if (target.rfind("/proc/", 0) != 0 || target.size() < 8 || target.compare(target.size() - 7, 7, "/status") != 0) return {};
    return target;
}

bool DebugSession::Impl::rewriteTracerPid(std::string& data) const
{
    auto field = [&data](std::string_view name, size_t* from, size_t* to) {
        size_t p = data.find(name);
        if (p == std::string::npos || (p != 0 && data[p - 1] != '\n')) return false;
        p += name.size();
        while (p < data.size() && (data[p] == ' ' || data[p] == '\t')) ++p;
        size_t e = p;
        while (e < data.size() && data[e] >= '0' && data[e] <= '9') ++e;
        *from = p, *to = e;
        return e > p;
    };
    size_t a = 0, b = 0, pa = 0, pb = 0;
    if (!field("TracerPid:", &a, &b)) return false;
    std::string shown = "0";
    if (traceMeDone && field("PPid:", &pa, &pb)) shown = data.substr(pa, pb - pa);
    if (data.compare(a, b - a, shown) == 0) return false;
    data.replace(a, b - a, shown);
    return true;
}

void DebugSession::Impl::hideTracerPid(pid_t tid, user_regs_struct& r)
{
    const std::string target = statusFileOf(tid, static_cast<int>(r.rdi));
    if (target.empty()) return;
    std::string data(static_cast<size_t>(r.rax), '\0');
    if (proc.readRaw(r.rsi, data.data(), data.size()) != data.size()) return;
    if (!rewriteTracerPid(data)) return;
    if (data.size() > r.rdx) data.resize(r.rdx); // jamais plus que le tampon du programme
    if (!proc.writeRaw(r.rsi, data.data(), data.size())) return;
    r.rax = data.size();
    setSyscallResult(tid, r);
    stealthLog(std::string(T("Mode furtif : TracerPid masqué dans ")) + target);
}

// readv(fd, iov, n) : les octets lus sont répartis dans les tampons ; ils sont rassemblés, corrigés, puis
// répartis de nouveau (structures iovec de 32 bits pour un programme 32 bits).
void DebugSession::Impl::hideTracerPidVec(pid_t tid, user_regs_struct& r)
{
    const std::string target = statusFileOf(tid, static_cast<int>(r.rdi));
    if (target.empty()) return;
    const size_t count = std::min<size_t>(r.rdx, 64), word = fixingI386 ? 4 : 8;
    std::vector<std::pair<uint64_t, uint64_t>> iov; // (adresse, taille)
    for (size_t i = 0; i < count; ++i) {
        uint64_t base = 0, len = 0;
        if (proc.readRaw(r.rsi + i * 2 * word, &base, word) != word || proc.readRaw(r.rsi + i * 2 * word + word, &len, word) != word) return;
        iov.emplace_back(base, len);
    }
    std::string data;
    uint64_t left = r.rax, capacity = 0;
    for (auto [base, len] : iov) {
        capacity += len;
        const size_t n = static_cast<size_t>(std::min(left, len));
        if (!n) continue;
        std::string part(n, '\0');
        if (proc.readRaw(base, part.data(), n) != n) return;
        data += part;
        left -= n;
    }
    if (!rewriteTracerPid(data)) return;
    if (data.size() > capacity) data.resize(static_cast<size_t>(capacity));
    size_t at = 0;
    for (auto [base, len] : iov) {
        const size_t n = std::min<size_t>(data.size() - at, static_cast<size_t>(len));
        if (n && !proc.writeRaw(base, data.data() + at, n)) return;
        at += n;
    }
    r.rax = data.size();
    setSyscallResult(tid, r);
    stealthLog(std::string(T("Mode furtif : TracerPid masqué dans ")) + target + " (readv)");
}

bool DebugSession::Impl::protectRemote(pid_t tid, uint64_t lo, uint64_t len, int prot)
{
    // Recherchée à chaque fois, et hors de la zone : celle-ci va perdre le droit d'exécution, et le chargeur d'un
    // programme compressé libère ses propres zones.
    const uint64_t gadget = ptraceutil::findSyscallGadget(static_cast<uint32_t>(pid), {{lo, lo + len}});
    if (!gadget) return false;
    long pending = 0;
    const auto res = ptraceutil::syscallOnStoppedThread(tid, gadget, SYS_mprotect,
                                                        {lo, len, static_cast<uint64_t>(prot), 0, 0, 0}, &pending);
    return res && *res == 0;
}

void DebugSession::Impl::armExec(pid_t tid, uint64_t lo, uint64_t len, int prot)
{
    if (!len) return;
    const uint64_t page = 4096, hi = (lo + len + page - 1) & ~(page - 1);
    lo &= ~(page - 1);
    // Seulement la mémoire anonyme : pas une bibliothèque, ni l'image décompressée (memfd « …mem »), que
    // armUnpackedEntry() traite par son point d'entrée.
    for (const auto& reg : proc.regions())
        if (reg.base < hi && reg.end() > lo && !reg.file.empty() && reg.file.front() != '[') return;
    if (!protectRemote(tid, lo, hi - lo, prot & ~PROT_EXEC)) return;
    std::erase_if(armedExec, [&](const ArmedExec& z) { return z.lo >= lo && z.hi <= hi; });
    armedExec.push_back({lo, hi, prot});
}

void DebugSession::Impl::disarmExec(pid_t tid)
{
    for (const ArmedExec& z : std::exchange(armedExec, {})) protectRemote(tid, z.lo, z.hi - z.lo, z.prot);
}

// Vrai si la zone de 'address', ou le fichier du programme en mémoire, contient « /proc/self/exe ».
bool DebugSession::Impl::readsOwnFile(uint64_t address)
{
    static constexpr std::string_view needle = "/proc/self/exe";
    const auto module = proc.mainModule();
    for (const auto& reg : proc.regions()) {
        const bool own = module && !module->path.empty() && reg.file == module->path;
        if (!reg.readable || !(own || (address >= reg.base && address < reg.end()))) continue;
        std::string data(static_cast<size_t>(std::min<uint64_t>(reg.size, 1 << 20)), '\0');
        if (proc.readRaw(reg.base, data.data(), data.size()) == data.size() && data.find(needle) != std::string::npos) return true;
    }
    return false;
}

bool DebugSession::Impl::firstExec(pid_t tid)
{
    user_regs_struct r{};
    siginfo_t si{};
    if (::ptrace(PTRACE_GETREGS, tid, nullptr, &r) != 0 || ::ptrace(PTRACE_GETSIGINFO, tid, nullptr, &si) != 0) return false;
    const auto fault = reinterpret_cast<uint64_t>(si.si_addr);
    if (fault != r.rip) return false; // lecture ou écriture : pas une exécution
    bool armed = false;
    for (const ArmedExec& z : armedExec) armed = armed || (r.rip >= z.lo && r.rip < z.hi);
    if (!armed) return false;
    disarmExec(tid);
    // Chargeur d'UPX (4.x) : copié en mémoire anonyme, il relit /proc/self/exe pour reconstruire l'image d'origine.
    // Ce n'est pas encore le programme : il continue, une seule fois, jusqu'à l'apparition de l'image.
    if (!std::exchange(unpackLoaderSeen, true) && readsOwnFile(r.rip)) {
        threads[tid].pendingSig = 0;
        continueThread(static_cast<uint32_t>(tid));
        return true;
    }
    unpackWatch = unpackCheck = false;
    threads[tid].pendingSig = 0;
    mode = Mode::None;
    stopAll();
    char text[200];
    std::snprintf(text, sizeof text, T("Arrêté à la première exécution du code écrit puis rendu exécutable en %s."),
                  proc.describeAddress(r.rip).c_str());
    report(StopReason::Step, static_cast<uint32_t>(tid), 0, text);
    return true;
}

bool DebugSession::Impl::armUnpackedEntry()
{
    std::optional<ModuleInfo> image;
    for (const auto& m : proc.modules(true))
        if (m.path.empty() && m.name.size() > 4 && m.name.find(".mem", m.name.size() - 5) != std::string::npos) image = image ? image : m;
    if (!image) return false;
    // Point d'entrée : e_entry, relatif à la base pour une image déplaçable (ET_DYN).
    uint8_t eh[64] = {};
    if (!proc.readExact(image->base, eh, sizeof eh)) return false;
    const bool elf64 = eh[4] == 2;
    uint64_t entry = 0;
    std::memcpy(&entry, eh + 24, elf64 ? 8 : 4);
    if (!entry) return false;
    if (eh[16] == 3) entry += image->base;
    unpackWatch = unpackCheck = false;
    std::string err;
    const int id = self.addBreakpoint(entry, WatchKind::Execute, 1, true, &err);
    if (!id) {
        stealthLog(std::string(T("Programme décompressé trouvé, mais point d'arrêt impossible à son point d'entrée : ")) + err);
        return true;
    }
    std::lock_guard lock(mtx);
    unpackBp = id;
    return true;
}

void DebugSession::Impl::finishSyscallStep(pid_t tid)
{
    auto it = threads.find(tid);
    if (it == threads.end()) return;
    it->second.sysStep = false;
    if (it->second.reinsertAt) {
        dropSw(it->second.reinsertAt);
        it->second.reinsertAt = 0;
    }
}

bool DebugSession::Impl::namesProcess(pid_t tid) const
{
    user_regs_struct r{};
    if (::ptrace(PTRACE_GETREGS, tid, nullptr, &r) != 0) return false;
    // Sortie d'appel (rax ≠ -ENOSYS) de prctl(PR_SET_NAME, …).
    return r.orig_rax == SYS_prctl && r.rdi == PR_SET_NAME && static_cast<long long>(r.rax) != -ENOSYS;
}

void DebugSession::Impl::checkPeWatch(bool immediate)
{
    const auto now = std::chrono::steady_clock::now();
    if (!immediate && now - peWatchLast < std::chrono::milliseconds(3)) return;
    peWatchLast = now;
    if (now - peWatchStart > std::chrono::seconds(60)) { // jamais chargé : on laisse tourner
        peWatch.clear();
        for (pid_t g : [this] { std::set<pid_t> s; for (auto& [t, g] : foreign) s.insert(g); return s; }()) detachForeignGroup(g);
        return;
    }
    // .exe chargé dans le processus lancé (programme 64 bits). Le nom du processus doit aussi être celui du
    // .exe : start.exe projette le .exe pour l'examiner avant de le relancer dans un autre processus.
    std::optional<ModuleInfo> mod;
    if (!threads.empty() && commMatches(readComm(static_cast<pid_t>(pid)), peWatch))
        for (const auto& m : proc.modules(true))
            if (iequals(m.name, peWatch)) mod = m;
    if (mod) {
        silentStop();
        armPeEntry();
        for (pid_t g : [this] { std::set<pid_t> s; for (auto& [t, g] : foreign) s.insert(g); return s; }()) detachForeignGroup(g);
        followForks = false;
        silentResume();
        return;
    }
    // .exe chargé dans un processus créé par Wine (programme 32 bits : start.exe le relance dans un nouveau processus).
    std::set<pid_t> groups;
    for (auto& [t, g] : foreign) groups.insert(g);
    for (pid_t g : groups) {
        const std::string comm = readComm(g);
        if (commMatches(comm, peWatch)) {
            if (mapsFile(g, peWatch)) {
                switchToForeign(g);
                return;
            }
        } else if (comm == "wineserver" || (comm.size() > 4 && iequals(std::string_view(comm).substr(comm.size() - 4), ".exe") &&
                                            !iequals(comm, "start.exe"))) {
            detachForeignGroup(g); // serveur de Wine, console… : pas le programme
        }
    }
}

void DebugSession::Impl::pollForeign()
{
    for (int round = 0; round < 64 && !foreign.empty(); ++round) {
        bool any = false;
        for (auto it = foreign.begin(); it != foreign.end();) {
            const pid_t tid = it->first;
            ++it;
            int st = 0;
            const pid_t r = ::waitpid(tid, &st, __WALL | WNOHANG);
            if (r == tid || (r < 0 && errno == ECHILD)) {
                any = true;
                handleForeign(tid, r == tid ? st : 0);
                break; // la table a pu changer
            }
        }
        if (!any) return;
    }
}

void DebugSession::Impl::handleForeign(pid_t tid, int st)
{
    if (WIFEXITED(st) || WIFSIGNALED(st) || st == 0) {
        foreign.erase(tid);
        return;
    }
    if (!WIFSTOPPED(st)) return;
    const int sig = WSTOPSIG(st), ev = st >> 16;
    const pid_t group = foreign.count(tid) ? foreign[tid] : tid;
    if (ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK || ev == PTRACE_EVENT_CLONE) {
        unsigned long n = 0;
        ::ptrace(PTRACE_GETEVENTMSG, tid, nullptr, &n);
        if (n) foreign[static_cast<pid_t>(n)] = ev == PTRACE_EVENT_CLONE ? group : static_cast<pid_t>(n);
    }
    if (sig == (SIGTRAP | 0x80)) {
        // Sortie d'appel système : nom donné au processus ? Le thread reste arrêté pendant l'examen.
        if (!peWatch.empty() && namesProcess(tid)) {
            foreignHeld = tid;
            checkPeWatch(true);
            foreignHeld = 0;
            if (!foreign.count(tid)) return; // suivi par la session, ou détaché
        }
        ::ptrace(resumeRequest(), tid, nullptr, nullptr);
        return;
    }
    long pass = 0;
    if (ev == 0 && sig != SIGSTOP && sig != SIGTRAP) pass = sig; // signal du programme : transmis
    ::ptrace(resumeRequest(), tid, nullptr, reinterpret_cast<void*>(pass));
}

void DebugSession::Impl::stopForeignGroup(pid_t tgid)
{
    // Tout arrêt compte (interruption, sortie d'appel système, signal, création de processus) : un thread
    // déjà arrêté ne produirait pas de nouvel arrêt. Le signal reçu est gardé pour la reprise ou le détachement.
    std::vector<pid_t> pending;
    for (auto& [t, g] : foreign)
        if (g == tgid && t != foreignHeld) pending.push_back(t);
    for (pid_t t : pending) ::ptrace(PTRACE_INTERRUPT, t, nullptr, nullptr);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!pending.empty() && std::chrono::steady_clock::now() < deadline) {
        bool progress = false;
        for (auto it = pending.begin(); it != pending.end();) {
            const pid_t t = *it;
            int st = 0;
            const pid_t r = ::waitpid(t, &st, __WALL | WNOHANG);
            if (r == 0) {
                ++it;
                continue;
            }
            progress = true;
            it = pending.erase(it);
            if (r != t || WIFEXITED(st) || WIFSIGNALED(st) || !WIFSTOPPED(st)) {
                foreign.erase(t);
                foreignSig.erase(t);
                continue;
            }
            const int ev = st >> 16, sig = WSTOPSIG(st);
            if (ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK || ev == PTRACE_EVENT_CLONE) {
                unsigned long n = 0;
                ::ptrace(PTRACE_GETEVENTMSG, t, nullptr, &n);
                if (n) foreign[static_cast<pid_t>(n)] = ev == PTRACE_EVENT_CLONE ? tgid : static_cast<pid_t>(n);
            } else if (ev == 0 && sig != SIGSTOP && sig != SIGTRAP && sig != (SIGTRAP | 0x80)) {
                foreignSig[t] = sig; // signal du programme : transmis à la reprise
            }
        }
        if (!progress) ::usleep(1000);
    }
    for (pid_t t : pending) { // ne répond pas : oublié
        foreign.erase(t);
        foreignSig.erase(t);
    }
}

void DebugSession::Impl::detachForeignGroup(pid_t tgid)
{
    stopForeignGroup(tgid);
    for (auto it = foreign.begin(); it != foreign.end();) {
        if (it->second == tgid) {
            const auto sg = foreignSig.find(it->first);
            ::ptrace(PTRACE_DETACH, it->first, nullptr, reinterpret_cast<void*>(long(sg != foreignSig.end() ? sg->second : 0)));
            if (sg != foreignSig.end()) foreignSig.erase(sg);
            it = foreign.erase(it);
        } else {
            ++it;
        }
    }
}

void DebugSession::Impl::switchToForeign(pid_t tgid)
{
    stopForeignGroup(tgid);
    // L'ancien processus (start.exe…) est laissé à lui-même.
    stopAll();
    clearTemps();
    for (auto& [tid, t] : threads) ::ptrace(PTRACE_DETACH, tid, nullptr, reinterpret_cast<void*>(long(t.pendingSig)));
    threads.clear();
    std::set<pid_t> others;
    for (auto& [t, g] : foreign)
        if (g != tgid) others.insert(g);
    for (pid_t g : others) detachForeignGroup(g);
    for (auto& [t, g] : foreign) {
        threads[t].stopped = true;
        if (auto sg = foreignSig.find(t); sg != foreignSig.end()) threads[t].pendingSig = sg->second;
        // Plus de suivi des processus créés par le programme lui-même.
        ::ptrace(PTRACE_SETOPTIONS, t, nullptr, reinterpret_cast<void*>(long(PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_TRACESYSGOOD)));
    }
    foreign.clear();
    foreignSig.clear();
    followForks = false;
    {
        std::lock_guard lock(gSessionsMtx);
        gSessions.erase(pid);
        registerDebugHooks(pid, nullptr);
        pid = static_cast<uint32_t>(tgid);
        gSessions[pid] = &self;
    }
    registerDebugHooks(pid, &self);
    entryPoint = 0;
    for (auto& [tid, t] : threads) t.drApplied = false;
    for (auto& [tid, t] : threads) applyDr(tid);
    report(StopReason::NewProcess, pid, 0, T("Le programme Windows s'exécute dans un nouveau processus : la session le suit."));
}

namespace {

// Raison d'un échec du lancement (errno de execve), en clair.
std::string launchFailure(int err)
{
    switch (err) {
    case ENOENT: return T("fichier introuvable (ou interpréteur du script, chargeur ELF absent)");
    case EACCES: return T("droits d'exécution manquants (chmod +x), ou dossier monté sans exécution (noexec)");
    case ENOEXEC: return T("format non reconnu : ni programme ELF pour ce système, ni script commençant par #!");
    case ETXTBSY: return T("fichier en cours d'écriture par un autre programme");
    default: return std::strerror(err);
    }
}

std::string launchError(const std::string& path, int err)
{
    return T("Impossible de lancer le programme : ") + launchFailure(err) + " (" + path + ").";
}

} // namespace

bool DebugSession::Impl::platformLaunch(const std::string& path, const std::string& cwd, std::string* error)
{
    threads.clear();
    // Fichier absent, dossier, sans droit d'exécution : dit avant tout (un .exe passe par wine, sans ce droit).
    struct stat sb {};
    if (::stat(path.c_str(), &sb) != 0) {
        *error = launchError(path, errno);
        return false;
    }
    if (S_ISDIR(sb.st_mode)) {
        *error = T("Impossible de lancer le programme : c'est un dossier (") + path + ").";
        return false;
    }
    if (!isPeFile(path) && ::access(path.c_str(), X_OK) != 0) {
        *error = launchError(path, EACCES);
        return false;
    }
    // Programme Windows (en-tête MZ) : lancé par wine, arrêt au point d'entrée du .exe une fois chargé.
    std::string wine, exePath = path;
    if (isPeFile(path)) {
        wine = findWine();
        if (wine.empty()) {
            *error = T("Programme Windows : installez Wine pour le lancer (commande « wine » introuvable).");
            return false;
        }
        const size_t slash = path.find_last_of('/');
        peWatch = slash == std::string::npos ? path : path.substr(slash + 1);
    }
    // Chemin absolu : l'enfant change de dossier avant de lancer le programme (ou wine).
    if (char* abs = ::realpath(path.c_str(), nullptr)) {
        exePath = abs;
        std::free(abs);
    }
    // Ligne de commande et entrée standard préparées avant fork (l'enfant n'alloue rien).
    std::vector<char*> argv;
    if (!wine.empty()) argv.push_back(const_cast<char*>(wine.c_str()));
    argv.push_back(const_cast<char*>(exePath.c_str()));
    for (const std::string& a : launchOptions.args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    int input = -1;
    if (!launchOptions.stdinPath.empty() && (input = ::open(launchOptions.stdinPath.c_str(), O_RDONLY | O_CLOEXEC)) < 0) {
        *error = T("Entrée standard illisible : ") + launchOptions.stdinPath + " (" + std::strerror(errno) + ")";
        return false;
    }
    // Sorties du programme : pseudo-terminal (le programme voit un terminal, donc une sortie ligne par ligne), sans
    // traduction des fins de ligne. Le maître reste à DollyDbg (outputFd), l'esclave devient les fd 1 et 2.
    int master = -1, slave = -1;
    if (launchOptions.captureOutput && (master = ::posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC)) >= 0) {
        const char* name = ::grantpt(master) == 0 && ::unlockpt(master) == 0 ? ::ptsname(master) : nullptr;
        if (name) slave = ::open(name, O_RDWR | O_NOCTTY | O_CLOEXEC);
        termios tio{};
        if (slave >= 0 && ::tcgetattr(slave, &tio) == 0) {
            tio.c_oflag &= ~static_cast<tcflag_t>(OPOST);
            tio.c_lflag &= ~static_cast<tcflag_t>(ECHO);
            ::tcsetattr(slave, TCSANOW, &tio);
        }
        if (slave < 0) {
            ::close(master);
            master = -1;
        } else {
            ::fcntl(master, F_SETFL, ::fcntl(master, F_GETFL) | O_NONBLOCK);
        }
    }
    // L'enfant s'arrête avant execve : on s'y attache (PTRACE_SEIZE), puis on le laisse exécuter le programme
    // jusqu'à l'événement EXEC, avant la première instruction de celui-ci. Un execve qui échoue écrit son errno
    // dans 'report' (fermé par un execve réussi).
    int report[2] = {-1, -1};
    if (::pipe2(report, O_CLOEXEC) != 0) report[0] = report[1] = -1;
    const pid_t c = ::fork();
    if (c < 0) {
        *error = std::string("fork : ") + std::strerror(errno);
        if (input >= 0) ::close(input);
        for (int fd : {report[0], report[1], master, slave})
            if (fd >= 0) ::close(fd);
        return false;
    }
    if (c == 0) {
        int err = 0;
        if (!cwd.empty() && ::chdir(cwd.c_str()) != 0) err = errno;
        else if (input >= 0 && ::dup2(input, 0) < 0) err = errno; // dup2 retire O_CLOEXEC de la copie
        else if (slave >= 0 && (::dup2(slave, 1) < 0 || ::dup2(slave, 2) < 0)) err = errno;
        if (!err) {
            ::raise(SIGSTOP);
            ::execv(argv[0], argv.data());
            err = errno;
        }
        if (report[1] >= 0) (void)!::write(report[1], &err, sizeof err);
        ::_exit(127);
    }
    if (input >= 0) ::close(input);
    if (report[1] >= 0) ::close(report[1]);
    if (slave >= 0) ::close(slave);
    outputFd = master;
    struct CloseReport {
        int fd;
        ~CloseReport()
        {
            if (fd >= 0) ::close(fd);
        }
    } closeReport{report[0]};
    auto childError = [&] {
        int err = 0;
        const bool got = report[0] >= 0 && ::read(report[0], &err, sizeof err) == static_cast<ssize_t>(sizeof err);
        return got && err ? launchError(path, err) : T("Impossible de lancer le programme.") + std::string(" (") + path + ")";
    };
    int st = 0;
    if (::waitpid(c, &st, WUNTRACED) != c || !WIFSTOPPED(st)) {
        *error = childError();
        return false;
    }
    // .exe : les processus créés par Wine sont suivis (le .exe 32 bits tourne dans un nouveau processus).
    followForks = !wine.empty();
    foreign.clear();
    foreignSig.clear();
    traceMeDone = false;
    timeActive = false;
    tscActive = false;
    hideFrom = 0;
    const long opts = PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_TRACESYSGOOD |
                      (followForks ? PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK : 0);
    if (::ptrace(PTRACE_SEIZE, c, nullptr, reinterpret_cast<void*>(opts)) != 0) {
        *error = std::string(T("ptrace impossible : ")) + std::strerror(errno) + "\n\n" + permissionHint();
        ::kill(c, SIGKILL);
        ::waitpid(c, &st, 0);
        return false;
    }
    ::kill(c, SIGCONT);
    for (int tries = 0; tries < 500; ++tries) {
        const pid_t w = ::waitpid(c, &st, __WALL | WNOHANG);
        if (w == 0) {
            ::usleep(10000);
            continue;
        }
        if (w < 0 || WIFEXITED(st) || WIFSIGNALED(st)) {
            *error = childError();
            return false;
        }
        if (!WIFSTOPPED(st)) continue;
        const int ev = st >> 16, sig = WSTOPSIG(st);
        if (ev == PTRACE_EVENT_EXEC) {
            pid = static_cast<uint32_t>(c);
            threads[c].stopped = true;
            // Point d'entrée : AT_ENTRY du vecteur auxiliaire, fait de paires de mots de la taille du programme
            // (32 bits pour un ELF de classe 1, lu dans l'exécutable).
            bool elf32 = false;
            if (FILE* f = std::fopen(("/proc/" + std::to_string(c) + "/exe").c_str(), "rb")) {
                unsigned char ident[5] = {};
                elf32 = std::fread(ident, 1, 5, f) == 5 && std::memcmp(ident, "\x7f" "ELF", 4) == 0 && ident[4] == 1;
                std::fclose(f);
            }
            if (FILE* f = std::fopen(("/proc/" + std::to_string(c) + "/auxv").c_str(), "rb")) {
                if (elf32) {
                    uint32_t kv[2];
                    while (std::fread(kv, sizeof kv, 1, f) == 1 && kv[0] != 0)
                        if (kv[0] == 9 /* AT_ENTRY */) entryPoint = kv[1];
                } else {
                    uint64_t kv[2];
                    while (std::fread(kv, sizeof kv, 1, f) == 1 && kv[0] != 0)
                        if (kv[0] == 9 /* AT_ENTRY */) entryPoint = kv[1];
                }
                std::fclose(f);
            }
            assignSlots();
            isStopped = true; // arrêt silencieux : runToEntry() repart
            if (hideTime && wine.empty()) startTimeControl(c);
            return true;
        }
        const long pass = (ev == 0 && sig != SIGSTOP && sig != SIGCONT && sig != SIGTRAP) ? sig : 0;
        ::ptrace(PTRACE_CONT, c, nullptr, reinterpret_cast<void*>(pass));
    }
    ::kill(c, SIGKILL);
    *error = T("Impossible de lancer le programme.");
    return false;
}

void DebugSession::Impl::platformDetach()
{
    stopAll();
    clearTemps();
    dropShield();
    {
        std::lock_guard lock(mtx);
        for (auto& [a, b] : swOrig) writeCode(a, &b, 1);
        swOrig.clear();
        swRefs.clear();
    }
    // Temps caché après attachement : fonctions du vDSO remises.
    for (const auto& [addr, orig] : vdsoPatches) proc.writeRaw(addr, orig.data(), orig.size());
    vdsoPatches.clear();
    // Temps caché : rdtsc redevient permise dans chaque thread, sinon le programme relâché mourrait dessus.
    const uint64_t gadget = tscActive ? ptraceutil::findSyscallGadget(pid) : 0;
    for (auto& [tid, t] : threads) {
        if (gadget && t.stopped) {
            long pending = 0;
            ptraceutil::syscallOnStoppedThread(tid, gadget, SYS_prctl, {PR_SET_TSC, PR_TSC_ENABLE, 0, 0, 0, 0}, &pending);
            if (pending && !t.pendingSig) t.pendingSig = static_cast<int>(pending);
        }
        ::ptrace(PTRACE_POKEUSER, tid, drAddr(7), nullptr);
        clearDr6(tid);
        if (t.reinsertAt) t.reinsertAt = 0;
        long sig = t.groupStop ? SIGSTOP : t.pendingSig;
        ::ptrace(PTRACE_DETACH, tid, nullptr, reinterpret_cast<void*>(sig));
    }
    threads.clear();
}

void DebugSession::Impl::applyDr(pid_t tid)
{
    auto& t = threads[tid];
    ::ptrace(PTRACE_POKEUSER, tid, drAddr(7), nullptr); // désactive avant de changer les adresses
    for (int i = 0; i < 4; ++i) ::ptrace(PTRACE_POKEUSER, tid, drAddr(i), reinterpret_cast<void*>(dr[i]));
    ::ptrace(PTRACE_POKEUSER, tid, drAddr(7), reinterpret_cast<void*>(dr7));
    t.drApplied = true;
}

uint32_t DebugSession::Impl::mainThread() const
{
    if (threads.count(static_cast<pid_t>(pid))) return pid;
    return threads.empty() ? 0 : static_cast<uint32_t>(threads.begin()->first);
}

// Le noyau a déjà remplacé la mémoire. Retirer un int3 de l'ancienne image
// en écrivant son octet d'origine modifierait le nouvel exécutable.
void DebugSession::Impl::discardReplacedImage(pid_t tid)
{
    std::map<int, Bp> retired;
    {
        std::lock_guard lock(mtx);
        retired.swap(bps);
        swOrig.clear();
        swRefs.clear();
        regsCache.clear();
        traceLog.clear();
        lastStop.reset();
        current = static_cast<uint32_t>(tid);
        unpackBp = 0;
        guardReported.clear();
        shieldKey = -1;
        shieldPages.clear();
        shieldReported.clear();
        shieldWanted = false;
    }
    temps.clear();
    tempMessage.clear();
    vdsoPatches.clear();
    armedExec.clear();
    entryPoint = runUntil = 0;
    unpackWatch = unpackCheck = false;
    sysStop = {};
    mode = Mode::None;
    stepTid = 0;
    is64 = linuxElfIs64(static_cast<uint32_t>(tid)).value_or(is64);
    // exec ne conserve que le thread qui l'a appelé, sous le TID du chef.
    for (auto it = threads.begin(); it != threads.end();) {
        if (it->first != tid) it = threads.erase(it);
        else ++it;
    }
    threads[tid] = {};
    threads[tid].stopped = true;
    assignSlots();
    for (auto& [id, bp] : retired)
        if (bp.onRemoved) bp.onRemoved();
}

void DebugSession::Impl::onStoppedWhileStopping(pid_t tid, int st)
{
    if (WIFEXITED(st) || WIFSIGNALED(st)) {
        noteExit(tid, st);
        threads.erase(tid);
        return;
    }
    if (!WIFSTOPPED(st)) return;
    auto& t = threads[tid];
    t.stopped = true;
    const int sig = WSTOPSIG(st), ev = st >> 16;
    if (ev == PTRACE_EVENT_EXEC) {
        discardReplacedImage(tid);
        return;
    }
    if (ev == PTRACE_EVENT_CLONE) {
        unsigned long nt = 0;
        ::ptrace(PTRACE_GETEVENTMSG, tid, nullptr, &nt);
        threads[static_cast<pid_t>(nt)]; // son arrêt initial va arriver
        return;
    }
    if (ev == PTRACE_EVENT_STOP) {
        if (isGroupStopSignal(sig)) t.groupStop = true;
        return;
    }
    if (sig == (SIGTRAP | 0x80)) {
        // Appel système : corrigé comme d'habitude ; le pas qui s'y terminait sera traité à la reprise.
        if (onSyscallStop(tid) && t.sysStep) {
            finishSyscallStep(tid);
            t.pendingStep = mode != Mode::None && static_cast<uint32_t>(tid) == stepTid;
        }
        logSysStop(); // un autre arrêt est en cours : l'appel surveillé est seulement noté
        return;
    }
    if (ev != 0) return; // événement : pas de signal
    if (sig != SIGTRAP) {
        if (sig == SIGSEGV && (shieldRead(tid) || (tscActive && emulateTsc(tid)))) {
            if (t.stepping) { // le pas portait sur rdtsc : il est fait
                if (t.reinsertAt) {
                    dropSw(t.reinsertAt);
                    t.reinsertAt = 0;
                }
                t.pendingStep = true;
                t.stepping = false;
            }
            return;
        }
        t.pendingSig = sig;
        return;
    }
    // Point d'arrêt ou pas survenu pendant l'arrêt général.
    user_regs_struct r{};
    ::ptrace(PTRACE_GETREGS, tid, nullptr, &r);
    const uint64_t dr6 = peekDr6(tid);
    if (dr6 & 0xF) {
        clearDr6(tid);
        for (int slot = 0; slot < 4; ++slot) {
            if (!(dr6 & (1ull << slot))) continue;
            int id = breakpointForSlot(slot);
            if (!id && guardHit(slot, r.rip)) continue;
            std::function<void(const CpuRegisters&, uint32_t)> onHit;
            bool exec = false;
            {
                std::lock_guard lock(mtx);
                auto it = bps.find(id);
                if (it == bps.end()) continue;
                exec = it->second.info.kind == WatchKind::Execute;
                if (it->second.info.action == BreakpointAction::Log) {
                    ++it->second.info.hits;
                    onHit = it->second.onHit;
                }
            }
            if (onHit) {
                onHit(toRegs(r), static_cast<uint32_t>(tid));
                if (exec) t.rfOnResume = true;
            }
            // Point d'arrêt « Break » d'exécution : non marqué, il se redéclenchera à la reprise.
        }
        return;
    }
    if (dr6 & 0x4000) {
        clearDr6(tid);
        if (t.reinsertAt) {
            dropSw(t.reinsertAt);
            t.reinsertAt = 0;
        }
        if (t.stepping) t.pendingStep = true;
        t.stepping = false;
        return;
    }
    if (swAt(r.rip - 1)) {
        r.rip -= 1; // rejouera l'int3 à la reprise
        ::ptrace(PTRACE_SETREGS, tid, nullptr, &r);
        return;
    }
    t.pendingSig = SIGTRAP;
}

// Attend l'événement d'un des threads suivis (jamais waitpid(-1) : il récupérerait aussi la fin des
// autres processus fils de DollyDbg, comme un jeu lancé depuis le menu). Thread disparu : statut
// « terminé ».
pid_t DebugSession::Impl::waitThread(int* status, bool block)
{
    for (int round = 0;; ++round) {
        for (auto& [tid, t] : threads) {
            if (t.stopped) continue;
            pid_t r = ::waitpid(tid, status, __WALL | WNOHANG);
            if (r == tid) return tid;
            if (r < 0 && errno == ECHILD) {
                *status = 0; // WIFEXITED
                unknownStatus = tid;
                return tid;
            }
        }
        if (!block || round > 15000) return 0; // ~3 s
        ::usleep(200);
    }
}

void DebugSession::Impl::noteExit(pid_t tid, int status)
{
    if (std::exchange(unknownStatus, 0) == tid || static_cast<uint32_t>(tid) != pid) return;
    if (WIFEXITED(status)) exitCode = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) exitSignal = WTERMSIG(status);
}

// SIGKILL peut terminer un programme même en arrêt ptrace. N'attendre que les TID
// suivis et laisser tout événement de débogage non terminal disponible pour la reprise.
void DebugSession::Impl::pollStoppedExits()
{
    for (auto it = threads.begin(); it != threads.end();) {
        const auto tid = it->first;
        siginfo_t info{};
        const int result = ::waitid(P_PID, tid, &info, WEXITED | WNOHANG | WNOWAIT | __WALL);
        bool gone = result < 0 && errno == ECHILD;
        if (result == 0 && info.si_pid == tid &&
            (info.si_code == CLD_EXITED || info.si_code == CLD_KILLED || info.si_code == CLD_DUMPED)) {
            int status = 0;
            const auto reaped = ::waitpid(tid, &status, __WALL | WNOHANG);
            gone = reaped == tid || (reaped < 0 && errno == ECHILD);
            if (reaped == tid) noteExit(tid, status);
        }
        if (!gone) {
            ++it;
            continue;
        }
        it = threads.erase(it);
        std::lock_guard lock(mtx);
        regsCache.erase(tid);
        if (current == static_cast<uint32_t>(tid)) current = mainThread();
    }
    if (!threads.empty()) return;
    if (foreign.empty() || peWatch.empty()) notifyEnd(StopReason::Exited);
    else isStopped = false; // le processus qui charge le .exe est encore suivi
}

void DebugSession::Impl::stopAll()
{
    for (auto& [tid, t] : threads)
        if (!t.stopped) ::ptrace(PTRACE_INTERRUPT, tid, nullptr, nullptr);
    auto allStopped = [this] {
        for (auto& [tid, t] : threads)
            if (!t.stopped) return false;
        return true;
    };
    while (!threads.empty() && !allStopped()) {
        int st = 0;
        const pid_t w = waitThread(&st, true);
        if (w <= 0) {
            // Threads qui ne répondent plus (zombies) : on les oublie.
            for (auto it = threads.begin(); it != threads.end();)
                it = it->second.stopped ? std::next(it) : threads.erase(it);
            break;
        }
        const size_t before = threads.size();
        onStoppedWhileStopping(w, st);
        // Thread apparu pendant l'arrêt : il faut aussi l'interrompre.
        if (threads.size() > before)
            for (auto& [tid, t] : threads)
                if (!t.stopped) ::ptrace(PTRACE_INTERRUPT, tid, nullptr, nullptr);
    }
}

void DebugSession::Impl::stepOverSoftware(pid_t tid)
{
    user_regs_struct r{};
    ::ptrace(PTRACE_GETREGS, tid, nullptr, &r);
    const uint64_t at = r.rip;
    auto& t = threads[tid];
    liftSw(at);
    // Appels suivis, int3 posé sur un syscall : l'appel est suivi jusqu'à sa sortie pour être corrigé ou noté.
    const bool viaSyscall = followSyscalls() && atSyscallInsn(at);
    for (int tries = 0; tries < 100; ++tries) {
        if (::ptrace(viaSyscall ? PTRACE_SYSCALL : PTRACE_SINGLESTEP, tid, nullptr, nullptr) != 0) break;
        int st = 0;
        if (::waitpid(tid, &st, __WALL) != tid) break;
        if (WIFEXITED(st) || WIFSIGNALED(st)) {
            noteExit(tid, st);
            threads.erase(tid);
            dropSw(at);
            return;
        }
        if (!WIFSTOPPED(st)) break;
        const int sig = WSTOPSIG(st), ev = st >> 16;
        if (ev == PTRACE_EVENT_EXEC) {
            discardReplacedImage(tid);
            return;
        }
        if (sig == (SIGTRAP | 0x80)) {
            const bool done = onSyscallStop(tid);
            logSysStop();
            if (done) break; // sortie de l'appel : pas fait
            continue;
        }
        if (ev == 0 && sig == SIGTRAP) break; // pas fait
        if (ev == 0 && sig == SIGSEGV && tscActive && emulateTsc(tid)) break; // rdtsc émulée : pas fait
        if (ev == 0 && sig == SIGSEGV && shieldRead(tid)) break;               // lecture du code : pas fait
        if (ev == 0 && sig != SIGTRAP) t.pendingSig = sig;
    }
    clearDr6(tid);
    dropSw(at);
}

void DebugSession::Impl::continueThread(uint32_t utid)
{
    const pid_t tid = static_cast<pid_t>(utid);
    auto it = threads.find(tid);
    if (it == threads.end()) return;
    auto& t = it->second;
    noteResume(tid);
    if (t.stepping) {
        ::ptrace(PTRACE_SINGLESTEP, tid, nullptr, reinterpret_cast<void*>(static_cast<long>(t.pendingSig)));
    } else if (t.groupStop) {
        ::ptrace(PTRACE_LISTEN, tid, nullptr, nullptr);
    } else {
        // Appels plus suivis (point d'entrée du .exe trouvé sous Wine) : la sortie de celui-ci ne sera pas annoncée.
        if (resumeRequest() == PTRACE_CONT) t.inSyscall = false;
        const long rr = ::ptrace(resumeRequest(), tid, nullptr, reinterpret_cast<void*>(static_cast<long>(t.pendingSig)));
    }
    t.stopped = false;
    t.groupStop = false;
    t.pendingSig = 0;
    t.rfOnResume = false;
}

void DebugSession::Impl::resumeAll(uint32_t except)
{
    updateShield();
    if (hwChanged) {
        for (auto& [tid, t] : threads) t.drApplied = false;
        hwChanged = false;
    }
    std::vector<pid_t> ids;
    for (auto& [tid, t] : threads) ids.push_back(tid);
    for (pid_t tid : ids) {
        auto it = threads.find(tid);
        if (it == threads.end() || !it->second.stopped) continue;
        if (!it->second.drApplied) applyDr(tid);
        if (static_cast<uint32_t>(tid) == except || it->second.stepping) continue;
        user_regs_struct r{};
        ::ptrace(PTRACE_GETREGS, tid, nullptr, &r);
        if (it->second.inSyscall && followSyscalls()) {
            // Arrêté à l'entrée d'un appel système : il repart pour en sortir (l'instruction à rip suit l'appel).
        } else if (swAt(r.rip)) {
            stepOverSoftware(tid); // les autres threads sont encore arrêtés : rien ne passe à côté
        } else if (it->second.rfOnResume || hwExecAt(r.rip)) {
            r.eflags |= kRF;
            ::ptrace(PTRACE_SETREGS, tid, nullptr, &r);
        }
    }
    std::vector<pid_t> finished;
    for (pid_t tid : ids) {
        if (static_cast<uint32_t>(tid) == except || !threads.count(tid) || !threads[tid].stopped) continue;
        if (threads[tid].pendingStep) finished.push_back(tid); // reste arrêté : son pas est fini
        else continueThread(static_cast<uint32_t>(tid));
    }
    for (pid_t tid : finished) {
        if (!threads.count(tid)) continue;
        threads[tid].pendingStep = false;
        user_regs_struct r{};
        ::ptrace(PTRACE_GETREGS, tid, nullptr, &r);
        stepped(static_cast<uint32_t>(tid), toRegs(r));
    }
}

void DebugSession::Impl::silentStop()
{
    silentWasStopped = isStopped;
    silentHid = !silentWasStopped && timeActive && !hideFrom;
    if (silentHid) hideBegin();
    if (!silentWasStopped) stopAll();
}

void DebugSession::Impl::silentResume()
{
    if (std::exchange(silentHid, false)) hideEnd();
    if (!silentWasStopped) resumeAll(0);
}

void DebugSession::Impl::issueStep(uint32_t utid, bool overCalls)
{
    const pid_t tid = static_cast<pid_t>(utid);
    auto it = threads.find(tid);
    if (it == threads.end()) {
        report(StopReason::Exited, 0, 0);
        return;
    }
    auto& t = it->second;
    user_regs_struct r{};
    ::ptrace(PTRACE_GETREGS, tid, nullptr, &r);
    auto ins = disassembleOne(proc, r.rip); // lecture masquée : l'instruction réelle
    lastWasRet = ins && ins->isRet;
    if (hideFrom) --hiddenNs; // temps caché : chaque pas compte pour 1 ns, une horloge figée se remarquerait
    const uint64_t until = std::exchange(runUntil, 0), untilRsp = std::exchange(runUntilRsp, 0);
    // Par-dessus l'appel : point d'arrêt temporaire après le call (ou à l'adresse demandée), pour ce thread. S'il
    // ne s'écrit pas, un simple pas (dans l'appel) : le programme ne doit pas partir jusqu'au bout.
    if ((until || (overCalls && ins && ins->isCall)) && insertTemp(until ? until : ins->end(), utid)) {
        overRsp = until ? untilRsp : r.rsp;
        if (swAt(r.rip)) stepOverSoftware(tid);
        else if (hwExecAt(r.rip)) {
            r.eflags |= kRF;
            ::ptrace(PTRACE_SETREGS, tid, nullptr, &r);
        }
        t.stepping = false;
        t.stopped = true;
        continueThread(utid);
        return;
    }
    // Appels suivis : un pas sur un appel système (ou depuis son entrée) est mené par PTRACE_SYSCALL jusqu'à la
    // sortie de l'appel ; PTRACE_SINGLESTEP ne passerait pas par onSyscallStop().
    const bool viaSyscall = followSyscalls() && (t.inSyscall || atSyscallInsn(r.rip));
    if (swAt(r.rip) && !(viaSyscall && t.inSyscall)) {
        liftSw(r.rip);
        t.reinsertAt = r.rip;
    }
    if (hwExecAt(r.rip)) {
        r.eflags |= kRF;
        ::ptrace(PTRACE_SETREGS, tid, nullptr, &r);
    }
    t.stepping = !viaSyscall;
    t.sysStep = viaSyscall;
    t.stopped = true;
    continueThread(utid);
}

void DebugSession::Impl::handleTrap(pid_t tid)
{
    auto& t = threads[tid];
    user_regs_struct r{};
    ::ptrace(PTRACE_GETREGS, tid, nullptr, &r);
    const uint64_t dr6 = peekDr6(tid);
    // Fin d'un pas : bit BS de DR6. Après une instruction syscall, le noyau signale le pas au retour de l'appel
    // (SIGTRAP de code TRAP_BRKPT) sans toucher à DR6 : sans ce cas, le SIGTRAP était transmis au programme, qui
    // en mourait (pas à pas ou trace sur getpid, write…). int3 donne SI_KERNEL, un registre matériel TRAP_HWBKPT.
    bool stepTrap = (dr6 & 0x4000) != 0;
    if (!stepTrap && t.stepping && !(dr6 & 0xF)) {
        siginfo_t si{};
        stepTrap = ::ptrace(PTRACE_GETSIGINFO, tid, nullptr, &si) == 0 && si.si_signo == SIGTRAP &&
                   (si.si_code == TRAP_BRKPT || si.si_code == TRAP_TRACE);
    }
    const bool stepDone = stepTrap && t.stepping;
    if (dr6 & 0x400F) clearDr6(tid);
    if (stepDone) {
        t.stepping = false;
        if (t.reinsertAt) {
            dropSw(t.reinsertAt);
            t.reinsertAt = 0;
        }
    }
    // Registres matériels.
    bool execHw = false;
    if (dr6 & 0xF) {
        for (int slot = 0; slot < 4; ++slot) {
            if (!(dr6 & (1ull << slot))) continue;
            const int id = breakpointForSlot(slot);
            if (!id) {
                guardHit(slot, r.rip);
                continue;
            }
            {
                std::lock_guard lock(mtx);
                auto bit = bps.find(id);
                execHw = execHw || (bit != bps.end() && bit->second.info.kind == WatchKind::Execute);
            }
            if (breakpointHit(id, static_cast<uint32_t>(tid), toRegs(r))) return;
        }
    }
    if (stepDone) {
        stepped(static_cast<uint32_t>(tid), toRegs(r));
        return;
    }
    if (dr6 & 0xF) {
        if (execHw) t.rfOnResume = true;
        if (execHw) {
            r.eflags |= kRF;
            ::ptrace(PTRACE_SETREGS, tid, nullptr, &r);
        }
        continueThread(static_cast<uint32_t>(tid));
        return;
    }
    if (dr6 & 0x4000) { // pas égaré (thread qui n'est plus en pas à pas)
        continueThread(static_cast<uint32_t>(tid));
        return;
    }
    // int3 posé par nous ?
    if (swAt(r.rip - 1)) {
        r.rip -= 1;
        ::ptrace(PTRACE_SETREGS, tid, nullptr, &r);
        if (handleSoftwareStop(static_cast<uint32_t>(tid), toRegs(r))) return;
        // Condition fausse ou point d'arrêt temporaire d'un autre thread : on le franchit.
        stepOverSoftware(tid);
        continueThread(static_cast<uint32_t>(tid));
        return;
    }
    // SIGTRAP du jeu lui-même.
    t.pendingSig = SIGTRAP;
    continueThread(static_cast<uint32_t>(tid));
}

bool DebugSession::Impl::pollEvent()
{
    // Lancement d'un .exe : le processus lancé peut finir avant celui qui exécute le .exe (start.exe).
    if (!foreign.empty()) pollForeign();
    if (threads.empty()) {
        if (foreign.empty() || peWatch.empty()) notifyEnd(StopReason::Exited);
        return false;
    }
    int st = 0;
    const pid_t w = waitThread(&st, false);
    if (w <= 0) return false;
    if (WIFEXITED(st) || WIFSIGNALED(st)) {
        noteExit(w, st);
        threads.erase(w);
        if (threads.empty() && (foreign.empty() || peWatch.empty())) notifyEnd(StopReason::Exited);
        else if (mode != Mode::None && static_cast<uint32_t>(w) == stepTid) {
            stopAll();
            report(StopReason::Step, mainThread(), 0, T("Le thread suivi s'est terminé."));
        }
        return true;
    }
    if (!WIFSTOPPED(st)) return true;
    auto& t = threads[w];
    t.stopped = true;
    noteStop(w);
    const int sig = WSTOPSIG(st), ev = st >> 16;
    if (ev == PTRACE_EVENT_EXEC) {
        discardReplacedImage(w);
        continueThread(static_cast<uint32_t>(w));
        return true;
    }
    if (ev == PTRACE_EVENT_CLONE) {
        unsigned long nt = 0;
        ::ptrace(PTRACE_GETEVENTMSG, w, nullptr, &nt);
        threads[static_cast<pid_t>(nt)];
        continueThread(static_cast<uint32_t>(w));
        return true;
    }
    if (ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK) {
        unsigned long child = 0;
        ::ptrace(PTRACE_GETEVENTMSG, w, nullptr, &child);
        if (child) foreign[static_cast<pid_t>(child)] = static_cast<pid_t>(child);
        continueThread(static_cast<uint32_t>(w));
        return true;
    }
    if (ev == PTRACE_EVENT_STOP) {
        if (isGroupStopSignal(sig)) {
            t.groupStop = true; // jeu mis en pause (SIGSTOP) : il le reste jusqu'au SIGCONT
        } else if (!t.drApplied) {
            applyDr(w); // nouveau thread : registres de débogage
        }
        continueThread(static_cast<uint32_t>(w));
        return true;
    }
    if (ev != 0) {
        continueThread(static_cast<uint32_t>(w));
        return true;
    }
    if (sig == (SIGTRAP | 0x80)) {
        // Lancement d'un .exe : Wine vient de nommer le processus, avant d'appeler le point d'entrée.
        if (!peWatch.empty() && !isStopped && namesProcess(w)) checkPeWatch(true);
        auto it = threads.find(w);
        if (it == threads.end() || !it->second.stopped || isStopped) return true;
        const bool sysExit = onSyscallStop(w);
        const SysStop caught = std::exchange(sysStop, {}); // relevé tout de suite : d'autres arrêts peuvent suivre
        if (unpackCheck) {
            unpackCheck = false;
            armUnpackedEntry();
            if (!unpackWatch && !armedExec.empty()) disarmExec(w); // image ELF trouvée : son point d'entrée suffit
            it = threads.find(w);
            // L'arrêt invisible qui applique le point d'arrêt matériel a déjà relancé ce thread.
            if (it == threads.end() || isStopped || !it->second.stopped) return true;
        }
        if (sysExit && it->second.sysStep) {
            finishSyscallStep(w);
            if (mode != Mode::None && static_cast<uint32_t>(w) == stepTid) { // sinon : pas abandonné entre-temps
                // Le pas s'arrête de toute façon ici (ou la trace continue) : l'appel surveillé est noté.
                if (!caught.message.empty()) stealthLog(caught.message);
                user_regs_struct r{};
                ::ptrace(PTRACE_GETREGS, w, nullptr, &r);
                stepped(static_cast<uint32_t>(w), toRegs(r));
                return true;
            }
        }
        if (!caught.message.empty()) {
            if (mode == Mode::Trace) {
                stealthLog(caught.message); // une trace n'est pas interrompue
            } else {
                mode = Mode::None;
                stopAll();
                report(StopReason::Syscall, static_cast<uint32_t>(w), 0, caught.message, 0, {}, caught.nr, caught.exit);
                return true;
            }
        }
        continueThread(static_cast<uint32_t>(w));
        return true;
    }
    if (sig == SIGTRAP) {
        handleTrap(w);
        return true;
    }
    if (sig == SIGSEGV && !armedExec.empty() && firstExec(w)) return true;
    if (sig == SIGSEGV && (shieldRead(w) || (tscActive && emulateTsc(w)))) {
        // rdtsc émulée, ou lecture du code faite d'un pas ; si un pas portait dessus, il est fait.
        if (threads[w].stepping) {
            auto& st2 = threads[w];
            st2.stepping = false;
            if (st2.reinsertAt) {
                dropSw(st2.reinsertAt);
                st2.reinsertAt = 0;
            }
            if (mode != Mode::None && static_cast<uint32_t>(w) == stepTid) {
                user_regs_struct r{};
                ::ptrace(PTRACE_GETREGS, w, nullptr, &r);
                stepped(static_cast<uint32_t>(w), toRegs(r));
                return true;
            }
        }
        continueThread(static_cast<uint32_t>(w));
        return true;
    }
    t.pendingSig = sig; // signal du programme : transmis à la reprise
    const SignalPolicy pol = policyFor(static_cast<uint32_t>(sig));
    if (pol.stop) {
        siginfo_t si{};
        std::optional<uint64_t> fault;
        if (::ptrace(PTRACE_GETSIGINFO, w, nullptr, &si) == 0 && si.si_code > 0 && si.si_code != SI_KERNEL &&
            (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE))
            fault = reinterpret_cast<uint64_t>(si.si_addr);
        if (!pol.pass) t.pendingSig = 0;
        stopAll();
        report(StopReason::Signal, static_cast<uint32_t>(w), 0, signalName(static_cast<uint32_t>(sig)),
               static_cast<uint32_t>(sig), fault);
        return true;
    }
    if (!pol.pass) t.pendingSig = 0;
    continueThread(static_cast<uint32_t>(w));
    return true;
}

std::map<uint32_t, CpuRegisters> DebugSession::Impl::readAllRegisters()
{
    std::map<uint32_t, CpuRegisters> out;
    for (auto& [tid, t] : threads) {
        user_regs_struct r{};
        if (t.stopped && ::ptrace(PTRACE_GETREGS, tid, nullptr, &r) == 0) out[static_cast<uint32_t>(tid)] = toRegs(r);
    }
    return out;
}

bool DebugSession::Impl::writeRegisters(uint32_t tid, const CpuRegisters& c, std::string* error)
{
    user_regs_struct r{};
    if (!threads.count(static_cast<pid_t>(tid)) || ::ptrace(PTRACE_GETREGS, tid, nullptr, &r) != 0) {
        if (error) *error = T("Thread introuvable.");
        return false;
    }
    r.rax = c.rax, r.rbx = c.rbx, r.rcx = c.rcx, r.rdx = c.rdx, r.rsi = c.rsi, r.rdi = c.rdi, r.rbp = c.rbp;
    r.rsp = c.rsp, r.r8 = c.r8, r.r9 = c.r9, r.r10 = c.r10, r.r11 = c.r11, r.r12 = c.r12, r.r13 = c.r13;
    r.r14 = c.r14, r.r15 = c.r15, r.rip = c.rip, r.eflags = c.rflags;
    if (r.rip != c.rip) r.orig_rax = static_cast<unsigned long long>(-1);
    if (::ptrace(PTRACE_SETREGS, tid, nullptr, &r) != 0) {
        if (error) *error = std::string(T("Registres refusés : ")) + std::strerror(errno);
        return false;
    }
    return true;
}

XmmRegisters DebugSession::Impl::readXmm(uint32_t tid)
{
    XmmRegisters x;
    user_fpregs_struct f{};
    if (::ptrace(PTRACE_GETFPREGS, tid, nullptr, &f) != 0) return x;
    x.count = is64 ? 16 : 8;
    for (int i = 0; i < 16; ++i) std::memcpy(x.xmm[static_cast<size_t>(i)].data(), &f.xmm_space[i * 4], 16);
    return x;
}

std::optional<uint64_t> DebugSession::Impl::syscall(long nr, const std::array<uint64_t, 6>& args, std::string* error)
{
    const uint64_t gadget = ptraceutil::findSyscallGadget(pid);
    if (!gadget) {
        if (error) *error = T("aucune instruction syscall trouvée dans le processus");
        return std::nullopt;
    }
    silentStop();
    pid_t tid = static_cast<pid_t>(isStopped && threads.count(static_cast<pid_t>(current)) ? current : mainThread());
    long pending = 0;
    auto r = ptraceutil::syscallOnStoppedThread(tid, gadget, nr, args, &pending);
    clearDr6(tid);
    if (pending && threads.count(tid)) threads[tid].pendingSig = static_cast<int>(pending);
    silentResume();
    if (!r && error) *error = T("échec de l'appel système dans le processus");
    return r;
}

bool DebugSession::Impl::writeCode(uint64_t a, const void* buffer, size_t size)
{
    if (proc.writeRaw(a, buffer, size)) return true;
    // ptrace : depuis le fil du débogueur seulement, et sur un thread arrêté (sans relancer les autres).
    if (std::this_thread::get_id() != workerId || threads.empty()) return false;
    for (const auto& [tid, t] : threads)
        if (!t.stopped) return false;
    const pid_t tid = threads.count(static_cast<pid_t>(current)) ? static_cast<pid_t>(current) : mainThread();
    const uint64_t gadget = ptraceutil::findSyscallGadget(pid, {{a & ~0xFFFull, (a + size + 0xFFF) & ~0xFFFull}});
    if (!gadget) return false;
    return ptraceutil::writeShared(pid, a, buffer, size, [&](long nr, const std::array<uint64_t, 6>& args) {
        long pending = 0;
        auto r = ptraceutil::syscallOnStoppedThread(tid, gadget, nr, args, &pending);
        clearDr6(tid);
        if (pending) threads[tid].pendingSig = static_cast<int>(pending);
        return r;
    });
}

#else
// ====================================================================== Windows (API de débogage)

namespace {
constexpr DWORD kWowBreakpoint = 0x4000001F; // STATUS_WX86_BREAKPOINT
constexpr DWORD kWowSingleStep = 0x4000001E; // STATUS_WX86_SINGLE_STEP
constexpr DWORD kInvalidHandle = 0xC0000008; // EXCEPTION_INVALID_HANDLE

// ---------------------------------------------------------------- mode furtif
// Fonctions de remplacement placées dans le programme. Page allouée : 0x000 NtQueryInformationProcess, 0x080
// NtSetInformationThread, 0x200 NtClose ; copies des fonctions d'origine (code indépendant de sa position) en 0x100,
// 0x140 et 0x180, et en 0x1C0 celle de NtQueryObject, dont NtClose se sert.
constexpr size_t kOriginalSize = 0x40, kDetourPage = 0x280;
constexpr size_t kDetours = 3; // fonctions détournées ; NtQueryObject, la quatrième, est seulement copiée
constexpr size_t kReplacement[kDetours] = {0x000, 0x080, 0x200};
constexpr size_t kOriginal[kDetours + 1] = {0x100, 0x140, 0x180, 0x1C0};
// Appelle l'original ; en cas de succès, rend ce que le programme lirait sans débogueur : ProcessDebugPort (7) → 0,
// ProcessDebugObjectHandle (0x1E) → 0 et STATUS_PORT_NOT_SET, ProcessDebugFlags (0x1F) → 1. La longueur rendue est
// réécrite en dernier, comme par le noyau (un programme peut la faire écrire dans le même tampon).
// NtSetInformationThread(ThreadHideFromDebugger (0x11), longueur 0) : succès sans effet, sinon le débogueur ne
// recevrait plus les événements du thread.
constexpr uint8_t kQuery64[] = {
    0x48, 0x89, 0x54, 0x24, 0x10, 0x4C, 0x89, 0x44, 0x24, 0x18, 0x48, 0x83, 0xEC, 0x38, 0x48, 0x8B, 0x44, 0x24, 0x60, 0x48,
    0x89, 0x44, 0x24, 0x20, 0xE8, 0xE3, 0x00, 0x00, 0x00, 0x85, 0xC0, 0x78, 0x42, 0x8B, 0x54, 0x24, 0x48, 0x4C, 0x8B, 0x44,
    0x24, 0x50, 0x4C, 0x8B, 0x4C, 0x24, 0x60, 0x4D, 0x85, 0xC9, 0x74, 0x03, 0x45, 0x8B, 0x11, 0x83, 0xFA, 0x07, 0x74, 0x18,
    0x83, 0xFA, 0x1E, 0x74, 0x0E, 0x83, 0xFA, 0x1F, 0x75, 0x1D, 0x41, 0xC7, 0x00, 0x01, 0x00, 0x00, 0x00, 0xEB, 0x0C, 0xB8,
    0x53, 0x03, 0x00, 0xC0, 0x49, 0xC7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4D, 0x85, 0xC9, 0x74, 0x03, 0x45, 0x89, 0x11, 0x48,
    0x83, 0xC4, 0x38, 0xC3,
};
constexpr uint8_t kSetThread64[] = {
    0x83, 0xFA, 0x11, 0x75, 0x08, 0x45, 0x85, 0xC9, 0x75, 0x03, 0x31, 0xC0, 0xC3, 0xE9, 0xAE, 0x00, 0x00, 0x00,
};
constexpr uint8_t kQuery32[] = {
    0xFF, 0x74, 0x24, 0x14, 0xFF, 0x74, 0x24, 0x14, 0xFF, 0x74, 0x24, 0x14, 0xFF, 0x74, 0x24, 0x14, 0xFF, 0x74, 0x24, 0x14,
    0xE8, 0xE7, 0x00, 0x00, 0x00, 0x85, 0xC0, 0x78, 0x3E, 0x53, 0x56, 0x8B, 0x4C, 0x24, 0x10, 0x8B, 0x54, 0x24, 0x14, 0x8B,
    0x74, 0x24, 0x1C, 0x85, 0xF6, 0x74, 0x02, 0x8B, 0x1E, 0x83, 0xF9, 0x07, 0x74, 0x17, 0x83, 0xF9, 0x1E, 0x74, 0x0D, 0x83,
    0xF9, 0x1F, 0x75, 0x19, 0xC7, 0x02, 0x01, 0x00, 0x00, 0x00, 0xEB, 0x0B, 0xB8, 0x53, 0x03, 0x00, 0xC0, 0xC7, 0x02, 0x00,
    0x00, 0x00, 0x00, 0x85, 0xF6, 0x74, 0x02, 0x89, 0x1E, 0x5E, 0x5B, 0xC2, 0x14, 0x00,
};
constexpr uint8_t kSetThread32[] = {
    0x83, 0x7C, 0x24, 0x08, 0x11, 0x75, 0x0C, 0x83, 0x7C, 0x24, 0x10, 0x00, 0x75, 0x05, 0x31, 0xC0, 0xC2, 0x10, 0x00, 0xE9,
    0xA8, 0x00, 0x00, 0x00,
};
// NtClose : sous un débogueur, le noyau lève une exception pour un descripteur invalide (ou protégé). ntdll ne la
// montre pas au débogueur quand le PEB n'en annonce pas : elle ne peut pas être absorbée. Le descripteur est donc
// interrogé d'abord (ObjectHandleFlagInformation) ; invalide ou protégé, le code d'erreur est rendu sans appel.
constexpr uint8_t kClose64[] = {
    0x48, 0x83, 0xEC, 0x48, 0x48, 0x89, 0x4C, 0x24, 0x40, 0x4C, 0x8D, 0x44, 0x24, 0x30, 0xBA, 0x04, 0x00, 0x00, 0x00, 0x41,
    0xB9, 0x02, 0x00, 0x00, 0x00, 0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00, 0xE8, 0x99, 0xFF, 0xFF, 0xFF, 0x48,
    0x8B, 0x4C, 0x24, 0x40, 0x0F, 0xB6, 0x54, 0x24, 0x31, 0x48, 0x83, 0xC4, 0x48, 0x3D, 0x08, 0x00, 0x00, 0xC0, 0x74, 0x0D,
    0x85, 0xC0, 0x78, 0x0A, 0x84, 0xD2, 0x74, 0x06, 0xB8, 0x35, 0x02, 0x00, 0xC0, 0xC3, 0xE9, 0x31, 0xFF, 0xFF, 0xFF,
};
constexpr uint8_t kClose32[] = {
    0x6A, 0x00, 0x89, 0xE0, 0x6A, 0x00, 0x6A, 0x02, 0x50, 0x6A, 0x04, 0xFF, 0x74, 0x24, 0x18, 0xE8, 0xAC, 0xFF, 0xFF, 0xFF,
    0x5A, 0x3D, 0x08, 0x00, 0x00, 0xC0, 0x74, 0x0D, 0x85, 0xC0, 0x78, 0x0C, 0x84, 0xF6, 0x74, 0x08, 0xB8, 0x35, 0x02, 0x00,
    0xC0, 0xC2, 0x04, 0x00, 0xE9, 0x4F, 0xFF, 0xFF, 0xFF,
};
} // namespace

// DollyDbg pour Windows lancé sous Wine : Wine n'envoie les exceptions au débogueur (points d'arrêt compris) que si
// BeingDebugged vaut 1 dans le PEB du programme ; Windows ne regarde que le port de débogage du noyau.
static bool underWine()
{
    static const bool wine = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "wine_get_version") != nullptr;
    return wine;
}

bool DebugSession::Impl::readMem(uint64_t a, void* out, size_t n) const
{
    SIZE_T got = 0;
    return ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(a), out, n, &got) && got == n;
}

bool DebugSession::Impl::writeMem(uint64_t a, const void* in, size_t n) const
{
    // Écriture directe d'abord : Windows 11 refuse VirtualProtectEx sur la page du PEB, pourtant accessible en écriture.
    SIZE_T done = 0;
    if (WriteProcessMemory(hProcess, reinterpret_cast<LPVOID>(a), in, n, &done) && done == n) {
        FlushInstructionCache(hProcess, reinterpret_cast<LPCVOID>(a), n);
        return true;
    }
    DWORD old = 0, unused = 0;
    if (!VirtualProtectEx(hProcess, reinterpret_cast<LPVOID>(a), n, PAGE_EXECUTE_READWRITE, &old)) return false;
    const bool ok = WriteProcessMemory(hProcess, reinterpret_cast<LPVOID>(a), in, n, &done) && done == n;
    VirtualProtectEx(hProcess, reinterpret_cast<LPVOID>(a), n, old, &unused);
    FlushInstructionCache(hProcess, reinterpret_cast<LPCVOID>(a), n);
    return ok;
}

void DebugSession::Impl::resetStealth()
{
    dllBases.clear();
    detours.clear();
    wowLoaderPending = false;
}

// BeingDebugged du PEB (et des deux PEB d'un programme 32 bits) ; 'flags' : retire aussi de NtGlobalFlag les bits du
// tas de débogage. Le PEB 32 bits n'est pas touché tant que son chargeur n'a pas atteint son point d'arrêt, qui
// dépend de BeingDebugged.
bool DebugSession::Impl::setPebDebugged(bool debugged, bool flags)
{
    using Query = LONG(WINAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static const auto query = reinterpret_cast<Query>(
        reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess")));
    if (!query || !hProcess) return false;
    bool ok = false;
    auto set = [&](uint64_t peb, uint64_t globalFlag) {
        const uint8_t value = debugged || underWine();
        ok = writeMem(peb + 2, &value, 1);
        uint32_t f = 0;
        if (flags && readMem(peb + globalFlag, &f, 4) && (f & 0x70)) {
            f &= ~0x70u;
            writeMem(peb + globalFlag, &f, 4);
        }
    };
    struct {
        void *status, *peb, *affinity, *priority, *pid, *parent;
    } basic{};
    if (query(hProcess, 0, &basic, sizeof basic, nullptr) >= 0 && basic.peb) set(reinterpret_cast<uint64_t>(basic.peb), 0xBC);
    ULONG_PTR peb32 = 0;
    if (wow && !wowLoaderPending && query(hProcess, 26 /* ProcessWow64Information */, &peb32, sizeof peb32, nullptr) >= 0 && peb32) {
        const bool first = ok;
        set(peb32, 0x68);
        ok = ok && first;
    }
    return ok;
}

// Détourne les fonctions du ntdll que le programme appelle (celui de 32 bits sous WOW64). Threads figés.
bool DebugSession::Impl::installDetours(std::string* why)
{
    if (!detours.empty()) return true;
    uint64_t targets[kDetours + 1] = {};
    for (const uint64_t base : dllBases) {
        auto u32 = [&](uint64_t rva) {
            uint32_t v = 0;
            return readMem(base + rva, &v, 4) ? v : 0u;
        };
        auto text = [&](uint64_t rva) {
            char b[64] = {};
            readMem(base + rva, b, sizeof b - 1);
            return std::string(b);
        };
        const uint32_t nt = u32(0x3C);
        if (!nt || u32(nt) != IMAGE_NT_SIGNATURE || (u32(nt + 4) & 0xFFFF) != (wow ? IMAGE_FILE_MACHINE_I386 : IMAGE_FILE_MACHINE_AMD64)) continue;
        const uint32_t dir = u32(nt + 24 + (wow ? 96 : 112));
        if (!dir || _stricmp(text(u32(dir + 12)).c_str(), "ntdll.dll") != 0) continue;
        const uint32_t count = std::min<uint32_t>(u32(dir + 24), 1u << 16);
        std::vector<uint32_t> names(count);
        std::vector<uint16_t> ordinals(count);
        if (!count || !readMem(base + u32(dir + 32), names.data(), count * 4ull) || !readMem(base + u32(dir + 36), ordinals.data(), count * 2ull)) continue;
        auto find = [&](const char* name) -> uint64_t { // noms triés
            size_t lo = 0, hi = count;
            while (lo < hi) {
                const size_t mid = (lo + hi) / 2;
                const int c = text(names[mid]).compare(name);
                if (!c) return base + u32(u32(dir + 28) + 4ull * ordinals[mid]);
                if (c < 0) lo = mid + 1;
                else hi = mid;
            }
            return 0;
        };
        const char* const wanted[] = {"NtQueryInformationProcess", "NtSetInformationThread", "NtClose", "NtQueryObject"};
        for (size_t i = 0; i < std::size(targets); ++i) targets[i] = find(wanted[i]);
        break;
    }
    auto refuse = [&](const char* text) {
        *why = text;
        return false;
    };
    if (std::count(std::begin(targets), std::end(targets), 0u)) return refuse(T("fonctions de ntdll introuvables"));
    const size_t patch = wow ? 5 : 14;
    std::vector<uint8_t> page(kDetourPage, 0xCC);
    for (size_t i = 0; i < std::size(targets); ++i) {
        uint8_t* original = page.data() + kOriginal[i];
        // Souche d'appel système intacte (mov r10, rcx ; mov eax, n — mov eax, n en 32 bits), pas déjà détournée.
        static const uint8_t start64[] = {0x4C, 0x8B, 0xD1, 0xB8};
        if (!readMem(targets[i], original, kOriginalSize) || (wow ? original[0] != 0xB8 : std::memcmp(original, start64, 4) != 0))
            return refuse(T("fonctions de ntdll déjà modifiées"));
    }
    if (wow) {
        std::memcpy(page.data() + kReplacement[0], kQuery32, sizeof kQuery32);
        std::memcpy(page.data() + kReplacement[1], kSetThread32, sizeof kSetThread32);
        std::memcpy(page.data() + kReplacement[2], kClose32, sizeof kClose32);
    } else {
        std::memcpy(page.data() + kReplacement[0], kQuery64, sizeof kQuery64);
        std::memcpy(page.data() + kReplacement[1], kSetThread64, sizeof kSetThread64);
        std::memcpy(page.data() + kReplacement[2], kClose64, sizeof kClose64);
    }
    // Un thread arrêté au milieu des octets remplacés reprendrait dans une instruction coupée.
    for (auto& [tid, th] : threads) {
        CpuRegisters r;
        if (getContext(tid, r))
            for (const uint64_t t : targets)
                if (r.rip > t && r.rip < t + patch) return refuse(T("un thread exécute la fonction à détourner"));
    }
    void* cave = VirtualAllocEx(hProcess, nullptr, page.size(), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    const uint64_t at = reinterpret_cast<uint64_t>(cave);
    if (!cave || (wow && at > 0xFFFFF000ull) || !writeMem(at, page.data(), page.size())) {
        if (cave) VirtualFreeEx(hProcess, cave, 0, MEM_RELEASE);
        return refuse(T("mémoire refusée dans le programme"));
    }
    DWORD old = 0;
    VirtualProtectEx(hProcess, cave, page.size(), PAGE_EXECUTE_READ, &old);
    for (size_t i = 0; i < kDetours; ++i) {
        const uint64_t to = at + kReplacement[i];
        std::vector<uint8_t> jump;
        if (wow) { // jmp rel32
            const uint32_t rel = static_cast<uint32_t>(to - (targets[i] + 5));
            jump = {0xE9, 0, 0, 0, 0};
            std::memcpy(&jump[1], &rel, 4);
        } else { // jmp [rip] ; adresse
            jump = {0xFF, 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
            std::memcpy(&jump[6], &to, 8);
        }
        const uint8_t* original = page.data() + kOriginal[i];
        if (!writeMem(targets[i], jump.data(), jump.size())) {
            removeDetours();
            return refuse(T("mémoire refusée dans le programme"));
        }
        detours[targets[i]].assign(original, original + jump.size());
    }
    return true;
}

// Octets d'origine remis. La page des fonctions de remplacement reste : un thread peut encore s'y trouver.
void DebugSession::Impl::removeDetours()
{
    for (auto& [a, bytes] : detours) writeMem(a, bytes.data(), bytes.size());
    detours.clear();
}

void DebugSession::Impl::applyStealth(bool on)
{
    if (!hProcess || (!on && detours.empty())) return;
    const bool freeze = !eventPending; // un événement en attente fige déjà le programme
    if (freeze)
        for (auto& [tid, th] : threads) SuspendThread(th);
    std::string why;
    const bool first = on && detours.empty();
    const bool ok = on ? installDetours(&why) : (removeDetours(), true);
    const bool pebOk = setPebDebugged(!on, on);
    if (freeze)
        for (auto& [tid, th] : threads) ResumeThread(th);
    if (on && !pebOk) stealthLog(T("Mode furtif : PEB non modifiable, IsDebuggerPresent voit le débogueur."));
    if (!ok) stealthLog(std::string(T("Mode furtif : PEB corrigé, mais ntdll non détourné : ")) + why + ".");
    else if (first && underWine())
        stealthLog(T("Mode furtif : débogueur masqué, sauf IsDebuggerPresent (Wine en a besoin pour les points d'arrêt)."));
    else if (first && pebOk) stealthLog(T("Mode furtif : débogueur masqué (PEB, NtQueryInformationProcess, ThreadHideFromDebugger)."));
}

// Base du segment des données du thread. 64 bits : annoncée à la création du thread. 32 bits : descripteur du
// sélecteur fs, lu une fois par thread.
uint64_t DebugSession::Impl::tebOf(DWORD tid)
{
    auto it = tebs.find(tid);
    if (it == tebs.end() || !wow) return it != tebs.end() ? it->second : 0;
    if (auto known = wowTebs.find(tid); known != wowTebs.end()) return known->second;
    // Programme 32 bits : second TEB, à WowTebOffset du premier (0x2000 avant Windows 10), reconnu à son adresse en 0x18.
    int32_t offset = 0;
    readMem(it->second + 0x180C, &offset, 4);
    for (const int64_t o : {int64_t(offset), int64_t(0x2000)}) {
        const uint64_t teb = it->second + static_cast<uint64_t>(o);
        uint32_t self = 0;
        if (o && readMem(teb + 0x18, &self, 4) && self == teb) return wowTebs[tid] = teb;
    }
    return 0;
}

bool DebugSession::Impl::getContext(DWORD tid, CpuRegisters& out)
{
    auto it = threads.find(tid);
    if (it == threads.end()) return false;
    if (wow) {
        WOW64_CONTEXT c{};
        c.ContextFlags = WOW64_CONTEXT_FULL;
        if (!Wow64GetThreadContext(it->second, &c)) return false;
        out = CpuRegisters{c.Eax, c.Ebx, c.Ecx, c.Edx, c.Esi, c.Edi, c.Ebp, c.Esp, 0, 0, 0, 0, 0, 0, 0, 0, c.Eip, c.EFlags,
                           c.SegCs & 0xFFFF, tebOf(tid), 0};
    } else {
        CONTEXT c{};
        c.ContextFlags = CONTEXT_FULL;
        if (!GetThreadContext(it->second, &c)) return false;
        out = CpuRegisters{c.Rax, c.Rbx, c.Rcx, c.Rdx, c.Rsi, c.Rdi, c.Rbp, c.Rsp, c.R8,  c.R9,
                           c.R10, c.R11, c.R12, c.R13, c.R14, c.R15, c.Rip, c.EFlags, c.SegCs, 0, tebOf(tid)};
    }
    return true;
}

bool DebugSession::Impl::setContextFlags(DWORD tid, uint64_t setFlags, uint64_t clearFlags)
{
    auto it = threads.find(tid);
    if (it == threads.end()) return false;
    if (wow) {
        WOW64_CONTEXT c{};
        c.ContextFlags = WOW64_CONTEXT_CONTROL;
        if (!Wow64GetThreadContext(it->second, &c)) return false;
        c.EFlags = static_cast<DWORD>((c.EFlags | setFlags) & ~clearFlags);
        return Wow64SetThreadContext(it->second, &c);
    }
    CONTEXT c{};
    c.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(it->second, &c)) return false;
    c.EFlags = static_cast<DWORD>((c.EFlags | setFlags) & ~clearFlags);
    return SetThreadContext(it->second, &c);
}

bool DebugSession::Impl::setIp(DWORD tid, uint64_t ip)
{
    auto it = threads.find(tid);
    if (it == threads.end()) return false;
    if (wow) {
        WOW64_CONTEXT c{};
        c.ContextFlags = WOW64_CONTEXT_CONTROL;
        if (!Wow64GetThreadContext(it->second, &c)) return false;
        c.Eip = static_cast<DWORD>(ip);
        return Wow64SetThreadContext(it->second, &c);
    }
    CONTEXT c{};
    c.ContextFlags = CONTEXT_CONTROL;
    if (!GetThreadContext(it->second, &c)) return false;
    c.Rip = ip;
    return SetThreadContext(it->second, &c);
}

void DebugSession::Impl::applyDrAll()
{
    for (auto& [tid, th] : threads) {
        const bool running = !eventPending;
        if (running) SuspendThread(th);
        if (wow) {
            WOW64_CONTEXT c{};
            c.ContextFlags = WOW64_CONTEXT_DEBUG_REGISTERS;
            if (Wow64GetThreadContext(th, &c)) {
                c.Dr0 = static_cast<DWORD>(dr[0]), c.Dr1 = static_cast<DWORD>(dr[1]);
                c.Dr2 = static_cast<DWORD>(dr[2]), c.Dr3 = static_cast<DWORD>(dr[3]);
                c.Dr7 = static_cast<DWORD>(dr7);
                Wow64SetThreadContext(th, &c);
            }
        } else {
            CONTEXT c{};
            c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            if (GetThreadContext(th, &c)) {
                c.Dr0 = dr[0], c.Dr1 = dr[1], c.Dr2 = dr[2], c.Dr3 = dr[3];
                c.Dr7 = dr7;
                SetThreadContext(th, &c);
            }
        }
        if (running) ResumeThread(th);
    }
    hwChanged = false;
}

uint32_t DebugSession::Impl::mainThread() const
{
    if (threads.count(firstThread)) return firstThread;
    return threads.empty() ? 0 : threads.begin()->first;
}

bool DebugSession::Impl::platformAttach(std::string* error)
{
    threads.clear();
    eventPending = false;
    attachBreakSeen = false;
    wowBreakSeen = false;
    pauseRequested = false;
    firstThread = 0;
    reinsert.clear();
    stepping.clear();
    silentContinue.clear();
    resetStealth();
    tebs.clear();
    wowTebs.clear();
    if (!DebugActiveProcess(pid)) {
        *error = T("DebugActiveProcess a échoué (code ") + std::to_string(GetLastError()) + ").\n" +
                 T("Une surveillance « Qu'est-ce qui écrit » ou un autre débogueur est peut-être déjà attaché.") +
                 "\n" + permissionHint();
        return false;
    }
    DebugSetProcessKillOnExit(FALSE);
    hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    BOOL w = FALSE;
    if (hProcess) IsWow64Process(hProcess, &w);
    wow = w;
    assignSlots();
    // Événements initiaux (processus, threads, DLL) jusqu'au point d'arrêt d'attachement.
    const auto t0 = GetTickCount64();
    while (!attachBreakSeen && GetTickCount64() - t0 < 5000) pollEvent();
    if (stealth && attachBreakSeen) applyStealth(true);
    return true;
}

void DebugSession::Impl::platformDetach()
{
    clearTemps();
    {
        std::lock_guard lock(mtx);
        for (auto& [a, b] : swOrig) proc.writeRaw(a, &b, 1);
        swOrig.clear();
        swRefs.clear();
    }
    dr[0] = dr[1] = dr[2] = dr[3] = 0;
    dr7 = 0;
    applyDrAll();
    for (auto& [tid, th] : threads) setContextFlags(tid, 0, kTF);
    removeDetours(); // le PEB n'est pas touché : Windows y remet BeingDebugged à 0 au détachement
    if (eventPending) continueEvent(DBG_CONTINUE);
    DebugActiveProcessStop(pid);
    if (hProcess) CloseHandle(hProcess);
    hProcess = nullptr;
    threads.clear();
}

bool DebugSession::Impl::platformLaunch(const std::string& path, const std::string& cwd, std::string* error)
{
    threads.clear();
    eventPending = false;
    attachBreakSeen = false;
    wowBreakSeen = false;
    pauseRequested = false;
    firstThread = 0;
    reinsert.clear();
    stepping.clear();
    silentContinue.clear();
    resetStealth();
    tebs.clear();
    wowTebs.clear();
    auto wide = [](const std::string& u) {
        std::wstring w(static_cast<size_t>(MultiByteToWideChar(CP_UTF8, 0, u.c_str(), -1, nullptr, 0)), L'\0');
        if (!w.empty()) MultiByteToWideChar(CP_UTF8, 0, u.c_str(), -1, w.data(), static_cast<int>(w.size()));
        if (!w.empty()) w.pop_back();
        return w;
    };
    std::wstring app = wide(path), dir = wide(cwd);
    std::wstring cmd = L"\"" + app + L"\"";
    // Arguments : entre guillemets s'ils contiennent un espace (règles simples de CommandLineToArgvW).
    for (const std::string& a : launchOptions.args) {
        std::wstring w = wide(a);
        cmd += w.empty() || w.find_first_of(L" \t\"") != std::wstring::npos ? L" \"" + w + L"\"" : L" " + w;
    }
    if (!launchOptions.stdinPath.empty()) {
        *error = T("Entrée standard depuis un fichier : pas encore prise en charge sous Windows.");
        return false;
    }
    STARTUPINFOW si{};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi{};
    // Mode furtif : _NO_DEBUG_HEAP=1 demande à Windows un tas ordinaire ; sinon un programme lancé sous un débogueur
    // reçoit un tas de débogage, reconnaissable à son remplissage et à ses drapeaux.
    std::wstring environment;
    if (stealth)
        if (wchar_t* block = GetEnvironmentStringsW()) {
            const wchar_t* p = block;
            while (*p) p += std::wcslen(p) + 1;
            environment.assign(block, static_cast<size_t>(p - block));
            FreeEnvironmentStringsW(block);
            environment += L"_NO_DEBUG_HEAP=1";
            environment.append(2, L'\0');
        }
    if (!CreateProcessW(app.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                        DEBUG_ONLY_THIS_PROCESS | (environment.empty() ? 0 : CREATE_UNICODE_ENVIRONMENT),
                        environment.empty() ? nullptr : environment.data(), dir.empty() ? nullptr : dir.c_str(), &si, &pi)) {
        *error = T("Impossible de lancer le programme.") + std::string(" (code ") + std::to_string(GetLastError()) + ")";
        return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    pid = pi.dwProcessId;
    DebugSetProcessKillOnExit(FALSE);
    hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    BOOL w = FALSE;
    if (hProcess) IsWow64Process(hProcess, &w);
    wow = w;
    assignSlots();
    // Événements initiaux jusqu'au point d'arrêt du chargeur, qui reste en attente (processus figé).
    const auto t0 = GetTickCount64();
    while (!attachBreakSeen && GetTickCount64() - t0 < 10000) pollEvent();
    if (!attachBreakSeen || !isAttached) {
        *error = T("Impossible de lancer le programme.");
        return false;
    }
    wowLoaderPending = wow;
    if (stealth) applyStealth(true);
    isStopped = true;
    return true;
}

void DebugSession::Impl::continueEvent(DWORD status)
{
    if (!eventPending) return;
    if (exceptionStatus) status = *std::exchange(exceptionStatus, std::nullopt);
    if (hwChanged) applyDrAll();
    eventPending = false;
    ContinueDebugEvent(pending.dwProcessId, pending.dwThreadId, status);
}

void DebugSession::Impl::stopAll()
{
    // Un événement en attente fige déjà tout le processus.
    if (eventPending) return;
    pauseRequested = true;
    // Le thread créé par DebugBreakProcess ne s'arrête que si le PEB annonce un débogueur : remis le temps de l'arrêt.
    if (stealth) setPebDebugged(true, false);
    DebugBreakProcess(hProcess);
    const auto t0 = GetTickCount64();
    while (pauseRequested && isAttached && GetTickCount64() - t0 < 5000) pollEvent();
    if (stealth && isAttached) setPebDebugged(false, false);
}

void DebugSession::Impl::resumeAll(uint32_t except)
{
    if (!eventPending) return;
    const DWORD tid = pending.dwThreadId;
    if (tid != except) {
        CpuRegisters r;
        if (getContext(tid, r) && swAt(r.rip)) {
            // Franchir l'int3 : octet d'origine, un pas, puis reprise sans arrêt.
            liftSw(r.rip);
            reinsert[tid] = r.rip;
            silentContinue.insert(tid);
            setContextFlags(tid, kTF, 0);
        } else if (getContext(tid, r) && hwExecAt(r.rip)) {
            setContextFlags(tid, kRF, 0);
        }
    }
    if (!except) continueEvent(DBG_CONTINUE); // sinon issueStep() reprend après avoir posé TF
}

void DebugSession::Impl::checkPeWatch(bool) { peWatch.clear(); } // Windows : lancement natif
void DebugSession::Impl::silentStop() {}
void DebugSession::Impl::silentResume()
{
    if (hwChanged) applyDrAll();
}

void DebugSession::Impl::continueThread(uint32_t) { continueEvent(DBG_CONTINUE); }

void DebugSession::Impl::issueStep(uint32_t utid, bool overCalls)
{
    const DWORD tid = utid;
    CpuRegisters r;
    if (!getContext(tid, r)) {
        report(StopReason::Exited, 0, 0);
        return;
    }
    auto ins = disassembleOne(proc, r.rip);
    lastWasRet = ins && ins->isRet;
    const uint64_t until = std::exchange(runUntil, 0), untilRsp = std::exchange(runUntilRsp, 0);
    if (until || (overCalls && ins && ins->isCall)) {
        insertTemp(until ? until : ins->end(), utid);
        overRsp = until ? untilRsp : r.rsp;
        if (swAt(r.rip)) {
            liftSw(r.rip);
            reinsert[tid] = r.rip;
            silentContinue.insert(tid);
            setContextFlags(tid, kTF, 0);
        } else if (hwExecAt(r.rip)) {
            setContextFlags(tid, kRF, 0);
        }
        continueEvent(DBG_CONTINUE);
        return;
    }
    if (swAt(r.rip)) {
        liftSw(r.rip);
        reinsert[tid] = r.rip;
    }
    setContextFlags(tid, kTF | (hwExecAt(r.rip) ? kRF : 0), 0);
    stepping.insert(tid);
    continueEvent(DBG_CONTINUE);
}

void DebugSession::Impl::handleException(const DEBUG_EVENT& ev)
{
    const DWORD tid = ev.dwThreadId;
    const DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
    const bool firstChance = ev.u.Exception.dwFirstChance != 0;
    CpuRegisters r;
    getContext(tid, r);
    if (code == EXCEPTION_BREAKPOINT || code == kWowBreakpoint) {
        const uint64_t a = reinterpret_cast<uint64_t>(ev.u.Exception.ExceptionRecord.ExceptionAddress);
        if (!attachBreakSeen) {
            attachBreakSeen = true; // point d'arrêt d'attachement (thread créé par Windows) ou du chargeur
            if (launching) return;  // launch() : le processus reste figé sur cet événement
            continueEvent(DBG_CONTINUE);
            return;
        }
        // Chargeur 32 bits passé (son point d'arrêt, ou déjà celui de l'utilisateur) : son PEB peut être corrigé.
        if (wowLoaderPending && (swAt(a) || (code == kWowBreakpoint && !wowBreakSeen))) {
            wowLoaderPending = false;
            if (stealth) setPebDebugged(false, true);
        }
        if (code == kWowBreakpoint && !wowBreakSeen && !swAt(a)) {
            wowBreakSeen = true; // second point d'arrêt initial d'un processus 32 bits (WOW64)
            continueEvent(DBG_CONTINUE);
            return;
        }
        if (swAt(a)) {
            setIp(tid, a);
            r.rip = a;
            if (handleSoftwareStop(tid, r)) return;
            resumeAll(0); // franchit l'int3 sans s'arrêter
            return;
        }
        if (pauseRequested) {
            // Thread créé par DebugBreakProcess : on présente le thread principal.
            pauseRequested = false;
            if (!isStopped && mode == Mode::None && isAttached) {
                // arrêt demandé par pauseCmd / silentStop : l'appelant décide
            }
            return; // l'événement reste en attente : processus figé
        }
        continueEvent(DBG_EXCEPTION_NOT_HANDLED);
        return;
    }
    if (code == EXCEPTION_SINGLE_STEP || code == kWowSingleStep) {
        uint64_t dr6 = 0;
        if (auto it = threads.find(tid); it != threads.end()) {
            if (wow) {
                WOW64_CONTEXT c{};
                c.ContextFlags = WOW64_CONTEXT_DEBUG_REGISTERS;
                if (Wow64GetThreadContext(it->second, &c)) {
                    dr6 = c.Dr6;
                    c.Dr6 = 0;
                    Wow64SetThreadContext(it->second, &c);
                }
            } else {
                CONTEXT c{};
                c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                if (GetThreadContext(it->second, &c)) {
                    dr6 = c.Dr6;
                    c.Dr6 = 0;
                    SetThreadContext(it->second, &c);
                }
            }
        }
        if (auto it = reinsert.find(tid); it != reinsert.end()) {
            dropSw(it->second);
            reinsert.erase(it);
        }
        const bool wasStepping = stepping.erase(tid) > 0;
        const bool wasSilent = silentContinue.erase(tid) > 0;
        bool execHw = false;
        for (int slot = 0; slot < 4; ++slot) {
            if (!(dr6 & (1ull << slot))) continue;
            const int id = breakpointForSlot(slot);
            if (!id) continue;
            {
                std::lock_guard lock(mtx);
                auto bit = bps.find(id);
                execHw = execHw || (bit != bps.end() && bit->second.info.kind == WatchKind::Execute);
            }
            if (breakpointHit(id, tid, r)) return;
        }
        if (wasStepping) {
            stepped(tid, r);
            return;
        }
        if (execHw) setContextFlags(tid, kRF, 0);
        if (wasSilent || (dr6 & 0xF)) {
            continueEvent(DBG_CONTINUE);
            return;
        }
        continueEvent(DBG_EXCEPTION_NOT_HANDLED);
        return;
    }
    // Fermeture d'un descripteur invalide : cette exception n'existe que sous un débogueur. Absorbée, la fonction
    // rend seulement son code d'erreur.
    if (stealth && firstChance && code == kInvalidHandle) {
        continueEvent(DBG_CONTINUE);
        return;
    }
    // Exception du programme : arrêt selon le réglage ; sinon il la traite lui-même. La seconde chance
    // (aucun gestionnaire) arrête toujours si le code est surveillé.
    const SignalPolicy pol = policyFor(code);
    if (pol.stop) {
        std::optional<uint64_t> fault;
        const auto& rec = ev.u.Exception.ExceptionRecord;
        if (code == EXCEPTION_ACCESS_VIOLATION && rec.NumberParameters >= 2) fault = rec.ExceptionInformation[1];
        exceptionStatus = pol.pass ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE;
        std::string msg = signalName(code);
        if (!firstChance) msg += T(" (seconde chance : aucun gestionnaire)");
        report(StopReason::Signal, tid, 0, msg, code, fault);
        return; // l'événement reste en attente : processus figé
    }
    continueEvent(pol.pass ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE);
}

bool DebugSession::Impl::pollEvent()
{
    if (eventPending) return false;
    DEBUG_EVENT ev;
    if (!WaitForDebugEvent(&ev, 5)) {
        // Un thread caché au débogueur (ThreadHideFromDebugger) qui termine le programme n'envoie pas d'événement.
        if (!hProcess || WaitForSingleObject(hProcess, 0) != WAIT_OBJECT_0) return false;
        DWORD code = 0;
        if (GetExitCodeProcess(hProcess, &code)) exitCode = static_cast<int>(code);
        threads.clear();
        tebs.clear();
        wowTebs.clear();
        CloseHandle(hProcess);
        hProcess = nullptr;
        notifyEnd(StopReason::Exited);
        return true;
    }
    pending = ev;
    eventPending = true;
    switch (ev.dwDebugEventCode) {
    case CREATE_PROCESS_DEBUG_EVENT:
        if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
        entryPoint = reinterpret_cast<uint64_t>(ev.u.CreateProcessInfo.lpStartAddress);
        threads[ev.dwThreadId] = ev.u.CreateProcessInfo.hThread;
        if (ev.u.CreateProcessInfo.lpThreadLocalBase)
            tebs[ev.dwThreadId] = reinterpret_cast<uint64_t>(ev.u.CreateProcessInfo.lpThreadLocalBase);
        if (!firstThread) firstThread = ev.dwThreadId;
        hwChanged = true;
        continueEvent(DBG_CONTINUE);
        break;
    case CREATE_THREAD_DEBUG_EVENT:
        threads[ev.dwThreadId] = ev.u.CreateThread.hThread;
        tebs.erase(ev.dwThreadId);
        wowTebs.erase(ev.dwThreadId);
        if (ev.u.CreateThread.lpThreadLocalBase)
            tebs[ev.dwThreadId] = reinterpret_cast<uint64_t>(ev.u.CreateThread.lpThreadLocalBase);
        hwChanged = true;
        continueEvent(DBG_CONTINUE);
        break;
    case EXIT_THREAD_DEBUG_EVENT:
        threads.erase(ev.dwThreadId);
        tebs.erase(ev.dwThreadId);
        wowTebs.erase(ev.dwThreadId);
        stepping.erase(ev.dwThreadId);
        continueEvent(DBG_CONTINUE);
        break;
    case LOAD_DLL_DEBUG_EVENT:
        if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
        dllBases.push_back(reinterpret_cast<uint64_t>(ev.u.LoadDll.lpBaseOfDll));
        continueEvent(DBG_CONTINUE);
        break;
    case EXIT_PROCESS_DEBUG_EVENT:
        exitCode = static_cast<int>(ev.u.ExitProcess.dwExitCode);
        continueEvent(DBG_CONTINUE);
        threads.clear();
        if (hProcess) CloseHandle(hProcess);
        hProcess = nullptr;
        notifyEnd(StopReason::Exited);
        break;
    case EXCEPTION_DEBUG_EVENT: handleException(ev); break;
    default: continueEvent(DBG_CONTINUE); break;
    }
    return true;
}

std::map<uint32_t, CpuRegisters> DebugSession::Impl::readAllRegisters()
{
    std::map<uint32_t, CpuRegisters> out;
    for (auto& [tid, th] : threads) {
        CpuRegisters r;
        if (getContext(tid, r)) out[tid] = r;
    }
    return out;
}

bool DebugSession::Impl::writeRegisters(uint32_t tid, const CpuRegisters& c, std::string* error)
{
    auto it = threads.find(tid);
    if (it == threads.end()) {
        if (error) *error = T("Thread introuvable.");
        return false;
    }
    bool ok;
    if (wow) {
        WOW64_CONTEXT x{};
        x.ContextFlags = WOW64_CONTEXT_FULL;
        ok = Wow64GetThreadContext(it->second, &x);
        x.Eax = static_cast<DWORD>(c.rax), x.Ebx = static_cast<DWORD>(c.rbx), x.Ecx = static_cast<DWORD>(c.rcx);
        x.Edx = static_cast<DWORD>(c.rdx), x.Esi = static_cast<DWORD>(c.rsi), x.Edi = static_cast<DWORD>(c.rdi);
        x.Ebp = static_cast<DWORD>(c.rbp), x.Esp = static_cast<DWORD>(c.rsp), x.Eip = static_cast<DWORD>(c.rip);
        x.EFlags = static_cast<DWORD>(c.rflags);
        ok = ok && Wow64SetThreadContext(it->second, &x);
    } else {
        CONTEXT x{};
        x.ContextFlags = CONTEXT_FULL;
        ok = GetThreadContext(it->second, &x);
        x.Rax = c.rax, x.Rbx = c.rbx, x.Rcx = c.rcx, x.Rdx = c.rdx, x.Rsi = c.rsi, x.Rdi = c.rdi, x.Rbp = c.rbp;
        x.Rsp = c.rsp, x.R8 = c.r8, x.R9 = c.r9, x.R10 = c.r10, x.R11 = c.r11, x.R12 = c.r12, x.R13 = c.r13;
        x.R14 = c.r14, x.R15 = c.r15, x.Rip = c.rip, x.EFlags = static_cast<DWORD>(c.rflags);
        ok = ok && SetThreadContext(it->second, &x);
    }
    if (!ok && error) *error = T("Registres refusés (code ") + std::to_string(GetLastError()) + ").";
    return ok;
}

XmmRegisters DebugSession::Impl::readXmm(uint32_t tid)
{
    XmmRegisters x;
    auto it = threads.find(tid);
    if (it == threads.end()) return x;
    if (wow) {
        WOW64_CONTEXT c{};
        c.ContextFlags = WOW64_CONTEXT_EXTENDED_REGISTERS;
        if (!Wow64GetThreadContext(it->second, &c)) return x;
        x.count = 8;
        for (int i = 0; i < 8; ++i) std::memcpy(x.xmm[static_cast<size_t>(i)].data(), c.ExtendedRegisters + 160 + i * 16, 16);
    } else {
        CONTEXT c{};
        c.ContextFlags = CONTEXT_FLOATING_POINT;
        if (!GetThreadContext(it->second, &c)) return x;
        x.count = 16;
        for (int i = 0; i < 16; ++i) std::memcpy(x.xmm[static_cast<size_t>(i)].data(), &c.FltSave.XmmRegisters[i], 16);
    }
    return x;
}

std::optional<uint64_t> DebugSession::Impl::syscall(long, const std::array<uint64_t, 6>&, std::string* error)
{
    if (error) *error = T("Appel système à distance non disponible sous Windows.");
    return std::nullopt;
}

bool DebugSession::Impl::writeCode(uint64_t a, const void* buffer, size_t size) { return proc.writeRaw(a, buffer, size); }

#endif

std::string wideHex(const TraceEntry& e, bool after)
{
    if (!e.wide || !e.memSpan || e.wide->size() < e.memSpan * 2u || (after && (!e.memWrite || !e.memDone))) return {};
    static const char digits[] = "0123456789ABCDEF";
    std::string out;
    const uint8_t* b = e.wide->data() + (after ? e.memSpan : 0);
    for (unsigned i = 0; i < e.memSpan; ++i) {
        if (i && i % 4 == 0) out += ' ';
        out += digits[b[i] >> 4];
        out += digits[b[i] & 15];
    }
    return out;
}

std::vector<size_t> traceSlice(const std::vector<TraceEntry>& log, size_t seed, bool is64, bool backward, uint64_t seedAddress,
                               size_t seedSize, bool throughAddresses, bool control, const Process* code)
{
    std::vector<size_t> out;
    if (seed >= log.size()) return out;
    const uint64_t kStack = 1ull << 4; // rsp : jamais suivi (toute la pile en dépendrait)
    struct Access {
        RegAccess reg;
        // Octets lus et écrits : au plus deux zones de chaque (opérande explicite, second opérande ou pile).
        struct Span {
            uint64_t address = 0;
            uint32_t size = 0;
        };
        Span reads[2], writes[2];
        int nReads = 0, nWrites = 0;
        bool memRead() const { return nReads > 0; }
        bool memWritten() const { return nWrites > 0; }
    };
    auto accessOf = [&](size_t index) {
        const TraceEntry& e = log[index];
        Access a;
        a.reg = registerAccess(e.bytes.data(), e.length, e.address, is64);
        a.reg.read &= ~kStack;
        a.reg.written &= ~kStack;
        if (!throughAddresses) a.reg.read &= ~a.reg.addressing;
        if (e.memSize) {
            // Opérande explicite : accès donné par le désassembleur (add [x], 1 lit et écrit) ; sinon pile (push /
            // call écrivent, pop / ret lisent).
            // Deux accès : les drapeaux du désassembleur mêlent les deux, le premier garde son propre sens.
            bool r = !e.memWrite, w = e.memWrite;
            if (!e.mem2Size && (a.reg.memRead || a.reg.memWritten)) r = a.reg.memRead, w = a.reg.memWritten;
            const uint32_t span = e.memSpan ? e.memSpan : e.memSize;
            if (r) a.reads[a.nReads++] = {e.memAddress, span};
            if (w) a.writes[a.nWrites++] = {e.memAddress, span};
        }
        if (e.mem2Size) {
            const uint32_t span = e.mem2Span ? e.mem2Span : e.mem2Size;
            if (e.mem2Write) a.writes[a.nWrites++] = {e.mem2Address, span};
            else a.reads[a.nReads++] = {e.mem2Address, span};
        }
        // Appel système qui remplit un tampon (read, pread64, recvfrom : rsi, rdx) : le noyau écrit les octets
        // reçus, d'après le résultat lu dans rax à l'entrée suivante du même thread (4 Kio au plus).
        if (is64 && e.length == 2 && e.bytes[0] == 0x0F && e.bytes[1] == 0x05 && a.nWrites < 2 &&
            (e.regs.rax == 0 || e.regs.rax == 17 || e.regs.rax == 45)) {
            for (size_t k = index + 1; k < log.size(); ++k)
                if (log[k].threadId == e.threadId) {
                    const auto got = static_cast<int64_t>(log[k].regs.rax);
                    if (got > 0)
                        a.writes[a.nWrites++] = {e.regs.rsi, static_cast<uint32_t>(std::min<int64_t>({got, static_cast<int64_t>(e.regs.rdx), 4096}))};
                    break;
                }
        }
        return a;
    };
    std::unordered_map<uint32_t, uint64_t> regs; // thread → registres suivis
    std::unordered_set<uint64_t> bytes;          // octets de mémoire suivis
    auto memHit = [&](const Access::Span* spans, int n) {
        for (int s = 0; s < n; ++s)
            for (uint32_t k = 0; k < spans[s].size; ++k)
                if (bytes.count(spans[s].address + k)) return true;
        return false;
    };
    auto memSet = [&](const Access::Span* spans, int n, bool on) {
        for (int s = 0; s < n; ++s)
            for (uint32_t k = 0; k < spans[s].size; ++k)
                if (on) bytes.insert(spans[s].address + k);
                else bytes.erase(spans[s].address + k);
    };
    if (!backward) {
        size_t first = seed;
        if (seedSize) {
            for (size_t k = 0; k < seedSize; ++k) bytes.insert(seedAddress + k);
        } else {
            const Access a = accessOf(seed);
            regs[log[seed].threadId] |= a.reg.written;
            memSet(a.writes, a.nWrites, true);
            out.push_back(seed);
            first = seed + 1;
        }
        // Dépendances de contrôle : nature des instructions (décodées une fois par adresse), « jmp » vers l'avant
        // rangés par leur adresse de fin (fin d'un « then » qui saute le « else »), régions ouvertes par thread.
        struct Flow {
            bool call = false, ret = false, cond = false;
            uint64_t target = 0; // destination directe d'un saut ou d'un appel
            uint8_t length = 0;
        };
        std::unordered_map<uint64_t, Flow> flows;
        auto flowOf = [&](const TraceEntry& e) -> const Flow& {
            auto [it, fresh] = flows.try_emplace(e.address);
            if (fresh) {
                const auto v = disassemble(e.bytes.data(), e.length, e.address, is64, 1);
                if (!v.empty())
                    it->second = {v[0].isCall, v[0].isRet, v[0].isJump && v[0].conditional, v[0].target.value_or(0),
                                  static_cast<uint8_t>(v[0].bytes.size())};
            }
            return it->second;
        };
        std::unordered_map<uint64_t, uint64_t> jumpEndingAt; // fin d'un jmp vers l'avant → sa cible
        if (control)
            for (const TraceEntry& e : log)
                if (const Flow& f = flowOf(e); !f.cond && !f.call && !f.ret && f.target > e.address) jumpEndingAt[e.address + f.length] = f.target;
        struct Region {
            uint64_t origin = 0, join = 0;
            int depth = 0;
        };
        struct ThreadFlow {
            int depth = 0;
            std::vector<Region> regions;
        };
        std::unordered_map<uint32_t, ThreadFlow> flowState;
        auto nextOfThread = [&](size_t i) -> const TraceEntry* {
            for (size_t k = i + 1; k < log.size(); ++k)
                if (log[k].threadId == log[i].threadId) return &log[k];
            return nullptr;
        };
        for (size_t i = first; i < log.size(); ++i) {
            const TraceEntry& e = log[i];
            const Access a = accessOf(i);
            uint64_t& r = regs[e.threadId];
            bool controlled = false;
            if (control) {
                ThreadFlow& t = flowState[e.threadId];
                std::erase_if(t.regions, [&](const Region& g) {
                    return t.depth < g.depth || (t.depth == g.depth && (e.address >= g.join || e.address < g.origin));
                });
                controlled = !t.regions.empty();
            }
            const bool depends = !a.reg.clears && ((a.reg.read & r) || memHit(a.reads, a.nReads));
            if (control) {
                ThreadFlow& t = flowState[e.threadId];
                const Flow& f = flowOf(e);
                const TraceEntry* next = nextOfThread(i);
                if (depends && f.cond && f.target > e.address && next) {
                    if (next->address != f.target) t.regions.push_back({e.address, f.target, t.depth});
                    else if (auto j = jumpEndingAt.find(f.target); j != jumpEndingAt.end() && j->second > f.target)
                        t.regions.push_back({f.target, j->second, t.depth});
                    else if (code) {
                        // « then » jamais exécuté dans la trace : le « jmp » qui saute le « else » est lu dans le code,
                        // juste avant la cible (jmp court EB xx ou proche E9 xx xx xx xx).
                        for (size_t len : {size_t(2), size_t(5)}) {
                            uint8_t b[5] = {};
                            if (f.target < e.address + f.length + len || code->read(f.target - len, b, len) != len) continue;
                            const auto v = disassemble(b, len, f.target - len, is64, 1);
                            if (v.empty() || v[0].bytes.size() != len || !v[0].isJump || v[0].conditional || !v[0].target ||
                                *v[0].target <= f.target)
                                continue;
                            jumpEndingAt[f.target] = *v[0].target;
                            t.regions.push_back({f.target, *v[0].target, t.depth});
                            break;
                        }
                    }
                }
                // Boucle : saut vers l'arrière pris, le tour suivant (de la cible jusqu'après le saut) en dépend.
                if (depends && f.cond && f.target && f.target <= e.address && next && next->address == f.target) {
                    const Region loop{f.target, e.address + f.length, t.depth};
                    if (std::none_of(t.regions.begin(), t.regions.end(), [&](const Region& g) {
                            return g.origin == loop.origin && g.join == loop.join && g.depth == loop.depth;
                        }))
                        t.regions.push_back(loop);
                }
                if (f.call && next && next->address != e.address + f.length) ++t.depth;
                if (f.ret) --t.depth;
            }
            if (depends || controlled) {
                r |= a.reg.written;
                memSet(a.writes, a.nWrites, true);
                out.push_back(i);
            } else {
                r &= ~(a.reg.written & ~a.reg.partial);
                memSet(a.writes, a.nWrites, false);
            }
        }
        return out;
    }
    // Vers l'arrière : ce qui est lu par l'entrée de départ, puis par chaque instruction qui l'a produit.
    auto want = [&](const TraceEntry& e, const Access& a) {
        if (a.reg.clears) return;
        regs[e.threadId] |= a.reg.read;
        memSet(a.reads, a.nReads, true);
    };
    want(log[seed], accessOf(seed));
    out.push_back(seed);
    // Dépendances de contrôle : un saut conditionnel qui a décidé de l'exécution d'une entrée déjà retenue
    // (corps d'un if sauté ou non, tour de boucle suivant) est retenu, avec ce qui a fait sa condition.
    std::unordered_set<size_t> kept{seed};
    std::unordered_map<uint64_t, std::array<uint64_t, 3>> flowCache; // adresse → (conditionnel, cible, longueur)
    auto branchOf = [&](const TraceEntry& e) -> const std::array<uint64_t, 3>& {
        auto [it, fresh] = flowCache.try_emplace(e.address, std::array<uint64_t, 3>{0, 0, 0});
        if (fresh) {
            const auto v = disassemble(e.bytes.data(), e.length, e.address, is64, 1);
            if (!v.empty() && v[0].isJump && v[0].conditional && v[0].target)
                it->second = {1, *v[0].target, static_cast<uint64_t>(v[0].bytes.size())};
        }
        return it->second;
    };
    std::unordered_map<uint64_t, uint8_t> callRet; // adresse → 1 call, 2 ret, 0 autre
    auto governs = [&](size_t j) {
        const TraceEntry& b = log[j];
        const auto& f = branchOf(b);
        if (!f[0]) return false;
        const uint64_t end = b.address + f[2];
        // Région décidée par le saut : « then » sauté ou non [fin du saut, cible) pour un saut vers l'avant ;
        // tour suivant [cible, fin du saut) pour un saut vers l'arrière pris.
        uint64_t lo = 0, hi = 0;
        size_t k = j + 1;
        while (k < log.size() && log[k].threadId != b.threadId) ++k;
        if (k >= log.size()) return false;
        if (f[1] > b.address) {
            if (log[k].address != end) return false; // pris : le bloc sauté n'a rien exécuté
            lo = end, hi = f[1];
        } else {
            if (log[k].address != f[1]) return false; // non pris : sortie de boucle
            lo = f[1], hi = end;
        }
        // Borné (boucles de milliers de tours) : au-delà, le saut n'est pas retenu.
        int depth = 0;
        for (size_t n = 0; k < log.size() && n < 20000; ++k) {
            const TraceEntry& x = log[k];
            if (x.threadId != b.threadId) continue;
            ++n;
            if (depth == 0 && (x.address < lo || x.address >= hi)) return false;
            if (kept.count(k)) return true;
            auto [it, fresh] = callRet.try_emplace(x.address, 0);
            if (fresh) {
                const auto v = disassemble(x.bytes.data(), x.length, x.address, is64, 1);
                it->second = v.empty() ? 0 : v[0].isCall ? 1 : v[0].isRet ? 2 : 0;
            }
            if (it->second == 1) ++depth;
            else if (it->second == 2 && depth > 0) --depth;
        }
        return false;
    };
    for (size_t i = seed; i-- > 0;) {
        const TraceEntry& e = log[i];
        const Access a = accessOf(i);
        uint64_t& r = regs[e.threadId];
        if (control && governs(i)) {
            want(e, a);
            kept.insert(i);
            out.push_back(i);
            continue;
        }
        const bool produces = (a.reg.written & r) || memHit(a.writes, a.nWrites);
        if (!produces) continue;
        r &= ~(a.reg.written & ~a.reg.partial);
        memSet(a.writes, a.nWrites, false);
        want(e, a);
        kept.insert(i);
        out.push_back(i);
    }
    std::reverse(out.begin(), out.end());
    return out;
}

} // namespace cm
