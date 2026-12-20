// DollyDbg - débogueur intégré : points d'arrêt, pas à pas, registres, trace.
//
// Une session par processus, seule propriétaire de l'attachement (ptrace sous Linux, API de débogage
// sous Windows). Toutes les opérations de débogage passent par un fil dédié (ptrace exige que ce soit
// toujours le même fil) ; les méthodes publiques y envoient des commandes et attendent leur résultat.
//
// Modèle « tout arrêté » : quand le jeu s'arrête (point d'arrêt, pas, pause), tous ses threads sont
// stoppés jusqu'à la reprise. Pendant un pas, les autres threads tournent (sinon un pas sur un appel
// bloquant attendrait un thread arrêté).
//
// Tant qu'une session est attachée :
//   - les lectures du Process voient les octets d'origine sous les points d'arrêt logiciels (int3), et
//     les écritures conservent ces points d'arrêt (Process::read / Process::write) ;
//   - les surveillances (Watcher) deviennent des points d'arrêt « journal » de la session ;
//   - la réservation de mémoire (Process::allocate, Linux) exécute son appel système par la session.
#pragma once

#include "debugtypes.hpp"
#include "expression.hpp"
#include "watcher.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace cm {

class Process;

struct X86FlagBit {
    uint8_t bit;
    const char* name;
};

inline constexpr X86FlagBit x86FlagBits[] = {
    {0, "CF"}, {2, "PF"}, {4, "AF"}, {6, "ZF"}, {7, "SF"}, {8, "TF"}, {9, "IF"}, {10, "DF"}, {11, "OF"}
};

// Registres (rax…r15, eax…, ax…, al…, rip, rflags) en symboles d'expression, noms en minuscules.
SymbolMap registerSymbols(const CpuRegisters& r);

enum class BreakpointAction : uint8_t {
    Break, // arrête le jeu
    Log,   // appelle onHit puis continue (surveillances)
    SetRegisters, // modifie des registres (affectations) puis continue, sans arrêter le jeu
};

struct Breakpoint {
    int id = 0;
    uint64_t address = 0;
    WatchKind kind = WatchKind::Execute;
    int length = 1;          // écriture / accès : 1, 2, 4 ou 8
    bool hardware = false;   // registre DR0-DR3 ; sinon int3 (exécution uniquement)
    bool enabled = true;
    std::string condition;   // vide : toujours
    uint64_t hits = 0;
    BreakpointAction action = BreakpointAction::Break;
    std::string assignments; // SetRegisters : « rax = 64; rcx = rcx + 1; rip = rip + 3 »
    std::string logMessage;  // Log : texte avec {address}, {thread}, {hits}, {rip}
};

// NewProcess : le programme lancé a créé le processus qui exécute réellement le .exe (Wine, programme
// 32 bits) ; la session le suit désormais (threadId : son PID). Le processus doit être rouvert avec ce PID,
// puis runToEntry() rappelé pour s'arrêter au point d'entrée du .exe.
// Syscall : arrêt à l'entrée ou à la sortie d'un appel système choisi (setSyscallCatches).
enum class StopReason : uint8_t { Breakpoint, Step, Pause, Trace, Exited, Detached, Signal, NewProcess, Syscall };

struct StopEvent {
    StopReason reason = StopReason::Pause;
    uint32_t threadId = 0;
    uint64_t address = 0; // rip au moment de l'arrêt
    int breakpoint = 0;   // identifiant du point d'arrêt atteint
    uint32_t signal = 0;  // Signal : numéro du signal (Linux) ou code d'exception (Windows)
    uint64_t faultAddress = 0; // adresse signalée par le système (mémoire ou instruction selon le signal)
    int64_t syscall = -1;      // Syscall : numéro de l'appel
    bool syscallExit = false;  // Syscall : arrêt à la sortie de l'appel (sinon à l'entrée)
    bool hasFaultAddress = false; // vrai aussi pour une adresse fautive nulle
    std::string message;
    uint64_t sequence = 0; // identifie cet arrêt, même si le thread revient à la même adresse
    bool reachedRunTarget = false; // l'adresse demandée (pas par-dessus ou exécution jusqu'à) a aussi été atteinte
    uint64_t breakpointHits = 0; // compteur au moment de cet arrêt sur point d'arrêt
    std::optional<int> exitCode; // Exited : code de sortie, s'il est connu (sinon signal, s'il l'a tué)

    const char* reasonName() const;
    bool hasMemoryFaultAddress() const;
};

// Signaux (Linux) et exceptions (Windows) reçus par le programme : s'arrêter dessus ou non, et les
// transmettre au programme à la reprise ou non (un signal non transmis est perdu pour lui).
struct SignalPolicy {
    bool stop = false;
    bool pass = true;
};

struct SignalInfo {
    uint32_t code = 0;       // numéro du signal ou code d'exception
    const char* name = "";   // SIGSEGV, EXCEPTION_ACCESS_VIOLATION…
    const char* description = "";
    SignalPolicy defaults;
};

// Lancement d'un programme : arguments (sans le nom du programme) et fichier lu comme entrée standard (Linux).
struct LaunchOptions {
    std::vector<std::string> args;
    std::string stdinPath; // vide : entrée standard de DollyDbg
    // Linux : sorties standard et d'erreur du programme sur un pseudo-terminal lu par DollyDbg (programOutputFd),
    // au lieu de celles de DollyDbg.
    bool captureOutput = false;
};

// Arrêt sur appel système (Linux x86-64), équivalent de « catch syscall ».
struct SyscallCatch {
    long nr = -1;     // numéro de l'appel (cm::syscallNumber) ; -1 : tous les appels
    bool stop = true; // vrai : le programme s'arrête à l'entrée puis à la sortie de l'appel ;
                      // faux : une ligne « nom(arguments) = résultat » au journal, sans arrêt
};

struct TraceEntry {
    uint64_t address = 0; // instruction sur le point de s'exécuter
    uint32_t threadId = 0;
    CpuRegisters regs;    // registres avant son exécution
    // Octets de l'instruction au moment de son exécution (code qui se modifie, machine virtuelle).
    std::array<uint8_t, 15> bytes{};
    uint8_t length = 0;
    // Accès mémoire de l'instruction : opérande mémoire, ou sommet de pile pour push / pop / call / ret.
    // memSize == 0 : aucun (ou adresse inconnue : base de fs / gs non fournie). Valeurs sur 8 octets au plus.
    uint64_t memAddress = 0;
    uint8_t memSize = 0;
    bool memWrite = false;
    bool memDone = false;   // memAfter relevé (instruction exécutée)
    uint8_t memSpan = 0;    // taille réelle si plus de 8 octets (SSE : 16, AVX : 32, AVX-512 : 64), pour le suivi
    uint64_t memBefore = 0; // valeur avant l'instruction
    uint64_t memAfter = 0;  // valeur après (écriture)
    // Second accès, plus rare : source de movs / cmps, ou pile de push [mem], pop [mem], call [mem] (l'opérande
    // explicite est le premier). Lecture seule ou écriture seule ; mem2Size == 0 : aucun.
    uint64_t mem2Address = 0;
    uint8_t mem2Size = 0;
    bool mem2Write = false;
    uint8_t mem2Span = 0;
    uint64_t mem2Before = 0;
    uint64_t mem2After = 0; // relevé avec memDone
    // Accès SSE / AVX (memSpan) : ses octets en ordre mémoire, avant (memSpan premiers) puis après une écriture
    // (memSpan suivants, relevés avec memDone). Partagé entre les copies de la trace.
    std::shared_ptr<std::vector<uint8_t>> wide;
};

// Octets d'un accès SSE / AVX en hexadécimal, ordre mémoire, par groupes de 4 : « 41424344 45464748 … ».
// after : valeur après l'écriture ; vide si rien n'a été relevé.
std::string wideHex(const TraceEntry& e, bool after);

// Texte d'un point d'arrêt journal : {thread} et {hits} en décimal ; {address}, {rip} et toute expression entre
// accolades ({rax}, {[rbp-8]}) en hexadécimal. Suffixes : 1, 2, 4 (taille), d (décimal), s (chaîne). Échec : {x?}.
std::string formatLogMessage(const Process& proc, std::string message, uint64_t address, uint32_t tid, uint64_t hits, const CpuRegisters& regs);

// Suivi de données dans une trace. Vers l'avant : instructions dont le résultat dépend de ce que l'entrée 'seed'
// a écrit (registres, mémoire) ou, si seedSize != 0, des octets [seedAddress, seedAddress + seedSize) tels qu'ils
// sont à partir de l'entrée 'seed'. Vers l'arrière : instructions dont dépend ce que lit l'entrée 'seed'.
// 'throughAddresses' : une valeur suivie qui sert d'adresse (indice de table) transmet la dépendance.
// Renvoie les indices des entrées retenues, dans l'ordre de la trace. Limites : les drapeaux comptent comme un
// registre ; les accès mémoire non relevés dans la trace (chaînes répétées) ne sont pas suivis.
// Accès SSE / AVX : suivis sur toute leur taille (memSpan), valeurs relevées sur 8 octets.
// 'control' (vers l'avant) : dépendances de contrôle en plus. Un saut conditionnel vers l'avant qui dépend de la
// valeur suivie rend dépendant ce qu'il fait exécuter, jusqu'à ce que les deux chemins se rejoignent (sa cible
// s'il n'est pas pris ; s'il est pris, la fin du « else » : d'après le « jmp » qui le saute s'il figure dans la
// trace, sinon d'après le code du processus 'code' juste avant le « else »), fonctions appelées comprises ; ce que
// ces instructions écrivent est suivi à son tour.
std::vector<size_t> traceSlice(const std::vector<TraceEntry>& log, size_t seed, bool is64, bool backward = false,
                               uint64_t seedAddress = 0, size_t seedSize = 0, bool throughAddresses = true, bool control = false,
                               const Process* code = nullptr);

struct XmmRegisters {
    std::array<std::array<uint8_t, 16>, 16> xmm{};
    int count = 0; // 16 en 64 bits, 8 en 32 bits, 0 si illisibles
};

class DebugSession : public DebugHooks {
public:
    explicit DebugSession(Process& proc);
    ~DebugSession() override;
    DebugSession(const DebugSession&) = delete;
    DebugSession& operator=(const DebugSession&) = delete;

    // Session attachée à ce processus, s'il y en a une.
    static DebugSession* forPid(uint32_t pid);

    // S'attache au processus ouvert dans 'proc' ; le jeu continue de tourner.
    bool attach(std::string* error);
    // Démarre 'path' sous le débogueur et le garde arrêté avant sa première instruction (Linux : juste après
    // l'execve ; Windows : point d'arrêt initial du chargeur). Renvoie son PID, 0 en cas d'échec.
    // Ouvrir ensuite ce PID dans 'proc', puis appeler runToEntry().
    uint32_t launch(const std::string& path, const std::string& workingDir, std::string* error, const LaunchOptions& options = {});
    // Après launch() : continue jusqu'au point d'entrée de l'exécutable et s'y arrête.
    void runToEntry();
    // Retire les points d'arrêt, efface les registres de débogage et relâche le processus.
    void detach();
    bool attached() const;
    // Identifie le dernier lancement ou attachement, y compris pendant la livraison de sa notification de fin.
    uint64_t sessionId() const;
    // Côté lecture (non bloquant) des sorties du dernier programme lancé avec captureOutput ; -1 sinon. Reste
    // ouvert jusqu'au lancement suivant (closeProgramOutput le ferme avant).
    int programOutputFd() const;
    void closeProgramOutput();
    // Vrai quand le jeu est arrêté et attend une commande.
    bool stopped() const;

    // Appelé (depuis le fil du débogueur) à chaque arrêt, fin de processus ou détachement.
    void setListener(std::function<void(const StopEvent&)> listener);
    void setLogListener(std::function<void(const std::string&)> listener);
    std::optional<StopEvent> lastStop() const;
    std::optional<StopEvent> dismissBreakpointAtRunTarget(uint64_t sequence);
    // Vérifie l'arrêt après les commandes de reprise ou de pas déjà envoyées au moteur.
    bool matchesStop(uint64_t sequence, uint32_t thread, std::optional<uint64_t> pc) const;

    // Contrôle de l'exécution (asynchrone : l'arrêt suivant est signalé au listener).
    void pause();
    void resume();
    void stepInto();
    void stepOver();
    void stepOut();
    // Pas à pas (les call exécutés en entier) jusqu'au prochain ret, ou jusqu'au prochain saut (jmp, jcc) ou
    // ret : arrêt sur cette instruction, avant qu'elle ne s'exécute.
    void runUntilReturn();
    void runUntilBranch();
    // Pas à pas jusqu'à ce que 'condition' soit vraie (même syntaxe que la condition d'un point d'arrêt :
    // rax == 5, [rbp-0x14] == 1, rip == 0x401234), au plus 'maxInstructions'. Faux : condition invalide.
    bool runUntilCondition(const std::string& condition, int maxInstructions, bool overCalls, std::string* error = nullptr);
    // Pas à pas par ligne de source, jusqu'au début d'une autre ligne ou au retour dans l'appelant. 'into' : entre dans les
    // fonctions appelées qui ont un source, après leur prologue ; les autres sont franchies d'un coup. 'lines' et
    // 'functionAt' (début de la fonction qui contient une adresse, 0 si inconnue) sont appelées depuis le fil du débogueur.
    using LineLookup = std::function<std::optional<LineSpan>(uint64_t)>;
    using FunctionLookup = std::function<uint64_t(uint64_t)>;
    void stepLine(bool into, LineLookup lines, FunctionLookup functionAt);
    void runTo(uint64_t address);
    // Exécute 'count' instructions pas à pas en les enregistrant (overCalls : sans entrer dans les call).
    // [rangeStart, rangeEnd) non vide : seules les instructions de cette plage (un module) sont enregistrées ; un
    // appel ou un saut qui en sort est franchi d'un coup, jusqu'à son retour dans la plage.
    void trace(int count, bool overCalls, uint64_t rangeStart = 0, uint64_t rangeEnd = 0);
    std::vector<TraceEntry> traceLog() const;
    // Pour la coloration des vues : adresses ajoutées depuis la dernière relève, sans recopier les registres.
    // Ne modifie pas la trace elle-même, y compris si un point d'arrêt a interrompu son enregistrement.
    std::vector<uint64_t> takeTraceAddresses();

    // Signaux et exceptions : réglage par code (les codes absents de knownSignals() suivent 'otherSignals').
    static const std::vector<SignalInfo>& knownSignals();
    static std::string signalName(uint32_t code);
    void setSignalPolicy(uint32_t code, SignalPolicy policy);
    void setOtherSignalsPolicy(SignalPolicy policy);
    SignalPolicy signalPolicy(uint32_t code) const;
    // Arrêté sur un signal : vrai s'il sera transmis au programme à la reprise ; discardSignal() l'annule.
    bool signalPending() const;
    void discardSignal();

    // Mode furtif : cache le débogueur au programme. Linux : les appels système sont
    // suivis (PTRACE_SYSCALL) pour corriger ce qu'ils révèlent :
    //   - ptrace(PTRACE_TRACEME) réussit la première fois (puis échoue, comme sans débogueur) ;
    //   - la ligne TracerPid lue dans /proc/<pid>/status vaut 0.
    // Chaque correction est signalée au journal (setLogListener). Réglable avant launch() ou attach(), et
    // en cours de session. Windows (64 et 32 bits) : BeingDebugged et NtGlobalFlag du PEB remis à 0, tas ordinaire au
    // lancement, NtQueryInformationProcess (port, objet et drapeaux de débogage) et NtSetInformationThread
    // (ThreadHideFromDebugger) détournées dans le ntdll du programme, exception de CloseHandle absorbée.
    void setStealth(bool on);
    bool stealth() const;

    // Temps caché (Linux, programmes 64 bits lancés par launch()) : le temps passé à l'arrêt, en pas à pas, en
    // trace et dans les arrêts internes du débogueur est retranché de ce que le programme lit :
    //   - clock_gettime, gettimeofday, time : le vDSO est retiré au lancement (AT_SYSINFO_EHDR), ces appels
    //     passent par le noyau et leur résultat est corrigé ;
    //   - rdtsc / rdtscp : rendues fautives (prctl PR_SET_TSC) et émulées ;
    //   - échéances absolues (clock_nanosleep, futex, timerfd_settime, timer_settime) : décalées dans l'autre sens.
    // À régler avant launch() ; sans effet sur un processus auquel on s'attache, ni sous Windows.
    void setHideTime(bool on);
    bool hideTime() const;
    // Vrai si le programme en cours a été lancé avec le temps caché.
    bool timeHidden() const;

    // Appels système à surveiller (Linux, programmes 64 bits). Un appel nommé l'emporte sur « tous » (nr == -1).
    // Arrêt : StopReason::Syscall à l'entrée (arguments dans rdi, rsi, rdx, r10, r8, r9 ; rip suit l'instruction
    // syscall) puis à la sortie (résultat dans rax) ; StopEvent::message décrit l'appel. Journal : une ligne à
    // la sortie de l'appel (à l'entrée pour exit et exit_group). Réglable à tout moment. Sans effet sous Windows.
    void setSyscallCatches(std::vector<SyscallCatch> catches);
    std::vector<SyscallCatch> syscallCatches() const;

    // Programme qui se décompresse en mémoire (UPX…), Linux : reprend l'exécution et s'arrête au point d'entrée
    // du programme d'origine, dès que son image ELF apparaît (module « nom.mem »). Sans effet sous Windows.
    void runToUnpacked();

    // État pendant un arrêt.
    std::vector<uint32_t> threads() const;
    uint32_t currentThread() const;
    void setCurrentThread(uint32_t tid);
    std::optional<CpuRegisters> registers(uint32_t tid) const;
    std::optional<CpuRegisters> registersAtStop(uint64_t sequence, uint32_t tid) const;
    XmmRegisters xmm(uint32_t tid) const;
    bool setRegisters(uint32_t tid, const CpuRegisters& regs, std::string* error);

    // Points d'arrêt. Exécution sans 'hardware' : int3. Renvoie l'identifiant (0 : échec).
    int addBreakpoint(uint64_t address, WatchKind kind, int length, bool hardware, std::string* error,
                      BreakpointAction action = BreakpointAction::Break,
                      std::function<void(const CpuRegisters&, uint32_t)> onHit = {},
                      std::function<void()> onRemoved = {});
    bool removeBreakpoint(int id);
    bool setBreakpointEnabled(int id, bool enabled, std::string* error = nullptr);
    bool setBreakpointCondition(int id, const std::string& condition, std::string* error);
    // Transforme le point d'arrêt en « modifier les registres à cet endroit » (vide : redevient un arrêt).
    // Affectations séparées par ';' : registre = expression (registres, [mémoire], hexadécimal, #décimal).
    bool setBreakpointAssignments(int id, const std::string& assignments, std::string* error);
    // Vide : point d'arrêt normal ; sinon journalise et continue à chaque passage.
    bool setBreakpointLogMessage(int id, const std::string& message);
    // Applique 'assignments' à 'regs' ; faux et 'error' si une affectation est invalide.
    static bool applyAssignments(const Process* proc, const std::string& assignments, CpuRegisters& regs,
                                 std::string* error);
    std::vector<Breakpoint> breakpoints() const;
    // Point d'arrêt d'exécution à cette adresse (0 : aucun).
    int breakpointAt(uint64_t address) const;

    // DebugHooks : utilisés par Process et Watcher.
    void maskRead(uint64_t address, void* buffer, size_t size) const override;
    bool writeThrough(uint64_t address, const void* buffer, size_t size) override;
    std::optional<uint64_t> remoteSyscall(long nr, const std::array<uint64_t, 6>& args, std::string* error) override;

    // Labo (lab.hpp), Linux. Double figé du programme à l'arrêt, sans les int3 du débogueur ; il est tué si la
    // session s'arrête. 0 et 'error' si c'est impossible. Seul le fil du débogueur peut le piloter : onTracer().
    uint32_t forkStopped(std::string* error);
    void onTracer(const std::function<void()>& f);
    void dropFork(uint32_t pid);

    int addLogBreakpoint(uint64_t address, WatchKind kind, int length,
                         std::function<void(const CpuRegisters&, uint32_t)> onHit, std::function<void()> onRemoved,
                         std::string* error) override;
    void removeLogBreakpoint(int id) override;

    // Condition de point d'arrêt : comparaisons (== != < > <= >=) reliées par && et ||, opérandes en
    // expressions d'adresse (hexadécimal par défaut, [x] lit un pointeur) où les registres sont permis.
    static std::optional<bool> evaluateCondition(const Process* proc, const std::string& condition,
                                                 const CpuRegisters& regs, std::string* error);

    struct Impl;

private:
    std::unique_ptr<Impl> d;
};

} // namespace cm
