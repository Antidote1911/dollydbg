#include "workspace.h"

#include <set>

#include "callstack.hpp"

#include "expression.hpp"
#include "pdb.hpp"

#include "analysis.hpp"
#include "disasm.hpp"
#include "cheattable.h"
#include "emulation.h"
#include "functionfinder.h"
#include "learnedfunctions.h"
#include "process.hpp"
#include "rustsources.hpp"
#include "symbols.hpp"
#include "syscalls.hpp"
#include "types.hpp"

#include <QApplication>
#include <cstring>
#include <QDateTime>
#include <QElapsedTimer>
#include <QPointer>
#include <QDir>
#include <QFileInfo>
#include <QMetaObject>
#include <QSettings>
#include <QThread>
#include <QRegularExpression>
#include <QSocketNotifier>
#include <QTimer>
#include <QtConcurrent>

#include <cerrno>
#include <utility>
#ifndef _WIN32
#include <unistd.h>
#endif

#ifndef _WIN32
#include <signal.h>
#include <sys/wait.h>
#else
#include <windows.h>
#endif

using namespace cm;

Workspace::Workspace(QObject* parent)
    : QObject(parent), proc_(std::make_unique<Process>()), symbols_(std::make_unique<SymbolTable>(*proc_)), sources_(std::make_unique<SourceLines>(*proc_)),
      table_(new CheatTableModel(*proc_, this))
{
    connect(this, &Workspace::processChanged, this, [this] { codeCursor_ = 0; clearVisitedCode(); programStudy_ = {}; });
    eventHistory_ = QSettings().value(QStringLiteral("debugger/eventHistory")).toStringList();
    // Appels système surveillés, enregistrés comme « openat:stop » ou « ptrace:log » (« *: » pour tous).
    for (const QString& item : QSettings().value(QStringLiteral("debugger/syscallCatches")).toStringList()) {
        const QString name = item.section(QLatin1Char(':'), 0, 0);
        const long nr = name == QLatin1String("*") ? -1 : syscallNumber(name.toStdString());
        if (nr >= 0 || name == QLatin1String("*")) syscallCatches_.push_back({nr, item.section(QLatin1Char(':'), 1) != QLatin1String("log")});
    }
    connect(table_, &CheatTableModel::errorOccurred, this, &Workspace::error);
    // Dossiers de symboles PDB réglés par l'utilisateur.
    {
        std::vector<std::string> dirs;
        for (const QString& d : QSettings().value(QStringLiteral("symbols/pdbPath")).toStringList()) dirs.push_back(d.toStdString());
        setPdbSearchPath(std::move(dirs));
    }
    applySourceFolders();
    // « Aller à », points d'arrêt, Lua… : une fonction se désigne aussi par son nom lisible (tally, Game::update).
    // Processus arrêté : les registres du thread courant aussi (rdi, [rsp+8], rax+10…).
    setNameResolver([this](const std::string& name) -> std::optional<uint64_t> {
        if (!proc_->isOpen()) return std::nullopt;
        if (auto a = symbols_->addressOf(name)) return a;
        if (!stopped()) return std::nullopt;
        const auto regs = debugger_->registers(debugger_->currentThread());
        if (!regs) return std::nullopt;
        const SymbolMap syms = registerSymbols(*regs);
        const auto it = syms.find(QString::fromStdString(name).toLower().toStdString());
        return it != syms.end() ? std::optional<uint64_t>(it->second) : std::nullopt;
    });
    // Gels et valeurs de la table ; fin du processus détectée même sans débogueur.
    auto* freeze = new QTimer(this);
    connect(freeze, &QTimer::timeout, this, [this] {
        // Débogueur attaché : c'est lui qui signale la fin (le lancement d'un .exe passe par un processus qui
        // se termine avant que la session ne suive celui qui exécute le .exe).
        if (proc_->isOpen() && !currentDebugSession() && !proc_->isAlive()) {
            closeProcess(tr("Le processus s'est terminé."));
            return;
        }
        table_->refresh();
    });
    freeze->start(100);

    // Programme remplacé (execve) : script qui lance le vrai programme, wine qui charge le .exe…
    auto* identity = new QTimer(this);
    connect(identity, &QTimer::timeout, this, &Workspace::refreshProgramIdentity);
    identity->start(1000);

    connect(this, &Workspace::aboutToCloseProcess, this, [this] { setLabMarks({}); setLabPaths({}); });

    // Le moteur peut repartir avant le prochain tick, même si l'arrêt a déjà été affiché.
    connect(this, &Workspace::debugStateChanged, this, [this] {
        seenAttached_ = attached();
        seenStopped_ = stopped();
    });
    auto* t = new QTimer(this);
    connect(t, &QTimer::timeout, this, [this] {
        const bool a = attached(), s = stopped();
        if (a == seenAttached_ && s == seenStopped_) return;
        emit debugStateChanged();
    });
    t->start(100);

    // Relevé régulier de la session (modules, points d'arrêt) : le processus peut se terminer à tout moment.
    auto* snap = new QTimer(this);
    connect(snap, &QTimer::timeout, this, [this] {
        snapshotModules();
        snapshotBreakpoints();
        snapshotPatches();
        autosaveSession(); // changements sans signal (case d'un point d'arrêt, condition, graphe) : réécrit s'il diffère
    });
    snap->start(2000);
    connect(this, &Workspace::breakpointsChanged, this, [this] { snapshotBreakpoints(); });
    connect(this, &Workspace::patchesChanged, this, [this] { snapshotPatches(); });
    // Session enregistrée au fil des modifications (patchs, points d'arrêt, notes, étiquettes), et pas
    // seulement à la fermeture : un plantage de DollyDbg ne fait rien perdre. Regroupées sur 300 ms.
    autosave_ = new QTimer(this);
    autosave_->setSingleShot(true);
    autosave_->setInterval(300);
    connect(autosave_, &QTimer::timeout, this, [this] { autosaveSession(); });
    auto later = [this] {
        if (!sessionPath_.isEmpty()) autosave_->start();
    };
    connect(this, &Workspace::patchesChanged, this, later);
    connect(this, &Workspace::breakpointsChanged, this, later);
    connect(this, &Workspace::labelsChanged, this, later);
    connect(this, &Workspace::watchesChanged, this, later);
    connect(table_, &CheatTableModel::notesChanged, this, later);
    // Une étiquette renomme du code affiché partout (pile, registres, threads) : l'état est relu.
    connect(this, &Workspace::labelsChanged, this, [this] {
        if (stopped()) emit stopStateChanged(false, false);
    });
}

Workspace::~Workspace()
{
    setNameResolver({});
    cancelAnalyses();
    if (debugger_) {
        debugger_->setListener({});
        debugger_->setLogListener({});
        debugger_->detach();
    }
}

DebugSession* Workspace::debugger()
{
    if (!debugger_) {
        debugger_ = std::make_unique<DebugSession>(*proc_);
        // Capturer la session dans le fil du moteur, avant le passage dans la file Qt.
        debugger_->setListener([this](const StopEvent& e) {
            const auto session = debugger_->sessionId();
            QMetaObject::invokeMethod(this, [this, session, e] {
                if (session && session == currentDebugSession()) onEvent(e, session);
            }, Qt::QueuedConnection);
        });
        debugger_->setLogListener([this](const std::string& message) {
            const auto session = debugger_->sessionId();
            QMetaObject::invokeMethod(this, [this, session, message] {
                if (session == currentDebugSession()) log(QString::fromStdString(message));
            }, Qt::QueuedConnection);
        });
        applySignalPolicies();
        debugger_->setStealth(stealth());
        debugger_->setHideTime(hideTime());
        debugger_->setSyscallCatches(syscallCatches_);
    }
    return debugger_.get();
}

uint64_t Workspace::currentDebugSession() const
{
    const auto session = debugger_ ? debugger_->sessionId() : 0;
    return session == closedDebugSession_ ? 0 : session;
}

void Workspace::announceSyscallCatches()
{
    // Liste reprise des préférences : rappelée à chaque session, elle peut arrêter le programme.
    if (syscallCatches_.empty()) return;
    QStringList what;
    for (const SyscallCatch& c : syscallCatches_)
        what << QStringLiteral("%1 (%2)").arg(c.nr < 0 ? tr("tous") : QString::fromStdString(syscallName(c.nr)), c.stop ? tr("arrêt") : tr("journal"));
    log(tr("Appels système surveillés : %1.").arg(what.join(QStringLiteral(", "))));
}

bool Workspace::isOpen() const { return proc_->isOpen(); }
bool Workspace::attached() const { return debugger_ && debugger_->attached(); }
bool Workspace::stopped() const { return attached() && debugger_->stopped(); }

uint64_t Workspace::threadBase() const
{
#ifdef _WIN32
    return 0;
#else
    const auto regs = stopped() ? debugger_->registers(debugger_->currentThread()) : std::nullopt;
    if (!regs) return 0;
    return proc_->is64Bit() ? regs->fsBase : regs->gsBase;
#endif
}

QString Workspace::processLabel() const
{
    if (!proc_->isOpen()) return tr("Aucun processus");
    return tr("%1 — PID %2 — %3 bits")
        .arg(QString::fromStdString(proc_->name()))
        .arg(proc_->pid())
        .arg(proc_->is64Bit() ? 64 : 32);
}

bool Workspace::refreshProgramIdentity()
{
    // Le contrôle périodique peut tomber entre la demande de fin et l'événement Exited.
    if (terminatingPid_ && terminatingPid_ == proc_->pid()) return false;
    if (!proc_->refreshIdentity([this] { cancelAnalyses(); })) return false;
    programReplaced();
    return true;
}

void Workspace::programReplaced()
{
    symbols_->clear();
    sources_->clear();
    table_->processChanged();
    // Les adresses mémorisées ne désignent plus les octets de l'ancienne image.
    loadSession();
    log(tr("Le processus exécute maintenant %1.").arg(processLabel()));
    reportDebugInfo();
    emit processChanged();
    analyzeAtEntry();
}

// Programme qui démarre : ses pointeurs (tables des classes, cases d'importation) ne sont en place qu'au point d'entrée. S'il
// ne s'y arrête pas, l'analyse part quand même.
void Workspace::analyzeAtEntry()
{
    awaitingEntry_ = true;
    QTimer::singleShot(3000, this, [this, session = currentDebugSession()] {
        if (session == currentDebugSession()) entryReached();
    });
}

void Workspace::entryReached()
{
    if (!std::exchange(awaitingEntry_, false) || !proc_->isOpen()) return;
    if (auto m = proc_->mainModule()) analyze(m->base);
}

bool Workspace::openProcess(uint32_t pid, bool debug, QString* error)
{
    closeProcess();
    if (!proc_->open(pid)) {
        if (error) *error = QString::fromStdString(proc_->lastError());
        return false;
    }
    symbols_->clear();
    sources_->clear();
    table_->processChanged();
    if (table_->processName.isEmpty()) table_->processName = QString::fromStdString(proc_->name());
    log(tr("Processus ouvert : %1").arg(processLabel()));
    reportDebugInfo();
    loadSession();
    emit processChanged();
    analyze(defaultCodeAddress());
    if (debug) return attach(error);
    return true;
}

bool Workspace::launch(const QString& path, QString* error, const LaunchOptions& options)
{
    closeProcess();
    std::string err;
    cm::LaunchOptions launchOptions = options;
    launchOptions.captureOutput = true; // panneau Sortie du programme (Linux)
    const uint32_t pid = debugger()->launch(QDir::toNativeSeparators(path).toStdString(),
                                            QFileInfo(path).absolutePath().toStdString(), &err, launchOptions);
    if (!pid) {
        if (error) *error = QString::fromStdString(err);
        return false;
    }
    if (!proc_->open(pid)) {
        if (error) *error = QString::fromStdString(proc_->lastError());
        closedDebugSession_ = debugger_->sessionId();
        debugger_->detach();
        return false;
    }
    launchedPid_ = pid;
    startProgramOutput();
    lastLaunchPath_ = path;
    lastLaunchOptions_ = options;
    symbols_->clear();
    sources_->clear();
    table_->processChanged();
    if (table_->processName.isEmpty()) table_->processName = QString::fromStdString(proc_->name());
    log(tr("Programme lancé sous le débogueur : %1").arg(processLabel()));
    announceSyscallCatches();
    loadSession();
    emit processChanged();
    emit debugStateChanged();
    analyzeAtEntry();
    debugger_->runToEntry(); // l'arrêt au point d'entrée est signalé par un événement
    return true;
}

bool Workspace::attach(QString* error)
{
    if (!proc_->isOpen()) {
        if (error) *error = tr("Ouvrez d'abord un processus.");
        return false;
    }
    if (attached()) return true;
    std::string err;
    if (!debugger()->attach(&err)) {
        if (error) *error = QString::fromStdString(err);
        return false;
    }
    log(tr("Débogueur attaché à %1.").arg(processLabel()));
    announceSyscallCatches();
    restoreBreakpoints();
    emit debugStateChanged();
    return true;
}

void Workspace::detach()
{
    if (!attached()) return;
    debugger_->detach();
    log(tr("Débogueur détaché : le programme continue."));
    emit debugStateChanged();
    emit breakpointsChanged();
}

void Workspace::autosaveSession()
{
    if (sessionPath_.isEmpty() || !proc_->isOpen()) return;
    QString err;
    if (!saveSession(&err) && !err.isEmpty() && err != lastAutosaveError_) log(err);
    lastAutosaveError_ = err;
}

bool Workspace::killProgram()
{
    if (!proc_->isOpen() || !proc_->pid()) return false;
    const uint32_t pid = proc_->pid();
    if (terminatingPid_ == pid) return true;
#ifndef _WIN32
    const bool sent = ::kill(static_cast<pid_t>(pid), SIGKILL) == 0;
    // Programme Windows 32 bits : Wine l'a relancé dans un autre processus que celui lancé.
    if (launchedPid_ && launchedPid_ != pid) ::kill(static_cast<pid_t>(launchedPid_), SIGKILL);
#else
    bool sent = false;
    if (HANDLE h = ::OpenProcess(PROCESS_TERMINATE, FALSE, pid)) {
        sent = ::TerminateProcess(h, 1) != 0;
        ::CloseHandle(h);
    }
#endif
    if (sent) terminatingPid_ = pid;
    return sent;
}

void Workspace::terminateProgram()
{
    if (!proc_->isOpen()) return;
    snapshotPatches();
    if (!killProgram()) {
        log(tr("Impossible de terminer le programme."));
        return;
    }
    // Sous le débogueur, la session se ferme à la réception de l'événement Exited.
    if (!attached()) closeProcess(tr("Programme terminé."));
    else log(tr("Programme terminé."));
}

bool Workspace::runToUserCode(QString* error)
{
    const auto at = userCodeReturnAddress(error);
    if (!at) return false;
    debugger_->runTo(*at);
    log(tr("Exécution jusqu'au code du programme : retour attendu en %1.").arg(QString::fromStdString(proc_->describeAddress(*at))));
    return true;
}

bool Workspace::stepLine(bool into, QString* error)
{
    auto fail = [error](const QString& why) {
        if (error) *error = why;
        return false;
    };
    const auto regs = stopped() ? debugger_->registers(debugger_->currentThread()) : std::nullopt;
    if (!regs) return fail(tr("Le programme doit être arrêté."));
    const auto here = symbols_->lookup(regs->rip);
    static const std::set<std::string> entries{"_start", "mainCRTStartup", "WinMainCRTStartup", "_mainCRTStartup", "_WinMainCRTStartup"};
    const bool startup = here && entries.contains(here->name);
    // Bibliothèque livrée avec ses lignes mais sans ses fichiers (code de démarrage de MinGW) : comme du code sans source,
    // sauf si l'on y est déjà.
    const auto line = sources_->lineAt(regs->rip);
    const bool readable = line && sources_->sourceText(*line);
    if (line && (readable || !startup)) {
        debugger_->stepLine(into,
                            [s = sources_.get(), readable](uint64_t a) {
                                auto span = s->spanAt(a);
                                if (span && readable && !s->sourceText({span->file, span->line})) span.reset();
                                return span;
                            },
                            [s = symbols_.get()](uint64_t a) {
                                const auto f = s->lookup(a);
                                return f ? f->start : 0;
                            });
        return true;
    }
    for (const CallFrame& f : callStack(*proc_, symbols_.get(), *regs))
        if (f.confirmed && f.address != regs->rip && sources_->lineAt(f.address - 1)) {
            debugger_->runTo(f.address);
            return true;
        }
    if (startup)
        for (const char* name : {"main", "WinMain", "wWinMain", "wmain"})
            if (const auto a = symbols_->addressOf(name); a && sources_->lineAt(*a)) {
                debugger_->runTo(*a);
                return true;
            }
    return fail(tr("Pas de code source ici, ni dans les fonctions appelantes. Posez un point d'arrêt dans la marge du code source, puis continuez."));
}

std::optional<uint64_t> Workspace::userCodeReturnAddress(QString* error) const
{
    auto fail = [error](const QString& why) -> std::optional<uint64_t> {
        if (error) *error = why;
        return std::nullopt;
    };
    if (!stopped()) return fail(tr("Le programme doit être arrêté."));
    const auto main = proc_->mainModule();
    const auto regs = debugger_->registers(debugger_->currentThread());
    if (!main || !regs) return fail(tr("Module principal ou registres illisibles."));
    if (regs->rip >= main->base && regs->rip < main->end()) return fail(tr("Déjà dans le code du programme (%1).").arg(QString::fromStdString(main->name)));
    // Adresses de retour : valeurs de la pile qui pointent dans le module, juste après un call.
    const size_t word = proc_->is64Bit() ? 8 : 4;
    constexpr size_t kScan = 64 * 1024;
    std::vector<uint8_t> stack(kScan);
    const size_t got = proc_->read(regs->rsp, stack.data(), stack.size());
    for (size_t off = 0; off + word <= got; off += word) {
        uint64_t v = 0;
        std::memcpy(&v, stack.data() + off, word);
        if (v < main->base || v >= main->end()) continue;
        const auto call = cm::previousInstruction(*proc_, v);
        if (!call || !call->isCall || call->end() != v) continue;
        return v;
    }
    return fail(tr("Aucune adresse de retour vers %1 dans la pile.").arg(QString::fromStdString(main->name)));
}

bool Workspace::restart(QString* error)
{
    if (lastLaunchPath_.isEmpty()) {
        if (error) *error = tr("Aucun programme lancé à relancer.");
        return false;
    }
    const QString path = lastLaunchPath_;
    const LaunchOptions options = lastLaunchOptions_;
    return launch(path, error, options);
}

void Workspace::closeProcess(const QString& reason)
{
    if (!proc_->isOpen()) return;
    if (debugger_) closedDebugSession_ = debugger_->sessionId();
    silentPauses_ = 0;
    emit aboutToCloseProcess();
    QString sessionError;
    if (!saveSession(&sessionError)) log(sessionError);
    cancelAnalyses();
    // Lancé ici et encore sous le débogueur : terminé (comme dans les autres débogueurs). Détaché d'abord :
    // le moteur retire ses points d'arrêt et rend la main proprement, puis le programme est tué.
    const bool kill = launchedPid_ && attached() && proc_->isAlive();
    if (attached()) debugger_->detach();
    if (kill) {
        killProgram();
        log(tr("Programme terminé."));
    }
    // Scripts actifs désactivés proprement si le processus vit encore.
    if (proc_->isAlive())
        for (int r = 0; r < table_->rowCount(); ++r) {
            auto& e = table_->entry(r);
            if (e.kind == CheatEntry::Script && e.active) {
                QString err;
                table_->setActive(r, false, &err);
            }
        }
    proc_->close();
    terminatingPid_ = 0;
    symbols_->clear();
    sources_->clear();
    table_->processChanged();
    sessionPath_.clear();
    patches_.clear();
    patchedBytes_.clear();
    savedPatches_.clear();
    labels_.clear();
    breakpoints_.clear();
    pendingBreakpoints_.clear();
    modules_.clear();
    symbols_->setUserLabels({});
    emit patchesChanged();
    emit labelsChanged();
#ifndef _WIN32
    // Enfant lancé ici : récupéré s'il est déjà terminé (sinon il resterait zombie).
    if (launchedPid_) {
        int st = 0;
        // Tué à l'instant : il lui faut quelques millisecondes pour finir.
        for (int i = 0; i < (kill ? 100 : 1); ++i) {
            const pid_t r = ::waitpid(static_cast<pid_t>(launchedPid_), &st, WNOHANG);
            if (r != 0) break;
            QThread::msleep(10);
        }
        launchedPid_ = 0;
    }
#endif
    if (!reason.isEmpty()) log(reason);
    emit debugStateChanged();
    emit processChanged();
}

void Workspace::addEntry(const QString& description, const QString& address, ValueType type, int length, Sign sign)
{
    CheatEntry e;
    e.description = description;
    e.address = address;
    e.type = type;
    e.length = length;
    e.sign = sign;
    table_->addEntry(e);
    emit entryAdded(table_->rowCount() - 1);
}

void Workspace::addScript(const QString& description, const QString& script)
{
    CheatEntry e;
    e.kind = CheatEntry::Script;
    e.description = description;
    e.script = script;
    table_->addEntry(e);
    emit entryAdded(table_->rowCount() - 1);
}

uint64_t Workspace::defaultCodeAddress() const
{
    if (stopped())
        if (auto r = debugger_->registers(debugger_->currentThread())) return r->rip;
    if (!proc_->isOpen()) return 0;
    if (auto m = proc_->mainModule()) return m->base;
    auto mods = proc_->modules();
    return mods.empty() ? 0 : mods.front().base;
}

bool Workspace::toggleBreakpoint(uint64_t address)
{
    QString err;
    if (!attach(&err)) {
        log(tr("Point d'arrêt impossible : %1").arg(err));
        return false;
    }
    if (int id = debugger_->breakpointAt(address)) {
        debugger_->removeBreakpoint(id);
        emit breakpointsChanged();
        return true;
    }
    if (hardwareBreakpointsByDefault()) {
        std::string err;
        if (debugger_->addBreakpoint(address, WatchKind::Execute, 1, true, &err)) {
            emit breakpointsChanged();
            return true;
        }
        log(tr("Point d'arrêt matériel impossible en %1 (%2) : int3 à la place.")
                .arg(QString::fromStdString(hexAddress(address)), QString::fromStdString(err)));
    }
    return addBreakpoint(address, WatchKind::Execute, 1, false);
}

bool Workspace::addBreakpoint(uint64_t address, WatchKind kind, int length, bool hardware)
{
    QString e;
    if (!attach(&e)) {
        log(tr("Point d'arrêt impossible : %1").arg(e));
        return false;
    }
    std::string err;
    const bool ok = debugger_->addBreakpoint(address, kind, length, hardware, &err) != 0;
    if (!ok) log(tr("Point d'arrêt impossible en %1 : %2").arg(QString::fromStdString(hexAddress(address)), QString::fromStdString(err)));
    emit breakpointsChanged();
    return ok;
}

void Workspace::log(const QString& message)
{
    if (message.isEmpty()) return;
    const QString line = QStringLiteral("%1  %2").arg(QTime::currentTime().toString(QStringLiteral("HH:mm:ss")), message);
    eventHistory_.append(line);
    while (eventHistory_.size() > 2000) eventHistory_.removeFirst();
    QSettings().setValue(QStringLiteral("debugger/eventHistory"), eventHistory_);
    emit logMessage(line);
}

void Workspace::setBreakHandler(const void* owner, BreakHandler handler)
{
    if (handler) breakHandlers_[owner] = std::move(handler);
    else breakHandlers_.erase(owner);
}

void Workspace::clearVisitedCode()
{
    if (visited_.empty()) return;
    visited_.clear();
    emit visitedCodeChanged();
}

void Workspace::onEvent(StopEvent e, uint64_t session)
{
    if (session != currentDebugSession()) return;
    if (e.reason != StopReason::NewProcess && e.reason != StopReason::Exited && e.reason != StopReason::Detached)
        refreshProgramIdentity();
    if (session != currentDebugSession()) return;
    if (debugger_ && e.reason != StopReason::NewProcess && e.reason != StopReason::Exited && e.reason != StopReason::Detached) {
        const auto before = visited_.size();
        if (e.address) visited_.insert(e.address);
        auto addresses = debugger_->takeTraceAddresses();
        std::sort(addresses.begin(), addresses.end());
        visited_.insert(addresses.begin(), std::unique(addresses.begin(), addresses.end()));
        if (visited_.size() != before) emit visitedCodeChanged();
    }
    if ((e.reason == StopReason::Breakpoint || e.reason == StopReason::Syscall) && !breakHandlers_.empty() && debugger_) {
        bool resume = false;
        for (auto& [owner, h] : breakHandlers_) {
            resume |= h(e);
            if (session != currentDebugSession() || !attached()) return;
        }
        if (resume && e.reachedRunTarget) {
            const auto target = debugger_->dismissBreakpointAtRunTarget(e.sequence);
            if (!target) return;
            e = *target;
        } else if (resume) {
            debugger_->resume();
            return;
        }
    }
    if (e.reason == StopReason::NewProcess) {
        // Programme Windows relancé par Wine dans un nouveau processus : la session le suit.
        if (!e.message.empty()) log(QString::fromStdString(e.message));
        cancelAnalyses();
        proc_->close();
        terminatingPid_ = 0;
        if (!proc_->open(e.threadId)) {
            patches_.clear();
            patchedBytes_.clear();
            savedPatches_.clear();
            sessionPath_.clear();
            emit patchesChanged();
            log(QString::fromStdString(proc_->lastError()));
            emit processChanged();
            return;
        }
        programReplaced();
        if (session != currentDebugSession()) return;
        emit debugStateChanged();
        if (session == currentDebugSession()) debugger_->runToEntry();
        return;
    }
    entryReached();
    // Programme qui s'est décompressé en mémoire depuis le dernier arrêt : son image est analysée.
    if (proc_->isOpen())
        if (auto m = proc_->mainModule(); m && m->path.empty()) {
            auto it = analyses_.find(m->base);
            if (it == analyses_.end() || it->second->module.name != m->name) {
                log(tr("Programme décompressé en mémoire : module %1.").arg(QString::fromStdString(m->name)));
                analyze(m->base);
            }
        }
    if (e.reason == StopReason::Exited && outputNotifier_) {
        // Le programme a pu écrire juste avant de finir : tout est lu avant d'annoncer la fin.
        readProgramOutput();
        if (!outputPending_.isEmpty()) {
            if (outputFlush_) outputFlush_->stop();
            emitProgramOutput(std::exchange(outputPending_, {}));
        }
    }
    switch (e.reason) {
    case StopReason::NewProcess:
    case StopReason::Exited:
        emit debugEvent(e);
        if (session != currentDebugSession()) return; // le rappel a pu ouvrir un autre programme
        emit stopStateChanged(true);
        // Code de sortie ou signal fatal, décrit par le moteur.
        if (session == currentDebugSession())
            closeProcess(e.message.empty() ? tr("Le processus s'est terminé.") : QString::fromStdString(e.message));
        return;
    case StopReason::Detached:
        log(tr("Débogueur détaché."));
        break;
    case StopReason::Breakpoint:
        // Une seule ligne : la barre d'état ne montre que la dernière.
        log(tr("Arrêt sur point d'arrêt en %1 (thread %2, %3 en tout).")
                .arg(QString::fromStdString(proc_->describeAddress(e.address)))
                .arg(e.threadId)
                .arg(debugger_ ? debugger_->threads().size() : 1));
        break;
    case StopReason::Trace: log(tr("Trace terminée.")); break;
    case StopReason::Signal:
        log(tr("Signal reçu par le thread %1 en %2 : %3")
                .arg(e.threadId)
                .arg(QString::fromStdString(proc_->describeAddress(e.address)), QString::fromStdString(e.message)) +
            (e.hasMemoryFaultAddress() ? tr(" (adresse fautive %1)").arg(QString::fromStdString(hexAddress(e.faultAddress))) : QString()));
        break;
    case StopReason::Pause:
    case StopReason::Syscall: // décrit par e.message
    case StopReason::Step: break;
    }
    // Modules chargés depuis (dlopen) : points d'arrêt et étiquettes de la session en attente. Liste relue à
    // chaque arrêt : celle en cache (1 s) peut dater d'avant le chargement des DLL (arrêt au point d'entrée).
    if (proc_->isOpen()) proc_->modules(true);
    snapshotModules();
    restoreBreakpoints();
    if (!labels_.isEmpty()) applyLabels();
    if (e.reason != StopReason::Signal && !e.message.empty()) log(QString::fromStdString(e.message));
    // Pause demandée par un outil (scan) : pas de saut vers le CPU.
    if (e.reason == StopReason::Pause && silentPauses_ > 0) --silentPauses_;
    else emit debugEvent(e);
    if (session != currentDebugSession()) return;
    emit stopStateChanged(true);
    if (session != currentDebugSession()) return;
    if (e.reason == StopReason::Detached) closedDebugSession_ = session;
    emit debugStateChanged();
}

void Workspace::applySignalPolicies()
{
    if (!debugger_) return;
    QSettings s;
    s.beginGroup(QStringLiteral("signals"));
    for (const SignalInfo& i : DebugSession::knownSignals()) {
        const QString key = QString::number(i.code);
        SignalPolicy p = i.defaults;
        if (s.contains(key + "/stop")) p.stop = s.value(key + "/stop").toBool();
        if (s.contains(key + "/pass")) p.pass = s.value(key + "/pass").toBool();
        debugger_->setSignalPolicy(i.code, p);
    }
    debugger_->setOtherSignalsPolicy({s.value("other/stop", false).toBool(), s.value("other/pass", true).toBool()});
}

SignalPolicy Workspace::signalPolicy(uint32_t code) const
{
    SignalPolicy p;
    bool known = false;
    for (const SignalInfo& i : DebugSession::knownSignals())
        if (i.code == code) {
            p = i.defaults;
            known = true;
        }
    QSettings s;
    s.beginGroup(QStringLiteral("signals"));
    // Code hors de la liste : son propre réglage (dbg.signal) s'il en a un, sinon celui des autres signaux.
    const QString key = known || s.contains(QString::number(code) + "/stop") ? QString::number(code) : QStringLiteral("other");
    if (!known && key == QLatin1String("other")) p = {false, true};
    p.stop = s.value(key + "/stop", p.stop).toBool();
    p.pass = s.value(key + "/pass", p.pass).toBool();
    return p;
}

void Workspace::setSignalPolicy(uint32_t code, SignalPolicy policy)
{
    QSettings s;
    s.beginGroup(QStringLiteral("signals"));
    const QString key = QString::number(code);
    s.setValue(key + "/stop", policy.stop);
    s.setValue(key + "/pass", policy.pass);
    s.endGroup();
    applySignalPolicies();
    if (debugger_) debugger_->setSignalPolicy(code, policy); // code hors de la liste connue compris
}

bool Workspace::hardwareBreakpointsByDefault() const
{
    return QSettings().value(QStringLiteral("debugger/hardwareBreakpoints"), false).toBool();
}

void Workspace::setHardwareBreakpointsByDefault(bool on) { QSettings().setValue(QStringLiteral("debugger/hardwareBreakpoints"), on); }

bool Workspace::stealth() const { return QSettings().value(QStringLiteral("debugger/stealth"), false).toBool(); }

void Workspace::setStealth(bool on)
{
    QSettings().setValue(QStringLiteral("debugger/stealth"), on);
    if (debugger_) debugger_->setStealth(on);
}

bool Workspace::hideTime() const { return QSettings().value(QStringLiteral("debugger/hideTime"), false).toBool(); }

void Workspace::setHideTime(bool on)
{
    QSettings().setValue(QStringLiteral("debugger/hideTime"), on);
    if (debugger_) debugger_->setHideTime(on);
}

void Workspace::setSyscallCatches(std::vector<SyscallCatch> catches)
{
    syscallCatches_ = std::move(catches);
    if (debugger_) debugger_->setSyscallCatches(syscallCatches_);
    QStringList saved;
    for (const SyscallCatch& c : syscallCatches_)
        saved << QStringLiteral("%1:%2").arg(c.nr < 0 ? QStringLiteral("*") : QString::fromStdString(syscallName(c.nr)),
                                             c.stop ? QStringLiteral("stop") : QStringLiteral("log"));
    QSettings().setValue(QStringLiteral("debugger/syscallCatches"), saved);
}

// ====================================================================== analyse statique

std::shared_ptr<const ModuleAnalysis> Workspace::analysis(uint64_t address) const
{
    auto it = analyses_.upper_bound(address);
    if (it == analyses_.begin()) return nullptr;
    --it;
    return it->second->contains(address) ? it->second : nullptr;
}

QList<std::shared_ptr<const ModuleAnalysis>> Workspace::analyses() const
{
    QList<std::shared_ptr<const ModuleAnalysis>> out;
    for (auto& [base, a] : analyses_) out << a;
    return out;
}

std::optional<Workspace::CppObject> Workspace::cppObject(uint64_t object) const
{
    for (const auto& [base, a] : analyses_) {
        uint64_t table = 0;
        if (a->classes.empty() || !proc_->readExact(object, &table, proc_->codeIs64(base) ? 8 : 4)) continue;
        if (const auto [c, t] = a->classTableAt(table); c) return CppObject{a, c, t->offset};
    }
    return std::nullopt;
}

void Workspace::analyze(uint64_t address, bool force)
{
    if (!proc_->isOpen() || !address) return;
    auto mod = proc_->moduleAt(address);
    if (!mod) return;
    if (analysisJobs_.contains(mod->base)) return;
    // Déjà analysé, sauf si le module a changé à la même adresse (programme décompressé en mémoire).
    if (auto it = analyses_.find(mod->base); !force && it != analyses_.end() && it->second->module.name == mod->name &&
                                             it->second->module.size == mod->size)
        return;
    const QString name = QString::fromStdString(mod->name);
    log(tr("Analyse de %1…").arg(name));
    emit analysisStarted(name);
    auto cancel = analysisCancel_;
    Process* proc = proc_.get();
    SymbolTable* syms = symbols_.get();
    const ModuleInfo info = *mod;
    QPointer<Workspace> self(this);
    analysisJobs_[info.base] = QtConcurrent::run([=] {
        QElapsedTimer t;
        t.start();
        SweepOptions opt;
        opt.cancel = cancel.get();
        auto result = analyzeModule(*proc, syms, info, opt);
        const LibraryFunctions library = result ? nameLibraryFunctions(*proc, *result, *cancel) : LibraryFunctions{};
        const RustFunctions rust = result ? locateRustFunctions(*proc, *result) : RustFunctions{};
        if (result) nameCppMethods(*proc, syms, *result);
        const qint64 ms = t.elapsed();
        QMetaObject::invokeMethod(qApp, [=] {
            if (!self || *cancel) return;
            self->analysisJobs_.remove(info.base);
            if (result) {
                self->analyses_[info.base] = result;
                self->publishFunctions(*result);
                size_t named = 0;
                for (auto& f : result->functions) named += f.named();
                self->log(tr("Analyse de %1 : %2 fonctions (%3 nommées), %4 références, %5 switchs, %6 chaînes en %7 ms")
                              .arg(name)
                              .arg(result->functions.size())
                              .arg(named)
                              .arg(result->refs.size())
                              .arg(result->jumpTables.size())
                              .arg(result->strings.size())
                              .arg(ms));
                if (library.count)
                    self->log(tr("Bibliothèque reconnue dans %1 : %2 fonctions (%3)").arg(name).arg(library.count).arg(library.runtime));
                if (library.learned)
                    self->log(tr("Noms appris retrouvés dans %1 : %2 fonctions (%3)").arg(name).arg(library.learned).arg(library.bases));
                if (library.mainStart)
                    self->log(tr("Fonction principale de %1 : %2").arg(name, QString::fromStdString(proc->describeAddress(library.mainStart))));
                if (!result->classes.empty())
                    self->log(tr("Classes C++ de %1 : %2 (%3 méthodes virtuelles)").arg(name).arg(result->classes.size()).arg(result->methods.size()));
                if (rust.located || rust.library)
                    self->log(tr("Programme Rust %1 : %2 fonctions situées dans leur fichier source, %3 de bibliothèque").arg(name).arg(rust.located).arg(rust.library));
                if (!library.error.isEmpty()) self->log(tr("Fonctions de bibliothèque non recherchées : %1").arg(library.error));
            }
            emit self->analysisFinished(info.base);
        }, Qt::QueuedConnection);
    });
}

bool Workspace::findHiddenTexts(uint64_t place, uint64_t function)
{
    const auto a = analysis(place);
    if (!a || hiddenTextsJob_.isRunning()) return false;
    const QString where = function ? QString::fromStdString(proc_->describeAddress(function)) : QString::fromStdString(a->module.name);
    log(tr("Recherche des textes cachés de %1…").arg(where));
    auto cancel = analysisCancel_;
    Process* proc = proc_.get();
    SymbolTable* syms = symbols_.get();
    QPointer<Workspace> self(this);
    hiddenTextsJob_ = QtConcurrent::run([=] {
        QString error;
        const QList<HiddenText> found = Emulation(*proc, syms, place).hiddenTexts(*a, function, *cancel, error);
        QMetaObject::invokeMethod(qApp, [=] {
            if (!self || *cancel) return;
            if (!error.isEmpty()) return self->log(tr("Textes cachés : %1").arg(error));
            self->log(tr("Textes cachés de %1 : %2").arg(where).arg(found.size()));
            QList<ResultRow> rows;
            for (const HiddenText& t : found) rows.append({t.call, t.text});
            self->showResults(tr("Textes cachés de %1").arg(where), rows);
        }, Qt::QueuedConnection);
    });
    return true;
}

QList<std::pair<uint64_t, QString>> Workspace::objectsOf(uint64_t place, const QString& className, const std::atomic<bool>& cancel) const
{
    QList<std::pair<uint64_t, QString>> out;
    const auto a = analysis(place);
    if (!a) return out;
    std::map<uint64_t, QString> tables; // table de méthodes → classe
    std::set<std::string> family{className.toStdString()};
    for (bool more = true; more;) {
        more = false;
        for (const CppClass& c : a->classes)
            if (!family.count(c.name) && std::any_of(c.bases.begin(), c.bases.end(), [&](const auto& b) { return family.count(b.name) != 0; })) more = family.insert(c.name).second;
    }
    for (const CppClass& c : a->classes)
        if (family.count(c.name))
            for (const CppClass::Table& t : c.tables)
                if (t.offset == c.tables.front().offset) tables.emplace(t.address, QString::fromStdString(c.name));
    const auto delphi = symbols_->delphiClasses(place);
    std::set<uint64_t> heirs;
    for (bool more = true; more;) {
        more = false;
        for (const DelphiClass& c : delphi)
            if (!heirs.count(c.vmt) && (c.name == className.toStdString() || heirs.count(c.parentVmt))) more = heirs.insert(c.vmt).second;
    }
    for (const DelphiClass& c : delphi)
        if (heirs.count(c.vmt)) tables.emplace(c.vmt, QString::fromStdString(c.name));
    std::vector<uint64_t> values;
    for (const auto& [at, name] : tables) values.push_back(at);
    for (const auto& [at, table] : findPointers(*proc_, values, proc_->codeIs64(a->module.base), kMostObjects, cancel)) out.append({at, tables[table]});
    return out;
}

bool Workspace::findObjects(uint64_t place, const QString& className)
{
    if (!analysis(place) || objectsJob_.isRunning()) return false;
    auto cancel = analysisCancel_;
    QPointer<Workspace> self(this);
    objectsJob_ = QtConcurrent::run([=, this] {
        const auto found = objectsOf(place, className, *cancel);
        QMetaObject::invokeMethod(qApp, [=] {
            if (!self || *cancel) return;
            QList<ResultRow> rows;
            for (const auto& [at, name] : found) rows.append({at, name});
            self->showResults(tr("Objets %1 en mémoire").arg(className), rows);
        }, Qt::QueuedConnection);
    });
    return true;
}

int Workspace::learnFunctions(uint64_t address, const QString& name, bool library, QString& error)
{
    const auto a = analysis(address);
    if (!a) {
        error = tr("Module non analysé : Analyse › Analyser le module du CPU.");
        return 0;
    }
    QMap<uint64_t, QString> labels;
    for (auto l = labels_.cbegin(); l != labels_.cend(); ++l)
        if (const auto at = evaluateAddress(proc_.get(), l.key().toStdString())) labels[*at] = l.value();
    const LearnedBase base = learnedfunctions::learn(*proc_, *a, name, library, labels, *analysisCancel_, error);
    if (base.functions) log(tr("Noms appris de %1 : %2 fonctions, dans « %3 »").arg(QString::fromStdString(a->module.name)).arg(base.functions).arg(base.name));
    return base.functions;
}

void Workspace::publishFunctions(const ModuleAnalysis& a)
{
    symbols_->setFunctionRanges(a.module.base, a.functionRanges());
    symbols_->setDeducedFunctions(a.module.base, a.deducedFunctions());
    symbols_->setDeducedVariables(a.module.base, a.classVariables());
}

void Workspace::cancelAnalyses()
{
    *analysisCancel_ = true;
    for (auto& f : analysisJobs_) f.waitForFinished();
    hiddenTextsJob_.waitForFinished();
    objectsJob_.waitForFinished();
    analysisJobs_.clear();
    analyses_.clear();
    // Les résultats encore en file d'attente voient l'ancien drapeau ; les analyses suivantes un nouveau.
    analysisCancel_ = std::make_shared<std::atomic<bool>>(false);
}

void Workspace::showResults(const QString& title, const QList<ResultRow>& rows)
{
    emit resultsReady(title, rows);
}

void Workspace::reloadSymbols()
{
    symbols_->clear();
    for (auto& [base, a] : analyses_) publishFunctions(*a); // analyses gardées
    sources_->clear();
    emit labelsChanged();
}

void Workspace::reportDebugInfo()
{
    if (!proc_->isOpen()) return;
    auto mod = proc_->findModule(proc_->name());
    if (!mod) return;
    auto cv = readCodeView(*proc_, mod->base);
    if (!cv) return; // pas un module PE, ou compilé sans informations de débogage
    const QString name = QString::fromStdString(mod->name);
    if (auto pdb = pdbForModule(*proc_, mod->base, mod->path))
        log(tr("Symboles PDB de %1 : %2 (%n fonction(s), %3 ligne(s) de code)", nullptr, int(pdb->functions.size()))
                .arg(name, QString::fromStdString(pdb->path))
                .arg(pdb->lines.size()));
    else
        log(tr("PDB introuvable pour %1 : %2 (Analyse › Dossiers de symboles PDB…)").arg(name, QString::fromStdString(cv->path)));
}

// ---- Sorties du programme lancé

void Workspace::startProgramOutput()
{
    delete outputNotifier_;
    outputNotifier_ = nullptr;
    outputPending_.clear();
    outputText_.clear();
    emit programOutputCleared();
    const int fd = debugger_ ? debugger_->programOutputFd() : -1;
    if (fd < 0) return;
    outputNotifier_ = new QSocketNotifier(fd, QSocketNotifier::Read, this);
    connect(outputNotifier_, &QSocketNotifier::activated, this, &Workspace::readProgramOutput);
    if (!outputFlush_) {
        // Ligne sans fin (invite « Mot de passe : ») : montrée après un court délai.
        outputFlush_ = new QTimer(this);
        outputFlush_->setSingleShot(true);
        outputFlush_->setInterval(200);
        connect(outputFlush_, &QTimer::timeout, this, [this] {
            const QByteArray rest = std::exchange(outputPending_, {});
            emitProgramOutput(rest);
        });
    }
}

void Workspace::readProgramOutput()
{
#ifdef _WIN32
    return; // pas de capture sous Windows (programOutputFd vaut -1)
#else
    const int fd = outputNotifier_ ? int(outputNotifier_->socket()) : -1;
    if (fd < 0) return;
    char buf[8192];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n > 0) {
            // Recopie dans la sortie de DollyDbg, comme avant la capture (terminal, scripts --headless).
            (void)!::write(1, buf, static_cast<size_t>(n));
            outputPending_.append(buf, n);
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) break;
        // Fin (EIO : le programme et ses enfants ont fermé le terminal) : plus rien à lire.
        outputNotifier_->setEnabled(false);
        outputNotifier_->deleteLater();
        outputNotifier_ = nullptr;
        if (debugger_) debugger_->closeProgramOutput();
        break;
    }
    const qsizetype last = outputPending_.lastIndexOf('\n');
    if (last >= 0) {
        emitProgramOutput(outputPending_.left(last + 1));
        outputPending_.remove(0, last + 1);
    }
    if (!outputPending_.isEmpty()) outputFlush_->start();
    else if (!outputNotifier_) outputFlush_->stop();
    if (!outputNotifier_ && !outputPending_.isEmpty()) emitProgramOutput(std::exchange(outputPending_, {}));
#endif
}

void Workspace::emitProgramOutput(const QByteArray& bytes)
{
    if (bytes.isEmpty()) return;
    QString text = QString::fromUtf8(bytes);
    // Séquences de terminal (couleurs, titre, effacement) et retours chariot retirés ; messages de débogage de
    // Wine (« 0124:fixme:… ») écartés.
    static const QRegularExpression escapes(QStringLiteral("\\x1b(\\[[0-9;?]*[ -/]*[@-~]|\\][^\\x07\\x1b]*(\\x07|\\x1b\\\\)|[@-Z\\\\-_])"));
    static const QRegularExpression wine(QStringLiteral("^[0-9a-f]{4}:(fixme|err|warn|trace):[^\\n]*\\n?"),
                                         QRegularExpression::MultilineOption);
    text.remove(escapes);
    text.remove(QLatin1Char('\r'));
    text.remove(wine);
    if (text.isEmpty()) return;
    outputText_ += text;
    if (outputText_.size() > (1 << 20)) outputText_.remove(0, outputText_.size() - (1 << 20));
    emit programOutput(text);
}
