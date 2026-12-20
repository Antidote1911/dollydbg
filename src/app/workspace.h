// Session de travail : processus ouvert, débogueur, symboles et table de triche, partagés par tous les outils.
// Les outils ne se parlent pas directement : ils passent par ces signaux (aller au code, aux données…).
#pragma once

#include "debugger.hpp"
#include "sourcelines.hpp"
#include "types.hpp"

#include "process.hpp"
#include "programstudy.h"

#include <QFuture>
#include <QList>
#include <QMap>
#include <QObject>
#include <QPointF>
#include <QString>
#include <QStringList>

#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <vector>

namespace cm {
class ModuleAnalysis;
struct CppClass;
struct LabPaths;
class SymbolTable;
} // namespace cm
class CheatTableModel;
class QTimer;

class Workspace : public QObject {
    Q_OBJECT
public:
    explicit Workspace(QObject* parent = nullptr);
    ~Workspace() override;

    cm::Process& process() { return *proc_; }
    // L’assistant et le panneau Étude Ghidra réutilisent le même rapport pour ce programme.
    ProgramStudyCache& programStudy() { return programStudy_; }
    cm::SymbolTable* symbols() { return symbols_.get(); }
    // Lignes de code source (DWARF) des modules qui en ont.
    cm::SourceLines* sources() { return sources_.get(); }
    // Table de triche : valeurs, scripts, groupes, commentaires et marque-pages du code.
    CheatTableModel* table() { return table_; }
    // Le moteur de débogage (créé à la demande ; attaché ou non).
    cm::DebugSession* debugger();
    // La prochaine pause du débogueur vient d'un outil : elle ne fait pas afficher le CPU.
    void expectSilentPause() { ++silentPauses_; }
    // Point d'arrêt traité par un outil (script Lua) : vrai = le programme reprend aussitôt, sans arrêt visible.
    using BreakHandler = std::function<bool(const cm::StopEvent&)>;
    void setBreakHandler(const void* owner, BreakHandler handler);

    bool isOpen() const;
    bool attached() const;
    bool stopped() const;
    // Base du bloc propre au fil courant (fs sous Linux 64 bits, gs en 32 bits) ; 0 sous Windows ou s'il ne tourne pas.
    uint64_t threadBase() const;
    bool refreshProgramIdentity(); // un exec peut garder le PID et le chemin
    QString processLabel() const;
    // Symboles et lignes relus (dossiers de symboles changés, PDB ajouté) ; les vues se redessinent.
    void reloadSymbols();
    // Indique au journal d'où viennent les symboles du programme principal (PDB trouvé ou non).
    void reportDebugInfo();

    // Ouvre un processus (sans l'arrêter) ; 'debug' : y attache aussi le débogueur.
    bool openProcess(uint32_t pid, bool debug, QString* error);
    // Démarre un programme sous le débogueur, arrêté à son point d'entrée.
    bool launch(const QString& path, QString* error, const cm::LaunchOptions& options = {});
    // Sorties reçues du dernier programme lancé (1 Mio au plus, les plus récentes).
    QString programOutputText() const { return outputText_; }
    bool attach(QString* error);
    void detach();
    // Ferme la session (enregistrée). Programme lancé ici et encore sous le débogueur : il est terminé ;
    // processus auquel on s'est attaché (ou détaché avant) : le débogueur se détache, il continue.
    void closeProcess(const QString& reason = {});
    // Programme lancé par DollyDbg (launch), pas un processus existant auquel on s'est attaché.
    bool launchedHere() const { return launchedPid_ != 0; }
    // Termine le programme (SIGKILL) ; la session est enregistrée et se ferme comme à sa fin.
    void terminateProgram();
    // Demande brute de fin, également utilisée par dbg.kill(). Le moteur annonce la fin effective.
    bool killProgram();
    // Relance le dernier programme lancé, avec les mêmes arguments (l'actuel est terminé d'abord).
    bool canRestart() const { return !lastLaunchPath_.isEmpty(); }
    // Arrêté dans une bibliothèque : continue jusqu'au retour dans le module principal (première adresse de
    // retour de la pile qui y pointe, juste après un call). Faux, avec la raison, si aucune n'est trouvée.
    bool runToUserCode(QString* error);
    // Ligne de source suivante ; 'into' : entre dans les fonctions appelées. Dans du code sans source : jusqu'au retour dans
    // celui qui en a, ou jusqu'à main au point d'entrée. Faux, avec la raison, s'il n'y a rien de tel.
    bool stepLine(bool into, QString* error);
    std::optional<uint64_t> userCodeReturnAddress(QString* error) const;
    bool restart(QString* error);

    // Adresse de la première instruction intéressante (rip si arrêté, sinon début du module principal).
    uint64_t defaultCodeAddress() const;

    // Points d'arrêt (affiche les erreurs dans le journal et renvoie faux).
    bool toggleBreakpoint(uint64_t address);
    bool addBreakpoint(uint64_t address, cm::WatchKind kind, int length, bool hardware);

    void log(const QString& message);
    // Historique global persistant des événements de débogage (derniers 2000 messages).
    const QStringList& eventHistory() const { return eventHistory_; }
    // Erreur à montrer à l'utilisateur (boîte de dialogue de la fenêtre principale).
    void error(const QString& message) { if (!message.isEmpty()) emit errorOccurred(message); }

    // Table de triche.
    void addEntry(const QString& description, const QString& address, cm::ValueType type, int length = 0,
                  cm::Sign sign = cm::Sign::Default);
    void addScript(const QString& description, const QString& script);
    // Thread ou registres changés pendant un arrêt : les vues relisent l'état.
    void refreshStopState() { emit stopStateChanged(false, true); }

    // ---------------------------------------------------------------- session du programme
    // Commentaires, marque-pages, étiquettes, points d'arrêt et patchs, enregistrés par programme
    // (chemin de l'exécutable) : chargés à l'ouverture, enregistrés à la fermeture. Les adresses y sont
    // des expressions "module"+décalage, valables d'une exécution à l'autre.
    QString addressExpression(uint64_t address) const;
    std::optional<uint64_t> resolve(const QString& expression) const;
    QString sessionPath() const { return sessionPath_; }
    bool saveSession(QString* error = nullptr);

    // Patchs manuels appliqués (adresse -> octets d'origine), partagés avec le désassembleur.
    std::map<uint64_t, std::vector<uint8_t>>* patches() { return &patches_; }
    // Patchs enregistrés dans la session mais pas (encore) appliqués.
    struct SavedPatch {
        QString address;
        QByteArray original, patched;
    };
    const QList<SavedPatch>& savedPatches() const { return savedPatches_; }
    bool applySavedPatch(int index, QString* error);
    void forgetSavedPatch(int index);
    // Patchs enregistrés dont les octets modifiés sont déjà en mémoire (binaire patché sur le disque, loader) :
    // comptés comme appliqués, restaurables. Renvoie leur nombre.
    int adoptPresentPatches();
    // Export de la liste (patchs appliqués et désactivés ; points d'arrêt de la session) : JSON, ou CSV si le
    // fichier se termine par .csv. Faux (et 'error') si l'écriture échoue.
    bool exportPatches(const QString& path, QString* error) const;
    bool exportBreakpoints(const QString& path, QString* error);
    // Import d'un tel fichier (JSON ou CSV) : les patchs s'ajoutent désactivés (ou appliqués si leurs octets sont
    // déjà en mémoire), les points d'arrêt sont posés (ou à l'attachement du débogueur). Les doublons sont ignorés.
    // Renvoie le nombre d'entrées ajoutées, -1 (et 'error') si le fichier est illisible.
    int importPatches(const QString& path, QString* error);
    int importBreakpoints(const QString& path, QString* error);
    // Remet le code d'origine de la zone modifiée qui contient 'address'. keep : le patch reste dans la liste,
    // désactivé (enregistré, réactivable), au lieu d'être oublié.
    bool restorePatch(uint64_t address, QString* error, bool keep = true);
    // Passe un patch à la table de triche : un script (signature du code d'origine, octets modifiés à l'activation,
    // d'origine à la désactivation), qu'un trainer active par une touche. Le patch quitte la liste ; appliqué, il est
    // réactivé par son script (même mémoire, un seul maître). 'savedAddress' : expression d'un patch désactivé ; vide :
    // le patch appliqué qui commence à 'address'.
    bool patchToTable(const QString& savedAddress, uint64_t address, QString* error);
    // À appeler après une écriture de code : un patch désactivé que recouvre un patch appliqué est oublié.
    void notifyPatchesChanged();

    // Étiquettes de l'utilisateur (noms d'adresses), visibles partout où un symbole l'est.
    void setLabel(uint64_t address, const QString& name); // vide : supprime
    void removeLabel(const QString& expression); // par son expression : même si le module est absent
    QString labelAt(uint64_t address) const;
    const QMap<QString, QString>& labels() const { return labels_; }
    // Variables locales renommées dans le décompilateur : nom donné par Ghidra -> nom choisi, par fonction.
    QString localName(uint64_t function, const QString& original) const;
    void setLocalName(uint64_t function, const QString& original, const QString& name); // vide : reprend l'original
    // Types donnés par l'utilisateur au décompilateur, écrits en C et enregistrés dans la session : déclarations du
    // programme (structures, énumérations, prototypes), prototype d'une fonction ou type d'une donnée à son adresse, type
    // d'une variable locale (désignée par sa place, DecompiledToken::place).
    const QString& programTypes() const { return programTypes_; }
    void setProgramTypes(const QString& declarations);
    QString typeAt(uint64_t address) const;
    const QMap<QString, QString>& addressTypes() const { return addressTypes_; } // par expression
    void setTypeAt(uint64_t address, const QString& text); // vide : oublie
    QMap<QString, QString> localTypes(uint64_t function) const;
    void setLocalType(uint64_t function, const QString& place, const QString& type);

    // Expressions surveillées (watchexpression.h), réévaluées à chaque arrêt. type : cm::ValueType, -1 = automatique.
    struct Watch {
        QString expression;
        int type = -1;
        bool operator==(const Watch&) const = default;
    };
    const QList<Watch>& watches() const { return watches_; }
    void setWatches(const QList<Watch>& watches);
    void addWatch(const QString& expression, int type = -1); // sans effet si elle y est déjà

    // Sources déplacées depuis la compilation : 'recorded' (chemin des informations de débogage) se trouve en 'actual'. Les
    // dossiers qui diffèrent sont retenus dans les préférences, pour tous les fichiers. Faux si les deux noms diffèrent.
    bool relocateSource(const QString& recorded, const QString& actual);

    // Blocs du graphe de fonction déplacés à la main : décalage par rapport à la place calculée, par fonction
    // (adresse d'entrée) et par bloc (adresse de début). Enregistrés dans la session.
    QPointF graphBlockOffset(uint64_t entry, uint64_t block) const;
    void setGraphBlockOffset(uint64_t entry, uint64_t block, QPointF offset); // nul : la place calculée
    bool hasGraphLayout(uint64_t entry) const;
    void clearGraphLayout(uint64_t entry);

    // Réglages des signaux et exceptions (enregistrés dans les préférences) appliqués au moteur.
    void applySignalPolicies();
    // Réglage d'un signal (ou d'une exception) : préférences de l'utilisateur, sinon valeur par défaut.
    cm::SignalPolicy signalPolicy(uint32_t code) const;
    // Enregistré dans les préférences (comme le dialogue des signaux) et appliqué à la session en cours.
    void setSignalPolicy(uint32_t code, cm::SignalPolicy policy);
    // Mode furtif du débogueur (DebugSession::setStealth), enregistré dans les préférences.
    bool stealth() const;
    void setStealth(bool on);
    // Temps caché (DebugSession::setHideTime), enregistré dans les préférences ; pris en compte au prochain
    // lancement d'un programme.
    bool hideTime() const;
    void setHideTime(bool on);
    // Points d'arrêt d'exécution posés par F5 / clic : registres de débogage plutôt que int3 (le code n'est pas
    // modifié : un programme qui vérifie son code ne les voit pas). Au-delà de 4, int3 de nouveau.
    bool hardwareBreakpointsByDefault() const;
    void setHardwareBreakpointsByDefault(bool on);
    // Appels système surveillés (DebugSession::setSyscallCatches) ; enregistrés dans les préférences et
    // annoncés au journal quand ils s'appliquent à une nouvelle session de débogage.
    const std::vector<cm::SyscallCatch>& syscallCatches() const { return syscallCatches_; }
    void setSyscallCatches(std::vector<cm::SyscallCatch> catches);

    // ---------------------------------------------------------------- analyse statique
    // Analyse du module qui contient 'address' si elle est prête (nul sinon). Le module principal est
    // analysé à l'ouverture ; les autres à la demande (analyze).
    std::shared_ptr<const cm::ModuleAnalysis> analysis(uint64_t address) const;
    // Objet C++ qui commence en 'object', d'après la table de méthodes virtuelles qu'il désigne : sa classe, et la place de ce
    // pointeur dans l'objet complet (héritage multiple). Seulement pour les modules analysés.
    struct CppObject {
        std::shared_ptr<const cm::ModuleAnalysis> analysis;
        const cm::CppClass* type = nullptr;
        int64_t offset = 0;
    };
    std::optional<CppObject> cppObject(uint64_t object) const;
    // Lance l'analyse du module qui contient 'address' (sans effet si elle est faite ou en cours).
    // 'force' : la refait (code modifié, module rechargé).
    void analyze(uint64_t address, bool force = false);
    // Textes que le programme ne contient que chiffrés (emulation.h) : 'function' 0 pour tout le module. Se termine dans
    // le panneau Résultats ; faux si le module n'est pas analysé ou si une recherche est en cours.
    bool findHiddenTexts(uint64_t place, uint64_t function);
    // Objets d'une classe C++ ou Delphi, et des classes qui en héritent, trouvés en mémoire : adresse → classe exacte.
    static constexpr size_t kMostObjects = 5000;
    QList<std::pair<uint64_t, QString>> objectsOf(uint64_t place, const QString& className, const std::atomic<bool>& cancel) const;
    bool findObjects(uint64_t place, const QString& className); // de même, dans le panneau Résultats
    // Retient les noms du module (learnedfunctions.h) et rend leur nombre ; attend le moteur.
    int learnFunctions(uint64_t address, const QString& name, bool library, QString& error);
    bool analyzing() const { return !analysisJobs_.isEmpty(); }
    QList<std::shared_ptr<const cm::ModuleAnalysis>> analyses() const;

    // Liste de résultats (références, accès à un champ, recherche) montrée dans l'outil « Résultats ».
    struct ResultRow {
        uint64_t address = 0;
        QString kind; // lecture, écriture, appel…
    };
    void showResults(const QString& title, const QList<ResultRow>& rows);

    // Instruction sélectionnée dans le désassembleur (« Exécuter jusqu'au curseur », « Placer rip ici »).
    uint64_t codeCursor() const { return codeCursor_; }
    void setCodeCursor(uint64_t address)
    {
        if (codeCursor_ == address) return;
        codeCursor_ = address;
        emit codeCursorChanged(address);
    }

    // Adresses réellement rencontrées à un arrêt ou dans une trace, pour le processus courant.
    const std::set<uint64_t>& visitedCode() const { return visited_; }
    void clearVisitedCode();

    // Instructions touchées par les octets étudiés dans le Labo (adresse -> numéros d'octets), marquées dans le CPU.
    // Oubliées à la fermeture du programme.
    using LabMarks = std::map<uint64_t, std::vector<int>>;
    const LabMarks& labMarks() const { return labMarks_; }
    void setLabMarks(LabMarks marks)
    {
        if (marks.empty() && labMarks_.empty()) return;
        labMarks_ = std::move(marks);
        emit labMarksChanged();
    }
    const std::shared_ptr<const cm::LabPaths>& labPaths() const { return labPaths_; }
    void setLabPaths(std::shared_ptr<const cm::LabPaths> paths)
    {
        if (labPaths_ == paths) return;
        labPaths_ = std::move(paths);
        emit labPathsChanged();
    }

signals:
    void visitedCodeChanged();
    void labMarksChanged();
    void labPathsChanged();
    void codeCursorChanged(uint64_t address);
    void codeRevealRequested(uint64_t address); // sélectionner cette adresse dans le CPU sans lui donner le focus
    void processChanged();       // ouvert, fermé ou terminé
    void debugStateChanged();    // attaché, détaché, en cours, arrêté
    void debugEvent(const cm::StopEvent& e);
    void programOutput(const QString& text); // sorties du programme lancé (texte nettoyé, lignes de Wine écartées)
    void programOutputCleared();             // nouveau lancement
    // État d'arrêt à relire (registres, pile, instruction courante). newStop : nouvel arrêt (les
    // registres modifiés depuis l'arrêt précédent sont signalés) ; faux après un changement de thread
    // ou de registre. followIp : le désassembleur revient sur l'instruction courante (faux quand seuls des noms
    // changent, une étiquette par exemple : la vue reste où elle est).
    void stopStateChanged(bool newStop, bool followIp = true);
    void breakpointsChanged();
    void codeRequested(uint64_t address);   // montrer cette adresse dans le désassembleur
    void dataRequested(uint64_t address);   // montrer cette adresse dans la vue hexa
    // Vue hexa sur cette adresse, modèle 'text' appliqué avec elle pour base (outil Modèles).
    void templateRequested(uint64_t address, const QString& text);
    void registersSeen(uint64_t ip, const cm::CpuRegisters& regs);
    void logMessage(const QString& message);
    void errorOccurred(const QString& message);
    // Le processus va être fermé : les recherches en cours doivent s'arrêter (le processus est encore ouvert).
    void aboutToCloseProcess();
    void entryAdded(int row);
    // Demandes d'ouverture d'outils en fenêtre (traitées par la fenêtre principale).
    void watchRequested(uint64_t address, int size, cm::WatchKind kind);
    void dissectRequested(const QString& expression);
    void pointerScanRequested(uint64_t target);
    // Suivre une valeur dans l'outil Historique (type : cm::ValueType, sign : cm::Sign).
    void labRequested(uint64_t address);   // étudier cette fonction dans le Labo
    void labBytesRequested(uint64_t address, int size);                     // où agissent ces octets, depuis l'arrêt ?
    void labChangeRequested(const QString& place, int size, uint64_t value); // et si ce registre (taille 0) ou cet entier valait… ?
    void labStopRequested(uint64_t address);                                // adresse où les essais s'arrêtent
    void callTreeRequested(uint64_t address);
    void callTraceRequested(uint64_t address); // proposer cette fonction sans poser de point d'arrêt
    void graphRequested(uint64_t address); // graphe de la fonction qui contient cette adresse
    void startupScriptsRequested(const QStringList& files); // scripts Lua de démarrage (dossier autorun + --script)
    void historyRequested(const QString& description, const QString& address, int type, int sign);
    void patchesChanged();
    void labelsChanged();
    void watchesChanged();
    void sourcesMoved();
    void analysisStarted(const QString& module);
    void analysisFinished(uint64_t moduleBase); // prête (ou abandonnée) : les vues se redessinent
    void resultsReady(const QString& title, const QList<Workspace::ResultRow>& rows);
    void toolRequested(const QString& id); // montrer ce panneau (et sa page)
    void openProcessRequested();   // dialogue « Ouvrir un processus »
    void launchProgramRequested(); // dialogue « Lancer un programme »

private:
    void announceSyscallCatches(); // rappel au journal des appels système surveillés
    uint64_t currentDebugSession() const;
    void onEvent(cm::StopEvent e, uint64_t session);
    void programReplaced();
    void loadSession();
    void snapshotModules();
    void snapshotBreakpoints();
    void snapshotPatches();
    void restoreBreakpoints();
    void applyLabels();
    struct SavedBreakpoint {
        QString address;
        int kind = 0, length = 1, action = 0;
        bool hardware = false, enabled = true;
        QString condition, assignments;
        QString logMessage;
    };
    QString sessionPath_;
    QByteArray lastSessionJson_; // dernier contenu écrit : pas de réécriture identique
    QTimer* autosave_ = nullptr; // enregistrement différé après une modification
    // Sorties du programme lancé : lecture du pseudo-terminal, ligne en cours, texte reçu (limité).
    class QSocketNotifier* outputNotifier_ = nullptr;
    QTimer* outputFlush_ = nullptr;
    QByteArray outputPending_;
    QString outputText_;
    void startProgramOutput();
    void readProgramOutput();
    void emitProgramOutput(const QByteArray& bytes);
    void autosaveSession();
    QString lastAutosaveError_; // une erreur d'écriture répétée n'est notée qu'une fois au journal
    std::vector<cm::ModuleInfo> modules_; // dernière liste connue (le processus terminé n'en a plus)
    std::map<uint64_t, std::vector<uint8_t>> patches_;
    QList<SavedPatch> savedPatches_;
    QMap<QString, QString> labels_; // expression -> nom
    QMap<QString, QMap<qulonglong, QPointF>> graphLayouts_; // fonction (expression) -> décalage dans la fonction -> déplacement
    QMap<QString, QMap<QString, QString>> localNames_, localTypes_;
    QString programTypes_;
    QList<Watch> watches_;
    void applySourceFolders();
    QMap<QString, QString> addressTypes_; // expression -> prototype ou type
    QList<SavedBreakpoint> breakpoints_; // points d'arrêt de la session (dernier relevé)
    QList<SavedBreakpoint> pendingBreakpoints_; // à poser quand le débogueur est attaché / le module chargé
    QStringList eventHistory_;
    void analyzeAtEntry();
    void entryReached();
    bool awaitingEntry_ = false; // lancé, pas encore arrêté au point d'entrée : l'analyse attend
    void publishFunctions(const cm::ModuleAnalysis& a); // limites et noms trouvés par l'analyse, pour les symboles
    void cancelAnalyses();
    std::map<uint64_t, std::shared_ptr<const cm::ModuleAnalysis>> analyses_; // base du module -> analyse
    QMap<uint64_t, QFuture<void>> analysisJobs_;
    QFuture<void> hiddenTextsJob_, objectsJob_;
    std::shared_ptr<std::atomic<bool>> analysisCancel_ = std::make_shared<std::atomic<bool>>(false);
    std::unique_ptr<cm::Process> proc_;
    std::unique_ptr<cm::SymbolTable> symbols_;
    std::unique_ptr<cm::SourceLines> sources_;
    ProgramStudyCache programStudy_;
    std::unique_ptr<cm::DebugSession> debugger_;
    uint64_t closedDebugSession_ = 0;
    std::vector<cm::SyscallCatch> syscallCatches_;
    CheatTableModel* table_;
    uint32_t launchedPid_ = 0;
    uint32_t terminatingPid_ = 0; // fin demandée, en attente de la notification du moteur
    QString lastLaunchPath_;
    cm::LaunchOptions lastLaunchOptions_;
    // Octets actuels des patchs appliqués, relevés tant que le programme vit : la session les garde aussi
    // quand le programme se termine avant d'être fermé (fenêtre fermée, plantage, Terminer).
    std::map<uint64_t, std::vector<uint8_t>> patchedBytes_;
    uint64_t codeCursor_ = 0;
    std::set<uint64_t> visited_;
    LabMarks labMarks_;
    std::shared_ptr<const cm::LabPaths> labPaths_;
    // État vu au dernier relevé : les commandes (continuer, pas…) sont asynchrones et un départ en
    // exécution n'est pas un événement du moteur. Un minuteur signale chaque changement.
    bool seenAttached_ = false, seenStopped_ = false;
    int silentPauses_ = 0;
    std::map<const void*, BreakHandler> breakHandlers_;
};
