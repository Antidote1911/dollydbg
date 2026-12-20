// Labo hors de sa page : ce que partagent la page Labo, la table Lua « lab » et les outils lab_* de l'assistant
// (fonction visée, convention d'appel, noms des issues), puis l'expérience demandée par l'assistant.
#pragma once

#include "lab.hpp"
#include "workspace.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QString>

#include <atomic>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace cm {
class ModuleAnalysis;
}

namespace labquery {

struct Target {
    uint64_t start = 0, end = 0; // end : estimée si la taille est inconnue
    cm::LabAbi abi = cm::LabAbi::SystemV;
};

// Programme Windows sous Wine : image PE, convention d'appel de Microsoft.
cm::LabAbi abiAt(Workspace& ws, uint64_t address);
Target target(Workspace& ws, uint64_t address);
// Même disposition des arguments dans le double pour la page Labo, lab.call et l'assistant.
struct CallArgument {
    enum { Number, Bytes, Output } kind = Number;
    uint64_t value = 0;
    std::vector<uint8_t> bytes;
    size_t inputSpace() const { return kind == Bytes ? bytes.size() + 0x100 : 0; }
};
struct CallSetup {
    CallSetup(const cm::Lab& lab, uint64_t function, cm::LabAbi abi, size_t outputSize = 256);
    bool append(const CallArgument& argument, size_t reserve = 0); // réserve commune à deux appels comparés
    cm::LabRun run;
    std::vector<size_t> buffers; // indice de l'argument (à partir de 0) pour chaque zone de run.read

private:
    uint64_t next_, output_;
    size_t outputSize_;
};

// Fonctions à essayer dans un module (sans les souches @plt).
std::vector<uint64_t> candidates(const cm::ModuleAnalysis& analysis);
// Adresse où revient la fonction en cours ; nullopt : pas d'arrêt, ou pile illisible.
std::optional<uint64_t> returnAddress(Workspace& ws);
// Adresse, symbole, nom donné par l'analyse (sub_…) ou registre de l'arrêt (« rdi », « rsp+0x10 », « esp+4 »).
std::optional<uint64_t> resolve(Workspace& ws, const QString& text);
// fonction+décalage, sinon module+décalage.
QString place(Workspace& ws, uint64_t address);
// « SIGSEGV », sinon « signal 64 ».
QString signalName(int signal);
// Instructions touchées par chaque octet, pour les marques du CPU.
Workspace::LabMarks marks(const cm::LabInfluenceMap& map);

// Fonctions de comparaison que le module de 'address' appelle : C, std::string, QString. Reconnues par leur nom.
cm::LabCompareCalls comparisonCalls(Workspace& ws, uint64_t address);
// Code du module, sans les souches : de sa première à sa dernière fonction. {0, 0} s'il n'est pas analysé.
std::pair<uint64_t, uint64_t> moduleCode(Workspace& ws, uint64_t address);
// Ce que la fonction attend comme entrée.
enum class InputForm : uint8_t { Buffer, QtString, StdString };
// Prépare un appel dont l'entrée est un texte rangé dans un objet construit pour l'occasion.
void buildString(const cm::Lab& lab, cm::LabCompareSetup& setup, uint64_t function, cm::LabAbi abi, const std::vector<uint8_t>& utf8, InputForm form);
// Fonction suivie, appels reconnus, convention : tout sauf l'entrée.
void comparisonScope(Workspace& ws, const Target& target, cm::LabCompareSetup& setup);
// L'entrée et les valeurs comparées, en clair.
std::vector<uint8_t> shownInput(const cm::LabComparisons& found);

// Registres généraux entiers du programme : rax…r15 (familles 0 à 15), ou eax…esp en 32 bits (0 à 7).
QString registerName(Workspace& ws, int family);
std::optional<uint8_t> generalRegister(Workspace& ws, const std::string& name);

} // namespace labquery

// Une expérience demandée par l'assistant (outils lab_*). prepare() et le compte rendu s'exécutent dans le fil de
// l'interface ; execute() peut tourner ailleurs. Textes en anglais, comme les autres outils.
class LabExperiment {
public:
    using Report = std::function<QString()>;
    static bool supports(const QString& name);
    static bool available(Workspace& ws); // programme arrêté, sous Linux
    static bool available(Workspace& ws, const QString& name); // les outils d'exécution simulée s'en passent
    static bool emulates(const QString& name);
    static QJsonArray toolSchemas();

    // Texte d'erreur ; vide : prête.
    QString prepare(Workspace& ws, const QString& name, const QJsonObject& args);
    // cancel : arrêter. Au-delà de 'seconds', l'expérience s'arrête aussi et le compte rendu le dit.
    Report execute(const std::atomic<bool>& cancel, int seconds) const;

private:
    using Job = std::function<Report(cm::Lab&, const cm::LabProgress&)>;
    QString prepareCall(Workspace& ws, const QJsonObject& args);
    QString prepareWhatIf(Workspace& ws, const QJsonObject& args);
    QString prepareFormula(Workspace& ws, const QJsonObject& args);
    QString prepareInfluence(Workspace& ws, const QJsonObject& args);
    QString prepareCompare(Workspace& ws, const QJsonObject& args);
    QString prepareFind(Workspace& ws, const QJsonObject& args);
    cm::DebugSession* session_ = nullptr;
    bool stackOnly_ = false;
    QString prepareEmulation(Workspace& ws, const QString& name, const QJsonObject& args);
    Job job_;
    std::function<Report(const std::atomic<bool>& cancel)> emulation_; // sans double du programme
};
