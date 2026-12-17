// Chef d'orchestre de la résolution automatique : trouver le mot de passe d'un programme en console, sans aide.
#pragma once

#include <QByteArray>
#include <QList>
#include <QString>
#include <QStringList>

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <utility>

class Workspace;
namespace cm {
class ModuleAnalysis;
class Process;
class SymbolTable;
}

// Messages du programme reconnus à leurs mots : réussite (« Bravo », « Correct ») et échec (« Raté », « Wrong »).
// Seuls ceux que le code utilise comptent.
struct CrackMessages {
    QList<std::pair<uint64_t, uint64_t>> wins, losses; // adresse, taille
    QStringList winTexts, lossTexts;
};
CrackMessages crackMessages(const cm::ModuleAnalysis& analysis);

struct CrackOptions {
    int ms = 120000; // pour tout
    int size = 32;   // longueur de la réponse, au plus
    uint64_t thread = 0; // Workspace::threadBase()
};
struct CrackResult {
    bool found = false;
    QByteArray input;
    QString from;          // stdin (saisie), argv (argument du programme)
    uint64_t function = 0; // fonction simulée
    QString output;        // ce qu'affiche le vrai programme avec la réponse
    QStringList story;     // étapes, dans la langue de l'interface
};
// Messages de réussite et d'échec, fonctions qui affichent la réussite, solveur avec chaque origine possible de l'entrée
// (saisie, argument du programme, argument de la fonction), puis vérification en lançant le vrai programme hors du
// débogueur. Rien n'est annoncé sans réussite constatée.
// 'step' reçoit chaque étape du récit dès qu'elle est écrite (depuis le fil du travail).
using CrackStep = std::function<void(const QString&)>;
CrackResult crackProgram(Workspace& ws, const CrackOptions& options, const std::atomic<bool>* cancel = nullptr, const CrackStep& step = {});
// Hors du fil de l'interface : le processus (déjà ouvert) et l'analyse de son module principal.
CrackResult crackProgram(const cm::Process& process, cm::SymbolTable* symbols, std::shared_ptr<const cm::ModuleAnalysis> analysis,
                         const CrackOptions& options, const std::atomic<bool>* cancel = nullptr, const CrackStep& step = {});
