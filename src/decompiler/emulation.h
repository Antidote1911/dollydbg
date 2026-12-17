// Exécution simulée (emulator.h), côté débogueur : appeler une fonction sans faire avancer le programme, et retrouver les
// textes que le programme ne contient que chiffrés. Utilisable hors du fil de l'interface.
#pragma once

#include "analysis.hpp"

#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QString>

#include <atomic>
#include <functional>
#include <utility>
#include <vector>

namespace cm {
class SymbolTable;
}

struct EmulatedText {
    uint64_t address = 0;
    QString text, place; // « stack », « heap », « program »
    uint64_t where = 0;  // fonction parcourue : instruction après laquelle il est complet
};

struct EmulatedRun {
    QString status; // returned, memory, unsupported, syscall, trap, divide, limit, error
    uint64_t result = 0, steps = 0;
    uint64_t pc = 0, at = 0; // où elle s'est arrêtée ; adresse fautive
    QString what;            // read, write, execute ; instruction non prise en charge ; erreur du moteur
    QString text;            // texte à l'adresse rendue
    bool fresh = false;      // cette adresse vient d'être écrite
    QList<EmulatedText> texts; // écrits par la fonction
    QList<std::pair<uint64_t, QByteArray>> changes; // mémoire changée, pile exceptée
    QList<std::pair<uint64_t, QByteArray>> outputs; // tampons « out » : adresse et contenu final
    bool returned() const { return status == QLatin1String("returned"); }
    QString explanation() const; // pourquoi elle n'est pas revenue ; vide sinon
};

struct EmulatedArgument {
    enum Kind { Number, Bytes, Output } kind = Number;
    uint64_t value = 0;
    QByteArray bytes;
};

// Recherche d'une entrée par le solveur (lab.solve) : la fonction reçoit l'adresse d'un texte, parmi ses arguments.
struct SolveOptions {
    QList<uint64_t> args; // les autres arguments ; celui de l'entrée est remplacé par son adresse
    int input = 0;        // position de l'entrée parmi les arguments
    int size = 32;        // longueur au plus
    QByteArray start;     // premier essai (des A sinon)
    bool printable = true;
    uint64_t goal = 0;    // adresse à atteindre ; 0 : la fonction rend autre chose que 0
    QList<uint64_t> avoid;
    int runs = 500, resultBits = 32, ms = 30000;
    // D'où vient l'entrée : "argument" (de la fonction), "stdin" (ligne tapée : fgets, scanf, getchar, read),
    // "argv" (premier argument du programme). Avec stdin et argv, la fonction est appelée comme main(argc, argv, envp).
    QString from = QStringLiteral("argument");
    uint64_t thread = 0; // base du vrai bloc propre au fil (Linux) : ses variables (ctype, errno…) ; 0 : bloc factice
    // Messages affichés (puts, printf…) : adresse et taille. wins non vide : le but est d'afficher l'un d'eux.
    QList<std::pair<uint64_t, uint64_t>> wins, losses;
};
struct SolveResult {
    QString status; // solved, exhausted (plus rien à essayer), limit (temps ou essais épuisés), error
    QByteArray input;
    int runs = 0;
    uint64_t steps = 0, lost = 0; // lost : calculs que le solveur n'a pas pu suivre
    QString error;
    QJsonObject stops; // comment les essais ont fini
    bool solved() const { return status == QLatin1String("solved"); }
};

struct HiddenText {
    uint64_t call = 0, function = 0; // l'appel qui le produit, et la fonction appelée ; ou la fin de la boucle, et la fonction qui la contient
    QString text;
    bool inlined = false;
};

class Emulation {
public:
    Emulation(const cm::Process& process, cm::SymbolTable* symbols, uint64_t place);
    EmulatedRun call(uint64_t function, const QList<EmulatedArgument>& args, const QList<std::pair<QString, uint64_t>>& registers = {}, uint64_t steps = 20000000,
                     const std::atomic<bool>* cancel = nullptr);
    // Textes produits par les appels de 'function' dans le module, chacun rejoué avec ses arguments, et par
    // son propre corps (déchiffrement recopié par le compilateur). 'function' 0 : par
    // toutes les fonctions du programme, sans les textes déjà lisibles dans le module.
    SolveResult solve(uint64_t function, const SolveOptions& options, const std::atomic<bool>* cancel = nullptr);
    static bool solverBuilt();
    QList<HiddenText> hiddenTexts(const cm::ModuleAnalysis& analysis, uint64_t function, const std::atomic<bool>& cancel, QString& error,
                                  const std::function<void(int percent)>& progress = {});

private:
    QJsonObject ask(const QJsonArray& jobs, uint64_t steps, int ms, const std::atomic<bool>* cancel);
    QJsonObject engine(const QJsonObject& question, int ms, const std::atomic<bool>* cancel);
    const cm::Process& process_;
    cm::SymbolTable* symbols_;
    uint64_t arena_ = 0;
    bool is64_ = true, windows_ = false;
};
