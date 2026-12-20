// Ce que DollyDbg sait du programme, pour le moteur de décompilation : mémoire, noms, prototypes, types. Dans l'ordre :
// étiquettes de l'utilisateur, informations de débogage (DWARF, PDB), symboles et importations, prototypes de la libc et
// de Windows (resources/decompiler), analyse du module.
#pragma once

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QString>

#include <cstdint>
#include <map>
#include <optional>
#include <vector>

#include "process.hpp"

class Workspace;

class DecompilerFacts {
public:
    explicit DecompilerFacts(Workspace& ws) : ws_(ws) {}

    // Début de la fonction qui contient l'adresse ; rien si DollyDbg n'en connaît pas là.
    std::optional<uint64_t> functionStart(uint64_t address) const;
    QJsonObject query(uint64_t start); // demande de la fonction qui commence là
    QJsonObject callSignature(uint64_t start); // nom et prototype, sans décompiler
    QJsonObject answer(const QJsonObject& question);
    void clear() { imports_.clear(); }

private:
    void prepare(uint64_t start);
    QJsonObject bytes(uint64_t at, uint64_t size) const;
    QJsonObject symbol(uint64_t at);
    QJsonObject function(uint64_t at, const QString& name, const QString& raw, bool imported, bool library = false);
    QJsonObject data(uint64_t at, bool guess = false); // guess : sans les types de l'utilisateur
    std::optional<QString> constantText(uint64_t at) const;
    QJsonObject type(const QString& name);
    QJsonObject classType(const QString& name) const;
    QJsonObject prototype(uint64_t at, const QString& name, const QString& raw, bool known);
    std::optional<QString> importStub(uint64_t at) const; // « jmp [case d'importation] »
    const cm::MemoryRegion* regionAt(uint64_t at) const;

    // Table de prototypes de la cible : une ligne par fonction ou par type.
    struct Library {
        QByteArray text;
        QHash<QByteArray, QByteArrayView> functions, types;
    };
    static const Library& library(bool windows, bool is64);
    static QJsonObject libraryPrototype(QByteArrayView line);
    static QJsonObject libraryType(QByteArrayView line);

    Workspace& ws_;
    uint64_t start_ = 0; // fonction en cours
    bool is64_ = true, windows_ = false;
    std::vector<cm::MemoryRegion> regions_;
    std::map<uint64_t, QString> typed_; // données typées par l'utilisateur
    QHash<uint64_t, QString> imports_; // adresse de la fonction importée → son nom d'importation
};
