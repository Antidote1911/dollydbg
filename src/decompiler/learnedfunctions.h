// Noms appris d'un programme qui a ses symboles, pour les retrouver dans un autre qui ne les a plus : même bibliothèque,
// autre version du même programme. Une base par fichier, au format de « Function ID » (functionid.cpp) : côté débogueur.
#pragma once

#include "analysis.hpp"

#include <QByteArray>
#include <QList>
#include <QMap>
#include <QString>

#include <atomic>

struct LearnedBase {
    QString name, path;
    int bits = 64, functions = 0;
    bool library = false; // bibliothèque : ses fonctions sont mises à part dans la liste
};

namespace learnedfunctions {
QString folder();
QList<LearnedBase> all();            // par nom
bool forget(const LearnedBase& base);

// Fichier : une ligne JSON (en-tête), puis la base compressée.
QByteArray content(const QByteArray& file);

// Apprend les fonctions nommées du module, et remplace la base du même nom. 'labels' : noms donnés à la main. Attend le
// moteur ; 'functions' vaut 0 et 'error' est rempli en cas d'échec.
LearnedBase learn(const cm::Process& process, const cm::ModuleAnalysis& analysis, const QString& name, bool library, const QMap<uint64_t, QString>& labels,
                  const std::atomic<bool>& cancel, QString& error);
} // namespace learnedfunctions
