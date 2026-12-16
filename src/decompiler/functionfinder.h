// Fonctions de bibliothèque d'un programme sans symboles, reconnues par leur code (functionid.h) : côté débogueur.
#pragma once

#include "analysis.hpp"

#include <QJsonObject>
#include <QString>

#include <atomic>

struct LibraryFunctions {
    int count = 0;       // fonctions de la bibliothèque, avec celles dont elle seule se sert (sans nom)
    QString runtime;     // version la plus présente : « Visual C++ 2010 »
    uint64_t mainStart = 0; // fonction principale du programme, appelée par le code de démarrage reconnu
    int learned = 0;     // fonctions nommées d'après les bases de l'utilisateur (learnedfunctions.h)
    QString bases;       // ces bases
    QString error;
};

// Marque les fonctions de bibliothèque de 'analysis' (AnalyzedFunction::library), nomme celles qui sont reconnues et la
// fonction principale (programmes Windows), puis donne aux autres les noms appris par l'utilisateur. Attend le moteur : fil
// d'arrière-plan seulement.
LibraryFunctions nameLibraryFunctions(const cm::Process& process, cm::ModuleAnalysis& analysis, const std::atomic<bool>& cancel);

// Le module tel que le moteur l'attend (functionid.h), et la question posée en lui donnant les octets qu'il demande.
QJsonObject engineQuestion(const cm::Process& process, const cm::ModuleAnalysis& analysis);
QJsonObject askEngine(const cm::Process& process, const cm::ModuleAnalysis& analysis, const QJsonObject& question, const std::atomic<bool>& cancel);
