// Fonctions de bibliothèque d'un programme sans symboles, reconnues par leur code (functionid.h) : côté débogueur.
#pragma once

#include "analysis.hpp"

#include <QString>

#include <atomic>

struct LibraryFunctions {
    int count = 0;       // fonctions de la bibliothèque, avec celles dont elle seule se sert (sans nom)
    QString runtime;     // version la plus présente : « Visual C++ 2010 »
    uint64_t mainStart = 0; // fonction principale du programme, appelée par le code de démarrage reconnu
    QString error;
};

// Marque les fonctions de bibliothèque de 'analysis' (AnalyzedFunction::library), nomme celles qui sont reconnues et la
// fonction principale. Sans effet sur un module qui n'est pas un programme Windows. Attend le moteur : fil d'arrière-plan seulement.
LibraryFunctions nameLibraryFunctions(const cm::Process& process, cm::ModuleAnalysis& analysis, const std::atomic<bool>& cancel);
