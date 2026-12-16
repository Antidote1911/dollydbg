// Ce que vaut ou désigne une adresse, pour les registres, la pile et les infobulles : pointeurs suivis sur plusieurs
// niveaux, début du code ou de la zone mémoire visée.
#pragma once

#include "debuggerpanels.h"

#include <QString>

#include <cstdint>
#include <functional>
#include <optional>

class QTableWidget;

// « joueur → 55D0A2C34060 → "Heros" ». Une chaîne, du code ou une valeur qui n'est pas une adresse arrête le parcours.
QString describeChain(const cm::Process& proc, cm::SymbolTable* symbols, const AnalysisLookup& analysis, uint64_t value, bool is64);

// Infobulle (texte riche) sur l'adresse : nom, puis premières instructions ou octets et lectures usuelles. Vide si
// l'adresse est illisible.
QString previewAddress(const cm::Process& proc, cm::SymbolTable* symbols, const AnalysisLookup& analysis, uint64_t address, bool is64);

// Aperçu au survol d'une cellule ; 'valueAt' donne l'adresse à montrer. Sans aperçu, l'infobulle habituelle reste.
void installPreview(QTableWidget* table, std::function<std::optional<uint64_t>(int row, int column)> valueAt,
                    std::function<QString(uint64_t)> preview);
