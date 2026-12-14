// Calcul en Lua pour l'assistant (outil run_script) : un interpréteur neuf à chaque appel, sans fichiers, sans
// système, sans débogueur ni écriture ; seulement la lecture de la mémoire du processus. Durée, mémoire et
// sortie bornées. Sert à émuler ou inverser une petite machine virtuelle, une clé enchaînée, un calcul répété :
// ce qu'un modèle ne doit pas faire de tête.
#pragma once

#include <QString>

#include <cstddef>
#include <cstdint>
#include <functional>

// Lecture de 'size' octets à 'address' ; faux si la mémoire n'est pas lisible.
using SandboxReader = std::function<bool(uint64_t address, void* buffer, size_t size)>;

struct SandboxLimits {
    int milliseconds = 3000;
    size_t memoryBytes = 64u << 20;
    int outputChars = 12000;
};

// Texte produit par print() puis les valeurs rendues par le script ; « error: … » en cas d'échec (avec ce qui
// avait déjà été affiché).
QString runSandboxScript(const QString& code, const SandboxReader& read, const SandboxLimits& limits = {});
