// CheatMagic - speedhack : accélère ou ralentit le temps vu par le jeu (Linux 64 bits).
//
// La bibliothèque libcmspeed.so est chargée dans le jeu (LD_PRELOAD au lancement, ou appel distant à dlopen en
// cours de partie) ; elle détourne clock_gettime et gettimeofday. CheatMagic règle la vitesse en écrivant sa
// variable exportée cmspeed_speed.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace cm {

class Process;

// Chemin de libcmspeed.so à côté de l'exécutable (ou ../lib/cheatmagic) ; vide si introuvable.
std::string speedhackLibraryPath();
// Vrai si la bibliothèque est chargée dans le jeu.
bool speedhackLoaded(const Process& proc);
// Charge la bibliothèque dans le jeu en cours d'exécution (dlopen distant).
bool speedhackInject(Process& proc, std::string* error);
// Règle la vitesse (1 = normale), en injectant la bibliothèque si besoin.
bool speedhackSet(Process& proc, double speed, std::string* error);
std::optional<double> speedhackGet(const Process& proc);

// Adresse dans le processus du symbole exporté 'name' d'un ELF 64 bits chargé à 'base' (fichier 'path').
std::optional<uint64_t> findElfExport(const std::string& path, uint64_t base, std::string_view name);

} // namespace cm
