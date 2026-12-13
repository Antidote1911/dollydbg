// DollyDbg - format des patchers autonomes : les différences entre deux fichiers, ajoutées au même stub
// que les trainers (même fenêtre, musique et logo).
//
// Le patch ne s'applique qu'au fichier d'origine exact (taille et CRC32). Il garde les octets remplacés :
// le fichier d'origine peut être rétabli sans sauvegarde.
#pragma once

#include "trainer.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace cm {

uint32_t crc32(const uint8_t* data, size_t n, uint32_t crc = 0);

// Octets remplacés à un décalage. Même longueur des deux côtés, sauf pour la fin du fichier quand les
// tailles diffèrent : 'before' vide (ajout) ou 'after' vide (coupe).
struct PatchChunk {
    uint64_t offset = 0;
    std::vector<uint8_t> before, after;
};

struct PatcherConfig {
    TrainerConfig look;     // titre, à propos, couleur, musique, logo, icône (ni cheats ni processus)
    std::string targetName; // nom du fichier à modifier, sans dossier
    bool backup = true;     // garder une copie .bak avant d'appliquer
    uint64_t originalSize = 0, patchedSize = 0;
    uint32_t originalCrc = 0, patchedCrc = 0;
    std::vector<PatchChunk> chunks; // par décalage croissant, sans recouvrement
};

// Total des octets embarqués (avant + après) : au-delà, les fichiers n'ont sans doute rien de commun.
constexpr uint64_t kMaxPatchBytes = 256ull << 20;

// Contenu à comparer : lit n octets à un décalage, renvoie le nombre d'octets lus.
struct PatchInput {
    uint64_t size = 0;
    std::function<size_t(uint64_t offset, uint8_t* out, size_t n)> read;
};
// Remplit tailles, CRC et différences de 'cfg'. Faux : contenus identiques, trop différents, illisibles.
bool diffForPatch(const PatchInput& original, const PatchInput& patched, PatcherConfig& cfg, std::string* error);

// Nom de fichier simple : ni vide, ni dossier, ni « .. ».
bool validTargetName(const std::string& name);

std::vector<uint8_t> serializePatcher(const PatcherConfig& cfg);
std::optional<PatcherConfig> deserializePatcher(const std::vector<uint8_t>& data);
bool buildPatcher(const std::string& stubPath, const std::string& outPath, const PatcherConfig& cfg, std::string* error);
std::optional<PatcherConfig> loadEmbeddedPatcher(const std::string& exePath);

enum class PatchState { Missing, Unreadable, Original, Patched, Unknown };
PatchState patchState(const PatcherConfig& cfg, const std::string& path);

// Applique le patch (ou rétablit l'original). Le résultat est écrit à côté, vérifié, puis remplace le
// fichier : en cas d'échec, le fichier n'est pas touché. 'backupPath' : copie .bak, vide s'il n'y en a pas.
bool applyPatch(const PatcherConfig& cfg, const std::string& path, bool restore, std::string* backupPath, std::string* error);

// Décalage dans le fichier d'un module (PE ou ELF) d'un octet situé 'rva' octets après la base du module chargé
// (premier octet de l'image : en-tête PE, ou premier segment ELF). nullopt : en-tête illisible, ou octet absent
// du fichier (.bss, données ajoutées en mémoire).
std::optional<uint64_t> imageFileOffset(const std::string& path, uint64_t rva);

// ---------------------------------------------------------------- loader
// Le loader lance le programme puis écrit les patchs en mémoire, sans toucher au fichier. Chaque patch est
// repéré par son module et son décalage : il n'est écrit que si les octets d'origine y sont (programme
// compressé : attendus jusqu'à ce qu'il se soit décompressé).
struct LoaderPatch {
    std::string module; // nom du module, sans dossier ; insensible à la casse
    uint64_t offset = 0;
    std::vector<uint8_t> before, after; // même longueur
};

struct LoaderConfig {
    TrainerConfig look;
    std::string targetName; // programme à lancer, à côté du loader
    std::string arguments;  // ligne de commande ajoutée, séparée par des espaces ("…" pour grouper)
    std::vector<LoaderPatch> patches;
};

std::vector<uint8_t> serializeLoader(const LoaderConfig& cfg);
std::optional<LoaderConfig> deserializeLoader(const std::vector<uint8_t>& data);
bool buildLoader(const std::string& stubPath, const std::string& outPath, const LoaderConfig& cfg, std::string* error);
std::optional<LoaderConfig> loadEmbeddedLoader(const std::string& exePath);
// Découpe 'arguments' (espaces, guillemets doubles pour grouper).
std::vector<std::string> splitArguments(const std::string& arguments);

class Process;
struct ModuleInfo;
enum class LoaderPatchState : uint8_t { Waiting, Applied, Different, Failed };
// Écrit les patchs en attente dont le module est chargé et les octets d'origine présents ; 'state' (un par
// patch) est mis à jour. Different : ni l'original ni le patch (version différente, ou pas encore décompressé).
// 'modules' : à la place de la liste du processus (Windows : programme encore suspendu, liste pas encore lisible).
void applyLoaderPatches(Process& proc, const LoaderConfig& cfg, std::vector<LoaderPatchState>& state,
                        const std::vector<ModuleInfo>* modules = nullptr);

} // namespace cm
